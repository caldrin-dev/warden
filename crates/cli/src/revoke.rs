//! `warden revoke`: end a grant on the broker and remove what this machine keeps of
//! it. Every session of an agent uses the same grants, so it first asks the broker
//! which session a grant was requested by.

use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, ensure};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::{Id, ListedGrant, SessionLabel};

use crate::client::Client;
use crate::setup_github::shell_quote;
use crate::{
    EXIT_ERROR, EXIT_INTERRUPTED, EXIT_USAGE, Exit, agent, client, github_token, http,
    request_context, tell,
};

/// How long finding out which session a grant is of may take, reading and using this
/// agent's key included. The grant stays usable here meanwhile, so nothing that
/// hangs may make this long.
const CHECK_LIMIT: Duration = Duration::from_secs(3);

/// How long a stopped command still waits for the GitHub token cache, which
/// another `warden` may have locked.
const CACHE_LIMIT: Duration = Duration::from_secs(3);

/// The command that ends grant `id`, whose request had the label `session`.
pub fn command(id: &Id, session: Option<&SessionLabel>) -> String {
    match session {
        // With `=`, as a label may start with a dash.
        Some(label) => format!(
            "warden revoke {id} --session={}",
            shell_quote(&label.to_string())
        ),
        None => format!("warden revoke {id}"),
    }
}

/// Ctrl-C, the SIGTERM a harness stops a command with, and the SIGHUP of a closed
/// terminal.
struct Stop {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Stop {
    fn listen() -> Result<Self> {
        let listen = |kind| signal(kind).context("cannot listen for signals");
        Ok(Self {
            interrupt: listen(SignalKind::interrupt())?,
            terminate: listen(SignalKind::terminate())?,
            hangup: listen(SignalKind::hangup())?,
        })
    }

    async fn requested(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
            _ = self.hangup.recv() => {}
        }
    }
}

/// Work that may block, on a thread of its own. A wait for it can be given up and
/// taken up again: the work goes on meanwhile, and `main` does not wait for it.
struct Blocking<T> {
    task: JoinHandle<Result<T>>,
    result: Option<Result<T>>,
}

impl<T: Send + 'static> Blocking<T> {
    fn start(work: impl FnOnce() -> Result<T> + Send + 'static) -> Self {
        Self {
            task: tokio::task::spawn_blocking(work),
            result: None,
        }
    }

    async fn wait(&mut self) -> Result<&T> {
        let result = match self.result.take() {
            Some(result) => result,
            None => (&mut self.task).await.unwrap_or_else(|e| Err(e.into())),
        };
        self.result
            .insert(result)
            .as_ref()
            .map_err(|e| anyhow!("{e:#}"))
    }
}

/// The agent's live grants, if they are known within `limit`.
async fn live_grants(client: &mut Blocking<Client>, limit: Duration) -> Result<Vec<ListedGrant>> {
    let listed = async { Ok(client.wait().await?.listed_grants().await?) };
    timeout(limit, listed).await.unwrap_or_else(|_| {
        Err(anyhow!(
            "no answer within {} s from the broker, or from the Keychain or ssh-agent that holds \
             this agent's key",
            limit.as_secs_f32()
        ))
    })
}

/// Why `warden revoke` does not end grant `id`, which another session than `own`
/// may be using; `None` when it may. That is so too when the broker does not list
/// the grant, or cannot say what its request said (it then gives no goal either).
fn held_by_another(live: &[ListedGrant], id: &Id, own: Option<&SessionLabel>) -> Option<String> {
    let listed = live.iter().find(|listed| listed.grant.grant_id == *id)?;
    if listed.goal.is_none() || listed.session.as_ref() == own {
        return None;
    }
    let whose = match &listed.session {
        Some(label) => format!(
            "was requested by session {:?}, not by this one. If that is this session, name it \
             with --session",
            label.to_string()
        ),
        None => "shows no session label, so it may not be this session's: it was requested \
                 without one, the owner renewed it, or warden issued it automatically"
            .to_owned(),
    };
    Some(sanitize(&format!(
        "grant {id} was not revoked, as a revoke ends it for every session of this agent. It \
         {whose}. To end it all the same: warden revoke {id} --other-session"
    )))
}

/// Refuse to end `grant` if it is another session's. A question that gets no answer
/// is no refusal: ending access is the safe side.
///
/// # Errors
/// [`Exit`] with [`EXIT_ERROR`] for another session's grant.
async fn check_session(
    client: &mut Blocking<Client>,
    grant: &Id,
    own: Option<&SessionLabel>,
) -> Result<()> {
    match live_grants(client, CHECK_LIMIT).await {
        Ok(live) => match held_by_another(&live, grant, own) {
            Some(message) => Err(Exit::new(EXIT_ERROR, message).into()),
            None => Ok(()),
        },
        Err(e) => {
            tell(&format!(
                "warden: warning: could not check which session asked for grant {grant}: {e:#}"
            ));
            Ok(())
        }
    }
}

/// `warden revoke`. Without `other_session`, a grant that another session asked
/// for stays. A label is only a claim, so this prevents accidents, not misuse.
///
/// The check comes before the local state is removed, which another session may be
/// using, so the grant stays usable here for up to [`CHECK_LIMIT`]. From then on it
/// is removed here whatever the broker answers. A signal ends the wait for the
/// broker, not the local cleanup, which is short: later signals change nothing.
///
/// # Errors
/// [`Exit`] with [`EXIT_USAGE`] for an unusable `WARDEN_SESSION`, with
/// [`EXIT_ERROR`] for another session's grant, and with [`EXIT_INTERRUPTED`] after a
/// signal; a failed call or cleanup, or both.
pub async fn revoke(grant: &Id, session: Option<SessionLabel>, other_session: bool) -> Result<()> {
    // Before anything is sent, so that a signal is never lost.
    let mut stop = Stop::listen()?;
    let own = if other_session {
        None
    } else {
        let env = std::env::var_os(request_context::SESSION_ENV);
        let own = request_context::resolve_session(session, env).map_err(|message| {
            Exit::new(
                EXIT_USAGE,
                format!(
                    "{message}. The grant was not revoked. Pass --session with the label its \
                     request had, or --other-session to end it whatever its label"
                ),
            )
        })?;
        Some(own)
    };
    // Once for both calls, so that the Keychain asks at most once.
    let mut client = Blocking::start(|| Ok(client()?.1));
    let stopped = match &own {
        None => false,
        Some(own) => tokio::select! {
            checked = check_session(&mut client, grant, own.as_ref()) => {
                checked?;
                false
            }
            () = stop.requested() => true,
        },
    };

    let ssh = agent::discard_grant(grant).await;
    let api = http::discard(grant);
    let id = grant.clone();
    let mut github = Blocking::start(move || github_token::discard(&id));
    // What the broker answered, unless a signal came first.
    let broker = if stopped {
        None
    } else {
        let call = async {
            client.wait().await?.revoke(grant).await?;
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! {
            (broker, _) = async { tokio::join!(call, github.wait()) } => Some(broker),
            () = stop.requested() => None,
        }
    };
    let github = timeout(CACHE_LIMIT, github.wait())
        .await
        .unwrap_or_else(|_| Err(anyhow!("the GitHub token cache is in use")))
        .copied();
    finish(grant, broker, local_cleanup([ssh, api, github]))
}

/// What `warden revoke` ends with. `broker` is `None` after a signal.
fn finish(grant: &Id, broker: Option<Result<()>>, local: Result<bool>) -> Result<()> {
    match (broker, local) {
        (Some(Ok(())), Ok(removed)) => {
            let and_local = if removed {
                " and removed its local state"
            } else {
                ""
            };
            tell(&format!("revoked grant {grant}{and_local}"));
            Ok(())
        }
        (Some(Ok(())), Err(local)) => Err(local
            .context("the broker revoked the grant, but its local state was not fully removed")),
        (Some(Err(broker)), Ok(_)) => Err(broker),
        (Some(Err(broker)), Err(local)) => Err(anyhow!(
            "the broker did not confirm the revoke: {broker:#}. The grant's local state was not \
             fully removed either: {local:#}"
        )),
        (None, local) => {
            let here = match local {
                Ok(_) => "this machine keeps nothing of it".to_owned(),
                Err(e) => format!("its local state was not fully removed ({e:#})"),
            };
            let message = format!(
                "interrupted; grant {grant} may still be live on the broker, and {here}. To end \
                 it, run the same command again"
            );
            Err(Exit::new(EXIT_INTERRUPTED, message).into())
        }
    }
}

/// Whether any of the cleanups in `done` removed something.
///
/// # Errors
/// Every failure among them, in one.
fn local_cleanup(done: [Result<bool>; 3]) -> Result<bool> {
    let mut removed = false;
    let mut failures = Vec::new();
    for outcome in done {
        match outcome {
            Ok(any) => removed |= any,
            Err(e) => failures.push(format!("{e:#}")),
        }
    }
    ensure!(failures.is_empty(), "{}", failures.join("; "));
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use warden_broker_proto::Id;
    use zeroize::Zeroizing;

    use super::{Blocking, command, live_grants};
    use crate::client::{Auth, Client};

    /// A broker that accepts and never answers. The command finishing at all is the
    /// check; the short limit keeps the test quick.
    #[tokio::test]
    async fn a_broker_that_hangs_does_not_hold_up_a_revoke() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let mut client = Blocking::start(move || {
            let auth = Auth::Bearer(Zeroizing::new("wdn_x".to_owned()));
            Client::new(&url::Url::parse(&url)?, auth)
        });
        client.wait().await.unwrap();
        let (answer, accepted) = tokio::join!(
            live_grants(&mut client, Duration::from_millis(100)),
            listener.accept()
        );
        accepted.unwrap();
        let message = answer.unwrap_err().to_string();
        assert!(message.contains("no answer within 0.1 s"), "{message}");
    }

    /// As when the Keychain asks before it gives the key. The wait is then taken up
    /// again, not started over.
    #[tokio::test]
    async fn a_key_that_is_slow_to_come_does_not_hold_up_a_revoke() {
        let (allow, allowed) = std::sync::mpsc::channel::<()>();
        let mut client = Blocking::start(move || {
            allowed.recv()?;
            let auth = Auth::Bearer(Zeroizing::new("wdn_x".to_owned()));
            Client::new(&url::Url::parse("http://127.0.0.1:1/")?, auth)
        });
        let answer = live_grants(&mut client, Duration::from_millis(10)).await;
        let message = answer.unwrap_err().to_string();
        assert!(message.contains("this agent's key"), "{message}");
        allow.send(()).unwrap();
        client.wait().await.unwrap();
    }

    #[test]
    fn the_command_to_revoke_survives_a_shell() {
        let id = Id::random();
        assert_eq!(command(&id, None), format!("warden revoke {id}"));
        let label = "-it's $HOME".parse().unwrap();
        assert_eq!(
            command(&id, Some(&label)),
            format!(r"warden revoke {id} --session='-it'\''s $HOME'")
        );
    }
}
