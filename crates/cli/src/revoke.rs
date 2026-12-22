//! `warden revoke`: end a grant on the broker and remove what this machine keeps of
//! it. Every session of an agent uses the same grants, so it first asks the broker
//! which session a grant was requested by.

use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::time::timeout;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::{Id, ListedGrant, SessionLabel};

use crate::client::Client;
use crate::setup_github::shell_quote;
use crate::{
    EXIT_ERROR, EXIT_INTERRUPTED, EXIT_USAGE, Exit, agent, client, github_token, http,
    request_context,
};

/// How long the broker has to say which session a grant is of. The grant stays
/// usable here meanwhile, so a broker that hangs must not make this long.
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

/// Ctrl-C, and the SIGTERM a harness stops a command with.
struct Stop {
    interrupt: Signal,
    terminate: Signal,
}

impl Stop {
    fn listen() -> Result<Self> {
        let listen = |kind| signal(kind).context("cannot listen for signals");
        Ok(Self {
            interrupt: listen(SignalKind::interrupt())?,
            terminate: listen(SignalKind::terminate())?,
        })
    }

    async fn requested(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }
}

/// The agent's live grants, if the broker answers within `limit`.
async fn live_grants(client: &Client, limit: Duration) -> Result<Vec<ListedGrant>> {
    match timeout(limit, client.listed_grants()).await {
        Ok(live) => Ok(live?),
        Err(_) => Err(anyhow!(
            "the broker did not answer within {} s",
            limit.as_secs_f32()
        )),
    }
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

/// Refuse to end `grant` if it is another session's. A question the broker does not
/// answer is no refusal: ending access is the safe side.
///
/// # Errors
/// [`Exit`] with [`EXIT_ERROR`] for another session's grant.
async fn check_session(grant: &Id, own: Option<&SessionLabel>) -> Result<()> {
    let live = async { live_grants(&client()?.1, CHECK_LIMIT).await };
    match live.await {
        Ok(live) => match held_by_another(&live, grant, own) {
            Some(message) => Err(Exit::new(EXIT_ERROR, message).into()),
            None => Ok(()),
        },
        Err(e) => {
            eprintln!(
                "warden: warning: could not check which session asked for grant {grant}: {e:#}"
            );
            Ok(())
        }
    }
}

/// `warden revoke`. Without `other_session`, a grant that another session asked
/// for stays. A label is only a claim, so this prevents accidents, not misuse.
///
/// The check comes before the local state is removed, which another session may be
/// using, so the grant stays usable here for up to [`CHECK_LIMIT`]. From then on it
/// is unusable here whatever the broker answers. Ctrl-C or SIGTERM ends the wait
/// for the broker, not the local cleanup.
///
/// # Errors
/// [`Exit`] with [`EXIT_USAGE`] for an unusable `WARDEN_SESSION`, and with
/// [`EXIT_ERROR`] for another session's grant; a failed call or cleanup.
pub async fn revoke(grant: &Id, session: Option<SessionLabel>, other_session: bool) -> Result<()> {
    // Before anything is sent, so that a signal is never lost.
    let mut stop = Stop::listen()?;
    let stopped = if other_session {
        false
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
        tokio::select! {
            checked = check_session(grant, own.as_ref()) => {
                checked?;
                false
            }
            () = stop.requested() => true,
        }
    };
    let ssh = agent::discard_grant(grant);
    let api = http::discard(grant);
    if !stopped {
        let broker = async {
            let (_, client) = client()?;
            client.revoke(grant).await?;
            Ok::<(), anyhow::Error>(())
        };
        let ended = async { tokio::join!(broker, github_token::discard(grant)) };
        tokio::select! {
            (broker, github) = ended => {
                broker?;
                let local = local_cleanup(ssh, api, github)
                    .context("broker revoked the grant, but local cleanup failed")?;
                let and_local = if local { " and removed its local state" } else { "" };
                eprintln!("revoked grant {grant}{and_local}");
                return Ok(());
            }
            () = stop.requested() => {}
        }
    }
    let github = tokio::select! {
        discarded = timeout(CACHE_LIMIT, github_token::discard(grant)) => {
            discarded.unwrap_or_else(|_| Err(anyhow!("the GitHub token cache is in use")))
        }
        () = stop.requested() => Err(anyhow!("stopped before the GitHub token cache was cleared")),
    };
    end_stopped(grant, local_cleanup(ssh, api, github))
}

/// End the process after a signal, saying what is left of `grant`. It exits here
/// rather than return, as a return would wait for a thread that is still blocked on
/// the token cache.
fn end_stopped(grant: &Id, local: Result<bool>) -> ! {
    let here = match local {
        Ok(_) => "this machine keeps nothing of it".to_owned(),
        Err(e) => format!("not all of its local state could be removed ({e:#})"),
    };
    eprintln!(
        "warden: interrupted; grant {grant} may still be live on the broker, and {here}. To end \
         it, run the same command again"
    );
    std::process::exit(i32::from(EXIT_INTERRUPTED))
}

fn local_cleanup(ssh: Result<bool>, api: Result<bool>, github: Result<bool>) -> Result<bool> {
    Ok(ssh? | api? | github?)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use warden_broker_proto::Id;
    use zeroize::Zeroizing;

    use super::{command, live_grants};
    use crate::client::{Auth, Client};

    /// A broker that accepts and never answers. The command finishing at all is the
    /// check; the short limit keeps the test quick.
    #[tokio::test]
    async fn a_broker_that_hangs_does_not_hold_up_a_revoke() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let auth = Auth::Bearer(Zeroizing::new("wdn_x".to_owned()));
        let client = Client::new(&url::Url::parse(&url).unwrap(), auth).unwrap();
        let (answer, accepted) = tokio::join!(
            live_grants(&client, Duration::from_millis(100)),
            listener.accept()
        );
        accepted.unwrap();
        let message = answer.unwrap_err().to_string();
        assert!(message.contains("did not answer within 0.1 s"), "{message}");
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
