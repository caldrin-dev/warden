//! `warden check`: which permissions this agent has now, without asking anyone.

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Subcommand};
use ssh_key::{Certificate, PublicKey};
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::output::println;
use warden_broker_proto::permissions::{Answer, CheckResponse, Need};
use warden_broker_proto::{Access, TargetName, UnixUser, Window};

use crate::agent::{is_gone, load_grants, state_dir_path};
use crate::needs::{ApiNeed, GithubNeed, ReleaseNeed, SigningNeed, SshNeed, from_file, one};
use crate::request::new_ssh_key;
use crate::ssh_agent::AgentClient;
use crate::{EXIT_ERROR, EXIT_NO_GRANT, EXIT_USAGE, Exit, client, local_time, unix_now};

#[derive(Debug, Args)]
#[command(subcommand_negates_reqs = true)]
pub(crate) struct Check {
    /// Read the permissions from this JSON file, or from standard input for `-`: a list of
    /// `{"access": …, "secs": …}`, as docs/agent-usage.md describes it.
    #[arg(long, required = true)]
    file: Option<String>,
    /// Print the broker's answer as JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    kind: Option<Kind>,
}

/// One permission, in the words of `warden request`.
#[derive(Debug, Subcommand)]
enum Kind {
    /// SSH access as a user on a target.
    Ssh(SshNeed),
    /// Brokered HTTPS calls that use a stored API secret.
    Api(ApiNeed),
    /// Commit signing by the broker's key.
    Signing(SigningNeed),
    /// GitHub tokens for git and gh.
    Github(GithubNeed),
    /// A release made by the broker.
    Release(ReleaseNeed),
}

impl Kind {
    async fn need(self) -> Result<(Access, Window)> {
        Ok(match self {
            Self::Ssh(need) => {
                let public_key = held_or_new_key(&need.target, &need.user).await?;
                let access = Access::Ssh {
                    target: need.target,
                    user: need.user,
                    public_key,
                };
                (access, need.window)
            }
            Self::Api(need) => {
                let access = Access::Api {
                    secret: need.secret,
                    methods: need.methods,
                    path_prefix: need.path,
                };
                (access, need.window)
            }
            Self::Signing(need) => (Access::CommitSigning {}, need.window),
            Self::Github(need) => {
                let window = need.window();
                (Access::GithubToken(need.access()?), window)
            }
            Self::Release(need) => {
                let access = Access::Release {
                    repository: need.repository,
                    tag: need.tag,
                    commit: need.commit,
                };
                (access, need.window)
            }
        })
    }
}

/// `warden check`.
///
/// # Errors
/// With [`EXIT_NO_GRANT`] if not all of it is allowed for the time asked.
pub(crate) async fn run(check: Check) -> Result<()> {
    let needs = match (check.kind, check.file) {
        (Some(kind), None) => {
            let (access, window) = kind.need().await?;
            one(access, window)?
        }
        (None, Some(file)) => from_file(&file, held_or_new_key).await?,
        _ => bail!(Exit::new(
            EXIT_USAGE,
            "name one permission or give --file, not both"
        )),
    };
    let (_, client) = client()?;
    let Some(body) = client.check(&needs).await? else {
        bail!(Exit::new(EXIT_ERROR, too_old_message()));
    };
    let CheckResponse { answers } = client::read_offer(&body)?;
    let needs = needs.as_slice();
    ensure!(
        answers.len() == needs.len(),
        "the broker did not answer for each permission"
    );
    if check.json {
        let text = serde_json::to_string_pretty(&body).context("cannot write the answer")?;
        println!("{text}");
    } else {
        for (need, answer) in needs.iter().zip(&answers) {
            println!("{}", line(need, answer));
        }
    }
    ensure!(
        answers.iter().all(|a| matches!(a, Answer::Allowed { .. })),
        Exit::new(
            EXIT_NO_GRANT,
            "not all of this is allowed for the time you gave. Ask the owner for what is missing \
             with `warden request` before you start"
        )
    );
    Ok(())
}

fn too_old_message() -> String {
    format!(
        "this broker is too old to check permissions; upgrade it to at least {}, or see what you \
         have with `warden status`",
        env!("CARGO_PKG_VERSION")
    )
}

/// What the broker answered about one need. It has text of the broker and of the file, so it
/// is made safe to print.
fn line(need: &Need, answer: &Answer) -> String {
    let what = describe(&need.access);
    sanitize(&match answer {
        Answer::Allowed { until: None } => format!("allowed: {what}"),
        Answer::Allowed { until: Some(until) } => {
            format!("allowed until {}: {what}", local_time(*until))
        }
        Answer::Pending { id } => format!("waiting for the owner (request {id}): {what}"),
        Answer::NeedsApproval => format!("needs the owner's approval: {what}"),
        Answer::Impossible { reason } => format!("not possible: {what}: {reason}"),
    })
}

fn describe(access: &Access) -> String {
    match access {
        Access::Ssh { target, user, .. } => format!("ssh {user}@{target}"),
        Access::Api {
            secret,
            methods,
            path_prefix,
        } => {
            let mut what = format!("api {secret}");
            if let Some(methods) = methods {
                what.push(' ');
                what.push_str(&methods.join(","));
            }
            if let Some(path) = path_prefix {
                what.push_str(" under ");
                what.push_str(path);
            }
            what
        }
        Access::CommitSigning {} => "commit signing".to_owned(),
        Access::GithubToken(github) => github.summary(),
        Access::Release {
            repository, tag, ..
        } => format!("release {repository} {tag}"),
        Access::Operation(_) => "one call through warden launch".to_owned(),
        Access::Permission(permission) => {
            let resource = permission.resource.as_deref();
            let resource = resource.map_or_else(String::new, |name| format!(" {name}"));
            format!("{}: {}{resource}", permission.kind(), permission.action)
        }
    }
}

/// The public key of the grant on this machine for `user` on `target` that lasts longest, as
/// only the holder of its key can use a grant. Without one, a new key, as a request would
/// have.
async fn held_or_new_key(target: &TargetName, user: &UnixUser) -> Result<String> {
    let now = unix_now();
    let held = load_grants(&state_dir_path()?.join("grants"))
        .into_iter()
        .filter_map(|(_, record)| record.ok())
        .filter(|r| &r.target == target && &r.user == user && r.not_after > now)
        .filter(|r| !is_gone(&r.socket))
        .max_by_key(|r| r.not_after);
    if let Some(record) = held {
        let stream = tokio::net::UnixStream::connect(&record.socket)
            .await
            .with_context(|| {
                format!(
                    "cannot connect to the ssh-agent of grant {}",
                    record.grant_id
                )
            })?;
        let identities = AgentClient::new(stream).identities().await?;
        if let Some(key) = identities.iter().find_map(|identity| key_of(identity)) {
            return Ok(key.to_openssh()?);
        }
    }
    Ok(new_ssh_key()?.1)
}

/// The key of an identity, which is a key or a certificate for one.
fn key_of(identity: &[u8]) -> Option<PublicKey> {
    Certificate::from_bytes(identity).map_or_else(
        |_| PublicKey::from_bytes(identity).ok(),
        |certificate| Some(certificate.public_key().clone().into()),
    )
}
