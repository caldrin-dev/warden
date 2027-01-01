//! `warden check`: which permissions this agent has now, without asking anyone.

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde_json::Value;
use ssh_key::{Certificate, PublicKey};
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::output::println;
use warden_broker_proto::permissions::{Answer, CheckResponse, Need, Needs, Note};
use warden_broker_proto::{Access, TargetName, UnixUser, Window};

use crate::agent::{is_gone, load_grants, state_dir_path};
use crate::client::Client;
use crate::needs::{
    ApiNeed, AwsNeed, GithubNeed, Launches, NomadNeed, ReleaseNeed, SigningNeed, SshNeed,
    TailscaleNeed, describe, from_file, offered, one,
};
use crate::request::new_ssh_key;
use crate::ssh_agent::AgentClient;
use crate::{EXIT_ERROR, EXIT_NO_GRANT, EXIT_USAGE, Exit, client, local_time, tell, unix_now};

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
    /// A release made by the broker, or the next releases of a repository.
    Release(ReleaseNeed),
    /// Calls to Nomad through `warden launch`.
    Nomad(NomadNeed),
    /// Calls to AWS through `warden launch`.
    Aws(AwsNeed),
    /// Cloudflare API calls through `warden launch`.
    Cloudflare(crate::needs::CloudflareNeed),
    /// Calls to Tailscale through `warden launch`.
    Tailscale(TailscaleNeed),
}

impl Kind {
    async fn asked(self) -> Result<(Access, Window)> {
        Ok(match self {
            Self::Ssh(need) => {
                let public_key = held_or_new_key(&need.target, &need.user).await?;
                need.asked(public_key)
            }
            Self::Api(need) => need.asked(),
            Self::Signing(need) => need.asked(),
            Self::Github(need) => need.asked()?,
            Self::Release(need) => need.asked()?,
            Self::Nomad(need) => need.asked(Launches::here)?,
            Self::Aws(need) => need.asked(Launches::here, offered).await?,
            Self::Cloudflare(need) => need.asked()?,
            Self::Tailscale(need) => need.asked(Launches::here, offered).await?,
        })
    }
}

/// `warden check`.
///
/// # Errors
/// With [`EXIT_USAGE`] if one of them has to be named in another way, and else with
/// [`EXIT_NO_GRANT`] if not all of it is allowed for the time asked.
pub(crate) async fn run(check: Check) -> Result<()> {
    let needs = match (check.kind, check.file) {
        (Some(kind), None) => {
            let (access, window) = kind.asked().await?;
            one(access, window)?
        }
        (None, Some(file)) => from_file(&file, held_or_new_key, Launches::here, offered).await?,
        _ => bail!(Exit::new(
            EXIT_USAGE,
            "name one permission or give --file, not both"
        )),
    };
    let (_, client) = client()?;
    let Some((body, CheckResponse { answers, notes })) = ask(&client, &needs).await? else {
        bail!(Exit::new(EXIT_ERROR, TOO_OLD));
    };
    if check.json {
        let text = serde_json::to_string_pretty(&body).context("cannot write the answer")?;
        println!("{text}");
    } else {
        for (at, (need, answer)) in needs.as_slice().iter().zip(&answers).enumerate() {
            println!("{}", line(need, answer));
            for note in notes.iter().filter(|note| note.need == at) {
                println!("  {}", sanitize(&note.text));
            }
        }
    }
    ensure!(
        !answers
            .iter()
            .any(|a| matches!(a, Answer::Impossible { misnamed: true, .. })),
        Exit::new(
            EXIT_USAGE,
            "warden cannot tell what is asked for: name it as the answer says"
        )
    );
    ensure!(
        answers.iter().all(|a| matches!(a, Answer::Allowed { .. })),
        Exit::new(
            EXIT_NO_GRANT,
            "not all of this is allowed for the time you gave. Ask the owner for what is missing \
             with `warden request`, for a list with `warden request --file`, before you start"
        )
    );
    Ok(())
}

/// What the broker answers about `needs`, as it sent it and one answer for each of them.
/// `None` from a broker that cannot check.
///
/// # Errors
/// If it cannot be reached, refuses, or does not answer for each.
pub(crate) async fn ask(client: &Client, needs: &Needs) -> Result<Option<(Value, CheckResponse)>> {
    let Some(body) = client.check(needs).await? else {
        return Ok(None);
    };
    let checked: CheckResponse = client::read_offer(&body)?;
    ensure!(
        checked.answers.len() == needs.as_slice().len(),
        "the broker did not answer for each permission"
    );
    Ok(Some((body, checked)))
}

/// Say the `notes` of the broker beside what a request prints.
pub(crate) fn tell_notes(notes: &[Note]) {
    for note in notes {
        tell(&format!("warden: {}", sanitize(&note.text)));
    }
}

/// It names no version: the one of this CLI may be that of a broker without the route.
pub(crate) const TOO_OLD: &str = "this broker is too old to check permissions. The owner can upgrade it. \
                       Until then, see what you have with `warden status`";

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
        Answer::Impossible { reason, .. } => format!("not possible: {what}: {reason}"),
    })
}

/// The public key of the grant on this machine for `user` on `target` that lasts longest, as
/// only the holder of its key can use a grant. Without one, a new key, as a request would
/// have.
pub(crate) async fn held_or_new_key(target: &TargetName, user: &UnixUser) -> Result<String> {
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
