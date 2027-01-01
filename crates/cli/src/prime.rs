//! `warden prime`: instructions for an agent, from the copy of
//! `docs/agent-instructions.md` built into this CLI, with what the broker
//! offers. It informs and exits 0 whatever the broker does: a session-start
//! hook that failed would hide the rule that matters most when the broker is
//! down.

mod template;

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::time::{Instant, timeout_at};
use warden_broker_proto::offers::{OfferPart, Offers, RepositoryOffer};
use warden_broker_proto::release::RepoName;

use crate::client::{CallError, Client, OffersError, read_offer};
use crate::{config, list};
use template::{DOC, Section, Template};

/// How long reading the agent's key and the offers calls get in all, connecting and
/// answer included.
pub(crate) const OFFERS_TIMEOUT: Duration = Duration::from_secs(3);

/// All `prime` prints when `warden login` was never run.
const NOT_SET_UP: &str =
    "warden is installed here but not set up: `warden login` has not been run.";
const UNREACHABLE: &str =
    "warden: the broker cannot be reached: run `warden doctor`, and do not go around it.";
const TIMED_OUT: &str = "warden: reading this agent's key and asking the broker took more than 3 s: run `warden \
     doctor`, and do not go around it.";
const BROKER_ERROR: &str = "warden: the broker cannot read its policy now: run `warden doctor`, \
                            and do not go around it.";
const REFUSED: &str = "warden: the broker refused this agent's call or gave an answer this CLI \
                       cannot read: run `warden doctor`, and do not go around it.";
const UNUSABLE: &str = "warden: the configuration here cannot be used: run `warden doctor`, and \
                        do not go around it.";
const KEY_LATE: &str = "warden: this agent's key could not be read within 3 s. On a Mac, someone \
                        may have to choose \"Always Allow\" in a Keychain dialog: run `warden \
                        doctor`, and do not go around it.";

/// What this machine's configuration allows.
enum Setup {
    /// No configuration: `warden login` was never run.
    NotSetUp,
    /// A configuration that cannot be read or used.
    Unusable,
    Ready(Client),
}

/// The setup from the configuration at `path`.
fn setup_from(path: anyhow::Result<PathBuf>) -> Setup {
    match path.and_then(|path| config::load_existing_from(&path)) {
        Ok(None) => Setup::NotSetUp,
        Ok(Some(config)) => Client::for_config(&config).map_or(Setup::Unusable, Setup::Ready),
        Err(_) => Setup::Unusable,
    }
}

/// What the broker said, or the line saying why it said nothing usable.
enum Answer {
    /// What the broker offers, for the checkout's repository if asked, and the
    /// body it was read from.
    Offered(Box<Offers>, Option<RepositoryOffer>, Value),
    Missing(String),
}

/// `warden prime`. Prints the instructions; nothing here fails, so the
/// command always exits 0.
pub(crate) async fn run(brief: bool) {
    let dir = std::env::current_dir().ok();
    let text = if brief {
        brief_and_offers(OFFERS_TIMEOUT).await.0
    } else {
        let setup = || setup_from(config::config_path());
        output(setup, dir.as_deref(), false, OFFERS_TIMEOUT).await.0
    };
    // Not with `output::print`: prime exits 0 even when its output is lost.
    let _ = std::io::stdout().lock().write_all(text.as_bytes());
}

/// The text `prime --brief` prints, and the offers body when the broker
/// answered, from one call: `run` prints this very text, so the two cannot
/// differ. The agent's key and the broker get `limit` in all.
pub(crate) async fn brief_and_offers(limit: Duration) -> (String, Option<Value>) {
    output(|| setup_from(config::config_path()), None, true, limit).await
}

/// The text for what `setup` gives, run in `dir`: the brief section with `brief`,
/// otherwise the full text with the answer about `dir`'s GitHub repository.
/// `setup`, which may block on the Keychain, and the broker get `limit` in all. With
/// the text comes the offers body, when the broker answered.
async fn output(
    setup: impl FnOnce() -> Setup + Send + 'static,
    dir: Option<&Path>,
    brief: bool,
    limit: Duration,
) -> (String, Option<Value>) {
    let deadline = Instant::now() + limit;
    // Past the deadline it goes on, and `main` does not wait for it.
    let setup = timeout_at(deadline, tokio::task::spawn_blocking(setup)).await;
    let answer = match setup {
        Err(_) => Answer::Missing(KEY_LATE.to_owned()),
        Ok(Ok(Setup::NotSetUp)) => return (format!("{NOT_SET_UP}\n"), None),
        Ok(Ok(Setup::Unusable) | Err(_)) => Answer::Missing(UNUSABLE.to_owned()),
        Ok(Ok(Setup::Ready(client))) => {
            let repo = if brief {
                None
            } else {
                dir.and_then(list::checkout_repository)
            };
            ask(&client, repo.as_ref(), deadline).await
        }
    };
    let template = match Template::parse(DOC) {
        Ok(template) => template,
        // The tests parse the built-in document, so only a broken build gets here.
        Err(e) => {
            return (
                format!(
                    "warden: the instructions built into this CLI cannot be read ({e}). Never \
                     use other credentials, and never look for another way in.\n"
                ),
                None,
            );
        }
    };
    match answer {
        Answer::Offered(offers, _, body) if brief => {
            (template.brief(&brief_offers(&offers)), Some(body))
        }
        Answer::Offered(offers, repository, body) => {
            let repository = repository.map(list::Repository::Offer);
            let text = template.full(&kept(&offers), &list::render(&offers, repository.as_ref()));
            (text, Some(body))
        }
        Answer::Missing(reason) if brief => (template.brief(&reason), None),
        Answer::Missing(reason) => (template.full(&Section::ALL.into(), &reason), None),
    }
}

/// Asks the broker what it offers, and what it offers for `repo`, all before
/// `deadline`. Past it, the broker gets a line of its own; a repository answer that
/// does not come in time, or fails, is left out.
async fn ask(client: &Client, repo: Option<&RepoName>, deadline: Instant) -> Answer {
    let body = match timeout_at(deadline, client.offers()).await {
        Ok(Ok(Some(body))) => body,
        Ok(Ok(None)) => return Answer::Missing(format!("warden: {}.", list::too_old_message())),
        Ok(Err(OffersError::Call(CallError::Unavailable(_)))) => {
            return Answer::Missing(UNREACHABLE.to_owned());
        }
        Ok(Err(OffersError::Broker(_))) => return Answer::Missing(BROKER_ERROR.to_owned()),
        Ok(Err(OffersError::Call(_))) => return Answer::Missing(REFUSED.to_owned()),
        Err(_) => return Answer::Missing(TIMED_OUT.to_owned()),
    };
    let Ok(offers) = read_offer(&body) else {
        return Answer::Missing(REFUSED.to_owned());
    };
    let repository = match repo {
        Some(repo) => timeout_at(deadline, client.repository_offer(repo))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .and_then(|body| read_offer(&body).ok()),
        None => None,
    };
    Answer::Offered(Box::new(offers), repository, body)
}

/// The sections for what the broker offers, or might: a part it could not
/// read keeps its section, and a part this CLI does not know keeps them all.
fn kept(offers: &Offers) -> HashSet<Section> {
    if offers.unavailable.contains(&OfferPart::Unknown) {
        return Section::ALL.into();
    }
    let unknown = |part| offers.unavailable.contains(&part);
    [
        (
            Section::Ssh,
            unknown(OfferPart::SshTargets) || !offers.ssh_targets.is_empty(),
        ),
        (
            Section::Api,
            unknown(OfferPart::ApiSecrets) || !offers.api_secrets.is_empty(),
        ),
        (
            Section::Github,
            unknown(OfferPart::Github) || offers.github.configured,
        ),
        (
            Section::Signing,
            unknown(OfferPart::CommitSigning) || offers.commit_signing.available,
        ),
        (
            Section::Release,
            unknown(OfferPart::Releases) || offers.releases.available,
        ),
        (
            Section::Cloudflare,
            unknown(OfferPart::Cloudflare) || !offers.cloudflare.is_empty(),
        ),
        (
            Section::Tailscale,
            unknown(OfferPart::Tailscale) || !offers.tailscale.is_empty(),
        ),
        (
            Section::Aws,
            unknown(OfferPart::Aws) || !offers.aws.is_empty(),
        ),
    ]
    .into_iter()
    .filter_map(|(section, offered)| offered.then_some(section))
    .collect()
}

/// One line per kind offered, with names only: no destinations, windows or
/// paths. Names are validated, so they are safe to print as they are.
fn brief_offers(offers: &Offers) -> String {
    let unreadable = |part| offers.unavailable.contains(&part);
    let mut lines = Vec::new();
    if unreadable(OfferPart::SshTargets) {
        lines.push("SSH: could not be read".to_owned());
    } else if !offers.ssh_targets.is_empty() {
        let targets: Vec<String> = offers
            .ssh_targets
            .iter()
            .map(|target| {
                let users: Vec<String> = target.users.iter().map(ToString::to_string).collect();
                format!("{} ({})", target.name, users.join(", "))
            })
            .collect();
        lines.push(format!("SSH: {}", targets.join(", ")));
    }
    if unreadable(OfferPart::ApiSecrets) {
        lines.push("API: could not be read".to_owned());
    } else if !offers.api_secrets.is_empty() {
        let names: Vec<String> = offers
            .api_secrets
            .iter()
            .map(|secret| secret.name.to_string())
            .collect();
        lines.push(format!("API: {}", names.join(", ")));
    }
    for (part, on, label) in [
        (OfferPart::Github, offers.github.configured, "GitHub tokens"),
        (
            OfferPart::CommitSigning,
            offers.commit_signing.available,
            "Commit signing",
        ),
        (OfferPart::Releases, offers.releases.available, "Releases"),
    ] {
        if unreadable(part) {
            lines.push(format!("{label}: could not be read"));
        } else if on {
            lines.push(format!("{label}: on"));
        }
    }
    if unreadable(OfferPart::Cloudflare) {
        lines.push("Cloudflare: could not be read".to_owned());
    } else if !offers.cloudflare.is_empty() {
        let names = offers
            .cloudflare
            .iter()
            .map(|target| target.name.as_str())
            .collect::<Vec<_>>();
        lines.push(format!("Cloudflare: {}", names.join(", ")));
    }
    if unreadable(OfferPart::Tailscale) {
        lines.push("Tailscale: could not be read".to_owned());
    } else if !offers.tailscale.is_empty() {
        let names: Vec<String> = offers
            .tailscale
            .iter()
            .map(|tailnet| tailnet.name.to_string())
            .collect();
        lines.push(format!("Tailscale: {}", names.join(", ")));
    }
    if unreadable(OfferPart::Aws) {
        lines.push("AWS: could not be read".to_owned());
    } else if !offers.aws.is_empty() {
        let names: Vec<&str> = offers.aws.iter().map(|one| one.name.as_str()).collect();
        lines.push(format!("AWS: {}", names.join(", ")));
    }
    if unreadable(OfferPart::Unknown) {
        lines.push("Other offers: could not be read".to_owned());
    }
    if lines.is_empty() {
        list::NOTHING.to_owned()
    } else {
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests;
