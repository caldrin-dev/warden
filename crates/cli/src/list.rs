//! `warden list`: what this agent may ask the broker for.

use std::fmt::Write as _;
use std::path::Path;
use warden_broker_proto::output::{eprintln, print, println};

use anyhow::Result;
use serde_json::json;
use warden_broker_proto::ANY_METHOD;
use warden_broker_proto::github_permissions::{GrantedPermissions, Permission};
use warden_broker_proto::offers::{
    ApiSecretOffer, GithubOffer, GithubTokenStatus, OfferPart, Offers, ReleaseStatus,
    RepositoryOffer, SshModeName, SshTargetOffer, TailscaleOffer,
};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{doctor::sanitize, is_hidden_char};

use crate::client::{Client, OffersError, read_offer};
use crate::github_repo;
use crate::{EXIT_ERROR, EXIT_USAGE, Exit, local_time, unix_now};

/// The repository of the checkout in `dir`, if its origin is on GitHub. Never prints.
#[must_use]
pub(crate) fn checkout_repository(dir: &Path) -> Option<RepoName> {
    github_repo::origin_url(dir).and_then(|url| github_repo::from_remote_url(&url))
}

/// `warden list`.
pub(crate) async fn run(as_json: bool, repo: Option<String>) -> Result<()> {
    let repo = match repo {
        Some(value) => Some(
            github_repo::from_gh_value(&value)
                .map_err(|e| Exit::new(EXIT_USAGE, format!("--repo: {e}")))?,
        ),
        None => std::env::current_dir()
            .ok()
            .and_then(|dir| checkout_repository(&dir)),
    };
    let (_, client) = crate::client()?;
    let fetched = fetch(&client, repo.as_ref()).await?;
    if let Some(Err(e)) = &fetched.repository {
        eprintln!("warden: warning: the answer about this repository could not be read: {e}");
    }
    if as_json {
        println!("{}", json_text(&json_output(&fetched))?);
    } else {
        let offers: Offers = read_offer(&fetched.offers).map_err(|e| failed(&e))?;
        let repository = match (repo, fetched.repository) {
            (Some(name), Some(answer)) => Some(
                answer
                    .ok()
                    .and_then(|body| read_offer(&body).ok())
                    .map_or(Repository::Unreadable(name), Repository::Offer),
            ),
            _ => None,
        };
        print!("{}", render(&offers, repository.as_ref()));
    }
    Ok(())
}

/// The broker's answers as it sent them.
#[derive(Debug)]
struct Fetched {
    /// The body of `GET /v1/offers`.
    offers: serde_json::Value,
    /// The body of the repository call, or why it failed; `None` when no
    /// repository was asked about, or the broker has no such route.
    repository: Option<Result<serde_json::Value, OffersError>>,
}

/// What the broker answered about one repository, for the text output.
pub(crate) enum Repository {
    Offer(RepositoryOffer),
    /// The call failed, or its answer could not be read.
    Unreadable(RepoName),
}

/// What `--json` prints: the broker's bodies as received, so fields this CLI
/// does not know are kept. An unreadable repository answer is `null`.
fn json_output(fetched: &Fetched) -> serde_json::Value {
    let repository = match &fetched.repository {
        Some(Ok(body)) => body.clone(),
        Some(Err(_)) | None => serde_json::Value::Null,
    };
    json!({ "offers": fetched.offers, "repository": repository })
}

/// `value` as indented JSON that is safe on a terminal: a character that does not
/// show as itself is written as its `\u` escape, which a parser reads back as the
/// same character. In JSON such a character can only stand inside a string.
fn json_text(value: &serde_json::Value) -> serde_json::Result<String> {
    let mut out = String::new();
    for c in serde_json::to_string_pretty(value)?.chars() {
        if c != '\n' && is_hidden_char(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// What the broker offers, and what it offers for `repo`. A broker without the
/// offers route is an error that says to upgrade it; only that call failing is
/// an error, as the repository answer is one line of the output.
async fn fetch(client: &Client, repo: Option<&RepoName>) -> Result<Fetched> {
    let offers = client
        .offers()
        .await
        .map_err(|e| failed(&e))?
        .ok_or_else(too_old)?;
    let repository = match repo {
        Some(repo) => client.repository_offer(repo).await.transpose(),
        None => None,
    };
    Ok(Fetched { offers, repository })
}

fn failed(error: &impl std::fmt::Display) -> Exit {
    Exit::new(EXIT_ERROR, error.to_string())
}

fn too_old() -> Exit {
    Exit::new(EXIT_ERROR, too_old_message())
}

/// Why a broker without the offers routes lists nothing.
pub(crate) fn too_old_message() -> String {
    format!(
        "this broker is too old to list what it offers; upgrade it to at least {}",
        env!("CARGO_PKG_VERSION")
    )
}

/// What `render` says when the broker offers nothing.
pub(crate) const NOTHING: &str = "The broker offers this agent nothing.";

/// Text for a person or an agent; sections with nothing in them are left out.
/// Everything the broker supplied is made safe to print.
#[must_use]
pub(crate) fn render(offers: &Offers, repo: Option<&Repository>) -> String {
    render_at(offers, repo, unix_now())
}

fn render_providers(out: &mut String, offers: &Offers, now: i64) {
    let unreadable = |part| offers.unavailable.contains(&part);
    if unreadable(OfferPart::Cloudflare) {
        out.push_str("Cloudflare: could not be read\n");
    } else {
        for target in &offers.cloudflare {
            let _ = writeln!(
                out,
                "Cloudflare: {}: account {}",
                target.name, target.account
            );
        }
    }
    if unreadable(OfferPart::Tailscale) {
        out.push_str("Tailscale: could not be read\n");
    } else {
        for tailnet in &offers.tailscale {
            let _ = writeln!(out, "Tailscale: {}", tailscale_line(tailnet, now));
        }
    }
    if unreadable(OfferPart::Aws) {
        out.push_str("AWS: could not be read\n");
    } else {
        for target in &offers.aws {
            let name = &target.name;
            let to = target.destination.as_ref().map(|to| {
                let (account, role) = (sanitize(&to.account), sanitize(&to.role));
                let regions = sanitize(&to.regions.join(", "));
                format!(
                    ": account {account}, role {role}, regions {regions} (the first is the default)"
                )
            });
            let to = to.unwrap_or_default();
            let _ = writeln!(
                out,
                "AWS: {name}{to}\n  call: warden launch --goal '...' -- aws --profile {name} ...\n  \
                 check: warden check aws {name} <service>:<Operation> --region <region> --for 8h\n  \
                 request: warden request aws {name} <service>:<Operation> --region <region> \
                 --for 8h --goal '...'"
            );
        }
    }
}

/// [`render`], at the time `now`.
fn render_at(offers: &Offers, repo: Option<&Repository>, now: i64) -> String {
    let mut out = String::new();
    if let Some(max) = offers.grant_window_max {
        let _ = writeln!(
            out,
            "Grant duration: {} to {max}",
            warden_broker_proto::Window::MIN
        );
    }
    let unreadable = |part| offers.unavailable.contains(&part);
    let legacy = offers.grant_window_max.is_none();

    if unreadable(OfferPart::SshTargets) {
        out.push_str("SSH targets: could not be read\n");
    } else if !offers.ssh_targets.is_empty() {
        out.push_str("SSH targets:\n");
        for target in &offers.ssh_targets {
            let _ = writeln!(out, "  {}", ssh_line(target, legacy));
        }
    }
    if unreadable(OfferPart::ApiSecrets) {
        out.push_str("API secrets: could not be read\n");
    } else if !offers.api_secrets.is_empty() {
        out.push_str("API secrets:\n");
        for secret in &offers.api_secrets {
            let _ = writeln!(out, "  {}", api_line(secret, legacy));
        }
    }
    if unreadable(OfferPart::Github) {
        out.push_str("GitHub tokens: could not be read\n");
    } else if offers.github.configured {
        let _ = match offers.github.max_window.filter(|_| legacy) {
            Some(window) => writeln!(out, "GitHub tokens: available, up to {window}"),
            None => writeln!(out, "GitHub tokens: available"),
        };
        let policy = match repo {
            Some(Repository::Offer(local)) => local
                .github_permissions
                .as_deref()
                .unwrap_or(&offers.github),
            _ => &offers.github,
        };
        if let Some(default) = &policy.default_permissions {
            let _ = writeln!(out, "  Default permissions: {}", sanitize(default.as_str()));
        }
        extras_lines(&mut out, policy, legacy);
    }
    if unreadable(OfferPart::CommitSigning) {
        out.push_str("Commit signing: could not be read\n");
    } else if offers.commit_signing.available {
        out.push_str("Commit signing: available\n");
    }
    if unreadable(OfferPart::Releases) {
        out.push_str("Releases: could not be read\n");
    } else if offers.releases.available {
        out.push_str("Releases: available\n");
    }
    render_providers(&mut out, offers, now);
    if offers.unavailable.contains(&OfferPart::Unknown) {
        out.push_str("Other offers: could not be read\n");
    }
    match repo {
        Some(Repository::Offer(repo)) => {
            let _ = writeln!(out, "This repository ({}):", repo.repository);
            let _ = writeln!(out, "  GitHub tokens: {}", token_text(repo.github_token));
            let _ = writeln!(
                out,
                "  Commit signing: {}",
                if repo.commit_signing {
                    "available"
                } else {
                    "not available"
                }
            );
            let _ = writeln!(out, "  Releases: {}", release_text(repo.release));
        }
        Some(Repository::Unreadable(name)) => {
            let _ = writeln!(out, "This repository ({name}): could not be read");
        }
        None => {}
    }
    if out.is_empty() {
        out.push_str(NOTHING);
        out.push('\n');
    }
    out
}

/// Add which extra permissions `policy` lets an agent ask for, if any. `legacy` is for a
/// broker that grants a sensitive one for a short time only.
fn extras_lines(out: &mut String, policy: &GithubOffer, legacy: bool) {
    const ASK: &str =
        "  Extra permissions you may ask for (`warden request github --extra-permissions`):";
    if policy.any_extra_permission {
        let _ = writeln!(out, "{ASK} any that the GitHub App holds");
        return;
    }
    let Some(extras) = policy
        .extra_permissions
        .as_ref()
        .and_then(GrantedPermissions::without_metadata)
    else {
        return;
    };
    let _ = writeln!(out, "{ASK} {}", extras_text(&extras));
    if legacy && extras.split(',').any(is_sensitive_entry) {
        out.push_str("  A sensitive extra permission is granted for 15m, 30m or 1h only\n");
    }
}

/// Whether `entry`, a `name:level` of a set, names a sensitive permission.
fn is_sensitive_entry(entry: &str) -> bool {
    entry
        .parse::<Permission>()
        .map_or(true, |right| right.is_sensitive())
}

/// The extra permissions `extras` (`name:level` joined with `,`) as a line, each
/// sensitive one marked.
fn extras_text(extras: &str) -> String {
    extras
        .split(',')
        .map(|entry| {
            let entry = sanitize(entry);
            if is_sensitive_entry(&entry) {
                format!("{entry} (sensitive)")
            } else {
                entry
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

const fn mode_text(mode: SshModeName) -> &'static str {
    match mode {
        SshModeName::Cert => "cert",
        SshModeName::Relay => "relay",
        SshModeName::Unknown => "unknown",
    }
}

fn ssh_line(target: &SshTargetOffer, legacy: bool) -> String {
    let users: Vec<String> = target.users.iter().map(ToString::to_string).collect();
    let mut line = format!("{}: users {}", target.name, users.join(", "));
    if legacy {
        let _ = write!(line, ", up to {}", target.max_window);
    }
    let _ = write!(line, ", {}", mode_text(target.mode));
    if let Some(destination) = &target.destination {
        let host = sanitize(&destination.host);
        let _ = if host.contains(':') {
            write!(line, ", [{host}]:{}", destination.port)
        } else {
            write!(line, ", {host}:{}", destination.port)
        };
    }
    line
}

fn tailscale_line(offer: &TailscaleOffer, now: i64) -> String {
    let mut line = format!("{}: tailnet {}", offer.name, sanitize(&offer.tailnet));
    let Some(read_at) = offer.read_at else {
        line.push_str(", ceiling not read yet");
        return line;
    };
    let scopes = match offer.scopes.as_slice() {
        [] => "nothing".to_owned(),
        scopes => sanitize(&scopes.join(", ")),
    };
    let _ = write!(line, ", may be given: {scopes}");
    if !offer.tags.is_empty() {
        let _ = write!(line, " ({})", sanitize(&offer.tags.join(", ")));
    }
    // The broker missed two reads: what it says may no longer be so.
    if now.saturating_sub(read_at) > 2 * TailscaleOffer::REFRESH_SECS {
        let _ = write!(line, ", as last read at {}", local_time(read_at));
    }
    line
}

fn api_line(secret: &ApiSecretOffer, legacy: bool) -> String {
    let mut line = format!(
        "{}: {} under {}",
        secret.name,
        if secret.methods == [ANY_METHOD] {
            "any method except CONNECT and TRACE".to_owned()
        } else {
            sanitize(&secret.methods.join(", "))
        },
        sanitize(&secret.path_prefix)
    );
    if legacy {
        let _ = write!(line, ", up to {}", secret.max_window);
    }
    if let Some(origin) = &secret.origin {
        let _ = write!(line, ", {}", sanitize(origin));
    }
    line
}

const fn token_text(status: GithubTokenStatus) -> &'static str {
    match status {
        GithubTokenStatus::Covered => "the GitHub App covers it",
        GithubTokenStatus::NotCovered => "the GitHub App does not cover it",
        GithubTokenStatus::NotConfigured => "no GitHub App is configured",
        GithubTokenStatus::Unavailable | GithubTokenStatus::Unknown => "could not be read",
    }
}

const fn release_text(status: ReleaseStatus) -> &'static str {
    match status {
        ReleaseStatus::Ready => "ready",
        ReleaseStatus::NoKey => "no release signing key names it",
        ReleaseStatus::NoReleaseApp => "no release App is configured",
        ReleaseStatus::Unavailable | ReleaseStatus::Unknown => "could not be read",
    }
}

#[cfg(test)]
mod tests;
