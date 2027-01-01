//! `warden-server doctor`: checks a configuration and says what to fix.
//!
//! Each check reports pass, fail or could-not-check
//! ([`warden_broker_proto::doctor`]). Everything outside this process goes
//! through [`Environment`], so the decisions here are tested without a Connect
//! server, a phone or a file system; [`live`] is the real one.
//!
//! Doctor is read-only unless asked to send a test notification, and calls GitHub
//! only when asked to (`doctor/github.rs`). It writes nothing to the audit log, even then:
//! like `agent list`, `passkey list` and `audit verify`, it changes no state of
//! warden's, and it must work (and change nothing) on a deployment whose audit log
//! is the thing that is broken.
//!
//! Secrets: no check quotes a response body, and every text of the report
//! then has the configured secrets removed from it, in case an upstream echoed
//! one into an error.

use std::net::SocketAddr;
use std::path::Path;

use async_trait::async_trait;
use secrecy::ExposeSecret;
use warden_broker_proto::doctor::{Check, Report};

use crate::config::{ALLOW_PLAIN_HTTP, BackendSettings, Config, ConfigError, UrlTransport};
use crate::notify::{ChannelSettings, Doorbell, NotifyError};
use crate::policy::{
    CaProbe, CommitSigningProbe, GithubAppProbe, ItemsProbe, LocalProbe, ReleaseAppProbe,
    ReleaseSigningProbe, VaultProbe,
};
use crate::proxy::{Needles, redact};
use crate::relay::host_key::HostKeyError;
use crate::store::Deployment;

mod audit_log;
mod audit_table;
mod aws;
mod commit_signing;
mod connect_items;
mod github;
mod github_app;
mod issuer;
pub mod live;
mod local;
mod receipt_key;
mod relay_key;
mod release;
mod tailscale;

pub use self::audit_log::AuditLogProbe;
pub use self::audit_table::AuditTable;
pub(crate) use self::audit_table::audit_log_rights;
pub use self::github::GithubAccess;

/// Where the settings are documented, for the release this binary is from.
const SETTINGS_DOC: &str = concat!(
    "https://github.com/caldrin-dev/warden/blob/v",
    env!("CARGO_PKG_VERSION"),
    "/docs/configuration.md#server-environment-variables"
);

/// The checks of what the secret backend holds, which every backend reports.
const KEY_CHECKS: [&str; 5] = [
    "ssh-ca",
    "commit-signing",
    "github-app",
    "release-signing",
    "release-app",
];

/// The heading of the report.
const TITLE: &str = "warden-server doctor";

const TEST_TITLE: &str = "warden: doctor test notification";
const TEST_MESSAGE: &str =
    "Sent by warden-server doctor --send-test-notification. No request is waiting.";

/// What the owner does when a check needs the rest to be fixed first.
const FIX_CONFIG_FIRST: &str = "Fix the configuration, then run doctor again.";

/// Whether something accepts connections at an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerProbe {
    /// A process accepted a TCP connection.
    Accepted,
    /// The connection was refused: nothing listens here.
    Refused,
    /// Neither: a timeout or another network error. Holds the reason.
    Inconclusive(String),
}

/// What the database says about passkeys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyProbe {
    /// The database has no such deployment.
    NoDatabase,
    /// This many passkeys are enrolled.
    Enrolled(usize),
    /// The database could not be read. Holds the reason.
    Unreadable(String),
}

/// Everything doctor needs from outside this process.
#[async_trait]
pub trait Environment: Send + Sync {
    /// Ask Connect for the configured vault.
    async fn vault(&self) -> VaultProbe;
    /// Validate every SSH target and API secret item in the vault.
    async fn items(&self) -> ItemsProbe;
    /// The JSON file that anyone can read at `url`, or what is wrong with it. No redirect is
    /// followed, and nothing but the URL is sent.
    async fn fetch_public(&self, url: &reqwest::Url) -> Result<Vec<u8>, String>;
    /// Sign in to each tailnet as its parent identity, and read what that identity holds.
    async fn tailscale(&self) -> Vec<Check>;
    /// Log in to the role of each AWS target, and ask AWS whose session that is.
    async fn aws(&self) -> Vec<Check>;
    /// Load the SSH CA key and drop it.
    async fn ca(&self) -> CaProbe;
    /// Load the commit signing key and drop it.
    async fn commit_signing(&self) -> CommitSigningProbe;
    /// Load the GitHub App and drop it.
    async fn github_app(&self) -> GithubAppProbe;
    /// Load every release signing key and drop them.
    async fn release_signing(&self) -> ReleaseSigningProbe;
    /// Load the release GitHub App and drop it.
    async fn release_app(&self) -> ReleaseAppProbe;
    /// Load the Apps and release keys, ask GitHub about them, and drop them.
    async fn github_access(&self) -> GithubAccess;
    /// Read and validate everything the local backend would read.
    async fn local(&self) -> LocalProbe;
    /// Send `doorbell` through one channel, and only that one.
    async fn ring(&self, channel: &ChannelSettings, doorbell: &Doorbell)
    -> Result<(), NotifyError>;
    /// Count passkeys, without creating or migrating the database.
    async fn passkeys(&self, db: &Deployment) -> PasskeyProbe;
    /// How many audit entries are waiting in the database for the log, or why
    /// that could not be read.
    async fn waiting_entries(&self, db: &Deployment) -> Result<i64, String>;
    /// Outstanding per-call Cloudflare credentials, if any.
    async fn cloudflare_tokens(&self, db: &Deployment) -> Result<i64, String>;
    /// Verify the audit log in the database `db`, changing nothing.
    async fn audit_log(&self, db: &Deployment) -> AuditLogProbe;
    /// What the server's role may do to the audit log in `db`, and the log's size. `None`
    /// without a database, or why it could not be read.
    async fn audit_table(&self, db: &Deployment) -> Result<Option<AuditTable>, String>;
    /// Try a TCP connection to a listener.
    async fn listener(&self, addr: SocketAddr) -> ListenerProbe;
    /// Load the relay's host key from `path` as the server does, and drop it. Its fingerprint.
    async fn relay_host_key(&self, path: &Path) -> Result<String, HostKeyError>;
    /// Load the receipt key from `path` as the server does, and drop it. Its fingerprint.
    async fn receipt_fingerprint(&self, path: &Path) -> Result<String, HostKeyError>;
}

/// Removes configured secrets from report text, in the encodings
/// [`Needles`] knows.
struct Scrubber(Vec<Needles>);

impl Scrubber {
    fn new(config: &Config) -> Self {
        let mut secrets = Vec::new();
        // The local backend holds no secret to remove: what doctor reports
        // about it is fixed text, and it keeps no secret file's content.
        if let BackendSettings::OnePassword(connect) = &config.backend {
            secrets.push(connect.token.expose_secret());
            secrets.extend(connect.url.password());
        }
        for channel in config.notify.iter() {
            match channel {
                ChannelSettings::HomeAssistant { webhook_url } => {
                    let url = webhook_url.expose_url();
                    secrets.push(url.as_str());
                    secrets.extend(url.password());
                    secrets.extend(
                        url.path_segments()
                            .and_then(Iterator::last)
                            .filter(|id| !id.is_empty()),
                    );
                }
                ChannelSettings::Ntfy { url, token } => {
                    // The whole URL and not the topic alone, as for the webhook
                    // id: a topic can be an ordinary word of the report.
                    let url = url.expose_url();
                    secrets.push(url.as_str());
                    secrets.extend(url.password());
                    secrets.extend(token.as_ref().map(ExposeSecret::expose_secret));
                }
            }
        }
        Self(
            secrets
                .into_iter()
                .map(|secret| Needles::new(secret, ""))
                .collect(),
        )
    }

    fn scrub(&self, text: &str) -> String {
        let bytes = self
            .0
            .iter()
            .fold(text.as_bytes().to_vec(), |data, needles| {
                redact(&data, needles).0
            });
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn report(&self, mut report: Report) -> Report {
        for check in &mut report.checks {
            check.detail = self.scrub(&check.detail);
            check.action = check.action.as_deref().map(|a| self.scrub(a));
        }
        report.effects = self.scrub(&report.effects);
        report
    }
}

/// The report when the configuration itself is unusable: that one failure,
/// everything that depends on it not checked, and the checks that never depend
/// on it.
#[must_use]
pub fn invalid_config_report(error: &ConfigError) -> Report {
    let failed = Check::fail(
        "config",
        error.to_string(),
        format!("Fix this setting and run doctor again; there may be more. See {SETTINGS_DOC}"),
    );
    // Which backend is configured is not known, so both are named.
    nothing_else_checked(
        failed,
        &["settings", "plain-http", "connect", "local"],
        "Not checked: the configuration is invalid.",
        FIX_CONFIG_FIRST,
    )
}

/// The report when the client for 1Password Connect cannot be built.
fn unusable_client_report(error: &anyhow::Error) -> Report {
    let failed = Check::fail(
        "connect",
        // With its causes: a `reqwest::Error` alone says only "builder error".
        format!("The client for 1Password Connect cannot be built: {error:#}."),
        "Check the client TLS configuration and catalog revision. For a catalog database \
         failure, check PostgreSQL access and the role, database and server connection limits.",
    );
    nothing_else_checked(
        failed,
        &["settings", "plain-http"],
        "Not checked: the client for 1Password Connect cannot be built.",
        "Fix the failed check first.",
    )
}

/// A report of one failure: the checks named in `first`, and those every backend
/// has, are not made.
fn nothing_else_checked(failed: Check, first: &[&str], why: &str, action: &str) -> Report {
    let mut checks = vec![failed];
    let names = first.iter().copied().chain(KEY_CHECKS).chain([
        github::NAME,
        "notify",
        "passkey",
        "audit",
        "listener",
        relay_key::NAME,
        receipt_key::NAME,
    ]);
    for name in names {
        checks.push(Check::could_not_check(name, why, action));
    }
    checks.extend(by_hand_checks());
    Report {
        title: TITLE.to_owned(),
        checks,
        effects: "Read the environment and the secret files it names only. Sent nothing and \
                  wrote nothing."
            .to_owned(),
    }
}

/// The settings that have no effect. warden cannot tell a misspelled name from
/// another program's, so this never fails.
fn settings_check(config: &Config) -> Check {
    const NAME: &str = "settings";
    if config.warnings.is_empty() {
        return Check::pass(NAME, "No limit is blank and no WARDEN_ name is unknown.");
    }
    let warnings: Vec<String> = config.warnings.iter().map(ToString::to_string).collect();
    Check::could_not_check(
        NAME,
        format!("{}.", warnings.join("; ")),
        format!("Correct or remove each, or ignore one another program uses. See {SETTINGS_DOC}"),
    )
}

/// What doctor does only when asked, because it reaches outside warden's own network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Asked {
    /// Send a test notification through every channel.
    pub send_test_notification: bool,
    /// Ask GitHub about the Apps and the release repositories.
    pub check_github: bool,
}

/// Run every check against a valid configuration. Sends a notification and calls
/// GitHub only when `asked` to.
pub async fn examine(config: &Config, env: &dyn Environment, asked: Asked) -> Report {
    let mut github_effects = None;
    let mut provider_effects = Vec::new();
    let mut checks = vec![
        Check::pass("config", "The settings are present and valid."),
        settings_check(config),
        plain_http_check(config),
    ];
    match &config.backend {
        BackendSettings::OnePassword(connect) => {
            let vault_found = connect_checks(env.vault().await, &connect.vault, &mut checks);
            let items = if vault_found {
                Some(env.items().await)
            } else {
                None
            };
            provider_effects = item_checks(items, env, &mut checks).await;
            checks.push(ca_check(if vault_found {
                Some(env.ca().await)
            } else {
                None
            }));
            checks.push(commit_signing::check(
                if vault_found {
                    Some(env.commit_signing().await)
                } else {
                    None
                },
                commit_signing::Backend::OnePassword,
            ));
            let (agents, signing, app) = if vault_found {
                (
                    Some(env.github_app().await),
                    Some(env.release_signing().await),
                    Some(env.release_app().await),
                )
            } else {
                (None, None, None)
            };
            let has_app = github::is_configured(agents.as_ref(), app.as_ref());
            checks.push(github_app::check(agents, github_app::Backend::OnePassword));
            checks.extend(release::checks(signing, app, release::Backend::OnePassword));
            if asked.check_github && vault_found {
                let access = env.github_access().await;
                checks.extend(access.checks);
                github_effects = Some(access.effects);
            } else if asked.check_github {
                checks.push(github::no_vault());
            } else if has_app {
                checks.push(github::not_asked());
            }
        }
        BackendSettings::Local(_) => {
            local::checks(env.local().await, &mut checks);
            if asked.check_github {
                checks.push(github::nothing_to_ask());
            }
        }
    }
    let mut effects = if asked.send_test_notification {
        ring_every_channel(config, env, &mut checks).await
    } else {
        checks.push(Check::could_not_check(
            "notify",
            "Not sent: a test notification reaches the owner's phone, so it takes a flag.",
            "Run doctor with --send-test-notification.",
        ));
        "Read only: sent no notification and changed no data. Wrote nothing to the audit log."
            .to_owned()
    };
    for did in provider_effects
        .into_iter()
        .chain(github_effects.as_deref())
    {
        effects = format!("{effects} {did}");
    }
    database_checks(config, env, &mut checks).await;
    listener_checks(config, env, &mut checks).await;
    checks.extend(relay_key::check(config, env).await);
    checks.push(receipt_key::check(config, env).await);
    checks.extend(by_hand_checks());
    Scrubber::new(config).report(Report {
        title: TITLE.to_owned(),
        checks,
        effects,
    })
}

/// The checks of the items, and of the services that trust the issuer among them. Returns what
/// doctor did at those services.
async fn item_checks(
    items: Option<ItemsProbe>,
    env: &dyn Environment,
    checks: &mut Vec<Check>,
) -> Vec<&'static str> {
    let found = items.clone().unwrap_or_default();
    checks.push(connect_items::check(items));
    if let Some(own_issuer) = &found.issuer {
        checks.push(issuer::check(own_issuer, env).await);
    }
    let mut effects = Vec::new();
    if found.tailscale > 0 {
        checks.extend(env.tailscale().await);
        effects.push(tailscale::EFFECTS);
    }
    if found.aws_targets > 0 {
        checks.extend(env.aws().await);
        effects.push(aws::EFFECTS);
    }
    effects
}

async fn database_checks(config: &Config, env: &dyn Environment, checks: &mut Vec<Check>) {
    checks.push(passkey_check(env.passkeys(&config.deployment).await));
    checks.push(waiting_entries_check(
        env.waiting_entries(&config.deployment).await,
    ));
    checks.push(audit_log::check(env.audit_log(&config.deployment).await));
    match env.cloudflare_tokens(&config.deployment).await {
        Ok(0) => {}
        Ok(n) => checks.push(Check::fail(
            "cloudflare.tokens",
            format!("{n} Cloudflare tokens have unconfirmed cleanup."),
            "Check the account token inventory and the broker's access to the enrolled issuer.",
        )),
        Err(why) => checks.push(Check::could_not_check(
            "cloudflare.tokens",
            why,
            "Check the broker database and apply outstanding migrations.",
        )),
    }
    checks.extend(audit_table::checks(
        env.audit_table(&config.deployment).await,
    ));
}

/// Which service URLs send their tokens and secrets without TLS. warden can
/// tell what a URL says, not what the network under it is.
fn plain_http_check(config: &Config) -> Check {
    const NAME: &str = "plain-http";
    let urls = config.plain_http_urls();
    let named = |wanted: UrlTransport| {
        urls.iter()
            .filter(|(_, transport)| *transport == wanted)
            .map(|(var, _)| *var)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let (remote, local) = (
        named(UrlTransport::PlainRemote),
        named(UrlTransport::PlainLocal),
    );
    if !remote.is_empty() {
        return Check::could_not_check(
            NAME,
            format!(
                "{remote}: plain http to a host that is not clearly local or private, allowed by \
                 {ALLOW_PLAIN_HTTP}. Tokens and secrets cross that path in clear, and warden \
                 cannot see whether it is safe."
            ),
            "Use https or a tailnet address. If that path really is private, keep the setting.",
        );
    }
    if local.is_empty() {
        return Check::pass(NAME, "Every service URL uses https.");
    }
    Check::pass(
        NAME,
        format!(
            "{local}: plain http to a local or private host, judged from the URL alone. Tokens \
             and secrets cross that network in clear, so share it only with the service."
        ),
    )
}

/// The checks from a Connect answer. Returns whether the vault was found, the
/// only case in which asking it for the CA key can say anything.
fn connect_checks(probe: VaultProbe, vault: &str, checks: &mut Vec<Check>) -> bool {
    const REACHABLE: &str = "connect.reachable";
    const TOKEN: &str = "connect.token";
    const VAULT: &str = "connect.vault";
    let fix_connect = "Fix Connect first, then run doctor again.";
    let not_checked = |name: &str, because: &str| {
        Check::could_not_check(name, format!("Not checked: {because}"), fix_connect)
    };
    let found = probe == VaultProbe::Found;
    match probe {
        VaultProbe::Found => {
            checks.push(Check::pass(REACHABLE, "Connect answered."));
            checks.push(Check::pass(TOKEN, "Connect accepted the token."));
            checks.push(Check::pass(
                VAULT,
                format!("The token can see the vault \"{vault}\"."),
            ));
        }
        VaultProbe::Missing => {
            checks.push(Check::pass(REACHABLE, "Connect answered."));
            checks.push(Check::pass(TOKEN, "Connect accepted the token."));
            checks.push(Check::fail(
                VAULT,
                format!("The token cannot see a vault named \"{vault}\"."),
                "Check WARDEN_OP_VAULT, that the vault exists, and that the Connect server and \
                 this token were given access to it.",
            ));
        }
        VaultProbe::Ambiguous => {
            checks.push(Check::pass(REACHABLE, "Connect answered."));
            checks.push(Check::pass(TOKEN, "Connect accepted the token."));
            checks.push(Check::fail(
                VAULT,
                format!("The token sees more than one vault named \"{vault}\"."),
                "Rename the others, or give this token access to warden's vault only. warden \
                 refuses every request until one vault has the name.",
            ));
        }
        VaultProbe::TokenRefused { status } => {
            checks.push(Check::pass(REACHABLE, "Connect answered."));
            checks.push(Check::fail(
                TOKEN,
                format!("Connect refused the token (HTTP {status})."),
                "Issue a new token with `op connect token create`, put it in \
                 WARDEN_OP_CONNECT_TOKEN or the file WARDEN_OP_CONNECT_TOKEN_FILE names, and \
                 restart the server.",
            ));
            checks.push(not_checked(VAULT, "Connect refused the token."));
        }
        VaultProbe::Unreachable(reason) => {
            checks.push(Check::fail(
                REACHABLE,
                format!("No answer from Connect: {reason}"),
                "Check WARDEN_OP_CONNECT_URL, that Connect is running, and the network rules \
                 between warden and Connect.",
            ));
            checks.push(not_checked(TOKEN, "no answer from Connect."));
            checks.push(not_checked(VAULT, "no answer from Connect."));
        }
        VaultProbe::Unhealthy(reason) => {
            checks.push(Check::fail(
                REACHABLE,
                format!("Connect answered with {reason}."),
                "Check WARDEN_OP_CONNECT_URL and Connect's logs; Connect needs its sync \
                 container and its credentials file.",
            ));
            checks.push(not_checked(TOKEN, "Connect did not answer usefully."));
            checks.push(not_checked(VAULT, "Connect did not answer usefully."));
        }
        VaultProbe::UnusableName => {
            checks.push(not_checked(
                REACHABLE,
                "the vault name cannot be asked for.",
            ));
            checks.push(not_checked(TOKEN, "the vault name cannot be asked for."));
            checks.push(Check::fail(
                VAULT,
                "WARDEN_OP_VAULT holds a quote or a backslash, which warden cannot ask for.",
                "Rename the vault and update WARDEN_OP_VAULT.",
            ));
        }
    }
    checks.push(Check::could_not_check(
        "connect.token-read-only",
        "Connect does not report a token's permissions, and warden will not attempt a write to \
         find out.",
        "Confirm the token was created for this vault only and read-only: \
         `op connect token create <name> --server <server> --vault <vault>,r`. If unsure, issue \
         a new one that way.",
    ));
    found
}

/// The CA check; `None` when Connect could not be asked.
fn ca_check(probe: Option<CaProbe>) -> Check {
    const NAME: &str = "ssh-ca";
    match probe {
        None => Check::could_not_check(
            NAME,
            "Not checked: Connect or the vault is not usable.",
            "Fix Connect first, then run doctor again.",
        ),
        Some(CaProbe::Loaded { fingerprint }) => Check::pass(
            NAME,
            format!("The CA key loads; its public key is {fingerprint}."),
        ),
        Some(CaProbe::NotNeeded) => Check::pass(
            NAME,
            "No CA item, and no target in certificate mode needs one.",
        ),
        Some(CaProbe::Missing { cert_targets }) => Check::fail(
            NAME,
            format!(
                "No item is tagged warden:ssh-ca, and {cert_targets} certificate target(s) need one."
            ),
            "Create the CA item: see section 3 of docs/deployment.md.",
        ),
        Some(CaProbe::Invalid(reason)) => Check::fail(
            NAME,
            reason,
            "Exactly one item must be tagged warden:ssh-ca, holding an unencrypted Ed25519 key \
             in the field with id private_key.",
        ),
        Some(CaProbe::Unknown(reason)) => Check::could_not_check(
            NAME,
            reason,
            "Fix what the message names, then run doctor again.",
        ),
    }
}

/// Send one test notification through each channel, because a fallback that
/// is broken would otherwise stay hidden behind a working primary. Returns the
/// sentence saying what was done.
async fn ring_every_channel(
    config: &Config,
    env: &dyn Environment,
    checks: &mut Vec<Check>,
) -> String {
    let doorbell = Doorbell {
        title: TEST_TITLE.to_owned(),
        message: TEST_MESSAGE.to_owned(),
        url: config.public_url.clone(),
    };
    let mut attempted = Vec::new();
    for channel in config.notify.iter() {
        let name = channel.kind().name();
        attempted.push(name);
        let check = format!("notify.{name}");
        checks.push(match env.ring(channel, &doorbell).await {
            Ok(()) => Check::pass(check, "The channel accepted the test notification."),
            Err(e) => Check::fail(
                check,
                e.to_string(),
                format!(
                    "Check the WARDEN_NOTIFY_{}_* settings and that warden may reach the channel \
                     (docs/notifications.md).",
                    name.to_ascii_uppercase()
                ),
            ),
        });
    }
    checks.push(Check::could_not_check(
        "notify.delivery",
        "warden can see that a channel accepted a message, not that it reached the phone.",
        format!("Confirm your phone showed \"{TEST_TITLE}\" once per channel."),
    ));
    format!(
        "Tried to send one test notification through each channel: {}. Changed no data and wrote \
         nothing to the audit log.",
        attempted.join(", ")
    )
}

fn passkey_check(probe: PasskeyProbe) -> Check {
    const NAME: &str = "passkey";
    const ENROLL: &str = "Enroll one: `warden-server enroll` (section 8 of docs/deployment.md).";
    match probe {
        PasskeyProbe::Enrolled(0) => Check::fail(
            NAME,
            "No passkey is enrolled, so nothing can be approved.",
            ENROLL,
        ),
        PasskeyProbe::Enrolled(n) => Check::pass(NAME, format!("{n} passkey(s) enrolled.")),
        PasskeyProbe::NoDatabase => Check::fail(
            NAME,
            "The database does not have the deployment that WARDEN_DEPLOYMENT names, so no \
                     passkey is enrolled.",
            "Correct WARDEN_DEPLOYMENT, PGHOST and PGDATABASE, or restore the database. For a \
                     new installation, run `warden-server init-database`, set what it prints, start \
                     the server, then enroll a passkey with `warden-server enroll`.",
        ),
        PasskeyProbe::Unreadable(reason) => Check::could_not_check(
            NAME,
            format!("The database could not be read: {reason}"),
            "Run doctor as the broker's user, then `warden-server passkey list`.",
        ),
    }
}

fn waiting_entries_check(probe: Result<i64, String>) -> Check {
    const NAME: &str = "audit.waiting";
    match probe {
        Ok(0) => Check::pass(NAME, "No audit log entries are waiting."),
        Ok(n) => Check::fail(
            NAME,
            format!("{n} audit log entries are waiting in the database and are not in the log."),
            "Find out why the audit log cannot be written (the server's log, the disk that holds \
             it). A running server writes them once it works.",
        ),
        Err(reason) => Check::could_not_check(
            NAME,
            format!("The database could not be read: {reason}"),
            "Run doctor as the broker's user.",
        ),
    }
}

async fn listener_checks(config: &Config, env: &dyn Environment, checks: &mut Vec<Check>) {
    let mut listeners = vec![
        ("listener.api", "WARDEN_API_LISTEN", config.api_listen),
        (
            "listener.approval",
            "WARDEN_APPROVAL_LISTEN",
            config.approval_listen,
        ),
    ];
    if config.relay.public_addr.is_some() {
        listeners.push(("listener.relay", "WARDEN_RELAY_LISTEN", config.relay.listen));
    }
    for (name, var, addr) in listeners {
        checks.push(listener_check(name, var, addr, env).await);
    }
}

async fn listener_check(name: &str, var: &str, addr: SocketAddr, env: &dyn Environment) -> Check {
    if addr.ip().is_unspecified() {
        return Check::fail(
            name,
            format!("{var} is {addr}, which binds every interface."),
            "Bind it to the address of warden's front network, or to loopback in the sidecar \
             layout (section 6 of docs/deployment.md).",
        );
    }
    match env.listener(addr).await {
        ListenerProbe::Accepted => {
            Check::pass(name, format!("A process accepts connections on {addr}."))
        }
        ListenerProbe::Refused => Check::fail(
            name,
            format!("Nothing listens on {addr} where doctor runs."),
            "Start the server, and run doctor inside its container (`docker compose exec`): \
             another container has its own network.",
        ),
        ListenerProbe::Inconclusive(reason) => Check::could_not_check(
            name,
            format!("Could not tell whether anything listens on {addr}: {reason}"),
            "Run doctor inside the server's container (`docker compose exec`).",
        ),
    }
}

/// What warden cannot see from inside its container.
fn by_hand_checks() -> [Check; 2] {
    [
        Check::could_not_check(
            "tailscale.funnel-off",
            "warden cannot see Tailscale's configuration from inside its container.",
            "On the host, `tailscale funnel status` must list nothing, and the tailnet policy \
             must give warden's tag no funnel attribute (docs/deployment.md, \"Never use \
             Funnel\").",
        ),
        Check::could_not_check(
            "tailscale.serve",
            "warden cannot see how Tailscale Serve publishes its listeners.",
            "On the host, `tailscale serve status` must show the agent API and the approval UI \
             as in section 2 of docs/deployment.md. Then run `warden doctor` on an agent \
             machine, and open WARDEN_PUBLIC_URL on your phone.",
        ),
    ]
}

#[cfg(test)]
mod tests;
