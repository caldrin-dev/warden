//! Settings that have no effect although someone set them: a `WARDEN_*` name
//! warden does not read, and a limit left blank, which takes its default.
//!
//! These are reported and not refused. Other programs can put variables with
//! this prefix in the environment, and Compose can pass a variable that is unset
//! on the host as a blank one.

use std::ffi::OsString;
use std::fmt;

use super::sources::Settings;
use super::standalone::{CONTROL_SOCKET, DATABASE_UID, MODE, STATE_DIR};
use super::{ALLOW_PLAIN_HTTP, LOCAL_POLICY_FILE, LOCAL_SECRETS_DIR, ONE_PASSWORD_VARIABLES};
use crate::notify::ChannelKind;
use crate::store::DEPLOYMENT;

/// What every setting's name starts with.
const PREFIX: &str = "WARDEN_";

/// Longest unknown name shown.
const NAME_ECHO_LIMIT: usize = 64;

/// The limits, each a number with a default.
const LIMITS: [&str; 13] = [
    "WARDEN_GITHUB_UNUSED_DAYS",
    "WARDEN_PROXY_MAX_RESPONSE_BYTES",
    "WARDEN_PROXY_MAX_CALLS_PER_AGENT",
    "WARDEN_PROXY_MAX_CALLS",
    "WARDEN_REQUEST_MAX_PENDING_PER_AGENT",
    "WARDEN_REQUEST_MAX_NEW_PER_AGENT",
    "WARDEN_REQUEST_LIMIT_WINDOW_SECS",
    "WARDEN_REQUEST_PENDING_SECS",
    "WARDEN_COMMIT_SIGNING_MAX_PER_DAY",
    "WARDEN_PROXY_MAX_CALLS_PER_DAY",
    "WARDEN_RELAY_MAX_SESSIONS_PER_DAY",
    "WARDEN_LAUNCH_MAX_CALLS_PER_DAY",
    "WARDEN_RELAY_MAX_SESSIONS",
];

/// The server's settings that are in no other list.
const OTHER_SETTINGS: [&str; 15] = [
    ALLOW_PLAIN_HTTP,
    LOCAL_POLICY_FILE,
    LOCAL_SECRETS_DIR,
    DEPLOYMENT,
    "WARDEN_API_LISTEN",
    "WARDEN_APPROVAL_LISTEN",
    "WARDEN_GITHUB_RULES_FILE",
    "WARDEN_OWNER_LOGIN",
    "WARDEN_PUBLIC_URL",
    "WARDEN_RECEIPT_KEY_FILE",
    "WARDEN_RELAY_HOST_KEY_FILE",
    "WARDEN_RELAY_LISTEN",
    "WARDEN_RELAY_PUBLIC_ADDR",
    "WARDEN_REQUEST_LINK_HOSTS",
    "WARDEN_SECRET_BACKEND",
];

/// The settings of the standalone mode.
pub(super) const STANDALONE_SETTINGS: [&str; 4] = [MODE, STATE_DIR, CONTROL_SOCKET, DATABASE_UID];

/// The variables of the `warden` CLI and of the shell client in
/// `docs/agent-protocol.md`: a machine that runs both sides can have them.
const CLIENT_VARIABLES: [&str; 7] = [
    "WARDEN_AGENT",
    "WARDEN_AGENT_KEY",
    "WARDEN_AUDIENCE",
    "WARDEN_GITHUB_PERMISSIONS",
    "WARDEN_PUBKEY",
    "WARDEN_SESSION",
    "WARDEN_URL",
];

/// A setting that has no effect. It holds names only, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingWarning {
    /// A limit is set to nothing, so its default applies.
    BlankLimit(&'static str),
    /// A variable with warden's prefix is not one of its settings.
    Unknown {
        /// The name, only when it looks like a variable's.
        name: Option<String>,
    },
}

impl fmt::Display for SettingWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlankLimit(var) => write!(f, "{var} is set but blank, so its default applies"),
            Self::Unknown { name: Some(name) } => write!(
                f,
                "{name} is not a setting of this version, so it has no effect: it may be \
                 misspelled or removed"
            ),
            Self::Unknown { name: None } => write!(
                f,
                "a variable starting with {PREFIX} has a name that cannot be a setting's, so it \
                 has no effect"
            ),
        }
    }
}

/// The limits that are set but blank.
pub(super) fn blank_limits(settings: &Settings<'_>) -> Vec<SettingWarning> {
    LIMITS
        .into_iter()
        .filter(|var| settings.is_present(var) && settings.get(var).is_none())
        .map(SettingWarning::BlankLimit)
        .collect()
}

/// Every setting of the hosted server, which the standalone mode refuses.
pub(super) fn server_settings() -> impl Iterator<Item = &'static str> {
    LIMITS
        .into_iter()
        .chain(OTHER_SETTINGS)
        .chain(ONE_PASSWORD_VARIABLES)
        .chain(ChannelKind::all_variables())
}

fn is_known(name: &str) -> bool {
    server_settings()
        .chain(STANDALONE_SETTINGS)
        .chain(CLIENT_VARIABLES)
        .any(|known| known == name)
}

/// `name` when it is safe to show back to the operator.
fn echoable(name: &str) -> Option<String> {
    let plain = name.len() <= NAME_ECHO_LIMIT
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    plain.then(|| name.to_owned())
}

/// The variables among `names` that look like warden's and are not.
pub(super) fn unknown_settings(names: impl Iterator<Item = OsString>) -> Vec<SettingWarning> {
    let mut names: Vec<String> = names
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| name.starts_with(PREFIX) && !is_known(name))
        .collect();
    names.sort_unstable();
    names
        .iter()
        .map(|name| SettingWarning::Unknown {
            name: echoable(name),
        })
        .collect()
}
