//! What the token of a call needs: the Tailscale scopes of its endpoint, as Tailscale publishes
//! them, and the tags of its action.

use super::Action;
use crate::tailscale::Ceiling;

/// What a token has to hold to make one call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Needs {
    Known {
        scopes: Vec<&'static str>,
        tags: Tags,
    },
    /// Warden does not know the call: every scope and tag that it can give, except the scope
    /// to make identities.
    Ceiling,
    /// No token: the call has a credential of the tool, and goes out without any of warden's.
    Nothing,
}

/// The tags of the token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tags {
    None,
    /// Every tag that warden can give.
    Ceiling,
    /// Those that the body of the call names, sorted.
    Named(Vec<String>),
}

impl Action {
    /// The tags of a call that needs `scopes` and whose body names none. A device is only reached
    /// with one of its own tags, which warden does not know before the call. Tailscale also makes
    /// no identity with one of [`NEED_A_TAG`] and without a tag, whatever the call is.
    pub(super) fn tags(&self, scopes: &[&str]) -> Tags {
        match self {
            _ if scopes.iter().any(|scope| NEED_A_TAG.contains(scope)) => Tags::Ceiling,
            Self::ListDevices
            | Self::ReadDevice
            | Self::RenameDevice
            | Self::AuthorizeDevice
            | Self::ExpireDeviceKey
            | Self::SetDeviceRoutes
            | Self::SetDeviceTags
            | Self::SetDeviceIp
            | Self::SetDevicePosture
            | Self::DeleteDevice => Tags::Ceiling,
            _ => Tags::None,
        }
    }
}

impl Needs {
    /// The scopes and the tags of the token, for a target that can give `ceiling`. `None` if they
    /// depend on that and nothing is known of it.
    pub(crate) fn given(&self, ceiling: Option<&Ceiling>) -> Option<(Vec<String>, Vec<String>)> {
        let (scopes, tags) = match self {
            Self::Known { scopes, tags } => (scopes, tags),
            Self::Ceiling => return ceiling.map(Ceiling::for_unknown),
            Self::Nothing => return Some((Vec::new(), Vec::new())),
        };
        let tags = match tags {
            Tags::None => Vec::new(),
            Tags::Ceiling => ceiling?.tags.iter().cloned().collect(),
            Tags::Named(tags) => tags.clone(),
        };
        let scopes = scopes.iter().map(|scope| (*scope).to_owned());
        Some((scopes.collect(), tags))
    }

    /// What the body of a call names.
    pub(super) fn named(scopes: Vec<&'static str>, tags: Vec<String>) -> Self {
        let tags = if tags.is_empty() {
            Tags::None
        } else {
            Tags::Named(tags)
        };
        Self::Known { scopes, tags }
    }

    /// Whether Tailscale makes no identity for such a token, as it would have no tag.
    pub(super) fn lacks_a_tag(&self) -> bool {
        match self {
            Self::Known { scopes, tags } => {
                *tags == Tags::None && scopes.iter().any(|scope| NEED_A_TAG.contains(scope))
            }
            Self::Ceiling | Self::Nothing => false,
        }
    }
}

/// The scopes that an identity can only have together with a tag.
const NEED_A_TAG: [&str; 2] = ["auth_keys", "devices:core"];

/// Every scope that Tailscale publishes. The owner could not tell what another one gives.
pub(super) const LISTED: &[&str] = &[
    "account_settings",
    "account_settings:read",
    "all",
    "all:read",
    "api_access_tokens",
    "api_access_tokens:read",
    "auth_keys",
    "auth_keys:read",
    "device_invites",
    "device_invites:read",
    "devices:core",
    "devices:core:read",
    "devices:posture_attributes",
    "devices:posture_attributes:read",
    "devices:routes",
    "devices:routes:read",
    "dns",
    "dns:read",
    "feature_settings",
    "feature_settings:read",
    "federated_keys",
    "federated_keys:read",
    "log_streaming",
    "log_streaming:read",
    "logs:configuration:read",
    "logs:network",
    "logs:network:read",
    "networking_settings",
    "networking_settings:read",
    "oauth_apps",
    "oauth_apps:read",
    "oauth_keys",
    "oauth_keys:read",
    "policy_file",
    "policy_file:read",
    "services",
    "services:read",
    "tailnets",
    "tailnets:read",
    "users",
    "users:read",
    "webhooks",
    "webhooks:read",
];

/// What a new credential with `scope` can do, for one whose name says too little of it.
fn lets(scope: &str) -> Option<&'static str> {
    Some(match scope {
        "all" => "change anything in the tailnet and make more credentials",
        "all:read" => "read everything in the tailnet, also the policy file and the logs",
        "api_access_tokens" => "end the access tokens of people",
        "auth_keys" => "make keys that add devices",
        "devices:core" => {
            "let devices with its tags into the network or remove them, and change their tags"
        }
        "oauth_apps" => "decide which apps people can sign in to with Tailscale",
        "oauth_keys" => "make, change and delete OAuth clients",
        "tailnets" => "create more tailnets, each with an OAuth client that controls it",
        "federated_keys" => "make, change and delete federated identities",
        "policy_file" => "decide who can reach what",
        "users" => "change the role of a person, also to admin, and suspend or delete them",
        _ => return None,
    })
}

/// A sentence for each of `scopes` whose name says too little.
pub(super) fn powers<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let broad = scopes.into_iter().filter_map(|scope| {
        lets(scope).map(|can| format!("The scope {scope} lets its holder {can}."))
    });
    broad.collect()
}

pub(super) const ACCOUNT_READ: &[&str] = &["account_settings:read"];
pub(super) const ACCOUNT: &[&str] = &["account_settings"];
pub(super) const DEVICES_READ: &[&str] = &["devices:core:read"];
pub(super) const DEVICES: &[&str] = &["devices:core"];
pub(super) const DEVICE_INVITES_READ: &[&str] = &["device_invites:read"];
pub(super) const DEVICE_INVITES: &[&str] = &["device_invites"];
pub(super) const DNS_READ: &[&str] = &["dns:read"];
pub(super) const DNS: &[&str] = &["dns"];
pub(super) const FEATURES_READ: &[&str] = &["feature_settings:read"];
pub(super) const FEATURES: &[&str] = &["feature_settings"];
/// A path names a key by its ID alone, which does not say of which kind it is.
pub(super) const KEYS_READ: &[&str] = &[
    "api_access_tokens:read",
    "auth_keys:read",
    "federated_keys:read",
    "oauth_keys:read",
];
pub(super) const KEYS: &[&str] = &[
    "api_access_tokens",
    "auth_keys",
    "federated_keys",
    "oauth_keys",
];
pub(super) const CREDENTIALS: &[&str] = &["federated_keys", "oauth_keys"];
pub(super) const LOGS_READ: &[&str] = &["logs:configuration:read"];
pub(super) const NETWORK_LOGS_READ: &[&str] = &["logs:network:read"];
pub(super) const STREAMING_READ: &[&str] = &["log_streaming:read"];
pub(super) const STREAMING: &[&str] = &["log_streaming"];
/// The body does not say for sure whether logs go to a private endpoint, which needs the others.
pub(super) const STREAMING_ANYWHERE: &[&str] = &["device_invites", "log_streaming", "policy_file"];
pub(super) const POLICY_READ: &[&str] = &["policy_file:read"];
pub(super) const POLICY: &[&str] = &["policy_file"];
pub(super) const POSTURE_READ: &[&str] = &["devices:posture_attributes:read"];
pub(super) const POSTURE: &[&str] = &["devices:posture_attributes"];
pub(super) const ROUTES_READ: &[&str] = &["devices:routes:read"];
pub(super) const ROUTES: &[&str] = &["devices:routes"];
pub(super) const SERVICES_READ: &[&str] = &["services:read"];
pub(super) const SERVICES: &[&str] = &["services"];
pub(super) const SERVICE_DEVICES: &[&str] = &["devices:core", "services"];
pub(super) const SETTINGS_READ: &[&str] = &[
    "feature_settings:read",
    "logs:network:read",
    "networking_settings:read",
    "policy_file:read",
];
pub(super) const SETTINGS: &[&str] = &[
    "feature_settings",
    "logs:network",
    "networking_settings",
    "policy_file",
];
pub(super) const USERS_READ: &[&str] = &["users:read"];
pub(super) const USERS: &[&str] = &["users"];
pub(super) const WEBHOOKS_READ: &[&str] = &["webhooks:read"];
pub(super) const WEBHOOKS: &[&str] = &["webhooks"];
