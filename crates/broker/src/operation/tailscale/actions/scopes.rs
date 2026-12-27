//! What the token of a call needs: the Tailscale scopes of its endpoint, as Tailscale publishes
//! them, and the tags of its action.

use super::Action;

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
    /// The tags of a call whose body names none. A device is only reached with one of its own
    /// tags, which warden does not know before the call.
    pub(super) const fn tags(&self) -> Tags {
        match self {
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
