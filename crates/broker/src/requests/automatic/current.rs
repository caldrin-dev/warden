//! What a rule in review leads to now, for the settings that a stored rule keeps only as a
//! digest. The owner compares these values with the real server or API before a passkey.

use serde::Serialize;

use super::refused;
use crate::policy::{AllowedMethods, GithubTokenPolicy, methods_label};
use crate::requests::{Destination, ReleaseSettings, RequestError};

/// The current values of what a rule's digest covers. Part of the plan's digest, as
/// everything the owner is shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) enum CurrentSettings {
    /// The SHA-256 fingerprints of the server's host keys.
    Ssh { host_keys: Vec<String> },
    Api {
        /// The header with the placeholder where the secret goes, never the secret.
        header: String,
        /// What the secret's item allows, which can be more than the rule covers.
        methods: String,
        path_prefix: String,
        /// The SHA-256 fingerprints of the pinned CA certificates, if any is pinned.
        pinned_ca: Vec<String>,
    },
    /// The fingerprint of the key that signs the release, and what else its item and
    /// the release App set.
    Release {
        signing_key: String,
        settings: ReleaseSettings,
    },
    /// The GitHub App and the installation that mint the tokens.
    GithubApp {
        app_id: String,
        installation_id: u64,
    },
    /// The rule keeps its saved access, which was not read again.
    NotRead,
}

impl CurrentSettings {
    /// The settings of `destination` that a rule for it does not store. `None` for one
    /// that stores them all or whose settings cannot be shown.
    pub(super) fn of(destination: &Destination) -> Result<Option<Self>, RequestError> {
        Ok(match destination {
            Destination::Ssh(target) => Some(Self::Ssh {
                host_keys: target.host_key_fingerprints(),
            }),
            Destination::Api(policy) if !policy.is_provider() => Some(Self::Api {
                header: format!("{}: {}", policy.header, policy.format.template()),
                methods: match &policy.methods {
                    AllowedMethods::Any => "any except CONNECT and TRACE".to_owned(),
                    listed @ AllowedMethods::Listed(_) => methods_label(&listed.offered()),
                },
                path_prefix: policy.path_prefix.clone(),
                pinned_ca: policy
                    .ca_pem
                    .as_deref()
                    .map(crate::ca_fingerprints)
                    .transpose()
                    .map_err(|_| refused("the pinned CA of this secret cannot be read"))?
                    .unwrap_or_default(),
            }),
            Destination::Release(policy) => Some(Self::Release {
                signing_key: policy.key_fingerprint.clone(),
                settings: policy.settings.clone(),
            }),
            Destination::ReleasePermission(terms) => Some(Self::Release {
                signing_key: terms.scope.key_fingerprint.clone(),
                settings: terms.settings.clone(),
            }),
            Destination::GithubToken(policy) => Some(Self::github_app(policy)),
            Destination::Api(_)
            | Destination::CommitSigning(_)
            | Destination::Operation(_)
            | Destination::Call(_)
            | Destination::Permission(_)
            | Destination::TrustedApp(_) => None,
        })
    }

    pub(super) fn github_app(policy: &GithubTokenPolicy) -> Self {
        Self::GithubApp {
            app_id: policy.app_id.clone(),
            installation_id: policy.installation_id,
        }
    }
}
