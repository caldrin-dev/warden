//! What a rule in review leads to now, for the settings that a stored rule keeps only as a
//! digest. The owner compares these values with the real server or API before a passkey.

use serde::Serialize;

use super::refused;
use crate::requests::{Destination, RequestError};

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
        methods: Vec<String>,
        path_prefix: String,
        /// The SHA-256 fingerprints of the pinned CA certificates, if any is pinned.
        pinned_ca: Vec<String>,
    },
    /// The fingerprint of the key that signs the release.
    Release { signing_key: String },
    /// The rule keeps its saved access, which was not read again.
    NotRead,
}

impl CurrentSettings {
    /// The settings of `destination` that a rule for it does not store. `None` for one
    /// that stores them all, or whose settings cannot be shown.
    pub(super) fn of(destination: &Destination) -> Result<Option<Self>, RequestError> {
        Ok(match destination {
            Destination::Ssh(target) => Some(Self::Ssh {
                host_keys: target.host_key_fingerprints(),
            }),
            Destination::Api(policy) if !policy.is_provider() => Some(Self::Api {
                header: format!("{}: {}", policy.header, policy.format.template()),
                methods: policy
                    .methods
                    .iter()
                    .map(|method| method.as_str().to_owned())
                    .collect(),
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
            }),
            Destination::Api(_) | Destination::CommitSigning(_) | Destination::GithubToken(_) => {
                None
            }
        })
    }
}
