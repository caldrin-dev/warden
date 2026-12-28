//! Reading everything at once, for `warden-server doctor` and the startup check.

use ssh_key::HashAlg;
use warden_broker_proto::{SecretName, TargetName};

use super::{Files, shown_name};
use crate::policy::commit_signing_key::compare_with_ca;
use crate::policy::{CaProbe, CommitSigningProbe, Listing, PolicyError, SshMode};

/// What `warden-server doctor` and the startup check find.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalProbe {
    /// The policy file cannot be used at all. Holds the reason.
    Unreadable(String),
    /// The policy file parsed.
    Read {
        /// Entries under `[targets]`.
        targets: usize,
        /// Entries under `[api_secrets]`.
        api_secrets: usize,
        /// What is wrong with each unusable entry. Never a secret.
        problems: Vec<String>,
        /// Whether the CA key loads, or is needed.
        ca: CaProbe,
        /// Whether the commit signing key loads, or is configured.
        commit_signing: CommitSigningProbe,
    },
}

impl LocalProbe {
    /// Everything that keeps the server from starting.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        match self {
            Self::Unreadable(reason) => vec![reason.clone()],
            Self::Read {
                problems,
                ca,
                commit_signing,
                ..
            } => {
                let ca = match ca {
                    CaProbe::Loaded { .. } | CaProbe::NotNeeded => None,
                    CaProbe::Missing { cert_targets } => Some(format!(
                        "{cert_targets} certificate target(s) need a [ca] section"
                    )),
                    CaProbe::Invalid(reason) | CaProbe::Unknown(reason) => {
                        Some(format!("SSH CA: {reason}"))
                    }
                };
                let commit_signing = match commit_signing {
                    CommitSigningProbe::Loaded { .. } | CommitSigningProbe::NotConfigured => None,
                    CommitSigningProbe::Invalid(reason) | CommitSigningProbe::Unknown(reason) => {
                        Some(format!("commit signing key: {reason}"))
                    }
                };
                problems
                    .iter()
                    .cloned()
                    .chain(ca)
                    .chain(commit_signing)
                    .collect()
            }
        }
    }
}

impl Files {
    /// Read everything: the policy, each entry with its secrets, and the CA.
    pub(super) fn probe(&self) -> LocalProbe {
        let policy = match self.policy() {
            Ok(policy) => policy,
            Err(e) => return LocalProbe::Unreadable(e.to_string()),
        };
        let mut problems = Vec::new();
        let mut cert_targets = 0;
        for (key, entry) in &policy.targets {
            let Ok(name) = TargetName::try_from(key.clone()) else {
                problems.push(format!(
                    "[targets]: \"{}\" is not a valid target name",
                    shown_name(key)
                ));
                continue;
            };
            match self.parse_target(&name, entry) {
                Ok((target, _credential)) => {
                    cert_targets += usize::from(target.mode == SshMode::Cert);
                    if target.listing == Listing::Invalid {
                        problems.push(bad_list(&format!("[targets.{key}]")));
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
        }
        for (key, entry) in &policy.api_secrets {
            let Ok(name) = SecretName::try_from(key.clone()) else {
                problems.push(format!(
                    "[api_secrets]: \"{}\" is not a valid secret name",
                    shown_name(key)
                ));
                continue;
            };
            match self.parse_api(&name, entry) {
                Ok((policy, _value)) if policy.listing == Listing::Invalid => {
                    problems.push(bad_list(&format!("[api_secrets.{key}]")));
                }
                Ok(_) => {}
                Err(e) => problems.push(e.to_string()),
            }
        }
        let ca = match &policy.ca {
            None if cert_targets == 0 => CaProbe::NotNeeded,
            None => CaProbe::Missing { cert_targets },
            Some(entry) => match self.ca(entry) {
                Ok(key) => CaProbe::Loaded {
                    fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
                },
                Err(PolicyError::Ca(reason)) => CaProbe::Invalid(reason),
                Err(e) => CaProbe::Unknown(e.to_string()),
            },
        };
        LocalProbe::Read {
            targets: policy.targets.len(),
            api_secrets: policy.api_secrets.len(),
            problems,
            ca,
            commit_signing: match &policy.commit_signing {
                None => CommitSigningProbe::NotConfigured,
                Some(entry) => {
                    CommitSigningProbe::of(self.commit_signing(entry).and_then(|key| {
                        // The server does not start on this, as `problems` says.
                        match &policy.ca {
                            Some(ca) => compare_with_ca(&key, self.ca(ca)).map(|()| key),
                            None => Ok(key),
                        }
                    }))
                }
            },
        }
    }
}

/// The probe's problem for an entry whose `list` is not a known value; the
/// value itself is never quoted.
fn bad_list(entry: &str) -> String {
    format!("{entry}: list must be full, name or hidden")
}
