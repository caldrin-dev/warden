//! Every target and API secret entry of the policy file, for the offers listing.

use std::fmt;

use warden_broker_proto::{SecretName, TargetName};

use super::Files;
use crate::policy::{ApiSecretPolicy, PolicyError, SshTarget};

/// Log that the entry `key` is not listed, and why. Neither error quotes a value:
/// one is a name's fixed rule, the other a [`PolicyError`] naming a field.
fn left_out(key: &str, error: &dyn fmt::Display) {
    tracing::warn!(item = %key, error = %error, "item left out of the listing");
}

impl Files {
    /// Every target entry that parses, in name order. One that does not is left
    /// out and logged by name with the reason: the startup probe refuses a policy
    /// file with such an entry, so this only happens when the file changed since.
    pub(super) fn listed_targets(&self) -> Result<Vec<SshTarget>, PolicyError> {
        let policy = self.policy()?;
        let mut targets = Vec::new();
        for (key, entry) in &policy.targets {
            let name = match TargetName::try_from(key.clone()) {
                Ok(name) => name,
                Err(e) => {
                    left_out(key, &e);
                    continue;
                }
            };
            match self.parse_target(&name, entry) {
                Ok((target, _credential)) => targets.push(target),
                Err(e) => left_out(key, &e),
            }
        }
        Ok(targets)
    }

    /// Every API secret entry that parses, in name order, under the same rules.
    pub(super) fn listed_api_secrets(&self) -> Result<Vec<ApiSecretPolicy>, PolicyError> {
        let policy = self.policy()?;
        let mut secrets = Vec::new();
        for (key, entry) in &policy.api_secrets {
            let name = match SecretName::try_from(key.clone()) {
                Ok(name) => name,
                Err(e) => {
                    left_out(key, &e);
                    continue;
                }
            };
            match self.parse_api(&name, entry) {
                Ok((policy, _value)) => secrets.push(policy),
                Err(e) => left_out(key, &e),
            }
        }
        Ok(secrets)
    }
}
