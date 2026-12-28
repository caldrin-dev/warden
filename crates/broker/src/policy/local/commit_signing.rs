//! The `[commit_signing]` section of the policy file: the key, and whose commits it signs.

use serde::Deserialize;

use super::files::{Refusal, check_file_name, read_secret};
use super::{Files, plain_field};
use crate::policy::commit_signing_key::compare_with_ca;
use crate::policy::onepassword::{SecretField, parse_private_key};
use crate::policy::release_signing::parse_tagger;
use crate::policy::{CommitSigningKey, CommitSigningPolicy, PolicyError, Tagger};

/// What the section is called in a reason, as a title is for an item.
const SECTION: &str = "commit_signing";

/// The key's public half, and whose commits it signs or why the policy does not say.
type Signer = (CommitSigningPolicy, Result<Tagger, String>);

/// The section. Who signs is only told to a launcher, so signing goes on without it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CommitSigningEntry {
    pub(super) private_key_file: String,
    pub(super) tagger_name: Option<String>,
    pub(super) tagger_email: Option<String>,
}

impl CommitSigningEntry {
    /// Whose commits the key signs, or why the section does not say it.
    fn tagger(&self) -> Result<Tagger, String> {
        let fields: Vec<SecretField> = [
            ("tagger_name", &self.tagger_name),
            ("tagger_email", &self.tagger_email),
        ]
        .into_iter()
        .filter_map(|(label, value)| Some(plain_field(label, value.as_deref()?)))
        .collect();
        parse_tagger(SECTION, &fields)
    }
}

impl Files {
    /// The commit signing key the policy names.
    pub(super) fn commit_signing(
        &self,
        entry: &CommitSigningEntry,
    ) -> Result<CommitSigningKey, PolicyError> {
        let key_error =
            |reason: &str| PolicyError::CommitSigningKey(format!("private_key_file {reason}"));
        let file = entry.private_key_file.as_str();
        check_file_name(file).map_err(key_error)?;
        let text =
            read_secret(&self.secrets_dir, file, self.euid).map_err(|refusal| match refusal {
                Refusal::Io(_) => {
                    PolicyError::Unavailable(format!("commit signing key: {refusal}"))
                }
                Refusal::Rule(_) | Refusal::Missing => key_error(&refusal.to_string()),
            })?;
        let key = parse_private_key(&text)
            .ok_or_else(|| key_error("is not a readable OpenSSH or PKCS#8 Ed25519 key"))?;
        CommitSigningKey::new(key)
    }

    /// The public half of the commit signing key, if it is a key of its own, and whose it is.
    /// This backend has no release keys to compare it with. The key is dropped here.
    /// `None` if the policy has no section.
    pub(super) fn commit_signer(&self) -> Result<Option<Signer>, PolicyError> {
        let policy = self.policy()?;
        let Some(entry) = policy.commit_signing else {
            return Ok(None);
        };
        let key = self.commit_signing(&entry)?;
        if let Some(ca) = &policy.ca {
            compare_with_ca(&key, self.ca(ca))?;
        }
        Ok(Some((key.policy()?, entry.tagger())))
    }
}
