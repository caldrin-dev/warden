//! warden's own issuer, from the one item that may hold it.
//!
//! Its key signs for every service that trusts the issuer, so no other item may use it: what
//! signs for one purpose could then be made to sign for the other.

use super::{ItemSummary, OnePasswordConnect, PolicyError, RELEASE_APP_TAG, invalid, with_tag};
use crate::issuer::{Issuer, KEY_FIELD, URL_FIELD};

pub(super) const TAG: &str = "warden:issuer";
pub(super) const POLICY_FIELDS: &[&str] = &[URL_FIELD];
pub(super) const CREDENTIAL: &str = KEY_FIELD;

impl OnePasswordConnect {
    /// The issuer of `items`, or `None` without one.
    ///
    /// # Errors
    /// Several items, one that cannot be used, or one whose key another item has. An item
    /// whose key cannot be read to compare refuses it too.
    pub(super) async fn read_issuer(
        &self,
        items: &[ItemSummary],
    ) -> Result<Option<Issuer>, PolicyError> {
        let tagged = with_tag(items, TAG)?;
        let summary = match tagged.as_slice() {
            [] => return Ok(None),
            [one] => one,
            several => {
                let reason = format!("{} items have it, and only one may", several.len());
                return Err(invalid(TAG, "tag", &reason));
            }
        };
        let mut item = self.provider_item(TAG, &summary.title, &summary.id).await?;
        item.check_labels(&[POLICY_FIELDS, &[CREDENTIAL]].concat())?;
        let title = summary.title.escape_debug().to_string();
        let issuer = Issuer::parse(&title, |label| item.required(label))?;
        for (kind, shared) in [
            ("Nomad", self.nomad_has_key(items, &issuer).await),
            ("GitHub App", self.apps_have_key(items, &issuer).await),
        ] {
            let reason = match shared {
                Ok(false) => continue,
                Ok(true) => format!("a {kind} item has this key too; use a key for nothing else"),
                Err(e @ PolicyError::Unavailable(_)) => return Err(e),
                Err(_) => format!(
                    "a {kind} item cannot be read, so nothing says that it has another key; fix \
                     that item first"
                ),
            };
            return Err(invalid(&title, KEY_FIELD, &reason));
        }
        Ok(Some(issuer))
    }

    async fn nomad_has_key(
        &self,
        items: &[ItemSummary],
        issuer: &Issuer,
    ) -> Result<bool, PolicyError> {
        self.nomad_batch(items).await?.has_key(&issuer.key_digest())
    }

    /// Whether an App has the key, one for agents or one for releases.
    async fn apps_have_key(
        &self,
        items: &[ItemSummary],
        issuer: &Issuer,
    ) -> Result<bool, PolicyError> {
        let mut apps = self.agent_app_keys_among(items).await?;
        if !with_tag(items, RELEASE_APP_TAG)?.is_empty() {
            apps.extend(self.release_apps().await?.into_iter().map(|(_, app)| app));
        }
        let digest = Some(issuer.key_digest());
        Ok(apps.iter().any(|app| app.key_digest() == digest))
    }
}
