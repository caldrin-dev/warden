//! Read a provider item only if its current identity still matches the listing.
use super::{OnePasswordConnect, PolicyError, SecretField, check_id, invalid};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Deserialize)]
pub(super) struct ProviderItem {
    id: String,
    title: String,
    tags: Vec<String>,
    state: Option<String>,
    fields: Vec<SecretField>,
    #[serde(rename = "updatedAt")]
    pub(super) updated: Option<String>,
}

impl ProviderItem {
    pub(super) fn check_labels(&self, labels: &[&str]) -> Result<(), PolicyError> {
        if self.fields.iter().any(|f| {
            f.id != "notesPlain" && !f.label.as_deref().is_some_and(|l| labels.contains(&l))
        }) {
            return Err(invalid(&self.title, "fields", "unknown provider field"));
        }
        Ok(())
    }
    pub(super) fn optional(
        &mut self,
        label: &str,
    ) -> Result<Option<Zeroizing<String>>, PolicyError> {
        let mut fields = self
            .fields
            .iter_mut()
            .filter(|f| f.label.as_deref() == Some(label));
        let Some(field) = fields.next() else {
            return Ok(None);
        };
        if fields.next().is_some() {
            return Err(invalid(&self.title, label, "duplicate field"));
        }
        field
            .value
            .take()
            .map(Some)
            .ok_or_else(|| invalid(&self.title, label, "missing value"))
    }

    pub(super) fn required(&mut self, label: &str) -> Result<Zeroizing<String>, PolicyError> {
        self.optional(label)?
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid(&self.title, label, "missing or blank"))
    }
}

impl OnePasswordConnect {
    pub(super) async fn provider_item(
        &self,
        tag: &str,
        title: &str,
        id: &str,
    ) -> Result<ProviderItem, PolicyError> {
        check_id(id)?;
        let diagnostic = title.escape_debug().to_string();
        let bad = || {
            invalid(
                &diagnostic,
                "provider item",
                "check the item identity and tags",
            )
        };
        let body = self.vault_bytes(&["items", id]).await?;
        let item: ProviderItem = serde_json::from_slice(&body).map_err(|_| bad())?;
        if item.id != id
            || item.title != title
            || item.state.as_deref().is_some_and(|s| !s.is_empty())
            || item
                .tags
                .iter()
                .filter(|t| t.starts_with("warden:"))
                .map(String::as_str)
                .ne([tag])
        {
            return Err(bad());
        }
        Ok(ProviderItem {
            title: diagnostic,
            ..item
        })
    }
}
