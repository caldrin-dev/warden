use super::{OnePasswordConnect, PolicyError, SecretField, TargetName, check_id, titled_among};
use crate::policy::NomadTarget;
use serde::Deserialize;

pub(super) const TAG: &str = "warden:nomad";

#[derive(Deserialize)]
struct Item {
    id: String,
    title: String,
    tags: Vec<String>,
    state: Option<String>,
    fields: Vec<SecretField>,
}

impl OnePasswordConnect {
    pub(super) async fn read_nomad(&self, name: &TargetName) -> Result<NomadTarget, PolicyError> {
        let summary = titled_among(
            &self.summaries().await?,
            TAG,
            name.as_str(),
            "a Nomad target",
        )?
        .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        self.read_nomad_item(name, &summary.id).await
    }

    pub(super) async fn read_nomad_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<NomadTarget, PolicyError> {
        check_id(id)?;
        let invalid = || {
            super::invalid(
                name.as_str(),
                "Nomad item",
                "check the item identity, unique fields and tags",
            )
        };
        let body = self.vault_bytes(&["items", id]).await?;
        let mut item: Item = serde_json::from_slice(&body).map_err(|_| invalid())?;
        if item.id != id
            || item.title != name.as_str()
            || item.state.as_deref().is_some_and(|s| !s.is_empty())
            || item
                .tags
                .iter()
                .filter(|t| t.starts_with("warden:"))
                .map(String::as_str)
                .ne([TAG])
        {
            return Err(invalid());
        }
        NomadTarget::parse(name, &item.id, |label| {
            let mut fields = item
                .fields
                .iter_mut()
                .filter(|f| f.label.as_deref() == Some(label));
            let value = fields
                .next()
                .and_then(|f| f.value.take())
                .ok_or_else(invalid)?;
            if fields.next().is_some() {
                return Err(invalid());
            }
            Ok(value)
        })
    }
}
