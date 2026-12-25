//! Resolve each requested API name to exactly one operation.
use super::{
    API_TAG, ApiItem, ApiSecretPolicy, OnePasswordConnect, PolicyError, SecretName, SecretValue,
    check_id, invalid, nomad, parse_api_secret, titled_among,
};
use crate::policy::ApiTransport;
impl OnePasswordConnect {
    /// Fetch and validate the API secret item `name`. The body and the
    /// credential stay in `Zeroizing` buffers throughout.
    pub(super) async fn agent_transport(
        &self,
        name: &SecretName,
    ) -> Result<(ApiSecretPolicy, ApiTransport), PolicyError> {
        let items = self.summaries().await?;
        let api = titled_among(&items, API_TAG, name.as_str(), "an API secret")?;
        let nomad = titled_among(&items, nomad::TAG, name.as_str(), "a Nomad target")?;
        let unknown = || PolicyError::UnknownSecret(name.to_string());
        if let Some(summary) = nomad {
            let target_name = name.to_string().parse().map_err(|_| unknown())?;
            let nomad::Item::Client(target) = self
                .read_nomad_item(&target_name, &summary.id, &items)
                .await?
            else {
                return Err(unknown());
            };
            if let Some(policy) = target.agent_offer(name.clone()) {
                if api.is_some() {
                    return Err(invalid(
                        name.as_str(),
                        "title",
                        "ambiguous API and Nomad target",
                    ));
                }
                let transport = if target.agent_api {
                    ApiTransport::NomadApi(Box::new(target))
                } else {
                    ApiTransport::NomadHealth(Box::new(target))
                };
                return Ok((policy, transport));
            }
        }
        let summary = api.ok_or_else(unknown)?;
        let (policy, value) = self.read_api_item(name, &summary.id).await?;
        Ok((policy, ApiTransport::Header(value)))
    }

    /// Read the item with Connect id `id` and validate it as the API secret
    /// `name`. The body and the credential stay in `Zeroizing` buffers
    /// throughout.
    pub(super) async fn read_api_item(
        &self,
        name: &SecretName,
        id: &str,
    ) -> Result<(ApiSecretPolicy, SecretValue), PolicyError> {
        check_id(id)?;
        let body = self.vault_bytes(&["items", id]).await?;
        // Never interpolate the serde error: it can quote the credential.
        let item: ApiItem = serde_json::from_slice(&body).map_err(|_| {
            PolicyError::Unavailable(format!(
                "1Password Connect sent an unreadable item for API secret \"{name}\""
            ))
        })?;
        drop(body);
        parse_api_secret(name, &item)
    }
}
