//! The tailnets that warden can make calls to. An item holds no secret.

use warden_broker_proto::TargetName;

use super::listing::{kept, uniquely_titled};
use super::{OnePasswordConnect, PolicyError, titled_among};
use crate::policy::TailscaleTarget;
use crate::policy::tailscale::{FIELDS, client};

pub(super) const TAG: &str = "warden:tailscale";
pub(super) const POLICY_FIELDS: &[&str] = FIELDS;

impl OnePasswordConnect {
    pub(super) async fn read_tailscale(
        &self,
        name: &TargetName,
    ) -> Result<TailscaleTarget, PolicyError> {
        let items = self.summaries().await?;
        let summary = titled_among(&items, TAG, name.as_str(), "a Tailscale target")?
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        self.read_tailscale_item(name, &summary.id).await
    }

    /// Read the item with Connect id `id` as the target `name`.
    pub(super) async fn read_tailscale_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<TailscaleTarget, PolicyError> {
        let mut item = self.provider_item(TAG, name.as_str(), id).await?;
        item.check_labels(POLICY_FIELDS)?;
        let client = self.tailscale_client()?;
        TailscaleTarget::parse(name.as_str(), id, client, |label| item.optional(label))
    }

    /// The client of every target: they are all at one origin, whose connections it keeps.
    fn tailscale_client(&self) -> Result<reqwest::Client, PolicyError> {
        if let Some(client) = self.tailscale_client.get() {
            return Ok(client.clone());
        }
        let made = client()?;
        Ok(self.tailscale_client.get_or_init(|| made).clone())
    }

    /// Every valid target, in name order. One that a request would be refused for is left out.
    pub(super) async fn listed_tailscale(
        &self,
    ) -> Result<Vec<(TargetName, TailscaleTarget)>, PolicyError> {
        let mut targets = Vec::new();
        for summary in uniquely_titled(self.tagged(TAG).await?) {
            let Ok(name) = TargetName::try_from(summary.title.clone()) else {
                tracing::warn!(item = %summary.title, "item left out of the listing");
                continue;
            };
            let read = self.read_tailscale_item(&name, &summary.id).await;
            targets.extend(kept(&summary.title, read)?.map(|target| (name, target)));
        }
        Ok(targets)
    }
}
