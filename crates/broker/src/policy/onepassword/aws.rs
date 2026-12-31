//! The AWS roles that warden can log in to. An item holds no secret.

use std::sync::Arc;

use warden_broker_proto::TargetName;

use super::listing::{kept, uniquely_titled};
use super::{ItemSummary, OnePasswordConnect, PolicyError, titled_among};
use crate::policy::AwsTarget;
use crate::policy::aws::{FIELDS, Make, client};

/// The tag of the item that held an IAM user's access key in earlier versions. warden never reads
/// such an item. The catalog still knows the kind, so that the owner can take it out.
pub(super) const KEY: &str = "warden:aws";
pub(super) const TARGET: &str = "warden:aws-target";
pub(super) const POLICY_FIELDS: &[&str] = FIELDS;

impl OnePasswordConnect {
    pub(super) async fn read_aws_target(
        &self,
        name: &TargetName,
    ) -> Result<AwsTarget, PolicyError> {
        let items = self.summaries().await?;
        let summary = titled_among(&items, TARGET, name.as_str(), "an AWS target")?
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        let make = self.read_aws_item(name, &summary.id).await?;
        let issuer = Arc::new(self.issuer_among(&items).await?);
        Ok(make(issuer, self.aws_client()?))
    }

    /// Read the item with Connect id `id` as the target `name`.
    pub(super) async fn read_aws_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<Make, PolicyError> {
        let mut item = self.provider_item(TARGET, name.as_str(), id).await?;
        item.check_labels(POLICY_FIELDS)?;
        AwsTarget::parse(name, id, |label| item.optional(label))
    }

    /// Every valid target, in name order. One that a request would be refused for is left out.
    pub(super) async fn listed_aws(&self) -> Result<Vec<(TargetName, AwsTarget)>, PolicyError> {
        let items = self.summaries().await?;
        let summaries: Vec<ItemSummary> = super::with_tag(&items, TARGET)?;
        if summaries.is_empty() {
            return Ok(Vec::new());
        }
        let issuer = Arc::new(self.issuer_among(&items).await?);
        let mut targets = Vec::new();
        for summary in uniquely_titled(summaries) {
            let Ok(name) = TargetName::try_from(summary.title.clone()) else {
                tracing::warn!(item = %summary.title, "item left out of the listing");
                continue;
            };
            let read = self.read_aws_item(&name, &summary.id).await;
            if let Some(make) = kept(&summary.title, read)? {
                targets.push((name, make(issuer.clone(), self.aws_client()?)));
            }
        }
        Ok(targets)
    }

    /// The client of every target.
    fn aws_client(&self) -> Result<reqwest::Client, PolicyError> {
        if let Some(client) = self.aws_client.get() {
            return Ok(client.clone());
        }
        let made = client()?;
        Ok(self.aws_client.get_or_init(|| made).clone())
    }
}
