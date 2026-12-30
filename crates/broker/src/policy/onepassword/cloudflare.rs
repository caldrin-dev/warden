//! Only the catalog-bound issuer item can supply the bearer.
use super::{OnePasswordConnect, PolicyError, TargetName, titled_among};
use crate::policy::cloudflare::Target;

pub(super) const TAG: &str = "warden:cloudflare";

impl OnePasswordConnect {
    pub(super) async fn read_cloudflare(&self, name: &TargetName) -> Result<Target, PolicyError> {
        let items = self.summaries().await?;
        let title = name.as_str();
        let summary = titled_among(&items, TAG, title, "a Cloudflare account")?
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        let mut item = self.provider_item(TAG, title, &summary.id).await?;
        item.check_labels(&["account", "zones", "permissions", "credential"])?;
        Target::new(
            title,
            &summary.id,
            &item.required("account")?,
            item.optional("zones")?.as_ref().map_or("", |s| s.as_str()),
            item.optional("permissions")?
                .as_ref()
                .map_or("", |s| s.as_str()),
            item.required("credential")?,
        )
    }
}
