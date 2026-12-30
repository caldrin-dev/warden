//! Only the catalog-bound issuer item can supply the bearer.
use super::{OnePasswordConnect, PolicyError, TargetName, titled_among};
use crate::policy::cloudflare::Target;

pub(super) const TAG: &str = "warden:cloudflare";

impl OnePasswordConnect {
    pub(super) async fn read_cloudflare(&self, name: &TargetName) -> Result<Target, PolicyError> {
        if self.catalog.is_none() {
            return Err(super::invalid(
                name.as_str(),
                "catalog",
                "Cloudflare requires a pinned catalog",
            ));
        }
        let items = self.summaries().await?;
        let title = name.as_str();
        let summary = titled_among(&items, TAG, title, "a Cloudflare account")?
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        self.read_cloudflare_item(name, &summary.id).await
    }

    pub(super) async fn read_cloudflare_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<Target, PolicyError> {
        let title = name.as_str();
        let mut item = self.provider_item(TAG, title, id).await?;
        item.check_labels(&["account", "zones", "permissions", "credential"])?;
        let account = item.required("account")?;
        if self
            .catalog
            .as_ref()
            .is_some_and(|c| !c.unique_cloudflare(&account))
        {
            return Err(super::invalid(
                title,
                "account",
                "expected one catalog-bound issuer per Cloudflare account",
            ));
        }
        Target::new(
            title,
            id,
            &account,
            item.optional("zones")?.as_ref().map_or("", |s| s.as_str()),
            item.optional("permissions")?
                .as_ref()
                .map_or("", |s| s.as_str()),
            item.required("credential")?,
        )
    }
}
