//! What a native controller's operation needs of several items, or of one item twice,
//! read with one item list. Each part is read and checked in the order separate reads
//! would have, so the same problem refuses.

use std::time::Instant;

use warden_broker_proto::TargetName;

use super::{
    OnePasswordConnect, TARGET_TAG, apps_among, permissions_among, select_app, unverified,
    with_extras,
};
use crate::policy::{
    GithubAppKey, GithubPermissionPolicy, LoginSecret, PolicyError, SshMode, SshTarget,
    not_a_relay_target,
};
use crate::requests::{Clock as _, SystemClock};

impl OnePasswordConnect {
    /// See [`crate::policy::SecretBackend::ssh_target_for_login`].
    pub(super) async fn target_for_login(
        &self,
        name: &TargetName,
        accept: &(dyn Fn(&SshTarget) -> bool + Sync),
    ) -> Result<Option<(SshTarget, LoginSecret)>, PolicyError> {
        let items = self.summaries().await?;
        let (target, credential) = self.target_item_among(&items, name).await?;
        if !accept(&target) {
            return Ok(None);
        }
        let secret = match (target.mode, credential) {
            (SshMode::Relay, Some(credential)) => LoginSecret::Relay(credential),
            (SshMode::Relay, None) => return Err(not_a_relay_target(name.as_str())),
            (SshMode::Cert, _) => LoginSecret::Ca(Box::new(self.ssh_ca_among(&items).await?)),
        };
        Ok(Some((target, secret)))
    }

    /// The one target item of `items` named `name`, read and validated.
    pub(super) async fn target_item_among(
        &self,
        items: &[super::ItemSummary],
        name: &TargetName,
    ) -> Result<(SshTarget, Option<crate::policy::RelayCredential>), PolicyError> {
        let summary = super::titled_among(items, TARGET_TAG, name.as_str(), "a target")?
            .ok_or_else(|| PolicyError::NotFound(name.as_str().to_owned()))?;
        self.read_target_item(name, &summary.id).await
    }

    /// See [`crate::policy::SecretBackend::github_app_if`].
    pub(super) async fn app_if(
        &self,
        owner: &str,
        accept: &(dyn Fn(&GithubPermissionPolicy) -> bool + Sync),
    ) -> Result<Option<GithubAppKey>, PolicyError> {
        // The permissions then come with the App, from GitHub. One operation asks at each
        // of its checks, so what GitHub said within the last minute will do, but not to
        // refuse: the permission may have been added since.
        if let Some(api) = &self.upstreams.request_all {
            let app = select_app(self.github_apps().await?, Some(owner))?;
            let offered = async || {
                let (extras, remembered) = api
                    .requestable_recently(&app, SystemClock.now(), Instant::now())
                    .await
                    .map_err(|_| unverified())?;
                Ok::<_, PolicyError>((with_extras(app.clone(), extras), remembered))
            };
            let (mut found, remembered) = offered().await?;
            if remembered && !accept(found.permissions()) {
                api.forget_permissions(&app);
                (found, _) = offered().await?;
            }
            return Ok(accept(found.permissions()).then_some(found));
        }
        let items = self.github_items().await?;
        // The permission fields first: what they do not allow is refused as that, also
        // when the App's key cannot be used.
        if !accept(&permissions_among(&items, Some(owner))?) {
            return Ok(None);
        }
        select_app(apps_among(items)?, Some(owner)).map(Some)
    }
}
