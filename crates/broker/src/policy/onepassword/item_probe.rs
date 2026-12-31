//! Doctor's reading of SSH, API and Nomad items, by the rules a request
//! reads them by. Relay credentials and secret values are read to be validated, and
//! dropped.

use std::collections::BTreeMap;

use warden_broker_proto::{SecretName, TargetName};

use super::{API_TAG, ItemSummary, OnePasswordConnect, TARGET_TAG, invalid, unreadable, with_tag};
use crate::issuer::Published;
use crate::policy::{Listing, PolicyError};

/// What doctor found in SSH, API and Nomad items. No text holds a field's
/// value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemsProbe {
    /// Valid SSH target items.
    pub targets: usize,
    /// Valid API secret items.
    pub api_secrets: usize,
    /// Valid native Nomad items.
    pub nomad: usize,
    /// Valid Tailscale items.
    pub tailscale: usize,
    /// Valid Cloudflare issuers.
    pub cloudflare: usize,
    /// Valid AWS role items.
    pub aws_targets: usize,
    /// What the public files of warden's own issuer must say, if there is a valid one.
    pub issuer: Option<Published>,
    /// What is wrong, each naming the item and the field.
    pub problems: Vec<String>,
    /// What Connect could not answer for, so that nothing is known of it.
    pub unread: Vec<String>,
    /// Items with any warden tag that were ignored, because Connect reports them as
    /// archived or deleted.
    pub withdrawn: usize,
}

/// What every tag warden reads starts with.
const TAG_PREFIX: &str = "warden:";

#[derive(Clone, Copy)]
enum Kind {
    Aws,
    Nomad,
    Tailscale,
    Cloudflare,
    Target,
    ApiSecret,
}

impl Kind {
    const fn tag(self) -> &'static str {
        match self {
            Self::Aws => super::aws::TARGET,
            Self::Nomad => super::nomad::TAG,
            Self::Tailscale => super::tailscale::TAG,
            Self::Cloudflare => super::cloudflare::TAG,
            Self::Target => TARGET_TAG,
            Self::ApiSecret => API_TAG,
        }
    }
}

impl ItemsProbe {
    /// Say of each AWS access key of `items` that it is to be deleted. The key is not read: it is
    /// of no use to warden any more.
    fn report_aws_keys(&mut self, items: &[ItemSummary]) {
        match with_tag(items, super::aws::KEY) {
            Ok(keys) => self.problems.extend(keys.iter().map(|key| {
                format!(
                    "the item \"{}\" holds an AWS access key that warden no longer uses: delete \
                     the item and its IAM user",
                    key.title.escape_debug()
                )
            })),
            Err(e) => self
                .problems
                .push(format!("items tagged {}: {e}", super::aws::KEY)),
        }
    }
}

impl OnePasswordConnect {
    /// [`Self::probe_items`] for doctor, which also finds an AWS access key that is in the vault
    /// and no longer in the catalog. It asks Connect for the titles and tags of the vault's
    /// items. The broker does not: such an item keeps nothing from working.
    pub async fn probe_vault_items(&self) -> ItemsProbe {
        let mut probe = self.probe_items().await;
        let Some(catalog) = &self.catalog else {
            return probe;
        };
        let listed = self.connect_bytes(&["items"]).await;
        let listed = listed.and_then(|body| {
            serde_json::from_slice::<Vec<ItemSummary>>(&body).map_err(|e| unreadable(&e))
        });
        match listed {
            Ok(mut items) => {
                items.retain(|item| !catalog.has_kind(&item.id, super::aws::KEY));
                probe.report_aws_keys(&items);
            }
            Err(e) => probe.unread.push(format!("the vault's list of items: {e}")),
        }
        probe
    }

    /// Read and validate every SSH, API and Nomad item.
    pub async fn probe_items(&self) -> ItemsProbe {
        let mut probe = ItemsProbe::default();
        let items = match self.summaries().await {
            Ok(items) => items,
            Err(e) => {
                probe.unread.push(format!("the item list: {e}"));
                return probe;
            }
        };
        probe.withdrawn = items
            .iter()
            .filter(|i| i.withdrawn() == Some(true))
            .filter(|i| i.tags.iter().any(|tag| tag.starts_with(TAG_PREFIX)))
            .count();
        probe.aws_targets = self
            .probe_kind(
                Kind::Aws,
                &items,
                super::nomad::Batch::default(),
                &mut probe,
            )
            .await;
        probe.report_aws_keys(&items);
        // Read once, for the issuer to compare its key with and for the Nomad items.
        let nomad = self.nomad_batch(&items).await;
        match self.read_issuer(&items, &nomad).await {
            Ok(None) if probe.aws_targets > 0 => probe.problems.push(
                "an AWS target needs warden's own issuer, and no item is tagged warden:issuer"
                    .to_owned(),
            ),
            Ok(issuer) => probe.issuer = issuer.map(|issuer| issuer.published()),
            Err(PolicyError::Unavailable(reason)) => probe.unread.push(reason),
            Err(e) => probe.problems.push(e.to_string()),
        }
        match nomad {
            Ok(batch) => {
                probe.nomad = self
                    .probe_kind(Kind::Nomad, &items, batch, &mut probe)
                    .await;
            }
            Err(e) => probe.unread.push(e.to_string()),
        }
        let none = super::nomad::Batch::default;
        probe.cloudflare = self
            .probe_kind(Kind::Cloudflare, &items, none(), &mut probe)
            .await;
        probe.tailscale = self
            .probe_kind(Kind::Tailscale, &items, none(), &mut probe)
            .await;
        probe.targets = self
            .probe_kind(Kind::Target, &items, none(), &mut probe)
            .await;
        probe.api_secrets = self
            .probe_kind(Kind::ApiSecret, &items, none(), &mut probe)
            .await;
        probe
    }

    /// Validate the items of one kind among `items`, adding what is wrong to `probe`.
    /// Returns how many are valid. `nomad` holds the Nomad items, for those.
    async fn probe_kind(
        &self,
        kind: Kind,
        items: &[ItemSummary],
        mut nomad: super::nomad::Batch,
        probe: &mut ItemsProbe,
    ) -> usize {
        let tag = kind.tag();
        let summaries = match with_tag(items, tag) {
            Ok(summaries) => summaries,
            // Connect answered, and every request for this kind is refused.
            Err(e) => {
                probe.problems.push(format!("items tagged {tag}: {e}"));
                return 0;
            }
        };
        let mut ids_by_title: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for summary in summaries {
            ids_by_title
                .entry(summary.title)
                .or_default()
                .push(summary.id);
        }
        let mut valid = 0;
        for (title, ids) in ids_by_title {
            // A title that is not a valid name can hold anything, line breaks included.
            let shown = title.escape_debug().to_string();
            let read = match ids.as_slice() {
                [id] => self.probe_item(kind, &title, &shown, id, &mut nomad).await,
                _ => Err(invalid(
                    &shown,
                    "title",
                    &format!("{} items tagged {tag} have this title", ids.len()),
                )),
            };
            match read {
                Ok(()) => valid += 1,
                Err(PolicyError::Unavailable(reason)) => {
                    probe.unread.push(format!("item \"{shown}\": {reason}"));
                }
                Err(e) => probe.problems.push(e.to_string()),
            }
        }
        valid
    }

    /// Validate one item as a request for it would, and its `list` field, which a
    /// request ignores.
    async fn probe_item(
        &self,
        kind: Kind,
        title: &str,
        shown: &str,
        id: &str,
        nomad: &mut super::nomad::Batch,
    ) -> Result<(), PolicyError> {
        let bad_title =
            |e: warden_broker_proto::ParseError| invalid(shown, "title", &e.to_string());
        let listing = match kind {
            Kind::Aws => {
                let name = TargetName::try_from(title.to_owned()).map_err(bad_title)?;
                return self.read_aws_item(&name, id).await.map(drop);
            }
            Kind::Nomad => return nomad.take(id).map(drop),
            Kind::Cloudflare => {
                let name = TargetName::try_from(title.to_owned()).map_err(bad_title)?;
                return self.read_cloudflare_item(&name, id).await.map(drop);
            }
            Kind::Tailscale => {
                let name = TargetName::try_from(title.to_owned()).map_err(bad_title)?;
                return self.read_tailscale_item(&name, id).await.map(drop);
            }
            Kind::Target => {
                let name = TargetName::try_from(title.to_owned()).map_err(bad_title)?;
                self.read_target_item(&name, id).await?.0.listing
            }
            Kind::ApiSecret => {
                let name = SecretName::try_from(title.to_owned()).map_err(bad_title)?;
                self.read_api_item(&name, id).await?.0.listing
            }
        };
        if listing == Listing::Invalid {
            return Err(invalid(
                shown,
                "list",
                "must be \"full\", \"name\" or \"hidden\"; until then `warden list` leaves the \
                 item out",
            ));
        }
        Ok(())
    }
}
