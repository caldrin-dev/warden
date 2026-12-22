//! Doctor's reading of every SSH target and API secret item, by the rules a request
//! reads them by. Relay credentials and secret values are read to be validated, and
//! dropped.

use std::collections::BTreeMap;

use warden_broker_proto::{SecretName, TargetName};

use super::{API_TAG, OnePasswordConnect, TARGET_TAG, invalid};
use crate::policy::{Listing, PolicyError};

/// What doctor found in the SSH target and API secret items. No text holds a field's
/// value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemsProbe {
    /// Valid SSH target items.
    pub targets: usize,
    /// Valid API secret items.
    pub api_secrets: usize,
    /// What is wrong, each naming the item and the field.
    pub problems: Vec<String>,
    /// What Connect could not answer for, so that nothing is known of it.
    pub unread: Vec<String>,
}

#[derive(Clone, Copy)]
enum Kind {
    Target,
    ApiSecret,
}

impl Kind {
    const fn tag(self) -> &'static str {
        match self {
            Self::Target => TARGET_TAG,
            Self::ApiSecret => API_TAG,
        }
    }
}

impl OnePasswordConnect {
    /// Read and validate every SSH target and API secret item.
    pub async fn probe_items(&self) -> ItemsProbe {
        let mut probe = ItemsProbe::default();
        probe.targets = self.probe_kind(Kind::Target, &mut probe).await;
        probe.api_secrets = self.probe_kind(Kind::ApiSecret, &mut probe).await;
        probe
    }

    /// Validate the items of one kind, adding what is wrong to `probe`. Returns how
    /// many are valid.
    async fn probe_kind(&self, kind: Kind, probe: &mut ItemsProbe) -> usize {
        let tag = kind.tag();
        let summaries = match self.tagged(tag).await {
            Ok(summaries) => summaries,
            Err(e) => {
                probe.unread.push(format!("items tagged {tag}: {e}"));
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
                [id] => self.probe_item(kind, &title, &shown, id).await,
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
    ) -> Result<(), PolicyError> {
        let bad_title =
            |e: warden_broker_proto::ParseError| invalid(shown, "title", &e.to_string());
        let listing = match kind {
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
