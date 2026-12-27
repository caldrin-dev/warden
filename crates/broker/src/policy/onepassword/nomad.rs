use super::{OnePasswordConnect, PolicyError, TargetName, titled_among};
use crate::policy::{NomadManagement, NomadTarget, digest_parts};
use std::collections::BTreeMap;

pub(super) const POLICY_FIELDS: &[&str] = &[
    "origin",
    "ca_pem",
    "auth_method",
    "audience",
    "mode",
    "job",
    "namespace",
    "return_body",
    "health_policy",
];
pub(super) const CREDENTIALS: &[&str] = &["identity_pem", "jwt_key"];

pub(super) const TAG: &str = "warden:nomad";

pub(super) enum Item {
    Client(NomadTarget),
    Management(NomadManagement),
}

// Each batch owns its parsed credentials and dies with the lookup. Never
// cache across authorizations, even when catalog metadata has not changed.
#[derive(Default)]
pub(super) struct Batch(BTreeMap<String, Result<Item, PolicyError>>);

impl Batch {
    pub(super) fn take(&mut self, id: &str) -> Result<Item, PolicyError> {
        self.0
            .remove(id)
            .ok_or_else(|| PolicyError::Unavailable("inconsistent Nomad inventory".into()))?
    }

    /// Whether a target has the key with this digest, in either role. An item that cannot
    /// be read refuses the answer.
    pub(super) fn has_key(&self, digest: &[u8; 32]) -> Result<bool, PolicyError> {
        let mut found = false;
        for item in self.0.values() {
            let (Item::Client(target) | Item::Management(NomadManagement(target))) =
                item.as_ref().map_err(Clone::clone)?;
            found |= target.keys.contains(digest);
        }
        Ok(found)
    }

    fn check(&self, name: &str, id: &str, items: &[super::ItemSummary]) -> Result<(), PolicyError> {
        let item = self
            .0
            .get(id)
            .ok_or_else(|| PolicyError::Unavailable("missing Nomad inventory entry".into()))?
            .as_ref()
            .map_err(Clone::clone)?;
        let invalid = || super::invalid(name, "management", "require a dedicated Nomad identity");
        let target = match item {
            Item::Management(NomadManagement(target)) => {
                if target.keys[0] == target.keys[1]
                    || titled_among(items, super::API_TAG, name, "an API secret")?.is_some()
                {
                    return Err(invalid());
                }
                target
            }
            Item::Client(target) => target,
        };
        for (peer_id, peer) in &self.0 {
            if peer_id == id {
                continue;
            }
            let peer = match peer.as_ref().map_err(Clone::clone)? {
                Item::Client(_) if matches!(item, Item::Client(_)) => continue,
                Item::Client(t) | Item::Management(NomadManagement(t)) => t,
            };
            if peer.audience == target.audience
                || peer.auth_method == target.auth_method
                || peer.keys.iter().any(|key| target.keys.contains(key))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

impl OnePasswordConnect {
    pub(super) async fn read_management(
        &self,
        name: &TargetName,
    ) -> Result<NomadManagement, PolicyError> {
        let items = self.summaries().await?;
        let summary = titled_among(&items, TAG, name.as_str(), "a Nomad target")?
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        let Item::Management(management) = self.nomad_batch(&items).await?.take(&summary.id)?
        else {
            return Err(PolicyError::NotFound(name.to_string()));
        };
        Ok(management)
    }

    // Connect can rotate either credential after enrollment. Recheck both
    // sides whenever returning a target, including legacy client lookups.
    pub(super) async fn nomad_batch(
        &self,
        items: &[super::ItemSummary],
    ) -> Result<Batch, PolicyError> {
        let summaries = super::with_tag(items, TAG)?;
        let mut batch = Batch::default();
        for summary in &summaries {
            if batch.0.contains_key(&summary.id) {
                return Err(PolicyError::Unavailable(
                    "duplicate Nomad inventory ID".into(),
                ));
            }
            let entry = match TargetName::try_from(summary.title.clone()) {
                Ok(name) => self.parse_nomad_item(&name, &summary.id).await,
                Err(_) => Err(super::invalid(
                    &summary.title.escape_debug().to_string(),
                    "title",
                    "invalid Nomad target",
                )),
            };
            batch.0.insert(summary.id.clone(), entry);
        }
        // Evaluate the whole snapshot before removing any conflicted identity.
        let conflicts: Vec<_> = summaries
            .iter()
            .filter_map(|s| {
                batch
                    .check(&s.title, &s.id, items)
                    .err()
                    .map(|e| (s.id.clone(), Err(e)))
            })
            .collect();
        batch.0.extend(conflicts);
        Ok(batch)
    }

    pub(super) async fn read_nomad(&self, name: &TargetName) -> Result<NomadTarget, PolicyError> {
        let items = self.summaries().await?;
        let summary = titled_among(&items, TAG, name.as_str(), "a Nomad target")?
            .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        let Item::Client(target) = self.nomad_batch(&items).await?.take(&summary.id)? else {
            return Err(PolicyError::NotFound(name.to_string()));
        };
        if target.health_policy.is_some() || target.agent_api {
            return Err(PolicyError::NotFound(name.to_string()));
        }
        Ok(target)
    }

    async fn parse_nomad_item(&self, name: &TargetName, id: &str) -> Result<Item, PolicyError> {
        let mut item = self.provider_item(TAG, name.as_str(), id).await?;
        item.check_labels(&[POLICY_FIELDS, CREDENTIALS].concat())?;
        let invalid =
            || super::invalid(name.as_str(), "mode", "check the operation mode and scope");
        let mode = item.required("mode")?;
        let health = item
            .optional("health_policy")?
            .map(|s| {
                NomadTarget::valid_acl_name(&s)
                    .then(|| s.to_string())
                    .ok_or_else(invalid)
            })
            .transpose()?;
        if (mode.as_str() == "health") != health.is_some() {
            return Err(invalid());
        }
        let job = match mode.as_str() {
            "job" => Some((
                item.required("namespace")?
                    .to_string()
                    .parse()
                    .map_err(|_| invalid())?,
                item.required("job")?
                    .to_string()
                    .parse()
                    .map_err(|_| invalid())?,
            )),
            "api" | "health" | "agent-api" | "management"
                if item.optional("namespace")?.is_none() && item.optional("job")?.is_none() =>
            {
                None
            }
            _ => return Err(invalid()),
        };
        let body = match item.optional("return_body")?.as_deref().map(String::as_str) {
            Some(_) if mode.as_str() == "management" => return Err(invalid()),
            None | Some("no") => false,
            Some("yes") if job.is_none() && health.is_none() => true,
            _ => return Err(invalid()),
        };
        let mut target = NomadTarget::parse(name, id, job, body, |label| item.required(label))?;
        if mode.as_str() == "management" {
            target.destination =
                digest_parts(["nomad-management-v1", name.as_str(), &target.destination]);
            return Ok(Item::Management(NomadManagement(target)));
        }
        target.health_policy = health;
        target.agent_api = mode.as_str() == "agent-api";
        if target.agent_api && !body {
            return Err(invalid());
        }
        Ok(Item::Client(target))
    }
}
