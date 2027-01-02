//! What the owner is told of a call to AWS and of a rule for such calls. It comes from what is
//! stored of the call: which operation it is, what limits its credential, and which kinds of warning
//! it has.

use serde::{Deserialize, Serialize};
use warden_broker_proto::aws::catalog::{self, Protocol, Service};
use warden_broker_proto::json;
use warden_broker_proto::operation::shortened_path;

use super::danger::{self, Group};
use super::{Narrowing, Whole};
use crate::operation::permission::{Place, Severity, Warning};

/// An operation of AWS, what limits the credential of a call of it, and its kinds of warning. A rule
/// covers the calls for which all of this is the same, so one that could do more, or that a later
/// version of warden warns of, asks the owner again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Stored")]
pub struct Call {
    /// The start of the hosts of the service, such as `ec2` or `api.ecr`.
    pub service: String,
    /// Its name on the wire, or the method, the exact path and the keys of the query of a call that
    /// has none and that warden does not know.
    pub operation: String,
    pub limit: Limit,
    /// The worst first, each once and at least one.
    pub groups: Vec<Group>,
}

/// A [`Call`] as it was stored, which can be damaged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    service: String,
    operation: String,
    limit: Limit,
    groups: Vec<Group>,
}

impl TryFrom<Stored> for Call {
    type Error = &'static str;

    /// Refuses groups that would leave out a warning: none at all, or no word of the whole role.
    fn try_from(stored: Stored) -> Result<Self, Self::Error> {
        let Stored {
            service,
            operation,
            limit,
            groups,
        } = stored;
        let has = |group| groups.contains(&group);
        let is_whole = matches!(limit, Limit::WholeRole(_));
        if groups.is_empty()
            || !groups.is_sorted_by(|a, b| a < b)
            || (is_whole != has(Group::WholeRole) && !has(Group::Unsigned))
        {
            return Err("the kinds of warning do not fit the call");
        }
        Ok(Self {
            service,
            operation,
            limit,
            groups,
        })
    }
}

/// [`Narrowing`], as it is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    /// The credential allows these actions and no other.
    Actions(Vec<String>),
    /// Only the role limits it.
    WholeRole(Whole),
}

impl From<&Narrowing> for Limit {
    fn from(narrowing: &Narrowing) -> Self {
        match narrowing {
            Narrowing::Actions(narrowed) => {
                let actions = narrowed.actions().iter();
                Self::Actions(actions.map(ToString::to_string).collect())
            }
            Narrowing::WholeRole(why) => Self::WholeRole(*why),
        }
    }
}

impl Call {
    /// A call of `operation` that is in the groups of `danger`, which is in order.
    pub(super) fn new(
        service: &str,
        operation: String,
        limit: Limit,
        danger: &[danger::Warning],
    ) -> Self {
        let mut groups: Vec<_> = danger.iter().map(|warning| warning.group).collect();
        groups.dedup();
        Self {
            service: service.to_owned(),
            operation,
            limit,
            groups,
        }
    }

    /// As an approval is bound to it, which is as it is stored.
    pub(super) fn to_json(&self) -> serde_json::Result<String> {
        let Self {
            service,
            operation,
            limit,
            groups,
        } = self;
        let groups: Vec<_> = groups.iter().map(|group| group.json()).collect();
        let limit = match limit {
            Limit::Actions(actions) => {
                let actions: Vec<_> = actions.iter().map(String::as_str).collect();
                format!(r#"{{"actions":{}}}"#, json::texts(&actions)?)
            }
            Limit::WholeRole(_) => serde_json::to_string(limit)?,
        };
        Ok(format!(
            r#"{{"service":{},"operation":{},"limit":{limit},"groups":[{}]}}"#,
            json::text(service)?,
            json::text(operation)?,
            groups.join(","),
        ))
    }

    /// A stored call that this version cannot read.
    pub(crate) fn unreadable(method: &str, path: &str) -> Self {
        let (service, operation) = ("unknown", format!("{method} {path}"));
        let danger = danger::of(service, &operation, true);
        let limit = Limit::WholeRole(Whole::Unknown);
        Self::new(service, operation, limit, &danger)
    }

    /// The operation as people write it, such as `ec2:StopInstances`, or the service and the method
    /// and path of one that has no name.
    #[must_use]
    pub fn name(&self) -> String {
        self.named(&self.operation)
    }

    /// The start of [`Self::name`], if it is too long for one line or a list. Whoever shows it says
    /// that it is shortened.
    #[must_use]
    pub fn shortened_name(&self) -> Option<String> {
        shortened_path(&self.operation).map(|start| self.named(start))
    }

    fn named(&self, operation: &str) -> String {
        let between = if self.is_path() { ' ' } else { ':' };
        format!("{}{between}{operation}", self.service)
    }

    /// Whether its name is a method and a path.
    fn is_path(&self) -> bool {
        self.operation.contains(' ')
    }

    /// Whether its name is one of the catalog's. Any other is the agent's text.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        !matches!(self.limit, Limit::WholeRole(Whole::Unknown))
    }

    /// Whether AWS takes it without a signature, so that nothing of the target limits it.
    pub(crate) fn is_unsigned(&self) -> bool {
        self.groups.contains(&Group::Unsigned)
    }

    /// Whether AWS limits it only by the role.
    pub(crate) fn has_whole_role(&self) -> bool {
        self.groups.contains(&Group::WholeRole)
    }

    /// For the agent that asks for such calls in `place` ahead: that they have the whole role, and
    /// why.
    pub(crate) fn whole_role_note(&self, place: &Place) -> Option<String> {
        let Limit::WholeRole(why) = self.limit else {
            return None;
        };
        let (name, role) = (self.name(), place.role());
        Some(format!(
            "{name} would be sent with the whole {role}: {}",
            why.reason()
        ))
    }

    fn catalog(&self) -> Option<&'static Service> {
        catalog::service(&self.service)
    }

    /// Whether the region that it is signed for does not limit where it takes effect.
    fn is_global(&self) -> bool {
        self.catalog().is_some_and(|service| service.global)
    }

    /// Where it takes effect if it is signed for `region`, which only a damaged rule does not have.
    pub(crate) fn region(&self, region: Option<&str>) -> String {
        match region {
            _ if self.is_global() => "every region".to_owned(),
            Some(region) => format!("region {region}"),
            None => "unknown region".to_owned(),
        }
    }

    /// The account and the role of `place`, and where the call takes effect.
    pub(crate) fn placed(&self, place: &Place) -> String {
        let region = self.region(place.region.as_deref());
        format!("{} · {} · {region}", place.account(), place.role())
    }

    /// What the owner is told of each group that it is in, the worst first, for a call in `place`.
    /// The groups are those that were stored, and the reasons those that warden has now.
    pub(crate) fn warnings(&self, place: &Place) -> Vec<Warning> {
        let now = danger::of(&self.service, &self.operation, false);
        let mut said = Vec::new();
        for group in &self.groups {
            let mut reasons = now
                .iter()
                .filter(|warning| warning.group == *group)
                .filter_map(|warning| warning.reason)
                .peekable();
            let (severity, generic) = self.generic(*group, place);
            if reasons.peek().is_none() {
                said.push(Warning::new(severity, generic));
            }
            said.extend(reasons.map(|reason| Warning::new(severity, reason)));
        }
        said
    }

    /// What is said of `group` where there is no reason for it.
    fn generic(&self, group: Group, place: &Place) -> (Severity, String) {
        let role = place.role();
        let (severity, text) = match group {
            Group::Unsigned => {
                let text = format!(
                    "AWS takes this call without a credential. Neither the {role} nor warden \
                     limits it: what it does depends only on what it sends."
                );
                return (Severity::Danger, text);
            }
            Group::WholeRole => {
                let why = match self.limit {
                    Limit::WholeRole(why) => why,
                    Limit::Actions(_) => Whole::Unknown,
                };
                let text = format!("AWS limits this call only by the {role}: {}.", why.reason());
                return (Severity::Danger, text);
            }
            Group::Permissions => (
                Severity::Danger,
                "It can give access that lives outside warden and that warden cannot end.",
            ),
            Group::Secret => (Severity::Danger, "Its answer can hold a secret."),
            Group::Code => (
                Severity::Danger,
                "It can run anything that the machine or function it acts on may do.",
            ),
            Group::Change { deletes: true } => {
                (Severity::Danger, "It deletes something in the account.")
            }
            Group::Change { deletes: false } => {
                let text = if danger::surely_changes(&self.service, &self.operation) {
                    "It changes something in the account."
                } else {
                    "It can change something in the account."
                };
                (Severity::Change, text)
            }
            Group::Read => (
                Severity::Note,
                "It reads data from the account and returns it to the session.",
            ),
        };
        (severity, text.to_owned())
    }

    /// What the credential of a call allows, if it is narrower than the role of `place` and AWS looks
    /// at it.
    pub(crate) fn allows(&self, place: &Place) -> Option<String> {
        let Limit::Actions(actions) = &self.limit else {
            return None;
        };
        (!self.is_unsigned()).then(|| {
            format!(
                "The credential for this call allows only: {}. It allows this on anything that the \
                 {} can reach.",
                actions.join(", "),
                place.role()
            )
        })
    }

    /// What follows the name of the operation in the sentence of a rule in `place`.
    pub(crate) fn rule_reaches(&self, place: &Place) -> String {
        let within = match place.region.as_deref() {
            _ if self.is_global() => ", in the whole account".to_owned(),
            Some(region) => format!(" in {region}"),
            None => " in an unknown region".to_owned(),
        };
        let role = place.role();
        if self.is_unsigned() {
            return format!(
                "{within}, which AWS takes without a credential, so that neither the {role} nor \
                 warden limits it"
            );
        }
        format!("{within}, on anything the {role} can reach")
    }

    /// Whether calls that differ in the version or the generation of the API can have its name.
    fn has_versions(&self) -> bool {
        // The exact path tells the generation.
        if self.is_path() {
            return false;
        }
        self.catalog().is_some_and(|service| {
            let forms = [Protocol::Query, Protocol::Ec2];
            let entries = catalog::operations(service, &self.operation);
            forms.iter().any(|form| service.protocols.contains(form))
                || service.target_prefixes.len() > 1
                || entries.len() > 1
                || entries.iter().any(|entry| entry.routes.len() > 1)
        })
    }

    /// What a rule covers beyond its first sentence, and when it does not any more.
    pub(crate) fn covers(&self) -> String {
        let version = if self.has_versions() {
            ", in any version or generation of the API"
        } else {
            ""
        };
        let until = match self.limit {
            _ if self.is_unsigned() => "what it knows of this operation changes",
            Limit::Actions(_) => "the credential for it would allow other actions than these",
            Limit::WholeRole(_) => "warden no longer sends it with the whole role for this reason",
        };
        format!(
            "The rule covers every such call, whatever else it says{version}. Warden asks you \
             again if {until}, or if the kinds of warning for it change."
        )
    }
}
