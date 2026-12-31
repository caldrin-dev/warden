//! What the owner is told of a call to AWS and of a rule for such calls. It comes from what is
//! stored of the call: which operation it is, and what limits its credential.

use serde::{Deserialize, Serialize};
use warden_broker_proto::aws::catalog::{self, Protocol};
use warden_broker_proto::operation::shortened_path;

use super::danger::{self, Group};
use super::{Narrowing, Whole};
use crate::operation::permission::{Severity, Warning};

/// An operation of AWS, and what limits the credential of a call of it. A rule covers the calls
/// for which all of this is the same, so one whose credential could do more asks the owner again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    /// The start of the hosts of the service, such as `ec2` or `api.ecr`.
    pub service: String,
    /// Its name on the wire, or the method, the exact path and the keys of the query of a call that
    /// has none and that warden does not know.
    pub operation: String,
    pub limit: Limit,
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
    /// A stored call that this version cannot read.
    pub(crate) fn unreadable(method: &str, path: &str) -> Self {
        Self {
            service: "unknown".to_owned(),
            operation: format!("{method} {path}"),
            limit: Limit::WholeRole(Whole::Unknown),
        }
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
        let is_path = self.operation.contains(' ');
        let between = if is_path { ' ' } else { ':' };
        format!("{}{between}{operation}", self.service)
    }

    /// Whether its name is one of the catalog's. Any other is the agent's text.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        !matches!(self.limit, Limit::WholeRole(Whole::Unknown))
    }

    /// What the owner is told of each group that it is in, the worst first, for a call with `role`.
    pub(crate) fn warnings(&self, role: &str) -> Vec<Warning> {
        let whole = match self.limit {
            Limit::WholeRole(why) => Some(why),
            Limit::Actions(_) => None,
        };
        let found = danger::of(&self.service, &self.operation, whole.is_some());
        let said = found.iter().map(|warning| {
            let (severity, generic) = match warning.group {
                Group::WholeRole => {
                    let why = whole.map_or("", Whole::reason);
                    let text = format!("AWS limits this call only by the role {role}: {why}.");
                    return Warning::new(Severity::Danger, text);
                }
                Group::Permissions => (
                    Severity::Danger,
                    "It can give access that lives outside warden and that warden cannot end.",
                ),
                Group::Secret => (Severity::Danger, "The session receives a secret."),
                Group::Code => (
                    Severity::Danger,
                    "It can run anything that the machine or function it acts on may do.",
                ),
                Group::Change { deletes: true } => {
                    (Severity::Danger, "It deletes something in the account.")
                }
                Group::Change { deletes: false } if self.surely_changes(whole) => {
                    (Severity::Change, "It changes something in the account.")
                }
                Group::Change { deletes: false } => (
                    Severity::Change,
                    "It can change something in the account: warden cannot tell.",
                ),
                Group::Read => (
                    Severity::Note,
                    "It reads data from the account and returns it to the session.",
                ),
            };
            Warning::new(severity, warning.reason.unwrap_or(generic))
        });
        said.collect()
    }

    /// Whether what is known of a call in the group of changes says that it is one. An operation
    /// without known actions is in that group in any case.
    fn surely_changes(&self, whole: Option<Whole>) -> bool {
        !matches!(whole, Some(Whole::Unknown | Whole::NoActions))
            || danger::changes(&self.operation)
    }

    /// What the credential of a call allows, if it is narrower than `role`. It does not say that AWS
    /// allows the call nothing else: some operations need no credential.
    pub(crate) fn allows(&self, role: &str) -> Option<String> {
        let Limit::Actions(actions) = &self.limit else {
            return None;
        };
        Some(format!(
            "The credential for this call allows only: {}. It allows this on anything that the \
             role {role} can reach.",
            actions.join(", ")
        ))
    }

    /// What a rule covers beyond its first sentence, and when it does not any more.
    pub(crate) fn covers(&self) -> String {
        let has_versions = catalog::service(&self.service).is_some_and(|service| {
            let forms = [Protocol::Query, Protocol::Ec2];
            forms.iter().any(|form| service.protocols.contains(form))
        });
        let version = if has_versions {
            ", in any version of the API"
        } else {
            ""
        };
        let until = match self.limit {
            Limit::Actions(_) => "the credential for it would allow other actions than these",
            Limit::WholeRole(_) => "warden no longer sends it with the whole role for this reason",
        };
        format!(
            "The rule covers every such call, whatever else it says{version}. Warden asks you \
             again if {until}."
        )
    }
}
