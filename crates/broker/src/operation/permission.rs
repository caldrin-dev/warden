//! The type of permission that a call needs: an action, and what it is done to. An
//! automatic approval rule covers one of these in one [`Place`], never one call. A provider's
//! adapter names it from the call.

use serde::{Deserialize, Serialize};
use warden_broker_proto::operation::Provider;

use super::nomad;

/// An action and the one thing that the call names for it, such as a job. `None` for an
/// action on whatever there is, whose [`Reach`] says where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// What a call does. A saved rule holds it by its serialized name, which therefore never
/// changes its meaning: an action that comes to cover more is a new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Nomad(nomad::Action),
}

/// The worst that an action can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    /// It only reads, and returns no secret by itself.
    None,
    Write,
    Delete,
    Exec,
    Logs,
    /// Warden does not know what the call does.
    Unclassified,
}

impl Warning {
    /// It in one line, for an action that has none of its own.
    const fn says(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Write => Some("The agent can change this whenever it wants."),
            Self::Delete => Some("The agent can delete this for good."),
            Self::Exec => Some("The agent can run any command in any job of any namespace."),
            Self::Logs => Some(
                "The agent can read the logs of any job of any namespace. Logs can contain \
                 secrets.",
            ),
            Self::Unclassified => Some(
                "Warden does not know what this call does. It can run code, keep access or \
                 replace the broker.",
            ),
        }
    }
}

/// Where an action that names a namespace takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// In the namespace that the call names, and in no other.
    Namespace,
    /// In whichever namespace of the region holds the object, which the provider finds by its
    /// ID. The namespace that the call names does not limit it.
    ById,
    /// As [`Self::ById`], and the region that the call names does not always limit it either.
    ByIdInAnyRegion,
    /// What it acts on belongs to no namespace.
    Cluster,
    /// Warden cannot tell.
    Unknown,
}

/// Where a rule applies: only what limits its calls, or `None`. What a call names without
/// being held to it is left out, so that the rule does not look narrower than it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl Action {
    /// Where a rule for this action applies, if its first call names what `provider` has.
    #[must_use]
    pub fn place(&self, provider: &Provider) -> Place {
        let Provider::Nomad { namespace, region } = provider;
        let reach = self.reach();
        // Both are kept for a call that warden does not know: they can only narrow the rule.
        let namespaced = matches!(reach, Reach::Namespace | Reach::Unknown);
        Place {
            namespace: namespaced.then(|| namespace.clone()),
            region: (reach != Reach::ByIdInAnyRegion).then(|| region.clone()),
        }
    }

    /// What the agent can do, for "{agent} can ...": the words before what the call names,
    /// and those after it.
    #[must_use]
    pub const fn words(&self) -> (&'static str, &'static str) {
        let Self::Nomad(action) = self;
        action.words()
    }

    /// The method and path of an action that warden does not know.
    #[must_use]
    pub fn unclassified(&self) -> Option<(&str, &str)> {
        let Self::Nomad(action) = self;
        action.unclassified()
    }

    #[must_use]
    pub const fn warning(&self) -> Warning {
        let Self::Nomad(action) = self;
        action.warning()
    }

    /// What the owner is warned of, in red. `None` for an action that only reads.
    #[must_use]
    pub const fn danger(&self) -> Option<&'static str> {
        let Self::Nomad(action) = self;
        match action.danger() {
            Some(own) => Some(own),
            None => self.warning().says(),
        }
    }

    #[must_use]
    pub const fn reach(&self) -> Reach {
        let Self::Nomad(action) = self;
        action.reach()
    }
}
