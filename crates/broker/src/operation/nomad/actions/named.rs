//! Whether an agent named a permission as a call to Nomad could need it. A rule for any other
//! would match no call, while its page says that the agent can do something.

use http::Method;
use serde::de::{self, Deserialize as _, Deserializer, IntoDeserializer as _, Visitor, value};
use warden_broker_proto::signing::MAX_TARGET_LEN;

use super::{Action, variable};
use crate::operation::nomad::disclosure::node_id;
use crate::operation::nomad::identity;
use crate::operation::permission::Reach;

/// The one thing that the calls of an action name.
enum Named {
    Nothing,
    Job,
    Node,
    Variable,
}

/// Reads nothing, and keeps the names that a derived type would take.
struct Names(&'static [&'static str]);

impl<'de> Deserializer<'de> for &mut Names {
    type Error = value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::custom("only names are read"))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0 = variants;
        self.deserialize_any(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map struct identifier
        ignored_any
    }
}

impl Action {
    /// Each action that an agent can ask for by its name alone, with what its resource is.
    pub(in crate::operation) fn names() -> String {
        let mut names = Names(&[]);
        // It always fails, once it has the names.
        let _ = Self::deserialize(&mut names);
        let known = names.0.iter().filter_map(|name| {
            let read: value::StrDeserializer<'_, value::Error> = name.into_deserializer();
            // One that takes more than its name is not among them.
            let resource = match Self::deserialize(read).ok()?.named() {
                Named::Nothing => "",
                Named::Job => " JOB",
                Named::Node => " NODE",
                Named::Variable => " VARIABLE",
            };
            Some(format!("{name}{resource}"))
        });
        known.collect::<Vec<_>>().join(", ")
    }

    const fn named(&self) -> Named {
        match self {
            Self::ReadJob
            | Self::PlanJob
            | Self::DeployJob
            | Self::StopJob
            | Self::PurgeJob
            | Self::StopJobEverywhere
            | Self::PurgeJobEverywhere
            | Self::ScaleJob
            | Self::DispatchJob
            | Self::ForcePeriodic
            | Self::RevertJob
            | Self::EvaluateJob => Named::Job,
            Self::DrainNode | Self::SetNodeEligibility => Named::Node,
            Self::ReadVariable | Self::WriteVariable | Self::DeleteVariable => Named::Variable,
            Self::ListJobs
            | Self::SearchJobs
            | Self::ReadNodes
            | Self::SearchNodes
            | Self::ListAllocations
            | Self::SearchAllocations
            | Self::ReadAllocation
            | Self::RestartAllocation
            | Self::SignalAllocation
            | Self::StopAllocation
            | Self::Exec
            | Self::ReadLogs
            | Self::ListEvaluations
            | Self::SearchEvaluations
            | Self::ReadEvaluation
            | Self::ListDeployments
            | Self::SearchDeployments
            | Self::ReadDeployment
            | Self::ChangeDeployment
            | Self::ListVariables
            | Self::SearchVariables
            | Self::Unclassified { .. } => Named::Nothing,
        }
    }

    /// Whether [`permission`](super::permission()) can give this action with `resource` for a
    /// call in `namespace`.
    ///
    /// # Errors
    /// Why no call can need it, for the agent.
    pub(in crate::operation) fn check(
        &self,
        resource: Option<&str>,
        namespace: &str,
    ) -> Result<(), &'static str> {
        let (is_named, missing) = match (self.named(), resource) {
            (Named::Nothing, named) => (named.is_none(), "this action takes no resource"),
            (Named::Job, named) => (
                named.is_some_and(identity),
                "name the job of this action as its resource",
            ),
            (Named::Node, named) => (
                named.is_some_and(node_id),
                "name the node of this action as its resource, by its full ID",
            ),
            (Named::Variable, named) => (
                named.is_some_and(is_variable),
                "name the variable of this action as its resource, by its path",
            ),
        };
        if !is_named {
            return Err(missing);
        }
        if let Self::Unclassified { method, path } = self {
            let is_path = path.starts_with('/')
                && path.len() <= MAX_TARGET_LEN
                && path
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#'));
            if Method::from_bytes(method.as_bytes()).is_err() || !is_path {
                return Err("an unclassified action takes a method and a path without a query");
            }
        } else if namespace == "*"
            && !self.lists()
            && matches!(self.reach(), Reach::Namespace | Reach::EveryRegion)
        {
            return Err("only a list or a search can be for every namespace: name one");
        }
        Ok(())
    }
}

/// Whether a call can name the variable at `path`: Nomad reads it as it is written.
fn is_variable(path: &str) -> bool {
    variable(&format!("var/{path}")).is_some()
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{KNOWN, NODE};
    use super::*;

    #[test]
    fn what_a_known_call_needs_can_be_named() {
        for (line, _, action, resource) in KNOWN {
            let resource = resource.map(|name| name.replace("{id}", NODE));
            let named = action.check(resource.as_deref(), "default");
            assert_eq!(named, Ok(()), "{line}");
        }
    }

    /// An agent that gives a wrong name learns the right ones from this.
    #[test]
    fn every_action_but_an_unknown_call_is_listed_by_its_name() {
        let names = Action::names();
        for (line, _, action, resource) in KNOWN {
            let name = serde_json::to_value(action).unwrap();
            let name = name.as_str().unwrap();
            let listed = names
                .split(", ")
                .find_map(|listed| listed.strip_prefix(name))
                .filter(|rest| rest.is_empty() || rest.starts_with(' '));
            assert_eq!(
                listed.map(str::is_empty),
                Some(resource.is_none()),
                "{line}"
            );
        }
        assert!(
            names.starts_with("list_jobs, search_jobs, read_job JOB,"),
            "{names}"
        );
        assert!(!names.contains("unclassified"), "{names}");
    }

    #[test]
    fn what_no_call_needs_is_refused() {
        let other = |method: &str, path: &str| Action::Unclassified {
            method: method.to_owned(),
            path: path.to_owned(),
        };
        for (action, resource, namespace, taken) in [
            (Action::DeployJob, Some("web"), "default", true),
            (Action::DeployJob, None, "default", false),
            (Action::DeployJob, Some("a/b"), "default", false),
            (Action::DeployJob, Some("web"), "*", false),
            (Action::ListJobs, None, "*", true),
            (Action::ListJobs, Some("web"), "default", false),
            (Action::Exec, Some("web"), "default", false),
            (Action::Exec, None, "*", true),
            (Action::DrainNode, Some(NODE), "default", true),
            (Action::DrainNode, Some("node-1"), "default", false),
            (Action::ReadVariable, Some("app/key"), "default", true),
            (Action::ReadVariable, Some("app/../key"), "default", false),
            (Action::ReadVariable, None, "default", false),
            (other("GET", "/v1/agent/self"), None, "default", true),
            (other("GET", "/v1/agent/self?a=b"), None, "default", false),
            (other("G T", "/v1/agent/self"), None, "default", false),
            (other("GET", "agent"), None, "default", false),
            (other("GET", "/v1/a"), Some("a"), "default", false),
        ] {
            let named = action.check(resource, namespace);
            assert_eq!(
                named.is_ok(),
                taken,
                "{action:?} {resource:?} {namespace}: {named:?}"
            );
        }
    }
}
