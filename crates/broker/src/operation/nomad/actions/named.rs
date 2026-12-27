//! Whether an agent named a permission as a call to Nomad could need it. A rule for any other
//! would match no call, while its page says that the agent can do something.

use http::Method;
use serde::de::{self, Deserialize as _, Deserializer, IntoDeserializer as _, Visitor, value};
use serde_json::json;
use warden_broker_proto::operation::{Provider, Request, Transport};

use super::Action;
use crate::operation::nomad::classify;
use crate::operation::permission::{Permission, Reach};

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

    /// Whether [`classify`] can give this action with `resource` for a call at `provider`. What
    /// names something is checked by classifying a call that does.
    ///
    /// # Errors
    /// Why no call can need it, for the agent.
    pub(in crate::operation) fn check(
        &self,
        resource: Option<&str>,
        provider: &Provider,
    ) -> Result<(), &'static str> {
        let Provider::Nomad { namespace, .. } = provider else {
            return Err("this action is one of Nomad, and the provider is another");
        };
        if namespace == "*"
            && !self.lists()
            && matches!(self.reach(), Reach::Namespace | Reach::EveryRegion)
        {
            return Err("only a list or a search can be for every namespace: name one");
        }
        let missing = match self.named() {
            Named::Nothing if resource.is_some() => return Err("this action takes no resource"),
            Named::Nothing => {
                return match self.unclassified() {
                    Some((method, path)) if !self.is_left_unknown(method, path, provider) => Err(
                        "an unclassified action takes a method and a path below /v1/, without a \
                         query, of a call that no other action covers",
                    ),
                    _ => Ok(()),
                };
            }
            Named::Job => "name the job of this action as its resource",
            Named::Node => "name the node of this action as its resource, by its full ID",
            Named::Variable => "name the variable of this action as its resource, by its path",
        };
        let named = resource.filter(|name| {
            self.call_on(name).is_some_and(|(method, target, body)| {
                classified(&method, &target, body.as_bytes(), provider)
                    == Some(self.clone().on(resource))
            })
        });
        named.map(drop).ok_or(missing)
    }

    /// Whether some call with exactly `method` and `path` is this unclassified action. It can
    /// be the body that makes a call with a known path one that warden does not know.
    fn is_left_unknown(&self, method: &str, path: &str, provider: &Provider) -> bool {
        // None, one that is no object, and one that names something else than the path.
        const BODIES: [&str; 3] = ["", "[]", r#"{"JobID":"/","NodeID":"/","Path":"/"}"#];
        let Ok(method) = Method::from_bytes(method.as_bytes()) else {
            return false;
        };
        path.bytes().all(|b| b.is_ascii_graphic())
            && BODIES.iter().any(|body| {
                classified(&method, path, body.as_bytes(), provider) == Some(self.clone().on(None))
            })
    }

    /// The method, the target without its place and the body of a call that does this to
    /// `resource`. `None` for an action that names nothing.
    fn call_on(&self, resource: &str) -> Option<(Method, String, String)> {
        let on_job = |method, rest| (method, format!("/v1/job/{resource}{rest}"), String::new());
        let on_node = |rest| {
            let path = format!("/v1/node/{resource}/{rest}");
            (Method::PUT, path, String::new())
        };
        let on_variable = |method| (method, format!("/v1/var/{resource}"), String::new());
        let with_job = |path| {
            (
                Method::PUT,
                path,
                json!({"Job":{"ID":resource}}).to_string(),
            )
        };
        Some(match self {
            Self::ReadJob => on_job(Method::GET, ""),
            Self::PlanJob => with_job(format!("/v1/job/{resource}/plan")),
            // The path does not name the job, so it can have a name that no path can.
            Self::DeployJob => with_job("/v1/jobs".to_owned()),
            Self::StopJob => on_job(Method::DELETE, ""),
            Self::PurgeJob => on_job(Method::DELETE, "?purge=true"),
            Self::StopJobEverywhere => on_job(Method::DELETE, "?global=true"),
            Self::PurgeJobEverywhere => on_job(Method::DELETE, "?purge=true&global=true"),
            Self::ScaleJob => on_job(Method::PUT, "/scale"),
            Self::DispatchJob => on_job(Method::PUT, "/dispatch"),
            Self::ForcePeriodic => on_job(Method::PUT, "/periodic/force"),
            Self::RevertJob => on_job(Method::PUT, "/revert"),
            Self::EvaluateJob => on_job(Method::PUT, "/evaluate"),
            Self::DrainNode => on_node("drain"),
            Self::SetNodeEligibility => on_node("eligibility"),
            Self::ReadVariable => on_variable(Method::GET),
            Self::WriteVariable => on_variable(Method::PUT),
            Self::DeleteVariable => on_variable(Method::DELETE),
            _ => return None,
        })
    }
}

/// The permission that a call to `target` at `provider` needs, told as for a call that an agent
/// makes. `None` if warden refuses such a call.
fn classified(
    method: &Method,
    target: &str,
    body: &[u8],
    provider: &Provider,
) -> Option<Permission> {
    let Provider::Nomad { namespace, region } = provider else {
        return None;
    };
    let mut target = target.to_owned();
    // A call without them is in these.
    for (name, value, implied) in [
        ("namespace", namespace, "default"),
        ("region", region, "global"),
    ] {
        if value != implied {
            let separator = if target.contains('?') { '&' } else { '?' };
            target = format!("{target}{separator}{name}={value}");
        }
    }
    let request = Request {
        transport: Transport::Http,
        method,
        path_and_query: &target.parse().ok()?,
        headers: &[],
        body,
    };
    request.validate().ok()?;
    let found = classify(request).ok()?;
    (found.provider == *provider).then_some(found.permission)
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::signing::MAX_TARGET_LEN;

    use super::super::tests::{KNOWN, NODE};
    use super::*;

    #[test]
    fn what_a_known_call_needs_can_be_named() {
        for (line, _, action, resource) in KNOWN {
            let resource = resource.map(|name| name.replace("{id}", NODE));
            for (namespace, region) in [("default", "global"), ("prod", "west")] {
                let provider = Provider::Nomad {
                    namespace: namespace.to_owned(),
                    region: region.to_owned(),
                };
                let named = action.check(resource.as_deref(), &provider);
                assert_eq!(named, Ok(()), "{line} in {namespace}");
            }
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
        const PAYLOAD: &str = "/v1/job/web/dispatch/payload";
        let long = "a".repeat(MAX_TARGET_LEN);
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
            // Warden refuses a call to these.
            (other("GET", "/"), None, "default", false),
            (other("GET", "/v1"), None, "default", false),
            (other("GET", "/v1/"), None, "default", false),
            (other("GET", "/ui/jobs"), None, "default", false),
            (other("GET", "//v1/jobs"), None, "default", false),
            (other("GET", r"/v1/a\b"), None, "default", false),
            (other("GET", "/v1/a#b"), None, "default", false),
            (other("GET", "/v1/é"), None, "default", false),
            (other("CONNECT", "/v1/a"), None, "default", false),
            (other("GET", "/v1/client/fs/logs/a"), None, "default", false),
            // Whatever its body is, warden knows this one, but for every namespace it does not.
            (other("PUT", PAYLOAD), None, "default", false),
            (other("PUT", PAYLOAD), None, "*", true),
            // The query or the body of these can be read in two ways, or the path is encoded.
            (other("GET", "/v1/jobs"), None, "default", true),
            (other("PUT", "/v1/jobs"), None, "default", true),
            (other("DELETE", "/v1/job/web"), None, "default", true),
            (other("PUT", "/v1/job/web/revert"), None, "default", true),
            (other("PUT", "/v1/var/app/key"), None, "default", true),
            (other("GET", "/v1/job/w%65b"), None, "default", true),
            (other("GET", "/v1/job/.."), None, "default", true),
            // Only the body of a deployment names its job.
            (Action::DeployJob, Some(".."), "default", true),
            (Action::PlanJob, Some(".."), "default", false),
            (Action::ReadJob, Some("."), "default", false),
            (Action::StopJob, Some(".."), "default", false),
            (Action::StopJob, Some("web?purge=true"), "default", false),
            (Action::PurgeJob, Some(".."), "default", false),
            (Action::ScaleJob, Some("."), "default", false),
            (Action::ReadVariable, Some("."), "default", false),
            (Action::ReadVariable, Some("app//key"), "default", false),
            (Action::ReadVariable, Some(&long), "default", false),
        ] {
            let provider = Provider::Nomad {
                namespace: namespace.to_owned(),
                region: "west".to_owned(),
            };
            let named = action.check(resource, &provider);
            assert_eq!(
                named.is_ok(),
                taken,
                "{action:?} {resource:?} {namespace}: {named:?}"
            );
        }
    }
}
