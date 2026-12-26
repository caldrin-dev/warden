//! Which permission a call to Nomad needs, told from its method, path, query and body as
//! Nomad 2.1.1 reads them. Whatever could be read in two ways is [`Action::Unclassified`]:
//! a rule for a known action must never match a call that does something else.

use std::collections::BTreeMap;
use std::fmt;

use http::Method;
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use super::disclosure::node_id;
use super::{Request, Transport, identity, is_stream};
use crate::operation::permission::{self, Permission, Reach};

/// Nomad runs the `filter` of a list on what it stores, before it leaves out what a list does
/// not show. Whether an object comes back, or the filter fails on it, tells a value that the
/// answer withholds. So a list with a filter is a search, and never the plain list.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    ListJobs,
    SearchJobs,
    ReadJob,
    PlanJob,
    DeployJob,
    StopJob,
    PurgeJob,
    ScaleJob,
    DispatchJob,
    ForcePeriodic,
    RevertJob,
    EvaluateJob,
    ReadNodes,
    SearchNodes,
    DrainNode,
    SetNodeEligibility,
    ListAllocations,
    SearchAllocations,
    ReadAllocation,
    RestartAllocation,
    SignalAllocation,
    StopAllocation,
    Exec,
    ReadLogs,
    ListEvaluations,
    SearchEvaluations,
    ReadEvaluation,
    ListDeployments,
    SearchDeployments,
    ReadDeployment,
    ChangeDeployment,
    ListVariables,
    SearchVariables,
    ReadVariable,
    WriteVariable,
    DeleteVariable,
    /// Any other call, by exactly its method and its path without the query.
    Unclassified {
        method: String,
        path: String,
    },
}

impl Action {
    /// See [`permission::Action::words`].
    pub(in crate::operation) const fn words(&self) -> (&'static str, &'static str) {
        match self {
            Self::ListJobs => ("list the jobs", ""),
            Self::SearchJobs => ("search the jobs by their stored values", ""),
            Self::ReadJob => ("read job", ""),
            Self::PlanJob => ("plan any version of job", ""),
            Self::DeployJob => ("deploy any version of job", ""),
            Self::StopJob => ("stop job", ""),
            Self::PurgeJob => ("stop and delete job", ""),
            Self::ScaleJob => ("scale job", "to any size"),
            Self::DispatchJob => ("start runs of job", "with any input"),
            Self::ForcePeriodic => ("start a run of periodic job", "at any time"),
            Self::RevertJob => ("take job", "back to any earlier version"),
            Self::EvaluateJob => ("have Nomad schedule job", "again"),
            Self::ReadNodes => ("read every node and the allocations on it", ""),
            Self::SearchNodes => ("search the nodes by their stored values", ""),
            Self::DrainNode => ("start or stop draining node", ""),
            Self::SetNodeEligibility => ("set whether node", "takes new work"),
            Self::ListAllocations => ("list the allocations", ""),
            Self::SearchAllocations => ("search the allocations by their stored values", ""),
            Self::ReadAllocation => ("read any allocation", ""),
            Self::RestartAllocation => ("restart any allocation", ""),
            Self::SignalAllocation => ("send any signal to any allocation", ""),
            Self::StopAllocation => ("stop any allocation", ""),
            Self::Exec => ("run any command in any job", ""),
            Self::ReadLogs => ("read the logs of any job", ""),
            Self::ListEvaluations => ("list the evaluations", ""),
            Self::SearchEvaluations => ("search the evaluations by their stored values", ""),
            Self::ReadEvaluation => ("read any evaluation", ""),
            Self::ListDeployments => ("list the deployments", ""),
            Self::SearchDeployments => ("search the deployments by their stored values", ""),
            Self::ReadDeployment => ("read any deployment", ""),
            Self::ChangeDeployment => (
                "promote, pause, fail, unblock or set the health of any deployment",
                "",
            ),
            Self::ListVariables => ("list the variables", ""),
            Self::SearchVariables => ("search the variables by their stored values", ""),
            Self::ReadVariable => ("read variable", ""),
            Self::WriteVariable => ("write anything to variable", ""),
            Self::DeleteVariable => ("delete variable", ""),
            Self::Unclassified { .. } => ("send", "with any query and content"),
        }
    }

    pub(in crate::operation) fn unclassified(&self) -> Option<(&str, &str)> {
        match self {
            Self::Unclassified { method, path } => Some((method, path)),
            _ => None,
        }
    }

    /// See [`permission::Action::danger`].
    pub(in crate::operation) const fn danger(&self) -> Option<&'static str> {
        Some(match self {
            Self::ListJobs
            | Self::ReadJob
            | Self::PlanJob
            | Self::ReadNodes
            | Self::ListAllocations
            | Self::ReadAllocation
            | Self::ListEvaluations
            | Self::ReadEvaluation
            | Self::ListDeployments
            | Self::ReadDeployment
            | Self::ListVariables
            | Self::ReadVariable => return None,
            Self::SearchJobs
            | Self::SearchNodes
            | Self::SearchAllocations
            | Self::SearchEvaluations
            | Self::SearchDeployments => {
                "By repeating searches, the agent can find out any value stored in them, also \
                 secrets that warden withholds."
            }
            // Nomad filters variables while their contents are encrypted.
            Self::SearchVariables => {
                "By repeating searches, the agent can find out the path and the lock ID of any \
                 of them, which warden withholds. Their contents stay encrypted."
            }
            Self::DeployJob => {
                "The agent can change everything in this job: image, commands, mounts and \
                 privileges. It can also stop the job."
            }
            Self::StopJob => "The agent can stop this job whenever it wants.",
            Self::PurgeJob => "The agent can stop this job and delete it from Nomad.",
            Self::ScaleJob => "The agent can scale this job down to nothing.",
            Self::DispatchJob => "The agent chooses the input of each run.",
            Self::ForcePeriodic => {
                "The agent can start runs of this job as often as it wants, outside its schedule."
            }
            Self::RevertJob => "An earlier version can bring back code that was replaced.",
            Self::EvaluateJob => {
                "The agent can make Nomad schedule this job again whenever it wants."
            }
            Self::DrainNode => "Draining moves everything off this node.",
            Self::SetNodeEligibility => {
                "The agent can keep new work off this node, or let it back on."
            }
            Self::WriteVariable => "Jobs that read this variable get what the agent writes.",
            Self::DeleteVariable => "The agent can delete this variable for good.",
            Self::RestartAllocation => {
                "The agent can restart any allocation of any job of any namespace."
            }
            Self::SignalAllocation => "The agent can send any signal to any job of any namespace.",
            Self::StopAllocation => {
                "The agent can stop any allocation of any job of any namespace."
            }
            Self::Exec => {
                "The agent can run any command in any job of any namespace, read secrets and \
                 keep access."
            }
            Self::ReadLogs => {
                "The agent can read the logs of any job of any namespace. Logs can contain \
                 secrets."
            }
            Self::ChangeDeployment => {
                "The agent can decide whether any deployment of any namespace goes on, and can \
                 mark its allocations healthy or unhealthy."
            }
            Self::Unclassified { .. } => {
                "Warden does not know what this call does. It can run code, keep access or \
                 replace the broker."
            }
        })
    }

    pub(in crate::operation) const fn reach(&self) -> Reach {
        match self {
            // A Nomad agent that runs the allocation itself answers these without a look at
            // the region (`rpcHandlerForAlloc`). Any other forwards them to the region.
            Self::ReadAllocation
            | Self::RestartAllocation
            | Self::SignalAllocation
            | Self::Exec
            | Self::ReadLogs => Reach::ByIdInAnyRegion,
            Self::StopAllocation
            | Self::ReadEvaluation
            | Self::ReadDeployment
            | Self::ChangeDeployment => Reach::ById,
            Self::ReadNodes | Self::SearchNodes | Self::DrainNode | Self::SetNodeEligibility => {
                Reach::Cluster
            }
            Self::Unclassified { .. } => Reach::Unknown,
            _ => Reach::Namespace,
        }
    }

    /// Whether it can be done in all namespaces at once.
    const fn lists(&self) -> bool {
        matches!(
            self,
            Self::ListJobs
                | Self::ListAllocations
                | Self::ListEvaluations
                | Self::ListDeployments
                | Self::ListVariables
        ) || self.searches()
    }

    /// Whether it finds objects by values that the answer may withhold.
    pub(super) const fn searches(&self) -> bool {
        matches!(
            self,
            Self::SearchJobs
                | Self::SearchNodes
                | Self::SearchAllocations
                | Self::SearchEvaluations
                | Self::SearchDeployments
                | Self::SearchVariables
        )
    }

    fn on(self, resource: Option<&str>) -> Permission {
        Permission {
            action: permission::Action::Nomad(self),
            resource: resource.map(str::to_owned),
        }
    }
}

/// Where a call takes effect, as far as its stored method and path tell.
pub(crate) fn reach(transport: Transport, method: &str, path: &str) -> Reach {
    let (Ok(method), Ok(path)) = (method.parse(), path.parse()) else {
        return Reach::Unknown;
    };
    let request = Request {
        transport,
        method: &method,
        path_and_query: &path,
        headers: &[],
        body: b"",
    };
    if is_stream(request) {
        return Reach::ByIdInAnyRegion;
    }
    known(request, None).map_or(Reach::Unknown, |(action, _)| action.reach())
}

/// The permission for the stream that `action` opens.
pub(super) fn stream(action: Action) -> Permission {
    action.on(None)
}

/// The permission that `request` needs. `namespace` and `region` are the ones it takes
/// effect in, and `job` the one that its body registers or plans, which is also the one in
/// the path if that names one.
pub(super) fn permission(
    request: Request<'_>,
    namespace: &str,
    region: &str,
    job: Option<&str>,
) -> Permission {
    let known = known(request, job).filter(|(action, _)| {
        namespace != "*" || action.lists() || action.reach() != Reach::Namespace
    });
    match known {
        Some((action, named)) if body_agrees(request, &action, named, namespace, region) => {
            action.on(named)
        }
        _ => Action::Unclassified {
            method: request.method.as_str().to_owned(),
            path: request.path_and_query.path().to_owned(),
        }
        .on(None),
    }
}

/// The action and what it names, by the method, the path and the query alone.
fn known<'a>(request: Request<'a>, job: Option<&'a str>) -> Option<(Action, Option<&'a str>)> {
    let path = request.path_and_query.path();
    let suffix = path.strip_prefix("/v1/")?;
    let parts: Vec<&str> = suffix.split('/').collect();
    // Nomad decodes a path before it reads it, and drops empty and dot segments.
    if path.contains('%') || parts.iter().any(|part| matches!(*part, "" | "." | "..")) {
        return None;
    }
    if request.method == Method::GET {
        // Nomad takes the first `filter`, if it is not empty. Any at all makes it a search.
        if names(request, |name| name.eq_ignore_ascii_case("filter"))
            && let Some(search) = search(&parts)
        {
            return Some((search, None));
        }
        return read(&parts, suffix);
    }
    if request.method == Method::DELETE {
        return match parts.as_slice() {
            ["job", id] if identity(id) => Some((stop(request)?, Some(id))),
            ["var", ..] => Some((Action::DeleteVariable, Some(variable(suffix)?))),
            _ => None,
        };
    }
    if request.method != Method::PUT && request.method != Method::POST {
        return None;
    }
    Some(match parts.as_slice() {
        // The body names the job. The path does too in the second form, and in the third.
        ["jobs"] => (Action::DeployJob, Some(job?)),
        ["job", id] if job == Some(*id) => (Action::DeployJob, job),
        ["job", id, "plan"] if job == Some(*id) => (Action::PlanJob, job),
        ["job", id, "scale"] if identity(id) => (Action::ScaleJob, Some(*id)),
        ["job", id, "dispatch"] | ["job", id, "dispatch", "payload"] if identity(id) => {
            (Action::DispatchJob, Some(*id))
        }
        ["job", id, "periodic", "force"] if identity(id) => (Action::ForcePeriodic, Some(*id)),
        ["job", id, "revert"] if identity(id) => (Action::RevertJob, Some(*id)),
        ["job", id, "evaluate"] if identity(id) => (Action::EvaluateJob, Some(*id)),
        ["node", id, "drain"] if node_id(id) => (Action::DrainNode, Some(*id)),
        ["node", id, "eligibility"] if node_id(id) => (Action::SetNodeEligibility, Some(*id)),
        ["client", "allocation", id, "restart"] if identity(id) => {
            (Action::RestartAllocation, None)
        }
        ["client", "allocation", id, "signal"] if identity(id) => (Action::SignalAllocation, None),
        ["allocation", id, "stop"] if identity(id) => (Action::StopAllocation, None),
        [
            "deployment",
            "fail" | "pause" | "promote" | "unblock" | "allocation-health",
            id,
        ] if identity(id) => (Action::ChangeDeployment, None),
        // A lock operation on a variable is chosen by the query alone.
        ["var", ..] if !names(request, |name| name.starts_with("lock-")) => {
            (Action::WriteVariable, Some(variable(suffix)?))
        }
        _ => return None,
    })
}

/// What a list with a filter is. Nomad ignores a filter on the other reads that [`read`] knows.
fn search(parts: &[&str]) -> Option<Action> {
    Some(match parts {
        ["jobs"] => Action::SearchJobs,
        ["nodes"] => Action::SearchNodes,
        ["allocations"] => Action::SearchAllocations,
        ["evaluations"] => Action::SearchEvaluations,
        ["deployments"] => Action::SearchDeployments,
        ["vars"] => Action::SearchVariables,
        _ => return None,
    })
}

fn read<'a>(parts: &[&'a str], suffix: &'a str) -> Option<(Action, Option<&'a str>)> {
    Some(match parts {
        ["jobs"] => (Action::ListJobs, None),
        ["job", id]
        | [
            "job",
            id,
            "summary" | "versions" | "allocations" | "evaluations" | "deployments" | "deployment"
            | "scale" | "submission" | "services",
        ] if identity(id) => (Action::ReadJob, Some(*id)),
        ["nodes"] => (Action::ReadNodes, None),
        ["node", id] | ["node", id, "allocations"] if node_id(id) => (Action::ReadNodes, None),
        ["allocations"] => (Action::ListAllocations, None),
        ["allocation", id] | ["allocation", id, "checks" | "services"] if identity(id) => {
            (Action::ReadAllocation, None)
        }
        ["client", "allocation", id, "stats" | "checks"] if identity(id) => {
            (Action::ReadAllocation, None)
        }
        ["evaluations"] => (Action::ListEvaluations, None),
        ["evaluation", id] | ["evaluation", id, "allocations"] if identity(id) => {
            (Action::ReadEvaluation, None)
        }
        ["deployments"] => (Action::ListDeployments, None),
        ["deployment", id] | ["deployment", "allocations", id] if identity(id) => {
            (Action::ReadDeployment, None)
        }
        ["vars"] => (Action::ListVariables, None),
        ["var", ..] => (Action::ReadVariable, Some(variable(suffix)?)),
        _ => return None,
    })
}

/// The path of the variable that `suffix`, a path below `/v1/`, names.
fn variable(suffix: &str) -> Option<&str> {
    let path = suffix.strip_prefix("var/")?;
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/'))
        .then_some(path)
}

/// Whether a parameter of the query has a name that `wanted` takes.
fn names(request: Request<'_>, wanted: impl Fn(&str) -> bool) -> bool {
    let query = request.path_and_query.query().unwrap_or_default();
    url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| wanted(&name))
}

/// A stop, or a purge if the query asks for one. `None` if it can be read in two ways, or
/// if the stop is for every region of the job.
fn stop(request: Request<'_>) -> Option<Action> {
    if flag(request, "global")? {
        return None;
    }
    Some(if flag(request, "purge")? {
        Action::PurgeJob
    } else {
        Action::StopJob
    })
}

/// The truth value of the query parameter `wanted` as Go's `strconv.ParseBool` has it, and
/// false without it. `None` if it is there twice or is no truth value.
fn flag(request: Request<'_>, wanted: &str) -> Option<bool> {
    let query = request.path_and_query.query().unwrap_or_default();
    let mut found =
        url::form_urlencoded::parse(query.as_bytes()).filter(|(name, _)| name == wanted);
    let Some((_, value)) = found.next() else {
        return Some(false);
    };
    if found.next().is_some() {
        return None;
    }
    match value.as_ref() {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "" | "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// The fields of a JSON object by their lower-case names, as Go matches them. Two that Go
/// takes for one are an error, as is a name whose folding could differ.
struct Object<'a>(BTreeMap<String, &'a RawValue>);

impl<'de: 'a, 'a> Deserialize<'de> for Object<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = BTreeMap<String, &'de RawValue>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some(mut name) = map.next_key::<String>()? {
                    name.make_ascii_lowercase();
                    if !name.is_ascii() || fields.insert(name, map.next_value()?).is_some() {
                        return Err(de::Error::custom("ambiguous field"));
                    }
                }
                Ok(fields)
            }
        }
        d.deserialize_map(Fields).map(Self)
    }
}

/// Whether the body of `request` leaves `action` on what the path names, in `namespace` and
/// `region`. Nomad takes some of these from the body when the query lacks them, and the node
/// of an eligibility change from the body first.
fn body_agrees(
    request: Request<'_>,
    action: &Action,
    named: Option<&str>,
    namespace: &str,
    region: &str,
) -> bool {
    let body = request.body;
    if body.is_empty() || request.path_and_query.path().ends_with("/dispatch/payload") {
        return true;
    }
    let field = match action {
        // Checked as the body was read for its scope, with the same rules.
        Action::DeployJob | Action::PlanJob => return true,
        Action::ScaleJob
        | Action::DispatchJob
        | Action::ForcePeriodic
        | Action::RevertJob
        | Action::EvaluateJob => Some("jobid"),
        Action::DrainNode | Action::SetNodeEligibility => Some("nodeid"),
        Action::WriteVariable => Some("path"),
        Action::RestartAllocation
        | Action::SignalAllocation
        | Action::StopAllocation
        | Action::ChangeDeployment => None,
        // Nomad reads no body for the others, so one is a sign of something else.
        _ => return false,
    };
    let Ok(Object(fields)) = serde_json::from_slice::<Object<'_>>(body) else {
        return false;
    };
    let mut expected = vec![("namespace", namespace), ("region", region)];
    expected.extend(field.zip(named));
    expected.iter().all(|(name, value)| {
        fields.get(*name).is_none_or(|raw| {
            serde_json::from_str::<Option<String>>(raw.get())
                .is_ok_and(|said| said.is_none_or(|said| said.is_empty() || said == *value))
        })
    })
}

#[cfg(test)]
mod tests;
