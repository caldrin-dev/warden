//! Rebuild a bounded response. Unknown fields and error bodies stay private.
use super::{Method, Reply, Request, Sent, identity};
use crate::proxy::{Needles, redact};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

mod node;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Projection {
    Status,
    NodeStatus,
    NamedNode([u8; 36]),
    Job,
    Jobs,
    Summary,
    Plan,
    Write,
    Evaluation,
    Evaluations,
    Allocation,
    Allocations,
    Deployment,
}

// The stock routing probe names a single canonical node. Do not extend its
// projection to sibling paths, node lists or query-driven operations.
pub(super) fn node_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

impl Projection {
    pub(super) fn for_request(request: Request<'_>) -> Self {
        let parts: Vec<_> = request.path_and_query.path().split('/').skip(2).collect();
        match (request.method, parts.as_slice()) {
            (&Method::POST | &Method::PUT, ["jobs"]) => Self::Write,
            (&Method::POST | &Method::PUT, ["job", id, "plan"]) if identity(id) => Self::Plan,
            (&Method::POST | &Method::PUT | &Method::DELETE, ["job", id]) if identity(id) => {
                Self::Write
            }
            _ if request.method != Method::GET || !request.body.is_empty() => Self::Status,
            (_, ["node", id]) if node_id(id) && request.path_and_query.query().is_none() => {
                Self::NodeStatus
            }
            (_, ["jobs"]) => Self::Jobs,
            (_, ["allocations"]) => Self::Allocations,
            (_, ["allocation", id]) if identity(id) => Self::Allocation,
            (_, ["job", id]) if identity(id) => Self::Job,
            (_, ["job", id, "summary"]) if identity(id) => Self::Summary,
            (_, ["job", id, "evaluations"]) if identity(id) => Self::Evaluations,
            (_, ["job" | "evaluation", id, "allocations"]) if identity(id) => Self::Allocations,
            (_, ["evaluation", id]) if identity(id) => Self::Evaluation,
            (_, ["deployment", id] | ["job", id, "deployment"]) if identity(id) => Self::Deployment,
            _ => Self::Status,
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::Status => "HTTP status only.",
            Self::NodeStatus => "HTTP status only. Node address, headers and body withheld.",
            Self::NamedNode(_) => {
                "HTTP status and the requested node's ID, status, drain state, scheduling eligibility, CPU shares and memory capacity. Addresses, headers, other fields and error messages withheld."
            }
            Self::Write => {
                "HTTP status, query metadata, evaluation ID and indexes. Warnings and error messages withheld."
            }
            Self::Plan => {
                "HTTP status, query metadata, job and group names, change types, scheduling counts and indexes. Field values, warnings, why a group could not be placed and error messages withheld."
            }
            Self::Evaluation | Self::Evaluations => {
                "HTTP status, query metadata, group names, operational IDs, states, counts, timestamps and indexes. Descriptions, why a group could not be placed and error messages withheld."
            }
            Self::Allocation => {
                "HTTP status, query metadata, job, task and group names, operational IDs, states, timestamps and indexes. Task events, descriptions, such as why a task failed, and error messages withheld."
            }
            _ => {
                "HTTP status, query metadata, workload, group, pool and datacenter names, operational IDs, states, counts, timestamps and indexes. Descriptions, such as why a deployment failed, and error messages withheld."
            }
        }
    }

    pub(super) async fn read(
        self,
        mut response: reqwest::Response,
        limit: usize,
        token: &str,
    ) -> Option<Sent<Reply>> {
        let mut reply = Reply {
            status: response.status().as_u16(),
            headers: Vec::new(),
            body: Zeroizing::default(),
        };
        if matches!(self, Self::Status | Self::NodeStatus) {
            return Some(Sent::Answered(reply));
        }
        let headers: &[&str] = if matches!(self, Self::NamedNode(_)) {
            &[]
        } else {
            &[
                "x-nomad-index",
                "x-nomad-lastcontact",
                "x-nomad-knownleader",
                "retry-after",
            ]
        };
        for &name in headers {
            let mut values = response.headers().get_all(name).iter();
            if let Some(value) = values.next() {
                if values.next().is_some() {
                    return None;
                }
                let value = value.to_str().ok()?;
                let canonical = if name == "x-nomad-knownleader" {
                    value.parse::<bool>().ok()?.to_string()
                } else {
                    value.parse::<u64>().ok()?.to_string()
                };
                reply.headers.push((name.into(), canonical));
            }
        }
        if reply.status != 200 {
            return Some(Sent::Answered(reply));
        }
        if response
            .headers()
            .contains_key(http::header::CONTENT_ENCODING)
        {
            return None;
        }
        let limit = limit.min(1024 * 1024);
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > limit - bytes.len() {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        let selected = if let Self::NamedNode(id) = self {
            node::status(&bytes, &id)?
        } else {
            let value: Value = serde_json::from_slice(&bytes).ok()?;
            // The list uses flags. A single job has configurations whose omission would
            // change status or suppress stop's region prompt. Never return a partial job.
            if self == Self::Job
                && ["Periodic", "ParameterizedJob", "Multiregion"]
                    .iter()
                    .any(|key| !value[key].is_null())
            {
                return Some(Sent::JobWithheld);
            }
            self.project(&value)?
        };
        let body = Zeroizing::new(serde_json::to_vec(&selected).ok()?);
        if body.len() > limit
            || redact(&body, &Needles::new(token, token)).1 != 0
            || body
                .windows(token.len())
                .any(|part| part.eq_ignore_ascii_case(token.as_bytes()))
        {
            return None;
        }
        reply.body = body;
        Some(Sent::Answered(reply))
    }

    fn project(self, value: &Value) -> Option<Value> {
        match self {
            Self::Status | Self::NodeStatus | Self::NamedNode(_) => None,
            Self::Jobs => array(value, job),
            Self::Evaluations => list(value, Self::Evaluation),
            Self::Allocation => allocation(value, &[("Job", allocation_job)]),
            Self::Allocations => array(value, |v| allocation(v, &[])),
            Self::Deployment if value.is_null() => Some(Value::Null),
            Self::Deployment => object(
                value,
                &["ID", "JobID", "Namespace", "Status"],
                &["JobVersion", "JobModifyIndex", "CreateIndex", "ModifyIndex"],
                &[],
                &[("TaskGroups", group_deployments)],
            ),
            Self::Job => job(value),
            Self::Summary => summary(value),
            Self::Write => object(
                value,
                &["EvalID"],
                &["EvalCreateIndex", "JobModifyIndex", "Index"],
                &[],
                &[],
            ),
            Self::Evaluation => object(
                value,
                &[
                    "ID",
                    "JobID",
                    "Namespace",
                    "NodeID",
                    "DeploymentID",
                    "Status",
                    "NextEval",
                    "BlockedEval",
                    "TriggeredBy",
                ],
                &[
                    "Priority",
                    "Wait",
                    "JobModifyIndex",
                    "CreateIndex",
                    "ModifyIndex",
                    "CreateTime",
                    "ModifyTime",
                ],
                &[],
                &[("FailedTGAllocs", failures)],
            ),
            Self::Plan => object(
                value,
                &[],
                &["JobModifyIndex", "Index"],
                &[],
                &[
                    ("Diff", diff),
                    ("Annotations", annotations),
                    ("FailedTGAllocs", failures),
                    ("CreatedEvals", created_evals),
                ],
            ),
        }
    }
}

type Filter = fn(&Value) -> Option<Value>;

fn name(value: &str) -> bool {
    value.len() <= 256
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_./[]*".contains(&c))
}

fn object(
    value: &Value,
    names: &[&str],
    numbers: &[&str],
    flags: &[&str],
    nested: &[(&str, Filter)],
) -> Option<Value> {
    let mut result = Map::new();
    for (key, v) in value.as_object()? {
        if v.is_null() {
            continue;
        }
        let k = key.as_str();
        if let Some((_, filter)) = nested.iter().find(|(field, _)| *field == k) {
            result.insert(key.clone(), filter(v)?);
        } else if names.contains(&k) {
            name(v.as_str()?).then_some(())?;
            result.insert(key.clone(), v.clone());
        } else if numbers.contains(&k) {
            (v.is_u64() || v.is_i64()).then_some(())?;
            result.insert(key.clone(), v.clone());
        } else if flags.contains(&k) {
            result.insert(key.clone(), Value::Bool(v.as_bool()?));
        }
    }
    Some(Value::Object(result))
}

fn groups(value: &Value, counts: &[&str]) -> Option<Value> {
    let mut result = Map::new();
    for (group, stats) in value.as_object()? {
        name(group).then_some(())?;
        result.insert(group.clone(), object(stats, &[], counts, &[], &[])?);
    }
    Some(Value::Object(result))
}

fn array(value: &Value, filter: impl Fn(&Value) -> Option<Value>) -> Option<Value> {
    Some(Value::Array(
        value
            .as_array()?
            .iter()
            .map(filter)
            .collect::<Option<_>>()?,
    ))
}

fn list(value: &Value, item: Projection) -> Option<Value> {
    array(value, |v| item.project(v))
}

fn job(value: &Value) -> Option<Value> {
    object(
        value,
        &[
            "ID",
            "Name",
            "Namespace",
            "Type",
            "NodePool",
            "Status",
            "ParentID",
        ],
        &[
            "Priority",
            "SubmitTime",
            "Version",
            "CreateIndex",
            "ModifyIndex",
            "JobModifyIndex",
        ],
        &["Stop", "Stable", "Periodic", "ParameterizedJob"],
        &[("JobSummary", summary), ("Datacenters", datacenters)],
    )
}

fn datacenters(value: &Value) -> Option<Value> {
    array(value, |v| name(v.as_str()?).then(|| v.clone()))
}

fn summary(value: &Value) -> Option<Value> {
    object(
        value,
        &["JobID", "Namespace"],
        &["CreateIndex", "ModifyIndex"],
        &[],
        &[
            ("Summary", |v| {
                groups(
                    v,
                    &[
                        "Queued", "Complete", "Failed", "Running", "Starting", "Lost", "Unknown",
                    ],
                )
            }),
            ("Children", |v| {
                object(v, &[], &["Pending", "Running", "Dead"], &[], &[])
            }),
        ],
    )
}

fn allocation_job(value: &Value) -> Option<Value> {
    object(
        value,
        &["ID", "Type", "Namespace"],
        &["Version"],
        &[],
        &[("TaskGroups", |groups| {
            array(groups, |group| {
                object(
                    group,
                    &["Name"],
                    &[],
                    &[],
                    &[("Tasks", |tasks| {
                        array(tasks, |task| object(task, &["Name"], &[], &[], &[]))
                    })],
                )
            })
        })],
    )
}

fn allocation(value: &Value, nested: &[(&str, Filter)]) -> Option<Value> {
    object(
        value,
        &[
            "ID",
            "EvalID",
            "JobID",
            "Namespace",
            "TaskGroup",
            "NodeID",
            "DeploymentID",
            "DesiredStatus",
            "ClientStatus",
        ],
        &[
            "JobVersion",
            "CreateIndex",
            "ModifyIndex",
            "CreateTime",
            "ModifyTime",
        ],
        &[],
        nested,
    )
}

fn group_deployments(value: &Value) -> Option<Value> {
    groups(
        value,
        &[
            "DesiredCanaries",
            "DesiredTotal",
            "PlacedAllocs",
            "HealthyAllocs",
            "UnhealthyAllocs",
        ],
    )
}

fn failures(value: &Value) -> Option<Value> {
    groups(
        value,
        &[
            "NodesEvaluated",
            "NodesFiltered",
            "NodesInPool",
            "NodesExhausted",
            "CoalescedFailures",
        ],
    )
}

fn created_evals(value: &Value) -> Option<Value> {
    array(value, |v| object(v, &["TriggeredBy"], &["Wait"], &[], &[]))
}

fn annotations(value: &Value) -> Option<Value> {
    object(
        value,
        &[],
        &[],
        &[],
        &[("DesiredTGUpdates", |v| {
            groups(
                v,
                &[
                    "Ignore",
                    "Place",
                    "Migrate",
                    "Stop",
                    "InPlaceUpdate",
                    "DestructiveUpdate",
                    "Canary",
                ],
            )
        })],
    )
}

fn diff(value: &Value) -> Option<Value> {
    object(
        value,
        &["ID", "Type"],
        &[],
        &[],
        &[("TaskGroups", |v| {
            array(v, |g| {
                object(
                    g,
                    &["Name", "Type"],
                    &[],
                    &[],
                    &[("Updates", |u| {
                        object(
                            u,
                            &[],
                            &[
                                "ignore",
                                "create",
                                "migrate",
                                "destroy",
                                "in-place update",
                                "create/destroy update",
                                "canary",
                            ],
                            &[],
                            &[],
                        )
                    })],
                )
            })
        })],
    )
}
