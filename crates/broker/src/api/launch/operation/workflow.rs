//! Only the owner-approved plan can start a workflow. A successful response
//! adds authority only for IDs read on the broker's authenticated connection.
use super::{
    Bytes, Digest, Failure, Method, Operation, Request, Review, Transport, denied, launch, nomad,
};
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};
use warden_broker_proto::operation::Provider;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Plan<'a> {
    #[serde(borrow)]
    job: &'a RawValue,
    diff: bool,
    #[serde(default)]
    policy_override: bool,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    region: String,
    #[serde(default, rename = "SecretID")]
    secret: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Run<'a> {
    #[serde(borrow)]
    job: &'a RawValue,
    #[serde(rename = "Submission")]
    _submission: Option<serde::de::IgnoredAny>,
    enforce_index: bool,
    #[serde(default)]
    job_modify_index: u64,
    #[serde(default)]
    policy_override: bool,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    region: String,
    #[serde(default, rename = "SecretID")]
    secret: String,
}

#[derive(Default)]
struct State {
    planned: bool,
    registration: Option<u64>,
    evaluations: BTreeSet<String>,
    deployments: BTreeSet<String>,
    allocations: BTreeSet<String>,
    reads: u8,
    logs: bool,
    cleanup: Option<Cleanup>,
}

#[derive(PartialEq)]
enum Cleanup {
    List,
    Detail,
    Purge,
}

pub(super) struct Workflow {
    pub(super) variable_run: Option<Digest>,
    descriptor: Digest,
    pub(super) run: Digest,
    pub(super) job: String,
    index: u64,
    pub(super) log: Option<launch::Log>,
    pub(super) cleanup_requested: bool,
    state: Mutex<State>,
}

pub(crate) struct Step {
    pub(super) root: Arc<Review>,
    action: Action,
}

enum Action {
    Register,
    List,
    Detail,
    Evaluation(String),
    Allocations(String),
    Deployment(String),
    LogLookup(String),
    Log,
}

fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

impl Workflow {
    // Only the separately approved stop can leave the deployment path.
    pub(super) fn purge(&self, request: Request<'_>) -> Result<bool, Failure> {
        if request.method != Method::DELETE {
            return Ok(false);
        }
        let mut state = self.state.lock().map_err(|_| denied())?;
        if request.path_and_query.path() != format!("/v1/job/{}", self.job)
            || !request.body.is_empty()
            || !matches!(
                request.path_and_query.query(),
                Some(
                    "purge=true"
                        | "eval_priority=0&global=false&namespace=default&no_shutdown_delay=false&purge=true"
                )
            )
            || state.cleanup != Some(Cleanup::Purge)
        {
            return Err(denied());
        }
        state.cleanup = None;
        Ok(true)
    }
    pub(super) fn new(
        deploy: &launch::Deploy,
        plan: Request<'_>,
        policy: &mut nomad::Classification,
        details: &mut Zeroizing<String>,
    ) -> Result<Self, Failure> {
        let run_bytes = Bytes::decode(&deploy.run)?;
        let mut headers = Vec::new();
        let run = run_bytes.request(&mut headers);
        let run_policy = nomad::classify(run).map_err(|_| denied())?;
        let pre: Plan<'_> = serde_json::from_slice(plan.body).map_err(|_| denied())?;
        let submit: Run<'_> = serde_json::from_slice(run.body).map_err(|_| denied())?;
        let spec: Value = serde_json::from_str(pre.job.get()).map_err(|_| denied())?;
        let job = spec["ID"]
            .as_str()
            .filter(|id| identifier(id))
            .ok_or_else(denied)?;
        if !matches!(plan.transport, Transport::Http)
            || !matches!(run.transport, Transport::Http)
            || plan.method != Method::PUT
            || run.method != Method::PUT
            || plan.path_and_query.as_str() != format!("/v1/job/{job}/plan")
            || run.path_and_query.as_str() != "/v1/jobs"
            || run_policy.provider != policy.provider
            || !matches!(&policy.provider, Provider::Nomad{namespace,region} if namespace=="default" && region=="global")
            || !pre.diff
            || pre.policy_override
            || submit.policy_override
            || !submit.enforce_index
            || !pre.secret.is_empty()
            || !submit.secret.is_empty()
            || pre.region != submit.region
            || pre.namespace != submit.namespace
            || submit.job.get() != pre.job.get()
            || spec
                .as_object()
                .ok_or_else(denied)?
                .iter()
                .any(|(key, value)| {
                    // Go also accepts case-insensitive JSON field names.
                    match key.to_ascii_lowercase().as_str() {
                        "periodic" | "parameterizedjob" => !value.is_null(),
                        "dispatched" | "stop" => !value.is_null() && value != false,
                        _ => false,
                    }
                })
        {
            return Err(denied());
        }
        let index = submit.job_modify_index;
        // Locate precisely the validated positive number, retaining every
        // other byte, including submission, job, framing and whitespace.
        let variable_run = if index > 0 {
            let fields: std::collections::BTreeMap<String, &RawValue> =
                serde_json::from_slice(run.body).map_err(|_| denied())?;
            let number = fields.get("JobModifyIndex").ok_or_else(denied)?.get();
            let start = (number.as_ptr() as usize)
                .checked_sub(run.body.as_ptr() as usize)
                .ok_or_else(denied)?;
            let mut body = Zeroizing::new(run.body.to_vec());
            body.splice(start..start + number.len(), *b"0");
            Some(
                Request { body: &body, ..run }
                    .digest()
                    .map_err(|_| denied())?,
            )
        } else {
            None
        };
        policy.effects = format!(
            "Plan job {job}, then register this exact job once at modify index {index}. Management access can execute code, persist access or replace the broker. Allow up to 24 reads from returned IDs for at most five minutes."
        );
        if deploy.cleanup {
            policy.effects.push_str(" This includes two cleanup lookups limited to the registered job ID, namespace and revision. Deletion requires separate approval.");
        }
        policy.disclosure = "Plan changes and counts, evaluation and deployment status, allocation and task names, IDs, timestamps and indexes.".into();
        if let Some(log) = &deploy.logs
            && (!identifier(&log.task) || !matches!(log.stream.as_str(), "stdout" | "stderr"))
        {
            return Err(denied());
        }
        details.push_str("\n\nRegistration PUT /v1/jobs\n");
        details.push_str(&run_bytes.details());
        Ok(Self {
            variable_run,
            descriptor: deploy.digest().map_err(|_| denied())?,
            run: run.digest().map_err(|_| denied())?,
            job: job.into(),
            index,
            log: deploy.logs.clone(),
            cleanup_requested: deploy.cleanup,
            state: Mutex::new(State {
                cleanup: deploy.cleanup.then_some(Cleanup::List),
                ..State::default()
            }),
        })
    }

    pub(super) fn digest(&self) -> Digest {
        self.descriptor.clone()
    }

    pub(super) fn planned(&self, reply: &nomad::Reply) -> Result<(), Failure> {
        let data: Value = serde_json::from_slice(&reply.body).map_err(|_| denied())?;
        if reply.status != 200
            || data["JobModifyIndex"].as_u64() != Some(self.index)
            || data["Diff"]["ID"] != self.job
            || !matches!(
                data["Diff"]["Type"].as_str(),
                Some("Added" | "Edited" | "None")
            )
            || !(data["FailedTGAllocs"].is_null()
                || data["FailedTGAllocs"]
                    .as_object()
                    .is_some_and(serde_json::Map::is_empty))
        {
            return Err(denied());
        }
        self.state.lock().map_err(|_| denied())?.planned = true;
        Ok(())
    }

    pub(super) fn reserve(&self, root: Arc<Review>, request: Request<'_>) -> Result<Step, Failure> {
        let mut state = self.state.lock().map_err(|_| denied())?;
        let action = if request.method == Method::PUT {
            if request.digest().map_err(|_| denied())? != self.run
                || !std::mem::take(&mut state.planned)
            {
                return Err(denied());
            }
            Action::Register
        } else {
            if state.registration.is_none()
                || state.reads >= 24
                || request.method != Method::GET
                || !request.body.is_empty()
                || !matches!(request.transport, Transport::Http)
                || request
                    .headers
                    .iter()
                    .any(|(name, _)| !matches!(name.as_str(), "accept" | "user-agent"))
            {
                return Err(denied());
            }
            let action = state
                .read(request, &self.job, self.log.as_ref())
                .ok_or_else(denied)?;
            state.reads += 1;
            action
        };
        Ok(Step { root, action })
    }
}

impl State {
    fn read(&mut self, req: Request<'_>, job: &str, logs: Option<&launch::Log>) -> Option<Action> {
        let path = req.path_and_query.path();
        let query = req.path_and_query.query().unwrap_or_default();
        if path == "/v1/jobs"
            && query == format!("per_page=20&prefix={job}")
            && self.cleanup == Some(Cleanup::List)
        {
            self.cleanup = None;
            return Some(Action::List);
        }
        if path == format!("/v1/job/{job}")
            && query == "namespace=default"
            && self.cleanup == Some(Cleanup::Detail)
        {
            self.cleanup = None;
            return Some(Action::Detail);
        }
        if let Some(suffix) = path.strip_prefix("/v1/evaluation/") {
            if let Some(id) = suffix.strip_suffix("/allocations") {
                return (query.is_empty() && self.evaluations.contains(id))
                    .then(|| Action::Allocations(id.into()));
            }
            return (matches!(query, "" | "related=true") && self.evaluations.contains(suffix))
                .then(|| Action::Evaluation(suffix.into()));
        }
        if let Some(id) = path.strip_prefix("/v1/deployment/") {
            return (self.deployments.contains(id) && blocking(query))
                .then(|| Action::Deployment(id.into()));
        }
        let log = logs?;
        if self.logs {
            return None;
        }
        if path == "/v1/allocations" {
            let id = query.strip_prefix("prefix=")?;
            return self
                .allocations
                .contains(id)
                .then(|| Action::LogLookup(id.into()));
        }
        if let Some(id) = path.strip_prefix("/v1/allocation/") {
            return (self.allocations.contains(id) && query == "namespace=default")
                .then(|| Action::LogLookup(id.into()));
        }
        let id = path.strip_prefix("/v1/client/fs/logs/")?;
        if !self.allocations.contains(id)
            || query
                != format!(
                    "follow=false&offset=0&origin=start&task={}&type={}",
                    log.task, log.stream
                )
        {
            return None;
        }
        self.logs = true;
        Some(Action::Log)
    }
}

fn blocking(query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let mut seen = BTreeSet::new();
    query.split('&').all(|item| {
        let Some((k, v)) = item.split_once('=') else {
            return false;
        };
        seen.insert(k)
            && match k {
                "index" => v.parse::<u64>().is_ok(),
                "wait" => v
                    .strip_suffix("ms")
                    .or_else(|| v.strip_suffix('s'))
                    .is_some_and(|s| s.parse::<u64>().is_ok()),
                _ => false,
            }
    })
}

impl Step {
    pub(crate) fn root(&self) -> &Operation {
        &self.root.op
    }

    pub(super) fn observe(&self, reply: &mut nomad::Reply) -> Result<(), Failure> {
        if reply.status != 200 {
            if matches!(self.action, Action::List | Action::Detail) {
                return Err(denied());
            }
            return Ok(());
        }
        let wf = self.root.workflow.as_ref().ok_or_else(denied)?;
        let mut state = wf.state.lock().map_err(|_| denied())?;
        let v: Value = serde_json::from_slice(&reply.body).map_err(|_| denied())?;
        let same = |item: &Value| item["Namespace"] == "default" && item["JobID"] == wf.job;
        match &self.action {
            Action::List | Action::Detail => {
                let list = matches!(self.action, Action::List);
                let revision = state.registration.ok_or_else(denied)?;
                reply.body = cleanup_reply(&v, &wf.job, revision, list)?;
                reply.headers.clear();
                state.cleanup = Some(if list {
                    Cleanup::Detail
                } else {
                    Cleanup::Purge
                });
            }
            Action::Register => {
                let index = v["JobModifyIndex"]
                    .as_u64()
                    .filter(|i| *i >= wf.index && *i != 0)
                    .ok_or_else(denied)?;
                if let Some(eval) = v["EvalID"].as_str().filter(|id| uuid(id)) {
                    state.evaluations.insert(eval.into());
                    state.registration = Some(index);
                }
            }
            Action::Evaluation(id) => {
                if v["ID"] != *id || !same(&v) || v["JobModifyIndex"].as_u64() != state.registration
                {
                    return Err(denied());
                }
                if let Some(next) = v["NextEval"].as_str().filter(|id| uuid(id)) {
                    state.evaluations.insert(next.into());
                }
                if let Some(deployment) = v["DeploymentID"].as_str().filter(|id| uuid(id)) {
                    state.deployments.insert(deployment.into());
                }
            }
            Action::Deployment(id) => {
                if v["ID"] != *id || !same(&v) || v["JobModifyIndex"].as_u64() != state.registration
                {
                    return Err(denied());
                }
            }
            Action::Allocations(eval) => {
                let rows = v.as_array().ok_or_else(denied)?;
                if rows.iter().any(|row| !same(row) || row["EvalID"] != *eval) {
                    return Err(denied());
                }
                if wf.log.is_some()
                    && let Some(id) = rows
                        .first()
                        .and_then(|row| row["ID"].as_str())
                        .filter(|id| uuid(id))
                {
                    state.allocations.insert(id.into());
                }
            }
            Action::LogLookup(id) => {
                let row = if let Some(rows) = v.as_array() {
                    let [single] = rows.as_slice() else {
                        return Err(denied());
                    };
                    single
                } else {
                    &v
                };
                if !same(row)
                    || row["ID"] != *id
                    || !row["EvalID"]
                        .as_str()
                        .is_some_and(|e| state.evaluations.contains(e))
                {
                    return Err(denied());
                }
            }
            Action::Log => return Err(denied()),
        }
        Ok(())
    }
}

fn cleanup_reply(data: &Value, job: &str, revision: u64, list: bool) -> Result<Vec<u8>, Failure> {
    let matches = |row: &Value| row["Namespace"] == "default" && row["ID"] == job;
    let row = if list {
        let mut rows = data
            .as_array()
            .ok_or_else(denied)?
            .iter()
            .filter(|row| matches(row));
        let single = rows.next().ok_or_else(denied)?;
        if rows.next().is_some() {
            return Err(denied());
        }
        single
    } else {
        data
    };
    if !matches(row) || row["JobModifyIndex"].as_u64() != Some(revision) {
        return Err(denied());
    }
    let mut result = serde_json::json!({"ID":job,"Namespace":"default","JobModifyIndex":revision});
    if list {
        // Nomad stop reads the namespace from the nested summary.
        result["JobSummary"] = serde_json::json!({"Namespace":"default"});
        result = Value::Array(vec![result]);
    }
    serde_json::to_vec(&result).map_err(|_| denied())
}
