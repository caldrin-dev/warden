//! The pages of calls through `warden launch`: some that read, one that runs a command, one
//! that warden does not know and a deployment.

use std::sync::Arc;

use maud::Html;
use warden_broker_proto::launch::Log;
use warden_broker_proto::operation::{
    Operation, OperationAccess, Provider, Request, Scope, Transport,
};
use warden_broker_proto::{Access, CreateRequest, Goal, Window};

use super::super::{access_page, approve, automatic, history, pending as pending_page};
use super::automatic_fixtures::linked;
use super::{
    Destination, HistoryEntry, LinkHosts, NOW, PendingEntry, active_grants, agent, aws_page,
    fingerprint, goal, id, idle, long_goal, tailscale_page,
};
use crate::api::launch::{Extent, Review, Texts};
use crate::operation::permission::Permission;
use crate::operation::tailscale::{self, TAILNET};
use crate::requests::automatic::{OperationScope, RuleTarget, page_fixture};
use crate::requests::call_outcome::{CallOutcome, Sent};
use crate::requests::history::Details;
use crate::requests::{
    ActiveGrants, ActiveOperation, ActiveOperations, ApprovedCall, FAR_FUTURE, OperationState,
    PendingView, UnreadableOperation,
};

/// What a fixture call sends, does and returns.
pub(super) struct Call {
    pub(super) transport: Transport,
    pub(super) method: &'static str,
    pub(super) path: &'static str,
    /// The body of a call to Tailscale. `None` for one to Nomad.
    pub(super) tailscale: Option<&'static str>,
    pub(super) texts: Texts,
    pub(super) deployment: bool,
}

const TASK_OUTPUT: &str = "HTTP status and task output, possibly including secrets. Up to 1 MiB per direction, 64 KiB per frame and 120 seconds or earlier expiry.";

pub(super) const READ: Call = Call {
    transport: Transport::Http,
    method: "GET",
    path: "/v1/jobs",
    tailscale: None,
    texts: Texts {
        line: "GET /v1/jobs?namespace=build",
        job: None,
        details: "accept: application/json\nBody: ",
        effects: "",
        disclosure: "HTTP status, query metadata, workload, group, pool and datacenter names, operational IDs, states, counts, timestamps and indexes. Descriptions, such as why a deployment failed, and error messages withheld.",
    },
    deployment: false,
};

pub(super) const SEARCH: Call = Call {
    transport: Transport::Http,
    method: "GET",
    path: "/v1/jobs",
    tailscale: None,
    texts: Texts {
        line: "GET /v1/jobs?namespace=build&filter=Meta.password+matches+%22%5Ea%22",
        job: None,
        details: "accept: application/json\nBody: ",
        effects: "",
        disclosure: READ.texts.disclosure,
    },
    deployment: false,
};

pub(super) const EXEC: Call = Call {
    transport: Transport::WebSocket,
    method: "GET",
    path: "/v1/client/allocation/22222222-2222-4222-8222-222222222222/exec",
    tailscale: None,
    texts: Texts {
        line: "WebSocket GET /v1/client/allocation/22222222-2222-4222-8222-222222222222/exec?command=%5B%22cat%22%2C%22%2Fsecrets%2Fapp.env%22%5D&task=app&tty=false",
        job: None,
        details: "accept: */*\nBody: ",
        effects: "Execute [\"cat\",\"/secrets/app.env\"] on allocation 22222222-2222-4222-8222-222222222222 task app. TTY false. No standard input.",
        disclosure: TASK_OUTPUT,
    },
    deployment: false,
};

pub(super) const LOGS: Call = Call {
    transport: Transport::Http,
    method: "GET",
    path: "/v1/client/fs/logs/22222222-2222-4222-8222-222222222222",
    tailscale: None,
    texts: Texts {
        line: "GET /v1/client/fs/logs/22222222-2222-4222-8222-222222222222?task=app&type=stderr",
        job: None,
        details: "accept: */*\nBody: ",
        effects: "Read stderr logs of allocation 22222222-2222-4222-8222-222222222222 task app. Follow false, offset 0 from start.",
        disclosure: TASK_OUTPUT,
    },
    deployment: false,
};

pub(super) const STOP: Call = Call {
    transport: Transport::Http,
    method: "DELETE",
    path: "/v1/job/worker",
    tailscale: None,
    texts: Texts {
        line: "DELETE /v1/job/worker?purge=true",
        job: None,
        details: "accept: */*\nBody: ",
        effects: "",
        disclosure: "HTTP status, query metadata, evaluation ID and indexes. Warnings and error messages withheld.",
    },
    deployment: false,
};

pub(super) const STOP_EVERYWHERE: Call = Call {
    texts: Texts {
        line: "DELETE /v1/job/worker?purge=true&global=true",
        ..STOP.texts
    },
    ..STOP
};

/// A plan sent on its own.
pub(super) const PLAN: Call = Call {
    texts: Texts {
        effects: "Job ID worker.",
        disclosure: "HTTP status, query metadata, job and group names, change types, scheduling counts and indexes. Field values, warnings, why a group could not be placed and error messages withheld.",
        ..DEPLOY.texts
    },
    deployment: false,
    ..DEPLOY
};

/// The job name that makes the longest path, with the part that tells it from others at its end.
pub(super) const LONG: Call = Call {
    path: "/v1/job/nightly-build-cache-warmer-for-the-continuous-integration-runners-of-the-example-service-in-the-staging-environment-worker-number-04",
    texts: Texts {
        line: "DELETE /v1/job/nightly-build-cache-warmer-for-the-continuous-integration-runners-of-the-example-service-in-the-staging-environment-worker-number-04",
        ..STOP.texts
    },
    ..STOP
};

pub(super) const UNKNOWN: Call = Call {
    transport: Transport::Http,
    method: "POST",
    path: "/v1/acl/token",
    tailscale: None,
    texts: Texts {
        line: "POST /v1/acl/token",
        job: None,
        details: "accept: */*\nBody: {\\\"Type\\\":\\\"management\\\"}",
        effects: "",
        disclosure: "HTTP status only.",
    },
    deployment: false,
};

pub(super) const DEPLOY: Call = Call {
    transport: Transport::Http,
    method: "PUT",
    path: "/v1/job/worker/plan",
    tailscale: None,
    texts: Texts {
        line: "PUT /v1/job/worker/plan",
        job: Some("worker"),
        details: "accept: */*\nBody: {\\\"Job\\\":{\\\"ID\\\":\\\"worker\\\"}}\n\nRegistration PUT /v1/jobs\naccept: */*\nBody: {\\\"Job\\\":{\\\"ID\\\":\\\"worker\\\"}}",
        effects: "Plan job worker, then register this exact job once at modify index 8. Allow up to 24 reads from returned IDs for at most five minutes. This includes two cleanup lookups limited to the registered job ID, namespace and revision. Deletion requires separate approval.",
        disclosure: "Plan changes and counts, evaluation and deployment status, allocation and task names, IDs, timestamps and indexes. Field values, warnings, descriptions, such as why the deployment failed, why a group could not be placed and error messages withheld.",
    },
    deployment: true,
};

/// A stop whose path has `filler` characters before the part of its query that matters.
pub(super) fn long_query(filler: usize) -> Call {
    let filler: String = "no_shutdown_delay_".chars().cycle().take(filler).collect();
    let line = format!("DELETE /v1/job/web?{filler}=1&purge=true&namespace=build");
    Call {
        path: "/v1/job/web",
        texts: Texts {
            line: Box::leak(line.into_boxed_str()),
            ..STOP.texts
        },
        ..STOP
    }
}

/// What `nomad job run` sends: only its body names `job`.
pub(super) fn registration(job: &str) -> Call {
    Call {
        method: "PUT",
        path: "/v1/jobs",
        texts: Texts {
            line: "PUT /v1/jobs",
            job: Some(Box::leak(job.to_owned().into_boxed_str())),
            details: "accept: */*\nBody: {\\\"Job\\\":{}}",
            disclosure: STOP.texts.disclosure,
            ..UNKNOWN.texts
        },
        ..UNKNOWN
    }
}

/// The longest name that a namespace, a region or a job has, starting with `kind`.
pub(super) fn longest_name(kind: &str) -> String {
    let rest = "-of-the-example-service".chars().cycle();
    kind.chars().chain(rest).take(128).collect()
}

/// A registration in a namespace, a region and of a job with the longest names there are,
/// each starting with its kind.
pub(super) fn long_names() -> PendingView {
    let register = registration(&longest_name("job"));
    let mut view = view(&register, long_goal(), false, None);
    if let Access::Operation(call) = &mut view.request.access {
        call.provider = Provider::Nomad {
            namespace: longest_name("namespace"),
            region: longest_name("region"),
        };
    }
    view
}

/// A deployment with a log and the longest fingerprint, whose names are few letters of the
/// widest kind.
pub(super) fn wide_names() -> PendingView {
    let log = Log {
        task: "app".into(),
        stream: "stderr".into(),
    };
    let call = Call {
        texts: Texts {
            job: Some("WWWWWW"),
            ..DEPLOY.texts
        },
        ..DEPLOY
    };
    let mut view = view_of(&"m".repeat(18), &call, long_goal(), false, Some(log));
    view.fingerprint = "0522-b233-6c22".parse().unwrap();
    if let Access::Operation(call) = &mut view.request.access {
        call.target = "wwwwwwwwwwwww-wwww".parse().unwrap();
        call.provider = Provider::Nomad {
            namespace: "WWW".to_owned(),
            region: "WWWW".to_owned(),
        };
    }
    view
}

/// A purge asked by the agent `name` on `target`.
pub(super) fn purge_by(name: &str, target: &str) -> PendingView {
    let mut view = view_of(name, &STOP, long_goal(), false, None);
    if let Access::Operation(call) = &mut view.request.access {
        call.target = target.parse().unwrap();
    }
    view
}

/// Within the time of [`seed_scope`].
pub(super) const SEED_TIME: i64 = 1_700_000_001;

/// The scope of a call to Nomad.
pub(super) fn seed_scope() -> Scope {
    let seed = include_str!("../../../../../../fuzz/seeds/proxy_operation/nomad").trim();
    let read = Operation::parse(seed.as_bytes(), SEED_TIME).unwrap();
    read.scope().clone()
}

/// The operation that asks for `call`.
fn operation(call: &Call) -> Operation {
    let mut scope = seed_scope();
    if call.tailscale.is_some() {
        scope.target = Some("tailnet-01".parse().unwrap());
        scope.provider = Some(Provider::Tailscale {
            tailnet: TAILNET.to_owned(),
        });
    }
    if call.deployment {
        scope.deployment = Some("f".repeat(64).parse().unwrap());
        scope.provider = Some(Provider::Nomad {
            namespace: "default".into(),
            region: "global".into(),
        });
    }
    let request = Request {
        transport: call.transport,
        method: &call.method.parse().unwrap(),
        host: None,
        path_and_query: &call.path.parse().unwrap(),
        headers: &[],
        body: b"",
    };
    Operation::bind(&scope, request, SEED_TIME).unwrap()
}

/// The permission that `call` needs, by its whole line and the job that its body names.
fn permission(call: &Call) -> Permission {
    if let Some(body) = call.tailscale {
        let policy = tailscale::call(call.texts.line, body);
        return policy.unwrap_or_else(|e| panic!("{e}")).permission;
    }
    let body = |job| format!(r#"{{"Job":{{"ID":"{job}"}}}}"#);
    let (method, line, body) = if call.deployment {
        ("PUT", "/v1/jobs", body("worker"))
    } else {
        let path = call.texts.line.rsplit(' ').next().unwrap();
        (
            call.method,
            path,
            call.texts.job.map_or_else(String::new, body),
        )
    };
    let policy = crate::operation::nomad::classify(Request {
        transport: call.transport,
        method: &method.parse().unwrap(),
        host: None,
        path_and_query: &line.parse().unwrap(),
        headers: &[],
        body: body.as_bytes(),
    });
    policy.unwrap_or_else(|e| panic!("{e}")).permission
}

/// The review of a rule for `call`, with and without the request that it is made from, and
/// the rule that it saves.
pub(super) fn rule_pages(call: &Call, log: Option<Log>) -> [Html; 3] {
    let asked = view(call, goal("Keep the staging service working"), false, log);
    let scope = asked.operation.as_ref().unwrap().rule_scope().unwrap();
    pages_of_rule(&asked, scope)
}

/// The pages of [`rule_pages`] for a rule with `scope`, made from `asked`.
pub(super) fn pages_of_rule(asked: &PendingView, scope: OperationScope) -> [Html; 3] {
    let (mut rule, mut plan) = page_fixture();
    rule.scope.target = RuleTarget::Operation(Box::new(scope));
    plan.scopes = vec![rule.scope.clone()];
    [
        automatic::review(
            &plan,
            "reviewed",
            "{}",
            Some((Window::M15, asked, "fixture")),
        ),
        automatic::review(&plan, "reviewed", "{}", None),
        automatic::page(&[rule], &[], None, NOW, None),
    ]
}

/// The review of a rule that stopped as everything it is bound to changed.
fn changed_rule() -> Html {
    let asked = view(&DEPLOY, goal(DEPLOY_WHY), false, None);
    let (mut rule, mut plan) = page_fixture();
    let mut scope = asked.operation.as_ref().unwrap().rule_scope().unwrap();
    rule.scope.target = RuleTarget::Operation(Box::new(scope.clone()));
    rule.state = "needs_review".to_owned();
    scope.origin = "https://cluster-02.example:4646".to_owned();
    scope.destination = "9".repeat(64).parse().unwrap();
    scope.policy_revision += 1;
    plan.scopes = vec![rule.scope.clone()];
    plan.scopes[0].target = RuleTarget::Operation(Box::new(scope));
    automatic::review(&plan.replacing(rule, None), "reviewed", "{}", None)
}

/// The pages of rules for calls.
pub(super) fn operation_rule_pages() -> Vec<(&'static str, Html)> {
    let log = Log {
        task: "app".into(),
        stream: "stderr".into(),
    };
    let [deploy, _, deploy_saved] = rule_pages(&DEPLOY, None);
    let [deploy_log, ..] = rule_pages(&DEPLOY, Some(log));
    let [exec, _, exec_saved] = rule_pages(&EXEC, None);
    let [purge, _, purge_saved] = rule_pages(&STOP, None);
    let [read, read_edited, read_saved] = rule_pages(&READ, None);
    let [search, _, search_saved] = rule_pages(&SEARCH, None);
    let [unknown, _, unknown_saved] = rule_pages(&UNKNOWN, None);
    let mut pages = vec![
        ("operation-rule-search", search),
        ("operation-rule-search-saved", search_saved),
        ("operation-rule-deploy", deploy),
        ("operation-rule-deploy-saved", deploy_saved),
        ("operation-rule-deploy-log", deploy_log),
        ("operation-rule-exec", exec),
        ("operation-rule-exec-saved", exec_saved),
        ("operation-rule-purge", purge),
        ("operation-rule-purge-saved", purge_saved),
        ("operation-rule-read", read),
        ("operation-rule-read-edited", read_edited),
        ("operation-rule-read-saved", read_saved),
        ("operation-rule-unknown", unknown),
        ("operation-rule-unknown-saved", unknown_saved),
        ("operation-rule-changed", changed_rule()),
    ];
    pages.extend(tailscale_page::rule_pages());
    pages.extend(aws_page::rule_pages());
    pages
}

/// What is stored of `call`.
pub(super) fn stored(call: &Call) -> OperationAccess {
    let op = operation(call);
    let scope = op.scope();
    OperationAccess {
        provider: scope.provider.clone().unwrap(),
        target: scope.target.clone().unwrap(),
        repository: scope.repository.clone(),
        project: scope.project.clone(),
        transport: call.transport,
        method: call.method.to_owned(),
        path: call.path.to_owned(),
        action: permission(call).action.stored(),
        job: call.texts.job.map(str::to_owned),
        digest: op.digest(),
        generation: scope.generation.clone(),
        deployment: call.deployment,
        logs: false,
    }
}

fn request(access: OperationAccess, goal: Goal) -> CreateRequest {
    CreateRequest {
        goal,
        access: Access::Operation(Box::new(access)),
        window: Window::M15,
        session: None,
        link: None,
    }
}

/// What the approval page of `call` shows, of an agent that is a whole device if `device`.
pub(super) fn view(call: &Call, why: Goal, device: bool, log: Option<Log>) -> PendingView {
    view_of("build-agent", call, why, device, log)
}

/// [`view`] of the agent `name`.
pub(super) fn view_of(
    name: &str,
    call: &Call,
    why: Goal,
    device: bool,
    log: Option<Log>,
) -> PendingView {
    let op = operation(call);
    let request = request(stored(call), why);
    let extent = if call.deployment {
        Extent::Deployment(log)
    } else {
        Extent::Call
    };
    let who = (agent(name), request.goal.clone(), device);
    PendingView {
        is_left: false,
        id: id(1),
        agent: agent(name),
        fingerprint: fingerprint(1),
        request,
        destination: Destination::Operation(op.digest()),
        expires_at: NOW + 240,
        release: None,
        github: None,
        api: None,
        operation: Some(Arc::new(Review::fixture(
            op,
            permission(call),
            who,
            &call.texts,
            extent,
        ))),
    }
}

/// A pending entry that asks for `access`.
pub(super) fn waiting(n: u8, access: OperationAccess, why: &str) -> PendingEntry {
    PendingEntry {
        id: id(n),
        agent: agent("build-agent"),
        fingerprint: fingerprint(n),
        destination: Some(Destination::Operation(access.digest.clone())),
        request: request(access, goal(why)),
        expires_at: NOW + 240,
        is_left: false,
    }
}

/// The approved call of request `n`.
pub(super) fn active(
    n: u8,
    access: OperationAccess,
    why: &str,
    state: OperationState,
) -> ActiveOperation {
    ActiveOperation {
        request: id(n),
        agent: agent("build-agent"),
        fingerprint: fingerprint(n),
        goal: goal(why),
        access: ApprovedCall::Launch(Box::new(access)),
        state,
        live_until: NOW + 240,
        auto_approved: false,
        automatic_rule: None,
    }
}

/// The Access page with `calls`, and the grants of the other fixtures from the `from`th on.
pub(super) fn access(calls: &ActiveOperations, from: usize, now: i64) -> Html {
    let grants = ActiveGrants {
        readable: active_grants().split_off(from),
        unreadable: Vec::new(),
    };
    let live = idle(&grants.readable);
    let rules = automatic::saved(&[], now);
    let hosts = LinkHosts::default();
    access_page(calls, &grants, &live, &hosts, now, 0, &rules)
}

/// A request in History that asked for `access`, and what became of its call.
pub(super) fn past(
    access: OperationAccess,
    why: &str,
    status: &str,
    call: Option<CallOutcome>,
) -> HistoryEntry {
    HistoryEntry {
        id: id(9),
        agent: agent("build-agent"),
        fingerprint: fingerprint(9),
        request: request(access, goal(why)),
        status: status.to_owned(),
        created_at: NOW - 600,
        granted_secs: None,
        details: Details {
            call,
            ..Details::default()
        },
    }
}

/// An answered call that is over, and that registered nothing.
pub(super) const ANSWERED: CallOutcome = CallOutcome {
    sent: Sent::Answered(200),
    over: true,
    restarted: false,
    registration: Sent::No,
    reads: 0,
    missing: None,
    token_until: None,
};

const DEPLOY_WHY: &str = "Deploy the staging service";
const EXEC_WHY: &str = "Find out why the worker does not start";
const READ_WHY: &str = "Check the build queue";

fn history_page() -> Html {
    let deployed = CallOutcome {
        registration: Sent::Answered(200),
        reads: 7,
        ..ANSWERED
    };
    let refused = CallOutcome {
        registration: Sent::Answered(409),
        ..ANSWERED
    };
    let failed = CallOutcome {
        sent: Sent::Answered(500),
        ..ANSWERED
    };
    let unanswered = CallOutcome {
        sent: Sent::Unanswered,
        ..ANSWERED
    };
    let unsent = CallOutcome {
        sent: Sent::No,
        ..ANSWERED
    };
    let mut revoked = past(
        stored(&STOP),
        "Stop the old worker",
        "revoked",
        Some(unsent.clone()),
    );
    revoked.details.revoked_at = Some(NOW - 500);
    revoked.details.revoked_by = Some("owner".to_owned());
    let mut planned = past(stored(&DEPLOY), DEPLOY_WHY, "revoked", Some(ANSWERED));
    planned.details = Details {
        call: planned.details.call,
        ..revoked.details.clone()
    };
    let mut expired = past(stored(&LOGS), EXEC_WHY, "expired", Some(unsent));
    expired.details.grant_expires = Some(NOW - 300);
    expired.details.grant_expired = true;
    let registered = |job: &str| {
        let call = stored(&registration(job));
        past(call, DEPLOY_WHY, "approved", Some(ANSWERED))
    };
    let entries = [
        registered("web"),
        registered(&longest_name("job")),
        past(stored(&DEPLOY), DEPLOY_WHY, "approved", Some(deployed)),
        past(stored(&DEPLOY), DEPLOY_WHY, "approved", Some(refused)),
        past(
            stored(&STOP),
            "Stop the old worker",
            "approved",
            Some(failed),
        ),
        past(stored(&EXEC), EXEC_WHY, "approved", Some(unanswered)),
        revoked,
        planned,
        expired,
        past(stored(&READ), READ_WHY, "approved", Some(ANSWERED)),
        past(stored(&UNKNOWN), "Set up a token", "denied", None),
    ];
    history(&entries, &LinkHosts::default())
}

/// The calls on the Access page: some that the owner or a rule approved, and damaged ones.
fn approved_calls() -> ActiveOperations {
    let damaged = |request, state| UnreadableOperation {
        request,
        agent: Some(agent("build-agent")),
        is_app: false,
        state,
        live_until: NOW + 60,
    };
    let by_rule = |auto_approved, call| ActiveOperation {
        auto_approved,
        automatic_rule: Some(linked(id(21))),
        ..call
    };
    let deployment = active(11, stored(&DEPLOY), DEPLOY_WHY, OperationState::Running);
    let search = active(14, stored(&SEARCH), READ_WHY, OperationState::Ready);
    let registers = |n, job: &str| {
        let call = stored(&registration(job));
        active(n, call, DEPLOY_WHY, OperationState::Ready)
    };
    ActiveOperations {
        readable: vec![
            by_rule(true, deployment),
            active(12, stored(&READ), READ_WHY, OperationState::Ready),
            by_rule(false, search),
            registers(15, "web"),
            registers(16, &longest_name("job")),
        ],
        unreadable: vec![
            damaged(Some(id(13)), OperationState::Running),
            damaged(None, OperationState::Ready),
        ],
        passes: Vec::new(),
    }
}

pub(super) fn operation_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let show = |call: &Call, why: Goal, device: bool, log: Option<Log>| {
        approve(&view(call, why, device, log), &hosts, NOW)
    };
    let log = Log {
        task: "app".into(),
        stream: "stderr".into(),
    };
    let entries = [
        waiting(2, stored(&DEPLOY), DEPLOY_WHY),
        waiting(5, stored(&EXEC), EXEC_WHY),
        waiting(8, stored(&READ), READ_WHY),
        waiting(9, stored(&LONG), "Stop the old worker"),
        waiting(15, stored(&registration("web")), DEPLOY_WHY),
        waiting(16, stored(&registration(&longest_name("job"))), DEPLOY_WHY),
    ];
    let calls = approved_calls();
    let mut pages = vec![
        (
            "approve-operation",
            show(&READ, goal(READ_WHY), false, None),
        ),
        (
            "approve-operation-exec",
            show(&EXEC, goal(EXEC_WHY), true, None),
        ),
        (
            "approve-operation-search",
            show(&SEARCH, goal(READ_WHY), false, None),
        ),
        (
            "approve-operation-unknown",
            show(&UNKNOWN, long_goal(), false, None),
        ),
        (
            "approve-operation-long-path",
            show(&LONG, long_goal(), false, None),
        ),
        (
            "approve-operation-long-query",
            show(&long_query(250), long_goal(), false, None),
        ),
        (
            "approve-operation-longer-query",
            show(&long_query(600), long_goal(), false, None),
        ),
        (
            "approve-operation-every-region",
            show(&STOP_EVERYWHERE, long_goal(), false, None),
        ),
        (
            "approve-operation-plan",
            show(&PLAN, goal(DEPLOY_WHY), false, None),
        ),
        (
            "approve-deployment",
            show(&DEPLOY, goal(DEPLOY_WHY), false, None),
        ),
        (
            "approve-deployment-log",
            show(&DEPLOY, long_goal(), true, Some(log)),
        ),
        ("pending-operations", pending_page(&entries, &hosts, NOW)),
        ("grants-operations", access(&calls, 3, NOW)),
        (
            "grants-operations-clock-wrong",
            access(&calls, 3, FAR_FUTURE),
        ),
        ("history-operations", history_page()),
    ];
    pages.extend(pages_with_little_room());
    pages.extend(tailscale_page::pages());
    pages.extend(aws_page::pages());
    pages
}

/// Approval pages whose names or fingerprint are as long as they get.
fn pages_with_little_room() -> [(&'static str, Html); 4] {
    let mut fingerprint = view(&long_query(250), long_goal(), false, None);
    fingerprint.fingerprint = "0522-b233-6c22".parse().unwrap();
    let agent = purge_by(&"a-build-".repeat(4), &"cluster-".repeat(4));
    let show = |view: &PendingView| approve(view, &LinkHosts::default(), NOW);
    [
        ("approve-operation-long-names", show(&long_names())),
        ("approve-operation-long-agent", show(&agent)),
        ("approve-operation-wide-names", show(&wide_names())),
        ("approve-operation-longest-fingerprint", show(&fingerprint)),
    ]
}
