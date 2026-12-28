//! What became of an approved call: the agent, History and the audit log say the same.

use base64::Engine as _;
use warden_broker::operation::Ledger;
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::until;
use warden_broker_proto::operation::Principal;

use super::access::{assert_none_listed, close, found_by, history};
use super::deploy::{EVAL, answered_with, child, execute, get, planned, step, unplanned};
use super::requests::{PATH, answer};
use super::rules::{always, deployment, proposal, stop};
use super::{Fixture, STANDARD, Scripted, StatusCode, Value, json, request, token};

/// What happens to a call once the owner approved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    Nothing,
    /// Its time is over.
    Expired,
    /// The same, and then its launch ends, as every launch does.
    ExpiredThenClosed,
    RevokedByOwner,
    CancelledByAgent,
    /// Its launcher said that the command stopped waiting.
    Abandoned,
    LaunchClosed,
    /// Its launcher stopped renewing the lease, and the sweep ended the launch.
    LaunchLapsed,
    /// The launch ended while the clock was wrong, which records nothing, and then the broker
    /// restarted with the right time.
    ClosedAtWrongTimeThenRestarted,
    AgentRevoked,
    BrokerRestarted,
    /// The rule that the owner saved with the approval was removed.
    RuleRemoved,
    /// The same, while the server's clock was wrong.
    RuleRemovedAtWrongTime,
    AnsweredThenClosed,
    /// The launch ended while the call was under way.
    ClosedInFlight,
    /// The answer was lost, and then the launch ended.
    LostThenClosed,
    /// The same, once the time of the call was over.
    LostThenExpiredThenClosed,
    /// The answer was lost, and then the owner pressed Revoke.
    LostThenRevoked,
    /// The answer was lost, and then the broker restarted.
    LostThenRestarted,
    /// The answer was lost, and then the rule was removed.
    LostThenRuleRemoved,
    /// The rule was removed when the plan of a deployment was answered.
    PlanThenRuleRemoved,
    /// The owner revoked a deployment when its plan was answered.
    PlanRevoked,
    /// The same, with a registration that was allowed and not sent.
    UnsentRegistrationRevoked,
    /// The same, with a registration whose answer was lost.
    LostRegistrationRevoked,
    /// The same, after its registration was answered.
    RegisteredRevoked,
    /// The launch of a deployment ended when its plan was answered.
    PlanThenClosed,
    /// The same, and then the broker restarted.
    PlanThenClosedThenRestarted,
    /// The agent of a deployment was revoked when its plan was answered.
    PlanThenAgentRevoked,
    /// The broker restarted when the plan of a deployment was answered.
    PlanThenRestarted,
    /// Nomad answered with 409.
    Refused,
    /// Nomad answered with 500.
    Failed,
    /// Nomad answered the plan of a deployment with 409, and then the broker restarted.
    PlanRefused,
    /// The same, with 500.
    PlanFailed,
    /// Nomad answered the registration of a deployment with 409, and then the broker restarted.
    RegistrationRefused,
    /// The same, with 500.
    RegistrationFailed,
}

/// What is said of a call.
struct Said {
    /// The status that the agent reads of its request, and a part of the message, which is
    /// followed by what History says. `None` for a revoked agent, which reads nothing.
    agent: Option<(&'static str, &'static str)>,
    /// The status that the launcher reads of the operation.
    launcher: &'static str,
    /// The outcome that History shows first.
    chip: &'static str,
    /// How far History says it went.
    history: &'static str,
    /// Who or what History says revoked it.
    revoked_by: Option<&'static str>,
    /// The outcomes under which History finds it.
    found_by: &'static [&'static str],
    /// The outcomes in the audit log, those of the steps of a deployment included.
    audit: &'static [&'static str],
}

const USABLE: (&str, &str) = ("error", "can use the approval");
const USED: (&str, &str) = ("error", "used the approval. ");

const NEVER_SENT: Said = Said {
    agent: Some(("revoked", "")),
    launcher: "revoked",
    chip: "Approved",
    history: "Never sent",
    revoked_by: Some("owner"),
    found_by: &["approved", "revoked"],
    audit: &["approved", "revoked by owner"],
};
const EXPIRED: Said = Said {
    agent: Some(("expired", "")),
    launcher: "expired",
    chip: "Expired",
    revoked_by: None,
    found_by: &["approved", "expired"],
    audit: &["approved"],
    ..NEVER_SENT
};
const LOST: Said = Said {
    agent: Some(USED),
    launcher: "uncertain",
    history: "Call outcome unknown: it may have been carried out",
    revoked_by: None,
    found_by: &["approved"],
    audit: &["approved", "consumed", "stopped by launch closed"],
    ..NEVER_SENT
};
const PLANNED: Said = Said {
    history: "Planned, job never registered",
    audit: &["approved", "consumed", "completed", "revoked by owner"],
    ..NEVER_SENT
};

/// A deployment is over once Nomad refused a step of it, so nothing ends it later.
const REFUSED_STEP: Said = Said {
    launcher: "completed",
    ..LOST
};

const fn said(then: Then) -> Said {
    match then {
        Then::Nothing => Said {
            agent: Some(USABLE),
            launcher: "approved",
            chip: "Approved",
            history: "Not sent yet",
            found_by: &["approved"],
            ..EXPIRED
        },
        Then::Expired | Then::ExpiredThenClosed => EXPIRED,
        Then::RevokedByOwner => NEVER_SENT,
        Then::CancelledByAgent => Said {
            revoked_by: Some("agent"),
            audit: &["approved", "revoked by agent"],
            ..NEVER_SENT
        },
        Then::Abandoned => Said {
            revoked_by: Some("caller timeout"),
            found_by: &["approved", "revoked", "caller_timeout"],
            audit: &["approved", "revoked by caller timeout"],
            ..NEVER_SENT
        },
        Then::LaunchClosed => Said {
            revoked_by: Some("launch closed"),
            audit: &["approved", "revoked by launch closed"],
            ..NEVER_SENT
        },
        Then::LaunchLapsed => Said {
            revoked_by: Some("launch not renewed"),
            audit: &["approved", "revoked by launch not renewed"],
            ..NEVER_SENT
        },
        Then::ClosedAtWrongTimeThenRestarted => Said {
            revoked_by: None,
            audit: &["approved"],
            ..NEVER_SENT
        },
        Then::AgentRevoked => Said {
            agent: None,
            revoked_by: Some("agent revoked"),
            audit: &["approved", "revoked by agent revoked"],
            ..NEVER_SENT
        },
        Then::BrokerRestarted => Said {
            revoked_by: Some("broker restarted"),
            audit: &["approved", "revoked by broker restarted"],
            ..NEVER_SENT
        },
        Then::RuleRemoved | Then::RuleRemovedAtWrongTime => Said {
            revoked_by: Some("automatic approval rule stopped"),
            audit: &["approved", "revoked by automatic approval rule stopped"],
            ..NEVER_SENT
        },
        Then::LostThenRuleRemoved => Said {
            audit: &[
                "approved",
                "consumed",
                "stopped by automatic approval rule stopped",
            ],
            ..LOST
        },
        Then::AnsweredThenClosed => Said {
            agent: Some(USED),
            launcher: "completed",
            history: "Completed",
            audit: &["approved", "consumed", "completed"],
            ..LOST
        },
        Then::ClosedInFlight | Then::LostThenClosed => LOST,
        Then::LostThenExpiredThenClosed => Said {
            audit: &["approved", "consumed"],
            ..LOST
        },
        Then::LostThenRevoked => Said {
            audit: &["approved", "consumed", "stopped by owner"],
            ..LOST
        },
        Then::Refused => Said {
            launcher: "completed",
            history: "Nomad refused it (409)",
            audit: &["approved", "consumed", "completed with 409"],
            ..LOST
        },
        Then::Failed => Said {
            launcher: "completed",
            history: "Nomad answered with an error (500): it may have been carried out",
            audit: &["approved", "consumed", "completed with 500"],
            ..LOST
        },
        Then::LostThenRestarted => Said {
            history: "Call outcome unknown, and the broker restarted: it may have been carried out",
            audit: &["approved", "consumed", "stopped by broker restarted"],
            ..LOST
        },
        _ => said_of_deployment(then),
    }
}

const fn said_of_deployment(then: Then) -> Said {
    match then {
        Then::UnsentRegistrationRevoked => Said {
            audit: &[
                "approved",
                "consumed",
                "completed",
                "deployment-approved",
                "revoked by owner",
                "revoked by owner",
            ],
            ..PLANNED
        },
        Then::LostRegistrationRevoked => Said {
            history: "Registration outcome unknown: it may have been carried out",
            audit: &[
                "approved",
                "consumed",
                "completed",
                "deployment-approved",
                "consumed",
                "revoked by owner",
                "stopped by owner",
            ],
            ..PLANNED
        },
        Then::RegisteredRevoked => Said {
            history: "Registration completed, then 0 reads",
            audit: &[
                "approved",
                "consumed",
                "completed",
                "deployment-approved",
                "consumed",
                "completed",
                "revoked by owner",
            ],
            ..PLANNED
        },
        Then::PlanThenClosed | Then::PlanThenClosedThenRestarted => Said {
            agent: Some(USED),
            launcher: "completed",
            revoked_by: None,
            found_by: &["approved"],
            audit: &["approved", "consumed", "completed"],
            ..PLANNED
        },
        Then::PlanThenAgentRevoked => Said {
            agent: None,
            revoked_by: Some("agent revoked"),
            audit: &[
                "approved",
                "consumed",
                "completed",
                "revoked by agent revoked",
            ],
            ..PLANNED
        },
        Then::PlanThenRestarted => Said {
            revoked_by: Some("broker restarted"),
            audit: &[
                "approved",
                "consumed",
                "completed",
                "revoked by broker restarted",
            ],
            ..PLANNED
        },
        Then::PlanThenRuleRemoved => Said {
            revoked_by: Some("automatic approval rule stopped"),
            audit: &[
                "approved",
                "consumed",
                "completed",
                "revoked by automatic approval rule stopped",
            ],
            ..PLANNED
        },
        Then::PlanRefused
        | Then::PlanFailed
        | Then::RegistrationRefused
        | Then::RegistrationFailed => said_of_refused_step(then),
        _ => PLANNED,
    }
}

const fn said_of_refused_step(then: Then) -> Said {
    match then {
        Then::PlanRefused => Said {
            history: "Plan: Nomad refused it (409), job never registered",
            audit: &["approved", "consumed", "completed with 409"],
            ..REFUSED_STEP
        },
        Then::PlanFailed => Said {
            history: "Plan: Nomad answered with an error (500), job never registered",
            audit: &["approved", "consumed", "completed with 500"],
            ..REFUSED_STEP
        },
        Then::RegistrationRefused => Said {
            history: "Registration: Nomad refused it (409)",
            audit: &[
                "approved",
                "consumed",
                "completed",
                "deployment-approved",
                "consumed",
                "completed with 409",
            ],
            ..REFUSED_STEP
        },
        Then::RegistrationFailed => Said {
            history: "Registration: Nomad answered with an error (500): it may have been carried \
                      out",
            audit: &[
                "approved",
                "consumed",
                "completed",
                "deployment-approved",
                "consumed",
                "completed with 500",
            ],
            ..REFUSED_STEP
        },
        _ => REFUSED_STEP,
    }
}

/// The one request there is, and its operation as its launcher knows it.
async fn the_call(f: &Fixture) -> (String, Value) {
    let (id, envelope): (String, Vec<u8>) =
        sqlx::query_as("SELECT request_id, envelope FROM proxy_operations WHERE parent IS NULL")
            .fetch_one(&f.broker.state().pool)
            .await
            .unwrap();
    (id, json!(STANDARD.encode(envelope)))
}

/// Press Revoke on the one call there is.
async fn revoke(f: &Fixture) {
    let (id, _) = the_call(f).await;
    let path = format!("/requests/{id}/revoke");
    let done = f.broker.post_json(&path, &json!({})).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

async fn revoke_agent(f: &Fixture) {
    let launcher = "launcher".parse().unwrap();
    let requests = &f.broker.state().requests;
    requests.revoke_agent(&launcher).await.unwrap();
}

/// Send the approved call, whose answer breaks off.
async fn lose(f: &Fixture, send: &Value) {
    let login = Scripted::with_body(200, token().to_string());
    f.upstream.script_route("/v1/acl/login", login);
    let cut = Scripted::with_body(200, "[").cut();
    f.upstream.script_route(PATH, cut);
    assert!(!f.post("use", send).await.status.is_success());
}

/// Send the approved call, whose launch ends before Nomad answers.
async fn close_in_flight(f: &Fixture, send: &Value) {
    let login = Scripted::with_body(200, token().to_string());
    f.upstream.script_route("/v1/acl/login", login);
    // Never opened.
    let gate = Gate::new();
    let held = Scripted::with_body(200, "[]").held_by(&gate);
    f.upstream.script_route(PATH, held);
    let closing = async {
        until("the call reaches Nomad", || {
            let received = f.upstream.received();
            received.iter().any(|call| call.path_and_query == PATH)
        })
        .await;
        close(f).await;
    };
    let (reply, ()) = tokio::join!(f.post("use", send), closing);
    assert!(!reply.status.is_success(), "{}", reply.body);
}

/// Approve a deployment, carry out its plan and go on as `then` says.
async fn deploy(mut f: Fixture, then: Then) -> Fixture {
    if matches!(
        then,
        Then::PlanRefused | Then::PlanFailed | Then::RegistrationRefused | Then::RegistrationFailed
    ) {
        match then {
            Then::PlanRefused => unplanned(&f, 409).await,
            Then::PlanFailed => unplanned(&f, 500).await,
            _ => {
                let run = planned(&f).await;
                let registration = child(&f, &run).await;
                let status = if then == Then::RegistrationRefused {
                    409
                } else {
                    500
                };
                answered_with(&f, &registration, &run, status).await;
            }
        }
        assert_none_listed(&f).await;
        f.broker = f.broker.restart().await;
        return f;
    }
    let run = planned(&f).await;
    match then {
        Then::UnsentRegistrationRevoked => drop(child(&f, &run).await),
        Then::LostRegistrationRevoked => {
            let registration = child(&f, &run).await;
            // Not an answer to a registration.
            let answer = execute(&f, &registration, &run, json!([])).await;
            assert!(!answer.is_success());
        }
        Then::RegisteredRevoked => {
            let answer = json!({"JobModifyIndex":9,"EvalID":EVAL});
            assert_eq!(step(&f, &run, answer).await, StatusCode::OK);
        }
        _ => {}
    }
    match then {
        Then::PlanThenClosed => close(&f).await,
        Then::PlanThenAgentRevoked => revoke_agent(&f).await,
        Then::PlanThenRestarted => f.broker = f.broker.restart().await,
        Then::PlanThenClosedThenRestarted => {
            close(&f).await;
            f.broker = f.broker.restart().await;
        }
        _ => revoke(&f).await,
    }
    f
}

/// Save a rule with the approval of a call or a deployment, go on as `then` says and remove it.
async fn remove_rule(f: Fixture, then: Then) -> Fixture {
    let deploys = then == Then::PlanThenRuleRemoved;
    let (action, body) = if deploys {
        ("deploy", deployment(&f, "one", false))
    } else {
        ("create", proposal(&f, &request()))
    };
    let (rule, _, call) = Box::pin(always(&f, action, &body)).await;
    if deploys {
        let plan =
            json!({"JobModifyIndex":8,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null});
        let planned = execute(&f, &call["operation_b64"], &body["plan"], plan).await;
        assert_eq!(planned, StatusCode::OK);
    }
    if then == Then::LostThenRuleRemoved {
        lose(
            &f,
            &json!({"operation_b64":call["operation_b64"],"request":request()}),
        )
        .await;
    }
    let now = f.broker.clock.now();
    if then == Then::RuleRemovedAtWrongTime {
        f.broker.clock.set(FAR_FUTURE);
    }
    stop(&f, &rule, "delete").await;
    f.broker.clock.set(now);
    f
}

/// A broker on which `then` happened to the one call there is.
async fn after(then: Then) -> Fixture {
    let mut f = Fixture::new().await;
    if matches!(
        then,
        Then::RuleRemoved
            | Then::RuleRemovedAtWrongTime
            | Then::LostThenRuleRemoved
            | Then::PlanThenRuleRemoved
    ) {
        return Box::pin(remove_rule(f, then)).await;
    }
    if matches!(
        then,
        Then::PlanRevoked
            | Then::UnsentRegistrationRevoked
            | Then::LostRegistrationRevoked
            | Then::RegisteredRevoked
            | Then::PlanThenClosed
            | Then::PlanThenClosedThenRestarted
            | Then::PlanThenAgentRevoked
            | Then::PlanThenRestarted
            | Then::PlanRefused
            | Then::PlanFailed
            | Then::RegistrationRefused
            | Then::RegistrationFailed
    ) {
        return Box::pin(deploy(f, then)).await;
    }
    if then == Then::LaunchLapsed {
        // A minute before the end of the lease.
        f.broker.clock.advance(840);
    }
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    match then {
        Then::Expired | Then::ExpiredThenClosed => f.broker.clock.advance(300),
        Then::RevokedByOwner => revoke(&f).await,
        Then::CancelledByAgent => {
            let cancelled = f.post("cancel", &reference).await;
            assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
        }
        Then::Abandoned => {
            let abandoned = f.post("abandon", &reference).await;
            assert_eq!(abandoned.status, StatusCode::OK, "{}", abandoned.body);
        }
        Then::LaunchLapsed => {
            f.broker.clock.advance(60);
            let swept = f.broker.state().requests.sweep_launches().await;
            assert_eq!(swept.unwrap(), 1);
        }
        Then::ClosedAtWrongTimeThenRestarted => {
            let now = f.broker.clock.now();
            f.broker.clock.set(FAR_FUTURE);
            // Below the route, which the clock can go wrong behind.
            let who = Principal::Agent("launcher".parse().unwrap());
            let ledger = Ledger::new(f.broker.state());
            ledger.close(&who, &f.generation).await.unwrap();
            f.broker.clock.set(now);
            f.broker = f.broker.restart().await;
        }
        Then::AgentRevoked => revoke_agent(&f).await,
        Then::BrokerRestarted => f.broker = f.broker.restart().await,
        Then::AnsweredThenClosed => {
            answer(&f);
            assert_eq!(f.post("use", &send).await.status, StatusCode::OK);
        }
        Then::Refused => {
            answered_with(&f, &send["operation_b64"], &send["request"], 409).await;
        }
        Then::Failed => {
            answered_with(&f, &send["operation_b64"], &send["request"], 500).await;
        }
        Then::ClosedInFlight => close_in_flight(&f, &send).await,
        Then::LostThenClosed => lose(&f, &send).await,
        Then::LostThenExpiredThenClosed => {
            lose(&f, &send).await;
            f.broker.clock.advance(300);
        }
        Then::LostThenRevoked => {
            lose(&f, &send).await;
            revoke(&f).await;
        }
        Then::LostThenRestarted => {
            lose(&f, &send).await;
            f.broker = f.broker.restart().await;
        }
        _ => {}
    }
    if matches!(
        then,
        Then::ExpiredThenClosed
            | Then::LaunchClosed
            | Then::AnsweredThenClosed
            | Then::LostThenClosed
            | Then::LostThenExpiredThenClosed
    ) {
        close(&f).await;
    }
    f
}

/// The outcome of each entry about an operation, with who or what ended it, or the HTTP
/// status that Nomad answered unless it is 200.
async fn audited(f: &Fixture) -> Vec<String> {
    f.broker.state().requests.flush_waiting_entries().await;
    let entries = f.broker.audit_events("proxy_operation").await;
    let outcomes = entries.iter().map(|entry| {
        let outcome = entry["outcome"].as_str().unwrap();
        // The digest of the deployment follows.
        let outcome = outcome.split('/').next().unwrap();
        let status = &entry["http_status"];
        assert_eq!(status.is_u64(), outcome == "completed", "{entry}");
        match entry["by"].as_str() {
            Some(by) => format!("{outcome} by {by}"),
            None if status.is_null() || status == 200 => outcome.to_owned(),
            None => format!("{outcome} with {status}"),
        }
    });
    outcomes.collect()
}

async fn assert_all_say_the_same(then: Then) {
    let f = Box::pin(after(then)).await;
    let said = said(then);
    let (id, operation) = the_call(&f).await;

    // A wait has nothing to wait for: it answers at once.
    let read = f.api("GET", &format!("/v1/requests/{id}?wait=30")).await;
    if let Some((status, message)) = said.agent {
        assert_eq!(read.status, StatusCode::OK, "{then:?}: {}", read.body);
        assert_eq!(read.json()["status"], status, "{then:?}: {}", read.body);
        assert!(read.body.contains(message), "{then:?}: {}", read.body);
        let repeats = read.body.contains(&format!("{}{}", USED.1, said.history));
        assert_eq!(repeats, message == USED.1, "{then:?}: {}", read.body);
        let launcher = f.status(&json!({"operation_b64":operation})).await;
        assert_eq!(launcher, said.launcher, "{then:?}");
    } else {
        assert!(!read.status.is_success(), "{then:?}: {}", read.body);
    }

    let page = history(&f).await;
    for shown in [
        format!("<span>{}</span>", said.history),
        format!(r#"<span class="chip">{}</span>"#, said.chip),
    ] {
        assert!(page.contains(&shown), "{then:?}, {shown}: {page}");
    }
    let expired = page.contains("<span>Expired ");
    assert_eq!(expired, said.chip == "Expired", "{then:?}: {page}");
    for by in [
        "owner",
        "agent",
        "caller timeout",
        "launch closed",
        "launch not renewed",
        "agent revoked",
        "broker restarted",
        "automatic approval rule stopped",
    ] {
        assert_eq!(
            page.contains(&format!(" · {by}</span>")),
            said.revoked_by == Some(by),
            "{then:?}, {by}: {page}"
        );
    }
    assert_eq!(found_by(&f).await, said.found_by, "{then:?}");

    assert_eq!(audited(&f).await, said.audit, "{then:?}");
}

/// A read whose answer was lost is not one that the agent has.
#[tokio::test]
async fn history_counts_the_reads_that_were_answered() {
    let f = Fixture::new().await;
    let run = planned(&f).await;
    let registered = json!({"JobModifyIndex":9,"EvalID":EVAL});
    assert_eq!(step(&f, &run, registered).await, StatusCode::OK);
    let read = get(&format!("/v1/evaluation/{EVAL}"));
    let evaluation = json!({"ID":EVAL,"JobID":"demo","Namespace":"default","JobModifyIndex":9});
    assert_eq!(step(&f, &read, evaluation).await, StatusCode::OK);
    // Not an evaluation, so no answer.
    assert!(!step(&f, &read, json!([])).await.is_success());
    let page = history(&f).await;
    let said = "<span>Registration completed, then 1 read</span>";
    assert!(page.contains(said), "{page}");
}

/// One test for each ending. A test runs on one thread, and the broker gives each check of a call
/// under way one second: with the brokers of all endings on that thread, a check waited for the
/// work of the others, and on a slow machine the broker stopped the call.
macro_rules! the_agent_history_and_the_audit_log_say_the_same_when {
    ($($name:ident => $then:ident,)+) => {
        mod the_agent_history_and_the_audit_log_say_the_same_when {
            use super::{Then, assert_all_say_the_same};
            $(
                #[tokio::test]
                async fn $name() {
                    assert_all_say_the_same(Then::$then).await;
                }
            )+
        }
    };
}

the_agent_history_and_the_audit_log_say_the_same_when! {
    nothing => Nothing,
    expired => Expired,
    expired_then_closed => ExpiredThenClosed,
    revoked_by_owner => RevokedByOwner,
    cancelled_by_agent => CancelledByAgent,
    abandoned => Abandoned,
    launch_closed => LaunchClosed,
    launch_lapsed => LaunchLapsed,
    closed_at_wrong_time_then_restarted => ClosedAtWrongTimeThenRestarted,
    agent_revoked => AgentRevoked,
    broker_restarted => BrokerRestarted,
    rule_removed => RuleRemoved,
    rule_removed_at_wrong_time => RuleRemovedAtWrongTime,
    lost_then_rule_removed => LostThenRuleRemoved,
    plan_then_rule_removed => PlanThenRuleRemoved,
    answered_then_closed => AnsweredThenClosed,
    closed_in_flight => ClosedInFlight,
    lost_then_closed => LostThenClosed,
    lost_then_expired_then_closed => LostThenExpiredThenClosed,
    lost_then_revoked => LostThenRevoked,
    lost_then_restarted => LostThenRestarted,
    plan_revoked => PlanRevoked,
    unsent_registration_revoked => UnsentRegistrationRevoked,
    lost_registration_revoked => LostRegistrationRevoked,
    registered_revoked => RegisteredRevoked,
    plan_then_closed => PlanThenClosed,
    plan_then_closed_then_restarted => PlanThenClosedThenRestarted,
    plan_then_agent_revoked => PlanThenAgentRevoked,
    plan_then_restarted => PlanThenRestarted,
    refused => Refused,
    failed => Failed,
    plan_refused => PlanRefused,
    plan_failed => PlanFailed,
    registration_refused => RegistrationRefused,
    registration_failed => RegistrationFailed,
}
