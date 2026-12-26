//! What became of an approved call: the agent, History and the audit log say the same.

use base64::Engine as _;
use futures_util::future::join_all;
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::until;

use super::access::{close, found_by, history};
use super::deploy::{EVAL, child, execute, planned, step};
use super::requests::{PATH, answer};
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
    LaunchClosed,
    /// Its launcher stopped renewing the lease, and the sweep ended the launch.
    LaunchLapsed,
    AgentRevoked,
    BrokerRestarted,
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
}

/// What is said of a call.
struct Said {
    /// The status that the agent reads of its request, and a part of the message. `None` for a
    /// revoked agent, which reads nothing.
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
const UNKNOWN: (&str, &str) = (
    "error",
    "its outcome is not known: it may have been carried out",
);
const ANSWERED: (&str, &str) = ("error", "provider answered");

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
    agent: Some(UNKNOWN),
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
        Then::AnsweredThenClosed => Said {
            agent: Some(ANSWERED),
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
        Then::LostThenRestarted => Said {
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
            agent: Some(ANSWERED),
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
        _ => PLANNED,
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

/// A broker on which `then` happened to the one call there is.
async fn after(then: Then) -> Fixture {
    let mut f = Fixture::new().await;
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
        Then::LaunchLapsed => {
            f.broker.clock.advance(60);
            let swept = f.broker.state().requests.sweep_launches().await;
            assert_eq!(swept.unwrap(), 1);
        }
        Then::AgentRevoked => revoke_agent(&f).await,
        Then::BrokerRestarted => f.broker = f.broker.restart().await,
        Then::AnsweredThenClosed => {
            answer(&f);
            assert_eq!(f.post("use", &send).await.status, StatusCode::OK);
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

/// The outcome of each entry about an operation, and who or what ended it.
async fn audited(f: &Fixture) -> Vec<String> {
    f.broker.state().requests.flush_waiting_entries().await;
    let entries = f.broker.audit_events("proxy_operation").await;
    let outcomes = entries.iter().map(|entry| {
        let outcome = entry["outcome"].as_str().unwrap();
        // The digest of the deployment follows.
        let outcome = outcome.split('/').next().unwrap();
        entry["by"]
            .as_str()
            .map_or_else(|| outcome.to_owned(), |by| format!("{outcome} by {by}"))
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
        "launch closed",
        "launch not renewed",
        "agent revoked",
        "broker restarted",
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

#[tokio::test]
async fn the_agent_history_and_the_audit_log_say_the_same_of_each_ending() {
    let endings = [
        Then::Nothing,
        Then::Expired,
        Then::ExpiredThenClosed,
        Then::RevokedByOwner,
        Then::CancelledByAgent,
        Then::LaunchClosed,
        Then::LaunchLapsed,
        Then::AgentRevoked,
        Then::BrokerRestarted,
        Then::AnsweredThenClosed,
        Then::ClosedInFlight,
        Then::LostThenClosed,
        Then::LostThenExpiredThenClosed,
        Then::LostThenRevoked,
        Then::LostThenRestarted,
        Then::PlanRevoked,
        Then::UnsentRegistrationRevoked,
        Then::LostRegistrationRevoked,
        Then::RegisteredRevoked,
        Then::PlanThenClosed,
        Then::PlanThenClosedThenRestarted,
        Then::PlanThenAgentRevoked,
        Then::PlanThenRestarted,
    ];
    join_all(endings.map(|then| Box::pin(assert_all_say_the_same(then)))).await;
}
