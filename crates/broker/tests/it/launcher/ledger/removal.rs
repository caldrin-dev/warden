//! What removing an app, or its role `launcher`, does to its launches and their calls.

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::{break_audit_log, repair_audit_log};

use super::*;
use crate::common::logs::Logs;

/// Where the owner or the operator removes it.
#[derive(Debug, Clone, Copy)]
enum Way {
    Page,
    Command,
}

/// Take `role` from `desk-app`, whose ID is `app`, or the app with all of them.
async fn remove_by(broker: &TestBroker, way: Way, app: &Id, role: Option<AppRole>) {
    match way {
        Way::Page => {
            let path = match role {
                None => format!("/apps/{app}/remove"),
                Some(role) => format!("/apps/{app}/roles/{}/remove", role.as_str()),
            };
            let answer = broker.post_json(&path, &json!({})).await;
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        }
        Way::Command => remove(broker, "desk-app", role).await,
    }
}

/// Whether the call is over in the database, whatever its launch is.
async fn is_stopped(broker: &TestBroker, op: &Operation) -> bool {
    sqlx::query_scalar("SELECT stopped FROM proxy_operations WHERE operation = $1")
        .bind(op.scope().operation.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn removing_the_app_or_its_role_ends_its_launches_in_the_same_transaction() {
    for way in [Way::Page, Way::Command] {
        for role in [None, Some(AppRole::Launcher)] {
            for is_broken in [false, true] {
                ends_at_once(way, role, is_broken).await;
            }
        }
    }
}

async fn ends_at_once(way: Way, role: Option<AppRole>, is_broken: bool) {
    let case = format!("{way:?} {role:?} {is_broken}");
    let (broker, _) = with_agent().await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher).await;
    trust(&broker, &app, AppRole::ApprovalScreen).await;
    let who = principal_of(&broker, &app).await;
    let Principal::Launcher(id) = &who else {
        panic!("{who:?}")
    };
    let other = launcher(&broker, "other-app").await;
    let generation = launch(&broker, &who).await;
    let op = approved(&broker, &who, &generation).await;
    let idle = launch(&broker, &who).await;
    let mut kept = Vec::new();
    for who in [agent(), other] {
        let generation = launch(&broker, &who).await;
        kept.push(approved(&broker, &who, &generation).await);
    }

    remove_by(&broker, way, id, Some(AppRole::ApprovalScreen)).await;
    assert_eq!(closed(&broker).await, [], "{case}");
    assert_eq!(status(&broker, &op).await, Status::Approved, "{case}");

    let pool = &broker.state().pool;
    if is_broken {
        break_audit_log(pool).await;
    }
    remove_by(&broker, way, id, role).await;
    // No sweep came in between.
    let mut ended = [
        (named(&who), generation.to_string()),
        (named(&who), idle.to_string()),
    ];
    ended.sort();
    assert_eq!(closed(&broker).await, ended, "{case}");
    assert!(is_stopped(&broker, &op).await, "{case}");
    let by = stored_ending(&broker, &op).await;
    assert_eq!(by.as_deref(), Some("launch closed"), "{case}");
    is_dead(&broker, &op).await;
    for op in &kept {
        assert_eq!(status(&broker, op).await, Status::Approved, "{case}");
    }

    if is_broken {
        repair_audit_log(pool).await;
    }
    broker.state().requests.flush_waiting_entries().await;
    // Each launch once, after what ended it.
    let types: Vec<String> = broker.audit_types().await;
    let of_removal: Vec<&str> = types
        .iter()
        .map(String::as_str)
        .filter(|kind| ["trusted_app_removed", "proxy_launch_closed"].contains(kind))
        .collect();
    let expected = [
        "trusted_app_removed",
        "trusted_app_removed",
        "proxy_launch_closed",
        "proxy_launch_closed",
    ];
    assert_eq!(of_removal, expected, "{case}");
    assert_eq!(sweep(&broker).await, 0, "{case}");
}

/// If the launches cannot be ended, the app is not removed either: it is one transaction.
#[tokio::test]
async fn an_app_is_removed_with_its_launches_or_not_at_all() {
    let (broker, _) = with_agent().await;
    let who = launcher(&broker, "desk-app").await;
    let generation = launch(&broker, &who).await;
    let op = approved(&broker, &who, &generation).await;
    let pool = &broker.state().pool;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$; \
         CREATE TRIGGER refuse BEFORE INSERT ON proxy_closed FOR EACH ROW \
             EXECUTE FUNCTION refuse()",
    )
    .execute(pool)
    .await
    .unwrap();
    let name = "desk-app".parse().unwrap();
    let refused = remove_app(pool, &name, None, broker.clock.now()).await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(closed(&broker).await, []);
    assert_eq!(status(&broker, &op).await, Status::Approved);
}

/// Nothing can be asked for by it, and its app has to go all the same.
#[tokio::test]
async fn a_launch_with_a_damaged_record_holds_up_no_removal() {
    let logs = Logs::capture();
    let (broker, _) = with_agent().await;
    let who = launcher(&broker, "desk-app").await;
    let damaged = launch(&broker, &who).await;
    let generation = launch(&broker, &who).await;
    sqlx::query("UPDATE proxy_launches SET generation = 'damaged' WHERE generation = $1")
        .bind(damaged.as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    remove(&broker, "desk-app", None).await;
    let ended = (named(&who), generation.to_string());
    assert_eq!(closed(&broker).await, [ended]);
    // It says which one to repair.
    let line = logs.line_with("has a damaged record").expect("a line");
    assert!(line.contains(&named(&who)), "{line}");
    assert!(line.contains("generation=\"damaged\""), "{line}");
}

/// An app that lost the role some time ago may have launches that no sweep found.
#[tokio::test]
async fn removing_an_app_whose_role_is_over_ends_what_is_left() {
    let (broker, _) = with_agent().await;
    let who = launcher(&broker, "desk-app").await;
    let lapsed = launch(&broker, &who).await;
    broker.clock.advance(3600 - 10);
    let generation = launch(&broker, &who).await;
    broker.clock.advance(10);
    remove(&broker, "desk-app", None).await;
    let mut ended = [lapsed, generation].map(|ended| (named(&who), ended.to_string()));
    ended.sort();
    assert_eq!(closed(&broker).await, ended);
}
