//! Asking which permissions an agent has, and that the answer changed nothing.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::permissions::{Answer, CheckResponse};

pub(crate) const PATH: &str = "/v1/permissions/check";

/// The body that asks for `access` for `secs`.
pub(crate) fn need(access: &Value, secs: i64) -> Value {
    json!({"needs": [{"access": access, "secs": secs}]})
}

/// The one answer of `response`.
pub(crate) fn answer(response: &TestResponse) -> Answer {
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let parsed: CheckResponse = serde_json::from_value(response.json()).unwrap();
    let [answer] = <[Answer; 1]>::try_from(parsed.answers).unwrap();
    answer
}

/// Put the rules of `broker` in `state`, as a changed destination or the owner does.
pub(crate) async fn put_rules_in(broker: &TestBroker, state: &str) {
    sqlx::query("UPDATE automatic_rules SET state = $1")
        .bind(state)
        .execute(&broker.state().pool)
        .await
        .unwrap();
}

/// All that `broker` stores, by table, except what each signed call leaves so that it cannot
/// be sent twice.
pub(crate) async fn stored(broker: &TestBroker) -> Vec<(String, String)> {
    let pool = &broker.state().pool;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables
         WHERE schemaname = current_schema() AND tablename != 'agent_nonces' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(tables.len() > 20, "{tables:?}");
    let mut stored = Vec::new();
    for table in tables {
        let rows = format!(
            r#"SELECT coalesce(string_agg(t::text, E'\n' ORDER BY t::text), '') FROM "{table}" t"#
        );
        let rows = sqlx::query_scalar(AssertSqlSafe(rows))
            .fetch_one(pool)
            .await
            .unwrap();
        stored.push((table, rows));
    }
    stored
}
