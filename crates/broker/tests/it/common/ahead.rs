//! Asking which permissions an agent has, and that the answer changed nothing.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Row as _};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::permissions::{Answer, CheckResponse};

pub(crate) const PATH: &str = "/v1/permissions/check";

/// The body that asks for `access` for `secs`.
pub(crate) fn need(access: &Value, secs: i64) -> Value {
    json!({"needs": [{"access": access, "secs": secs}]})
}

/// The answers of `response`, in the order of what was asked.
pub(crate) fn answers(response: &TestResponse) -> Vec<Answer> {
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let parsed: CheckResponse = serde_json::from_value(response.json()).unwrap();
    parsed.answers
}

/// The one answer of `response`.
pub(crate) fn answer(response: &TestResponse) -> Answer {
    let [answer] = <[Answer; 1]>::try_from(answers(response)).unwrap();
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
    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT tablename::text, format('%I.%I', schemaname, tablename) FROM pg_catalog.pg_tables
         WHERE schemaname = current_schema() AND tablename != 'agent_nonces' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(tables.len() > 20, "{tables:?}");
    // PostgreSQL quoted both identifiers above. One statement reads all tables, so that a
    // connection plans it once for all the times that a test asks.
    // Each aggregate returns one row, even for an empty table.
    let all = tables
        .iter()
        .enumerate()
        .map(|(n, (_, table))| {
            format!(
                r"SELECT coalesce(string_agg(t::text, E'\n' ORDER BY t::text), ''), {n} AS place
                  FROM {table} t"
            )
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    let rows = sqlx::query(AssertSqlSafe(format!("{all} ORDER BY place")))
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), tables.len());
    tables
        .into_iter()
        .zip(rows)
        .map(|((name, _), row)| (name, row.get(0)))
        .collect()
}

/// What [`stored`] gives, except the places that count how often an agent makes the broker look
/// something up: a refused request takes one too.
pub(crate) async fn stored_but_checks(broker: &TestBroker) -> Vec<(String, String)> {
    let mut stored = stored(broker).await;
    stored.retain(|(table, _)| table != "automatic_checks");
    stored
}
