//! Launches of trusted apps: how a launcher registers one, renews its lease and closes it, and what
//! the credential of one opens.

use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Postgres, Transaction};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestLaunch, TestResponse};

use super::{StatusCode, open_means_not_closed};

mod leases;
mod limits;
mod refusals;
mod registering;
mod removed;

pub(super) const REGISTER: &str = "/v1/launch/register";
const RENEW: &str = "/v1/launch/renew";
const CLOSE: &str = "/v1/launch/close";

pub(super) const PROJECT: &str = "33333333333333333333333333333333";
pub(super) const OTHER_PROJECT: &str = "44444444444444444444444444444444";

/// How long a launch lives without a renewal.
pub(super) const LEASE: i64 = 900;

/// Leave to sign commits in each of `projects`.
pub(super) fn commits_in(projects: &[&str]) -> Value {
    projects
        .iter()
        .map(|project| {
            json!({"project": project, "repository": "example/service",
                   "permission": {"kind": "commit"}})
        })
        .collect()
}

/// What `answer` said, for a message. What it gave stays out of it.
fn said(answer: &TestResponse) -> &str {
    if answer.status.is_success() {
        "it was accepted"
    } else {
        &answer.body
    }
}

#[track_caller]
pub(super) fn refused(answer: &TestResponse, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{}", said(answer));
    let body = answer.json();
    assert_eq!(body["code"], code, "{}", answer.body);
    assert!(body["error"].is_string(), "{}", answer.body);
}

/// Refused before anything of a launch is looked at, without a code.
#[track_caller]
fn plainly_refused(answer: &TestResponse, status: StatusCode) {
    assert_eq!(answer.status, status, "{}", said(answer));
    assert_eq!(answer.json().get("code"), None, "{}", answer.body);
}

pub(super) async fn renew(broker: &TestBroker, launch: &TestLaunch) -> TestResponse {
    launch.post(broker, RENEW, &json!({})).await
}

#[track_caller]
fn renewed_until(answer: &TestResponse, end_before: i64) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), json!({"end_before": end_before}));
}

async fn close(broker: &TestBroker, launch: &TestLaunch) -> TestResponse {
    let body = json!({"generation": launch.generation});
    launch.post(broker, CLOSE, &body).await
}

/// The generations on record.
pub(super) async fn stored(broker: &TestBroker) -> Vec<String> {
    sqlx::query_scalar("SELECT generation FROM proxy_launches ORDER BY started, generation")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

/// Wait until `count` calls wait for the write lock that `lock` holds.
pub(super) async fn until_waiting(lock: &mut Transaction<'static, Postgres>, count: i64) {
    within_hang("calls waiting for the write lock", async {
        let waiting = "SELECT count(*) FROM pg_locks held JOIN pg_locks waits
                           USING (locktype, database, classid, objid, objsubid)
                       WHERE held.pid = pg_backend_pid() AND held.granted AND NOT waits.granted";
        while sqlx::query_scalar::<_, i64>(waiting)
            .fetch_one(&mut **lock)
            .await
            .unwrap()
            < count
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

async fn closed(broker: &TestBroker) -> Vec<String> {
    open_means_not_closed(broker).await;
    sqlx::query_scalar("SELECT generation FROM proxy_closed ORDER BY 1")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

/// No launch is stored, and the audit log knows of none.
pub(super) async fn nothing_is_registered(broker: &TestBroker) {
    assert_eq!(stored(broker).await, Vec::<String>::new());
    let entries = broker.audit_events("launch_registered").await;
    assert_eq!(entries, Vec::<Value>::new());
}

/// All that the database holds, the audit log with it, as text.
async fn everything_stored(broker: &TestBroker) -> String {
    let pool = &broker.state().pool;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname = current_schema()",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut all = String::new();
    for table in tables {
        let sql = format!("SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t");
        let rows: String = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .unwrap();
        all.push_str(&rows);
    }
    all
}
