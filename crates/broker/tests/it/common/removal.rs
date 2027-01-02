//! A passkey that is removed once its assertion was verified and before what it decided is
//! recorded.

use axum::http::StatusCode;
use sqlx::PgConnection;
use warden_broker::approval::passkeys;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestResponse, hold_write_lock};

/// What a decision of the owner changes, and the audit log.
const DECIDED: &str = "SELECT concat_ws(' ',
    (SELECT json_agg(t ORDER BY t.id) FROM requests t),
    (SELECT json_agg(t ORDER BY t.id) FROM grants t),
    (SELECT json_agg(t ORDER BY t.id) FROM automatic_rules t),
    (SELECT json_agg(t ORDER BY t.rule_id, t.revision) FROM automatic_rule_versions t),
    (SELECT json_agg(t ORDER BY t.operation) FROM proxy_operations t),
    (SELECT json_agg(t ORDER BY t.id) FROM trusted_apps t),
    (SELECT json_agg(t ORDER BY t.request_id) FROM trusted_app_roles t),
    (SELECT json_agg(t ORDER BY t.id) FROM approver_devices t))";

/// The one passkey that is enrolled.
async fn only_passkey(broker: &TestBroker) -> String {
    let enrolled = passkeys::list(&broker.state().pool).await.unwrap();
    let [passkey] = enrolled.as_slice() else {
        panic!("{} passkeys are enrolled", enrolled.len());
    };
    passkey.id.clone()
}

/// A second passkey, enrolled next to the only one.
async fn another_passkey(broker: &TestBroker) -> String {
    let first = only_passkey(broker).await;
    broker.enroll_soft_passkey().await;
    let enrolled = passkeys::list(&broker.state().pool).await.unwrap();
    let other = enrolled.into_iter().find(|passkey| passkey.id != first);
    other.unwrap().id
}

async fn decided(broker: &TestBroker) -> String {
    sqlx::query_scalar(DECIDED)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// Every stored counter, which a verified assertion raises.
async fn counters(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT sum(counter)::bigint FROM passkeys")
        .fetch_one(conn)
        .await
        .unwrap()
}

/// What is decided and the kinds of the entries, once nothing is under way in the background. The
/// entry for a ring is written after the answer. Later it would wait for the write lock with one of
/// the sessions of the broker, which a small pool does not have left for the decision then, until
/// it gives up after 5 s.
async fn settled(broker: &TestBroker) -> (String, Vec<String>) {
    broker.finish_background().await;
    (decided(broker).await, broker.audit_types().await)
}

/// The answer to `finish`, which sends a signed decision, when passkey `removed` goes
/// between the check of the assertion and the transaction of the decision.
async fn finish_while_removing(
    broker: &TestBroker,
    removed: &str,
    finish: impl Future<Output = TestResponse>,
) -> TestResponse {
    // The decision cannot start its transaction while this is held.
    let mut lock = hold_write_lock(&broker.state().pool).await;
    let before = counters(&mut lock).await;
    let removal = async {
        within_hang("the assertion being verified", async {
            while counters(&mut lock).await == before {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let gone = sqlx::query("DELETE FROM passkeys WHERE id = $1")
            .bind(removed)
            .execute(&mut *lock)
            .await
            .unwrap();
        assert_eq!(gone.rows_affected(), 1);
        lock.commit().await.unwrap();
    };
    tokio::join!(finish, removal).0
}

/// `finish` sends a decision signed with the only passkey, which is removed meanwhile: it is
/// refused, says why, and changes nothing.
pub(crate) async fn assert_refused_once_removed(
    broker: &TestBroker,
    finish: impl Future<Output = TestResponse>,
) {
    let signer = only_passkey(broker).await;
    let (state, entries) = settled(broker).await;
    let answer = finish_while_removing(broker, &signer, finish).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert!(
        answer.body.contains("this passkey was removed"),
        "{}",
        answer.body
    );
    assert!(
        answer.body.contains("nothing was changed"),
        "{}",
        answer.body
    );
    assert_eq!(decided(broker).await, state);
    assert_eq!(broker.audit_types().await, entries);
}

/// `finish` sends a decision while a passkey that did not sign it is removed: it is made.
pub(crate) async fn assert_made_without_another(
    broker: &TestBroker,
    finish: impl Future<Output = TestResponse>,
) {
    let other = another_passkey(broker).await;
    let (state, entries) = settled(broker).await;
    let answer = finish_while_removing(broker, &other, finish).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_ne!(decided(broker).await, state);
    assert!(broker.audit_types().await.len() > entries.len());
}
