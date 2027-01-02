//! An app that gives up its call, or asks for it again, just when the owner decides it.

use sqlx::{Postgres, Transaction};
use warden_broker::store;
use warden_broker::testkit::service_role;

use super::super::super::super::super::in_line;
use super::changed::signed;
use super::*;

/// A broker whose login is no administrator, but the role that the documents give it.
async fn broker_with_a_role() -> TestBroker {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    let operator = store::fixture::open(&path).await.unwrap();
    let role = service_role(&operator).await;
    TestBroker::as_role(dir, operator, &role).await
}

/// Each read of a call by its nonce hangs between what it sees and its answer, until this
/// transaction ends: it then answers with what was so before.
struct HungReads(Transaction<'static, Postgres>);

/// The number of the lock that the reads wait for.
const LOCK: &str = "hashtextextended(current_schema(), 8)";

impl HungReads {
    /// For a [`broker_with_a_role`], as an administrator sees every row whatever its policy says.
    async fn new(broker: &TestBroker) -> Self {
        // The snapshot of a query is taken before its first row is looked at. The function polls, so
        // that the limit on waiting for a lock does not end it.
        let hang = format!(
            "CREATE SEQUENCE hung_reads MINVALUE 0;
             SELECT nextval('hung_reads');
             CREATE FUNCTION hang_read() RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
                 SET search_path FROM CURRENT AS $$
             BEGIN
                 IF strpos(current_query(), 'r.call_nonce = $2') > 0 THEN
                     PERFORM nextval('hung_reads');
                     WHILE NOT pg_try_advisory_xact_lock_shared({LOCK}) LOOP
                         PERFORM pg_sleep(0.01);
                     END LOOP;
                 END IF;
                 RETURN true;
             END $$;
             ALTER TABLE requests ENABLE ROW LEVEL SECURITY;
             CREATE POLICY every_row ON requests USING (true) WITH CHECK (true);
             CREATE POLICY hang ON requests AS RESTRICTIVE FOR SELECT USING (hang_read())"
        );
        let mut holder = broker.operator().begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT pg_advisory_xact_lock({LOCK})"
        )))
        .execute(&mut *holder)
        .await
        .unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(hang))
            .execute(broker.operator())
            .await
            .unwrap();
        Self(holder)
    }

    /// Wait until a read hangs.
    async fn until_one(broker: &TestBroker) {
        within_hang("a read of the call", async {
            while sqlx::query_scalar::<_, i64>("SELECT last_value FROM hung_reads")
                .fetch_one(broker.operator())
                .await
                .unwrap()
                < 1
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }
}

/// How the ledger has its only call: whether anything can still come of it.
async fn is_usable(broker: &TestBroker) -> Option<bool> {
    sqlx::query_scalar("SELECT phase = 'approved' AND NOT stopped FROM proxy_operations")
        .fetch_optional(&broker.state().pool)
        .await
        .unwrap()
}

/// The app gives up a call that it was told waits, while the approval of the owner waits to be
/// stored. Whichever is first, an app that is told "cancelled" has nothing that can be sent.
#[tokio::test]
async fn a_cancel_and_an_approval_at_once_leave_nothing_to_send() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let mut scenes = broker.into_scenes().await;
    for is_cancel_first in [true, false] {
        let broker = scenes.next().await;
        let signed = signed(&broker, &launch).await;
        let cancel = name_call(&broker, &launch, CANCEL, &signed.operation);
        let finish = signed.finish(&broker);
        let (cancel, finish) = if is_cancel_first {
            in_line(&broker, cancel, finish).await
        } else {
            let (finish, cancel) = in_line(&broker, finish, cancel).await;
            (cancel, finish)
        };
        assert_eq!(cancel.status, StatusCode::OK, "{}", cancel.body);
        let mut reason = "the launcher withdrew it".to_owned();
        if is_cancel_first {
            assert_eq!(finish.status, StatusCode::CONFLICT, "{}", finish.body);
            let why = "Cancelled by the launcher.";
            assert!(finish.body.contains(why), "{}", finish.body);
            assert_eq!(is_usable(&broker).await, None);
            assert_eq!(approvals(&broker).await, Vec::<Value>::new());
        } else {
            assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
            reason.push_str(" after it was approved");
            assert_eq!(is_usable(&broker).await, Some(false));
            assert_eq!(approvals(&broker).await.len(), 1);
        }
        let expected = json!({"status": "cancelled", "request": signed.request,
                              "ended": {"by": "agent", "reason": reason}});
        assert_eq!(cancel.json(), expected);
        let told = told(&broker, &launch, &signed.operation).await;
        assert_eq!(told, expected);
        assert!(!broker.holds_calls());
    }
}

/// The broker drops the call once its approval is stored. An app that asks again then is not told
/// to ask the owner a second time.
#[tokio::test]
async fn asking_again_while_the_owner_decides_gives_the_decision() {
    for is_approved in [true, false] {
        let broker = broker_with_a_role().await;
        let (_, launch) = with_calls(&broker, "desk-app").await;
        let asked = launch.asking(&broker, &issue("a title")).await;
        let before = broker.capture.rung().len();
        let (operation, request, _) = waiting(&create(&broker, &launch, &asked).await);
        until_rung(&broker, before + 1).await;
        let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());

        let hung = HungReads::new(&broker).await;
        let decide = async {
            HungReads::until_one(&broker).await;
            if is_approved {
                approve(&broker, &link).await;
            } else {
                assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
            }
            assert!(!broker.holds_calls());
            hung.0.commit().await.unwrap();
        };
        let (answer, ()) = tokio::join!(create(&broker, &launch, &asked), decide);
        if is_approved {
            let use_before = broker.clock.now() + LIVE_SECS;
            let expected = json!({"status": "approved", "operation": operation,
                                  "request": request, "use_before": use_before});
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            assert_eq!(answer.json(), expected);
        } else {
            refused(&answer, StatusCode::CONFLICT, "decided");
            assert!(answer.body.contains("denied"), "{}", answer.body);
        }
    }
}
