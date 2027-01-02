//! Trusted apps with the role `launcher`.

use axum::http::StatusCode;
use sqlx::{PgConnection, Postgres, Transaction};
use tokio::sync::Notify;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TrustedAppKey, hold_write_lock};
use warden_broker_proto::{AppRole, Window};

mod asking;
mod asks;
mod devices;
mod endings;
mod enrolment;
mod git;
mod github;
mod kinds;
mod launches;
mod ledger;
mod left;
mod left_pages;
mod lookups;
mod never_ask;
mod push;
mod read;
mod reduce;
mod ringing;
mod rules;
mod scenes;
mod services;
mod signing;
mod ssh;

/// The agent that asks to trust an app.
const AGENT: &str = "build-agent";

/// A broker with the agent [`AGENT`] and the app `desk-app`, which is a launcher for an hour.
async fn with_launcher() -> (TestBroker, TrustedAppKey) {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trusted(&broker, &app, AppRole::Launcher).await;
    (broker, app)
}

/// Fail if a launch of an app is open and ended for good, or neither: what finds launches goes by
/// `is_open`, and what judges them by `proxy_closed`.
async fn open_means_not_closed(broker: &TestBroker) {
    let agreeing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_launches l WHERE l.launcher_app IS NOT NULL
             AND l.is_open = EXISTS (SELECT 1 FROM proxy_closed c
                 WHERE (c.principal, c.generation) = (l.principal, l.generation))",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(agreeing, 0);
}

/// What `call` gives if it waits for the write lock while `secs` pass on the broker's clock.
async fn delayed<T>(broker: &TestBroker, secs: i64, call: impl Future<Output = T>) -> T {
    overtaken(broker, call, async |_| broker.clock.advance(secs)).await
}

/// What `call` gives if it waits for the write lock while the operator of the host makes `change`,
/// which is committed before `call` goes on.
async fn overtaken<T>(
    broker: &TestBroker,
    call: impl Future<Output = T>,
    change: impl AsyncFnOnce(&mut PgConnection),
) -> T {
    let mut lock = lock_when_idle(broker).await;
    let passing = async {
        until_waiting(&mut lock, 1).await;
        change(&mut lock).await;
        lock.commit().await.unwrap();
    };
    let (done, ()) = tokio::join!(call, passing);
    done
}

/// Take the write lock once the broker has nothing under way in the background. Who waits for the
/// lock after this is a call of the test: the entry for a ring is written after the answer, and
/// would wait in line as one of them.
async fn lock_when_idle(broker: &TestBroker) -> Transaction<'static, Postgres> {
    rules::rung_in_the_end(broker).await;
    hold_write_lock(broker.operator()).await
}

/// Return once `count` calls wait for the write lock, which the transaction of `lock` has.
async fn until_waiting(lock: &mut PgConnection, count: i64) {
    let waiting = "SELECT count(*) FROM pg_locks held JOIN pg_locks waits
                       USING (locktype, database, classid, objid, objsubid)
                   WHERE held.pid = pg_backend_pid() AND held.granted AND NOT waits.granted";
    within_hang("calls waiting for the write lock", async {
        while sqlx::query_scalar::<_, i64>(waiting)
            .fetch_one(&mut *lock)
            .await
            .unwrap()
            < count
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// What `first` and `second` give if both have to wait for the write lock, and `first` was there
/// first: the database gives it to them in that order.
async fn in_line<A, B>(
    broker: &TestBroker,
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> (A, B) {
    let mut lock = lock_when_idle(broker).await;
    let first_waits = Notify::new();
    let after_it = async {
        first_waits.notified().await;
        second.await
    };
    let passing = async {
        until_waiting(&mut lock, 1).await;
        first_waits.notify_one();
        until_waiting(&mut lock, 2).await;
        lock.commit().await.unwrap();
    };
    let (first, second, ()) = tokio::join!(first, after_it, passing);
    (first, second)
}

/// Trust `app` as `role` for an hour.
async fn trust(broker: &TestBroker, app: &TrustedAppKey, role: AppRole) {
    let (_, token) = broker
        .create_request(AGENT, app.ask(role, Window::H1))
        .await;
    let approved = broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
}

/// As [`trust`] for an app that has no such role, without asking the owner for it.
async fn trusted(broker: &TestBroker, app: &TrustedAppKey, role: AppRole) {
    app.store_trust(broker, AGENT, (&[role], Window::H1)).await;
}
