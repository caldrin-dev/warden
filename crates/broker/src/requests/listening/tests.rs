use warden_broker_proto::Window;

use super::*;
use crate::test_wait::within_hang;
use crate::testkit::TestBroker;

/// A client comes back to a request that was found quiet, while the cancellation of another
/// one is held up.
#[tokio::test]
async fn a_waiter_that_returns_before_its_request_is_cancelled_keeps_it() {
    let broker = TestBroker::new().await;
    let mut requests = broker.state().requests.clone();
    requests.listening.after = Duration::ZERO;
    let mut ids = Vec::new();
    for agent in ["bot", "other"] {
        broker.add_agent(agent).await;
        let request = TestBroker::pi_request("restart the backup job", Window::M15);
        let (created, _) = broker.create_request(agent, request).await;
        drop(requests.listen(&created.id).await);
        ids.push(created.id);
    }
    let writing = begin(&requests.pool).await.unwrap();
    let sweeping = requests.clone();
    let sweeping = tokio::spawn(async move { sweeping.cancel_unheard().await });
    within_hang("the cancellation waiting for the write lock", async {
        let waits = "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' \
                     AND NOT granted \
                     AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))";
        while !sqlx::query_scalar::<_, bool>(waits)
            .fetch_one(&requests.pool)
            .await
            .unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await;

    // The one being cancelled does not let a waiter in until that is decided.
    let (mut first, mut second) = (
        Box::pin(requests.listen(&ids[0])),
        Box::pin(requests.listen(&ids[1])),
    );
    let (returned, _listening) = within_hang("one of the waiters", async {
        tokio::select! {
            guard = &mut first => (0, guard),
            guard = &mut second => (1, guard),
        }
    })
    .await;
    writing.rollback().await.unwrap();
    let cancelled = within_hang("the sweep", sweeping).await.unwrap();
    assert_eq!(cancelled.unwrap(), 1);
    for (index, id) in ids.iter().enumerate() {
        let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
            .bind(id.as_str())
            .fetch_one(&requests.pool)
            .await
            .unwrap();
        let expected = if index == returned {
            "pending"
        } else {
            "cancelled"
        };
        assert_eq!(status, expected);
    }
}

/// A client that was refused its wait for one of a set is there for all of it.
#[tokio::test]
async fn a_refused_wait_counts_for_the_set() {
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let unit = Unit {
        id: Id::random(),
        requests: vec![Id::random(), Id::random()],
    };
    drop(requests.listening.count(&unit));
    let quiet = || locked(&requests.listening.heard).by_id[&unit.id].quiet_since;
    let before = quiet();
    requests.refused_wait(&Id::random());
    assert_eq!(quiet(), before);
    requests.refused_wait(&unit.requests[1]);
    assert!(quiet() > before);
}

#[tokio::test]
async fn a_request_that_ended_otherwise_is_forgotten() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let mut requests = broker.state().requests.clone();
    requests.listening.after = Duration::ZERO;
    let request = TestBroker::pi_request("restart the backup job", Window::M15);
    let (created, token) = broker.create_request("bot", request).await;
    drop(requests.listen(&created.id).await);
    requests.deny(&token).await.unwrap();
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
    assert!(locked(&requests.listening.heard).by_id.is_empty());
    assert!(locked(&requests.listening.heard).units.is_empty());
    let status: String = sqlx::query_scalar("SELECT status FROM requests")
        .fetch_one(&requests.pool)
        .await
        .unwrap();
    assert_eq!(status, "denied");
}
