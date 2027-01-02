//! What registrations can have the secret backend read, at once and over time.

use std::pin::pin;
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use warden_broker::load::{LOOKUPS, LOOKUPS_PER_APP, RECENT_LOOKUPS};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::wait::{HANG, pass, within_hang};

use super::*;

/// Wait until the backend was asked for `count` items by name.
async fn until_read(broker: &TestBroker, count: usize) {
    within_hang("reads of the backend", async {
        while broker.backend.policy_reads() < count {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// The ID of the only trusted app.
async fn the_app(broker: &TestBroker) -> Id {
    let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    id.parse().unwrap()
}

/// Whether they are of one generation or of several: each could have the backend read.
#[tokio::test]
async fn registrations_at_once_read_the_backend_at_most_twice() {
    for is_same in [false, true] {
        let broker = TestBroker::new().await;
        store_service(&broker, "monitor");
        let entries = json!([service(PROJECT, "monitor", "GET")]);
        let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
        let one = launcher.registration(&Id::random());
        let bodies: Vec<Value> = (0..8)
            .map(|_| {
                if is_same {
                    one.clone()
                } else {
                    launcher.registration(&Id::random())
                }
            })
            .collect();
        let held = broker.backend.hold_policy_reads();
        let mut answers: FuturesUnordered<_> = bodies
            .iter()
            .map(|body| launcher.post(REGISTER, body))
            .collect();
        for _ in LOOKUPS_PER_APP..bodies.len() {
            let next = within_hang("a refusal while the backend is slow", answers.next()).await;
            refused(&next.unwrap(), StatusCode::TOO_MANY_REQUESTS, "busy");
        }
        assert_eq!(broker.backend.policy_reads(), LOOKUPS_PER_APP);
        nothing_is_registered(&broker).await;

        drop(held);
        let mut statuses: Vec<StatusCode> = answers.map(|answer| answer.status).collect().await;
        statuses.sort();
        let other = if is_same {
            StatusCode::CONFLICT
        } else {
            StatusCode::OK
        };
        assert_eq!(statuses, [StatusCode::OK, other]);
        // The places are free again.
        reachable(&register(&launcher).await);
    }
}

#[tokio::test]
async fn all_apps_together_read_the_backend_at_most_four_times() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    let entries = json!([service(PROJECT, "monitor", "GET")]);
    let mut launchers = Vec::new();
    for name in ["desk-app", "other-app", "third-app"] {
        launchers.push(TestLauncher::stored(&broker, name, &entries).await);
    }
    let held = broker.backend.hold_policy_reads();
    let mut answers: FuturesUnordered<_> = launchers
        .iter()
        .flat_map(|launcher| [launcher; LOOKUPS_PER_APP])
        .map(register)
        .collect();
    for _ in LOOKUPS..launchers.len() * LOOKUPS_PER_APP {
        let next = within_hang("a refusal while the backend is slow", answers.next()).await;
        refused(&next.unwrap(), StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    assert_eq!(broker.backend.policy_reads(), LOOKUPS);
    drop(held);
    while let Some(answer) = answers.next().await {
        reachable(&answer);
    }
}

/// Neither leaves a launch behind that would count.
#[tokio::test]
async fn failed_and_abandoned_registrations_count_for_the_time_of_a_lease() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    let entries = json!([service(PROJECT, "monitor", "GET")]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let app = the_app(&broker).await;
    let lookups = &broker.api_load().lookups;
    for _ in 2..RECENT_LOOKUPS {
        drop(lookups.begin(&app, broker.clock.now()).unwrap());
    }

    broker.backend.set_api_outage(Some("connect down"));
    let failed = register(&launcher).await;
    refused(&failed, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    broker.backend.set_api_outage(None);

    let held = broker.backend.hold_policy_reads();
    let reads = broker.backend.policy_reads();
    tokio::select! {
        biased;
        answer = register(&launcher) => panic!("answered: {}", answer.status),
        () = until_read(&broker, reads + 1) => {}
    }
    drop(held);

    for secs in [0, LEASE - 1] {
        broker.clock.advance(secs);
        let answer = register(&launcher).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    assert_eq!(broker.backend.policy_reads(), reads + 1);
    nothing_is_registered(&broker).await;

    // Another app has its own count.
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
    reachable(&register(&other).await);
    broker.clock.advance(1);
    reachable(&register(&launcher).await);
}

/// Services, targets and the signer are read side by side, so that none of them has only what the
/// others leave of the 20 seconds. Together they are still 8 at a time.
#[tokio::test]
async fn the_kinds_are_looked_up_side_by_side() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    store_target(&broker, target("build", "192.0.2.30", 22));
    let mut entries = commits_in(&[PROJECT]);
    entries.as_array_mut().unwrap().extend([
        service(PROJECT, "monitor", "GET"),
        ssh(PROJECT, "build", "backup"),
    ]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let held = broker.backend.hold_policy_reads();
    let signer = broker.backend.hold_next_commit_signing_read();
    let (answer, ()) = tokio::join!(register(&launcher), async {
        until_read(&broker, 2).await;
        within_hang("the read of the signer", async {
            while broker.backend.commit_signing_reads() < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        drop((held, signer));
    });
    assert_eq!(reachable(&answer)["ssh"].as_array().unwrap().len(), 1);

    let many: Vec<Value> = (0..20)
        .flat_map(|n| {
            [
                service(PROJECT, &format!("service-{n}"), "GET"),
                ssh(PROJECT, &format!("target-{n}"), "backup"),
            ]
        })
        .collect();
    launcher.enrol(&json!(many)).await;
    let reads = broker.backend.policy_reads();
    let held = broker.backend.hold_policy_reads();
    let (answer, ()) = tokio::join!(register(&launcher), async {
        until_read(&broker, reads + 8).await;
        // Whatever else could begin does so before the time is over.
        pass(Duration::from_secs(20)).await;
    });
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    assert_eq!(broker.backend.policy_reads(), reads + 8);
    drop(held);
}

/// A backend that hangs holds neither the launcher nor its places for good.
#[tokio::test]
async fn lookups_that_take_20_seconds_are_given_up() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    let entries = json!([service(PROJECT, "monitor", "GET")]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let held = broker.backend.hold_policy_reads();
    let (second, rounding) = (Duration::from_secs(1), Duration::from_millis(2));
    let limit = 20 * second;
    // From here on time passes only as this test says: tokio does not move a paused clock by
    // itself while blocking work runs. If the answer never comes, the work gives up after `HANG`,
    // and `within_hang` fails the test.
    tokio::time::pause();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let frozen = tokio::task::spawn_blocking(move || released.recv_timeout(HANG));
    let asked = tokio::time::Instant::now();
    let mut answer = pin!(register(&launcher));
    tokio::select! {
        biased;
        _ = &mut answer => panic!("answered while the backend hangs"),
        () = until_read(&broker, 1) => {}
    }
    // Timers have a resolution of a millisecond.
    tokio::time::advance(19 * second + rounding).await;
    // The answer goes on being asked for while the database is.
    tokio::select! {
        biased;
        _ = &mut answer => panic!("given up before 20 seconds"),
        () = nothing_is_registered(&broker) => {}
    }
    tokio::time::advance(second).await;
    let answer = within_hang("the answer after 20 seconds", answer).await;
    // A longer limit is only reached once the clock moves by itself again.
    let waited = asked.elapsed();
    assert!(waited <= limit + rounding, "{waited:?}");
    drop(release);
    assert!(frozen.await.unwrap().is_err());
    tokio::time::resume();
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    nothing_is_registered(&broker).await;
    drop(held);
    reachable(&register(&launcher).await);
}
