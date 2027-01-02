//! How long a request waits, and how one ends that nobody waits for any more.

use std::time::Duration;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::{Clock as _, FAR_FUTURE, RequestError, Requests, sweep_loop};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{FakeBackend, TestBroker};
use warden_broker_proto::{CreatedResponse, Id, RequestStatus, Window};

use super::{
    agent, assertion, create_notified, grant_for, harness, pi_request, row_count, wait_for,
};
use crate::common::still::StillClock;

/// Have the time that listening is measured with pass. Needs a [`StillClock`].
async fn pass(secs: u64) {
    tokio::time::advance(Duration::from_secs(secs)).await;
}

/// Stop the clock and make the first check, as the sweep does when the server starts.
async fn start_sweeping(requests: &Requests) -> StillClock {
    let still = StillClock::new();
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
    still
}

/// Have that time pass while the sweep runs every 15 seconds, as in the server. Returns how
/// many requests it cancelled.
async fn pass_sweeping(requests: &Requests, secs: u64) -> usize {
    let mut cancelled = 0;
    let mut left = secs;
    while left > 0 {
        let step = left.min(15);
        pass(step).await;
        cancelled += requests.cancel_unheard().await.unwrap();
        left -= step;
    }
    cancelled
}

async fn pending() -> (TestBroker, CreatedResponse, String) {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let (created, token) = pending_on(&broker).await;
    (broker, created, token)
}

/// A new request of `bot`, for which none may wait yet.
async fn pending_on(broker: &TestBroker) -> (CreatedResponse, String) {
    let request = TestBroker::pi_request("restart the backup job", Window::M15);
    broker.create_request("bot", request).await
}

async fn status(requests: &Requests, id: &Id) -> RequestStatus {
    let read = requests.status(&agent("bot"), id, Duration::ZERO).await;
    read.unwrap()
}

#[tokio::test]
async fn waits_as_long_as_configured() {
    let mut h = harness().await;
    for (configured, secs) in [(None, 1800), (Some(60), 60)] {
        if let Some(configured) = configured {
            h.requests = h.requests.clone().with_pending_secs(configured);
        }
        let (created, token) = create_notified(&h, "bot", pi_request()).await;
        assert_eq!(created.expires_at, Some(h.clock.now() + secs));
        let mut rx = h.requests.bus().subscribe();

        h.clock.advance(secs - 1);
        assert_eq!(h.requests.sweep_expired().await.unwrap(), 0);
        assert_eq!(
            status(&h.requests, &created.id).await,
            RequestStatus::Pending
        );

        h.clock.advance(1);
        assert_eq!(h.requests.sweep_expired().await.unwrap(), 1);
        wait_for(&mut rx, &created.id).await;
        assert_eq!(
            status(&h.requests, &created.id).await,
            RequestStatus::Expired
        );
        assert_eq!(h.requests.sweep_expired().await.unwrap(), 0);
        assert!(matches!(
            h.requests.pending_for_token(&token).await,
            Err(RequestError::NotFound)
        ));
    }
}

#[tokio::test]
async fn ends_when_the_last_listener_leaves() {
    const WHY: &str =
        "The command stopped waiting, or lost contact with warden, before you answered.";
    let (broker, created, token) = pending().await;
    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    let first = requests.listen(&created.id).await;
    let second = requests.listen(&created.id).await;
    drop(first);
    assert_eq!(pass_sweeping(requests, 121).await, 0);
    assert_eq!(status(requests, &created.id).await, RequestStatus::Pending);

    drop(second);
    assert_eq!(pass_sweeping(requests, 110).await, 0);
    assert_eq!(pass_sweeping(requests, 10).await, 1);
    assert_eq!(
        status(requests, &created.id).await,
        RequestStatus::Cancelled
    );
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
    let events = broker.audit_events("request_ended").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], created.id.as_str());
    assert_eq!(events[0]["by"], "caller timeout");

    // History, the approval link, and a page of it that was open already.
    let history = broker.get("/history").await;
    assert!(history.body.contains(WHY), "{}", history.body);
    let page = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(page.body.contains(WHY), "{}", page.body);
    for answer in [
        broker.begin_approval(&token, Window::M15).await,
        broker.deny(&token).await,
    ] {
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        assert!(answer.body.contains(WHY), "{}", answer.body);
    }
}

/// Three requests that `bot` made together.
async fn pending_set() -> (TestBroker, String, [Id; 3]) {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let secret = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(secret, "not-a-real-secret");
    let needs = ["/one", "/two", "/three"].map(|path| {
        let request = TestBroker::api_request("github", "nightly run", Window::M15);
        let mut need = json!({"access": request.access, "secs": 900});
        need["access"]["path_prefix"] = json!(path);
        need
    });
    let body = json!({"goal": "nightly run", "needs": needs});
    let asked = broker
        .api_post_json(&key, "/v1/permissions/request", &body)
        .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let answer = asked.json();
    let ids = [0, 1, 2].map(|at| {
        let id = answer["results"][at]["id"].as_str().unwrap();
        id.parse().unwrap()
    });
    (broker, key, ids)
}

async fn withdraw(broker: &TestBroker, key: &str, id: &Id) {
    let cancel = format!("/v1/requests/{id}/cancel");
    let withdrawn = broker.api_post(key, &cancel).await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_client_that_waits_for_one_of_a_set_keeps_all_of_it() {
    let (broker, key, ids) = pending_set().await;
    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    // As the CLI waits: for one after the other.
    drop(requests.listen(&ids[0]).await);
    withdraw(&broker, &key, &ids[0]).await;
    let second = requests.listen(&ids[1]).await;
    assert_eq!(pass_sweeping(requests, 135).await, 0);
    for id in &ids[1..] {
        assert_eq!(status(requests, id).await, RequestStatus::Pending);
    }

    drop(second);
    assert_eq!(pass_sweeping(requests, 110).await, 0);
    assert_eq!(pass_sweeping(requests, 10).await, 2);
    let events = broker.audit_events("request_ended").await;
    let mut ended: Vec<&str> = events.iter().map(|e| e["id"].as_str().unwrap()).collect();
    let mut expected = [ids[1].as_str(), ids[2].as_str()];
    ended.sort_unstable();
    expected.sort_unstable();
    assert_eq!(ended, expected);
    for event in &events {
        assert_eq!(event["by"], "caller timeout");
    }
    for id in &ids {
        assert_eq!(status(requests, id).await, RequestStatus::Cancelled);
    }
}

/// Also when the one that was waited for has ended since.
#[tokio::test]
async fn a_set_that_was_listened_to_is_listened_to_as_one_after_a_restart() {
    let (broker, key, ids) = pending_set().await;
    drop(broker.state().requests.listen(&ids[0]).await);
    withdraw(&broker, &key, &ids[0]).await;
    let broker = broker.restart().await;
    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    // Nobody waits for it again.
    assert_eq!(pass_sweeping(requests, 110).await, 0);
    assert_eq!(pass_sweeping(requests, 10).await, 2);
    assert_eq!(broker.audit_events("request_ended").await.len(), 2);
}

#[tokio::test]
async fn a_set_that_nobody_listened_to_waits_until_its_deadline() {
    let (broker, _, ids) = pending_set().await;
    let broker = broker.restart().await;
    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    assert_eq!(pass_sweeping(requests, 300).await, 0);
    for id in &ids {
        assert_eq!(status(requests, id).await, RequestStatus::Pending);
    }
}

/// The owner had their time and did not answer, so it is not the command's end that counts.
#[tokio::test]
async fn one_whose_time_was_over_is_left_to_expire() {
    let (broker, created, _) = pending().await;
    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    drop(requests.listen(&created.id).await);
    broker.clock.advance(1800);
    assert_eq!(pass_sweeping(requests, 121).await, 0);
    assert_eq!(requests.sweep_expired().await.unwrap(), 1);
    assert_eq!(status(requests, &created.id).await, RequestStatus::Expired);
    assert_eq!(broker.audit_events("expired").await.len(), 1);
    assert_eq!(broker.audit_events("request_ended").await.len(), 0);
}

/// What happens to a request before the check for listeners.
enum Step {
    ListenAndLeave,
    ReadStatus,
    Pass(u64),
}

#[tokio::test]
async fn only_a_listener_keeps_a_request_that_was_listened_to() {
    use Step::{ListenAndLeave, Pass, ReadStatus};
    let cases: [(&str, &[Step], RequestStatus); 3] = [
        (
            "a returning listener keeps it",
            &[ListenAndLeave, Pass(110), ListenAndLeave, Pass(110)],
            RequestStatus::Pending,
        ),
        (
            "a plain status read does not keep it",
            &[ListenAndLeave, Pass(110), ReadStatus, Pass(10)],
            RequestStatus::Cancelled,
        ),
        (
            "one never listened to waits until its deadline",
            &[ReadStatus, Pass(1800)],
            RequestStatus::Pending,
        ),
    ];
    let broker = quiet(TestBroker::new()).await;
    broker.add_agent("bot").await;
    let requests = &broker.state().requests;
    for (case, steps, expected) in cases {
        let (created, token) = pending_on(&broker).await;
        let _still = start_sweeping(requests).await;
        for step in steps {
            match step {
                ListenAndLeave => drop(requests.listen(&created.id).await),
                ReadStatus => drop(status(requests, &created.id).await),
                Pass(secs) => drop(pass_sweeping(requests, *secs).await),
            }
        }
        assert_eq!(status(requests, &created.id).await, expected, "{case}");
        // The next case begins with no request that waits.
        if expected == RequestStatus::Pending {
            let denied = broker.deny(&token).await;
            assert_eq!(denied.status, StatusCode::OK, "{case}: {}", denied.body);
        }
    }
}

/// Why no client could be heard for a while.
#[derive(Debug, Clone, Copy)]
enum Deaf {
    /// The database does not have this table for now.
    Without(&'static str),
    /// Every signed call is refused.
    ClockWrong,
    /// Nor does the sweep run: it is stuck, or the whole process is suspended.
    StoodStill,
}

/// It ends about when the quiet time would, so a client that tried all the time had no
/// chance to come back.
#[tokio::test]
async fn time_in_which_no_client_could_be_heard_is_not_silence() {
    let broker = quiet(TestBroker::new()).await;
    broker.add_agent("bot").await;
    let requests = &broker.state().requests;
    for deaf in [
        Deaf::Without("requests"),
        Deaf::Without("agent_nonces"),
        Deaf::ClockWrong,
        Deaf::StoodStill,
    ] {
        // The request of the round before was cancelled at its end.
        let (created, _) = pending_on(&broker).await;
        let rename = async |from: &str, to: &str| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            let sql = sqlx::AssertSqlSafe(sql);
            sqlx::raw_sql(sql)
                .execute(&broker.state().pool)
                .await
                .unwrap();
        };
        let _still = StillClock::new();
        drop(requests.listen(&created.id).await);
        assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
        let now = broker.clock.now();
        match deaf {
            Deaf::Without(table) => rename(table, "away").await,
            Deaf::ClockWrong => broker.clock.set(FAR_FUTURE),
            Deaf::StoodStill => pass(119).await,
        }
        if !matches!(deaf, Deaf::StoodStill) {
            for _ in 0..7 {
                pass(17).await;
                let swept = requests.cancel_unheard().await;
                assert!(!matches!(swept, Ok(1..)), "{deaf:?}: {swept:?}");
            }
        }
        match deaf {
            Deaf::Without(table) => rename("away", table).await,
            Deaf::ClockWrong => broker.clock.set(now),
            Deaf::StoodStill => {}
        }
        assert_eq!(pass_sweeping(requests, 1).await, 0, "{deaf:?}");
        assert_eq!(
            status(requests, &created.id).await,
            RequestStatus::Pending,
            "{deaf:?}"
        );
        // All of it counts again from then on.
        assert_eq!(pass_sweeping(requests, 120).await, 1, "{deaf:?}");
    }
}

/// Only the next start needs what could not be stored.
#[tokio::test]
async fn a_wait_that_cannot_be_recorded_counts_all_the_same() {
    let (broker, created, _) = pending().await;
    let requests = &broker.state().requests;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE UPDATE ON requests
         FOR EACH ROW WHEN (NEW.listened) EXECUTE FUNCTION test_refuse()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let _still = start_sweeping(requests).await;
    let listening = requests.listen(&created.id).await;
    assert_eq!(pass_sweeping(requests, 135).await, 0);
    drop(listening);
    assert_eq!(pass_sweeping(requests, 120).await, 1);
}

/// The process stood still before it could make its first check.
#[tokio::test]
async fn time_before_the_first_check_is_not_silence() {
    let (broker, created, _) = pending().await;
    let requests = &broker.state().requests;
    let _still = StillClock::new();
    drop(requests.listen(&created.id).await);
    pass(121).await;
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
    assert_eq!(pass_sweeping(requests, 120).await, 1);
}

/// It neither holds up the others nor gives them, or itself, more time.
#[tokio::test]
async fn a_cancellation_that_fails_is_tried_again_at_the_next_check() {
    let (broker, _, _) = pending().await;
    broker.add_agent("other").await;
    let request = TestBroker::pi_request("read the disk usage", Window::M15);
    broker.create_request("other", request).await;
    let pool = &broker.state().pool;
    // Whichever is cancelled first is refused, once: a sequence is not rolled back.
    sqlx::raw_sql(
        "CREATE SEQUENCE cancellations;
         CREATE FUNCTION refuse_first() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF nextval('cancellations') = 1 THEN RAISE EXCEPTION 'refused'; END IF;
             RETURN NEW;
         END $$;
         CREATE TRIGGER refuse BEFORE UPDATE ON requests
         FOR EACH ROW WHEN (NEW.status = 'cancelled') EXECUTE FUNCTION refuse_first()",
    )
    .execute(pool)
    .await
    .unwrap();
    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM requests")
        .fetch_all(pool)
        .await
        .unwrap();
    for id in ids {
        drop(requests.listen(&id.parse().unwrap()).await);
    }
    assert_eq!(pass_sweeping(requests, 120).await, 1);
    assert_eq!(requests.cancel_unheard().await.unwrap(), 1);
}

/// As when a client's connection is lost: its call is dropped halfway.
#[tokio::test]
async fn a_long_poll_listens_until_it_is_dropped_and_the_sweep_ends_the_request() {
    let (broker, created, _) = pending().await;
    let requests = broker.state().requests.clone();
    let requests = requests.with_unheard_after(Duration::ZERO);
    let poll = {
        let (requests, id) = (requests.clone(), created.id.clone());
        let wait = Duration::from_secs(30);
        tokio::spawn(async move { requests.status(&agent("bot"), &id, wait).await })
    };
    within_hang("the long poll listening", async {
        loop {
            let listened: bool = sqlx::query_scalar("SELECT listened FROM requests WHERE id = $1")
                .bind(created.id.as_str())
                .fetch_one(&broker.state().pool)
                .await
                .unwrap();
            if listened {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);

    poll.abort();
    assert!(poll.await.unwrap_err().is_cancelled());
    let mut rx = requests.bus().subscribe();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let every = Duration::from_millis(10);
    let sweeper = tokio::spawn(sweep_loop(requests.clone(), every, stopped));
    // The end of the owner's notification is on the bus too, maybe only now.
    let ended = loop {
        wait_for(&mut rx, &created.id).await;
        let status = status(&requests, &created.id).await;
        if status != RequestStatus::Pending {
            break status;
        }
    };
    assert_eq!(ended, RequestStatus::Cancelled);
    stop.send(true).unwrap();
    within_hang("the sweeper stopping", sweeper).await.unwrap();
}

#[tokio::test]
async fn restart_begins_the_period_again() {
    let (broker, created, _) = pending().await;
    let listening = broker.state().requests.listen(&created.id).await;
    broker.add_agent("other").await;
    let request = TestBroker::pi_request("read the disk usage", Window::M15);
    let (never_listened, _) = broker.create_request("other", request).await;
    let still = StillClock::new();
    pass(121).await;
    // A restart waits on timers, which a clock that stands still would not end.
    drop(still);
    let broker = broker.restart().await;
    drop(listening);

    let requests = &broker.state().requests;
    let _still = start_sweeping(requests).await;
    assert_eq!(pass_sweeping(requests, 110).await, 0);
    assert_eq!(pass_sweeping(requests, 10).await, 1);
    assert_eq!(
        status(requests, &created.id).await,
        RequestStatus::Cancelled
    );
    let other = requests
        .status(&agent("other"), &never_listened.id, Duration::ZERO)
        .await;
    assert_eq!(other.unwrap(), RequestStatus::Pending);
}

#[tokio::test]
async fn approval_and_abandonment_have_one_winner() {
    let mut h = harness().await;
    h.requests = h.requests.clone().with_unheard_after(Duration::ZERO);
    let mut grants = 0;
    for round in 0..20 {
        // Past the limit on new requests.
        h.clock.advance(600);
        let (created, token) = create_notified(&h, "bot", pi_request()).await;
        drop(h.requests.listen(&created.id).await);
        let (grant, assertion) = (grant_for(&h, Window::M15), assertion(&h).await);
        let (approved, cancelled) = tokio::join!(
            h.requests
                .mark_approved(&token, Window::M15, grant, assertion, &[]),
            async {
                // The approval reads more first, so it gets a longer lead in each round.
                for _ in 0..round * 10 {
                    tokio::task::yield_now().await;
                }
                h.requests.cancel_unheard().await
            },
        );
        match status(&h.requests, &created.id).await {
            RequestStatus::Approved(_) => {
                approved.unwrap();
                assert_eq!(cancelled.unwrap(), 0);
                grants += 1;
            }
            RequestStatus::Cancelled => {
                assert!(matches!(approved, Err(RequestError::AlreadyDecided)));
                assert_eq!(cancelled.unwrap(), 1);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(row_count(&h.pool, "grants").await, grants);
    }
}
