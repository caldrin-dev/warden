//! What a clock that is wrong leaves of an app's calls, and what is ended by one.

use warden_broker::requests::FAR_FUTURE;
use warden_broker::testkit::upstream::Scripted;

use super::super::github::{ISSUES, mints};
use super::board::{Asked, Cell};
use super::every_way::used;
use super::*;

/// That the approval of `operation` can still be used, once.
async fn is_sent(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    operation: &Id,
) {
    mints(broker, upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(broker, launch, operation, &issue("a new one")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let again = use_call(broker, launch, operation, &issue("a new one")).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(calls(upstream).len(), 1);
}

/// Every lease and every approval would be over by such a clock. Nothing is sent meanwhile, and what
/// was asked for and approved is still there once the clock is right.
#[tokio::test]
async fn an_unusable_clock_ends_nothing_wrongly() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let payload = issue("a new one");
    let approved = asked_until(State::Approved, &broker, &launch).await;
    let waiting = asked_until(State::Waiting, &broker, &launch).await;
    let before = [
        told(&broker, &launch, &approved).await,
        told(&broker, &launch, &waiting).await,
    ];
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let answer = use_call(&broker, &launch, &approved, &payload).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    let requests = &broker.state().requests;
    requests.sweep_expired().await.unwrap();
    assert_eq!(sweep(&broker).await, 0);
    assert_eq!(requests.cancel_unheard().await.unwrap(), 0);
    // The owner can still find it there and end it.
    let access = broker.get("/grants").await.body;
    let request = before[0]["request"].as_str().unwrap();
    assert!(access.contains(request), "{access}");

    broker.clock.set(now);
    let after = [
        told(&broker, &launch, &approved).await,
        told(&broker, &launch, &waiting).await,
    ];
    assert_eq!(after, before);
    assert!(broker.holds_calls());
    assert!(upstream.received().is_empty());
    is_sent(&broker, &upstream, &launch, &approved).await;
}

/// A restart ends what waits, as the broker does not hold it any more. It leaves an approval, as it
/// cannot tell whether that ended by itself before. The app has the bytes, so it can still use one
/// that did not.
#[tokio::test]
async fn a_restart_by_an_unusable_clock_leaves_an_approval_that_goes_on() {
    let (mut broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let approved = asked_until(State::Approved, &broker, &launch).await;
    let waiting = asked_until(State::Waiting, &broker, &launch).await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    broker = broker.restart().await;
    broker.clock.set(now);
    let status = told(&broker, &launch, &waiting).await;
    assert_eq!(status["ended"]["by"].as_str(), RESTARTED, "{status}");
    let status = told(&broker, &launch, &approved).await;
    assert_eq!(status["status"], "approved", "{status}");
    is_sent(&broker, &upstream, &launch, &approved).await;
}

/// What ends a call for good does so by such a clock too, though nobody can tell then which calls
/// ended by themselves before.
#[tokio::test]
async fn what_is_ended_by_an_unusable_clock_stays_ended() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (launcher, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = asking(Kind::Issue, &broker, &launch).await;
    // The first of each is looked at before a restart, and the second after it.
    let twice = [ENDINGS, ENDINGS];
    let each = twice.as_flattened();
    let wanted: Vec<_> = each
        .iter()
        .map(|(cause, _, _)| (State::Approved, Some(*cause)))
        .collect();
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    for ((cause, _, by), cell) in each.iter().zip(&cells) {
        end_at_wrong_time(*cause, &broker, cell).await;
        // A removed approver is on record at once. What status and History work out from the device
        // that is gone would say the same of a row that was left approved.
        if matches!(cause, Cause::DeviceRemoved | Cause::DeviceRemovedByCommand) {
            let (state, stored_by) = stored(&broker, &cell.asked.operation).await;
            assert_eq!((state.as_str(), stored_by.as_deref()), ("revoked", *by));
        }
    }
    broker.clock.set(now);
    let asked: Vec<_> = cells.into_iter().map(|cell| cell.asked).collect();
    let (before, after) = asked.split_at(ENDINGS.len());
    let mut failed = Failed::default();
    stay_ended(&broker, before, "not restarted", &mut failed).await;
    // A restart with the right time after that is not what ended them.
    let broker = broker.restart().await;
    stay_ended(&broker, after, "restarted", &mut failed).await;
    assert!(upstream.received().is_empty());
    failed.report();
}

/// What ends a call for good, what a use of it gets then, and what ended it.
const ENDINGS: [(Cause, (u16, &str), Option<&str>); 6] = [
    (Cause::Cancelled, ENDED, AGENT),
    (Cause::Revoked, ENDED, OWNER),
    (Cause::LaunchClosed, OVER, CLOSED),
    (Cause::AppRemovedByCommand, OVER, CLOSED),
    (Cause::DeviceRemoved, ENDED, NO_APPROVER),
    (Cause::DeviceRemovedByCommand, ENDED, NO_APPROVER),
];

/// That each of `all`, in the order of [`ENDINGS`], ended by what those say. Adds what did not to
/// `failed`.
async fn stay_ended(broker: &TestBroker, all: &[Asked], when: &str, failed: &mut Failed) {
    let pages = &told::Pages::of_calls(broker).await;
    let checks = ENDINGS.iter().zip(all);
    let checks = checks.map(|((cause, (status, code), by), asked)| {
        let stays = async move {
            let answer = used(broker, asked).await;
            refused(&answer, StatusCode::from_u16(*status).unwrap(), code);
            // An app that is gone is told only that its launch is over.
            if *cause != Cause::AppRemovedByCommand {
                let said = told(broker, &asked.launch, &asked.operation).await;
                assert_eq!(said["ended"]["by"].as_str(), *by, "{said}");
            }
            let (entry, by) = (pages.entry(&asked.app), by.unwrap());
            assert!(entry.contains(&format!("· {by}</span>")), "{entry}");
            assert!(!entry.contains("broker restarted"), "{entry}");
        };
        (format!("{cause:?}, {when}"), stays)
    });
    failed.look_at(checks.collect()).await;
}

/// Have `cause` end the call of `cell`. Nothing is asked of the broker that needs a usable clock.
async fn end_at_wrong_time(cause: Cause, broker: &TestBroker, cell: &Cell<'_>) {
    let (launch, operation) = cell.asked.named();
    let named = json!({"generation": launch.generation, "operation": operation});
    let answer = match cause {
        Cause::Cancelled => launch.post(broker, "/v1/launch/cancel", &named).await,
        Cause::LaunchClosed => {
            let end = json!({"generation": launch.generation});
            launch.post(broker, "/v1/launch/close", &end).await
        }
        Cause::Revoked => {
            let path = format!("/requests/{}/revoke", cell.asked.request);
            broker.post_json(&path, &json!({})).await
        }
        Cause::DeviceRemoved | Cause::DeviceRemovedByCommand => {
            end_approver(cause, broker, cell.approver.as_ref()).await;
            return;
        }
        _ => {
            let (pool, now) = (&broker.state().pool, broker.clock.now());
            let removed = remove_app(pool, cell.launcher.name(), None, now).await;
            assert!(removed.is_ok());
            return;
        }
    };
    assert!(answer.status.is_success(), "{}", answer.body);
}
