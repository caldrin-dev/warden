//! The approval of a call is spent once, for the bytes that it was given for, and only while all that
//! it rests on still holds. What refuses it leaves it as it is.

use warden_broker::github_app::GithubApi;
use warden_broker::operation::{
    Answer as _, Budget, Dispatch, Error, Ledger, Sent, Status, Unspent,
};
use warden_broker::testkit::HandedOver;
use warden_broker_proto::operation::{Operation, Principal, Request, Transport};

use super::super::super::super::super::{in_line, overtaken};
use super::changed::remove;
use super::*;

/// What the ledger has of a call: its phase, whether it is stopped, when it was used and for what.
type Row = (String, bool, Option<i64>, Option<String>);

async fn row(broker: &TestBroker, handed: &HandedOver) -> Row {
    sqlx::query_as(
        "SELECT phase, stopped, used_at, budget FROM proxy_operations WHERE operation = $1",
    )
    .bind(handed.op.scope().operation.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap()
}

/// The row of a call that can still be sent.
fn unused() -> Row {
    ("approved".to_owned(), false, None, None)
}

/// The entries of the audit log that say that a call was spent.
async fn uses(broker: &TestBroker) -> usize {
    let entries = broker.audit_events("proxy_operation").await;
    let spent = entries.iter().filter(|e| e["outcome"] == "consumed");
    spent.count()
}

/// Ask for a call of `launch`, and hand over its bytes while it waits. Also returns the owner's link.
async fn waits(
    broker: &TestBroker,
    launcher: &TestLauncher<'_>,
    launch: &TestLaunch,
) -> (HandedOver, String) {
    let payload = issue("a new one");
    let asked = launch.asking(broker, &payload).await;
    let before = broker.capture.rung().len();
    let (operation, ..) = waiting(&create(broker, launch, &asked).await);
    until_rung(broker, before + 1).await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    let handed = launcher.hand_over(launch, &operation, &asked.call, &payload);
    (handed.await, link)
}

/// Hand over a call of `launch` that the owner approved.
async fn approved(
    broker: &TestBroker,
    launcher: &TestLauncher<'_>,
    launch: &TestLaunch,
) -> HandedOver {
    let (handed, link) = waits(broker, launcher, launch).await;
    approve(broker, &link).await;
    assert_eq!(row(broker, &handed).await, unused());
    handed
}

/// Why nothing was spent.
#[track_caller]
fn why(what: &str, spent: Result<Dispatch<'_>, Error>) -> Unspent {
    match spent {
        Err(Error::Unspent(why)) => why,
        Err(e) => panic!("{what}: {e:?}"),
        Ok(_) => panic!("{what}: spent"),
    }
}

/// That `handed` is refused for `expected`, and that this changes nothing.
async fn refused_as(broker: &TestBroker, what: &str, handed: &HandedOver, expected: Unspent) {
    let before = (row(broker, handed).await, uses(broker).await);
    assert_eq!(why(what, handed.spend(broker).await), expected, "{what}");
    let after = (row(broker, handed).await, uses(broker).await);
    assert_eq!(after, before, "{what}");
}

#[tokio::test]
async fn an_approval_is_spent_once() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let handed = approved(&broker, &launcher, &launch).await;
    let now = broker.clock.now();
    let dispatch = handed.spend(&broker).await.unwrap();
    let used = (
        "consumed".to_owned(),
        false,
        Some(now),
        Some("github".to_owned()),
    );
    assert_eq!(row(&broker, &handed).await, used);
    assert_eq!(uses(&broker).await, 1);
    // Whether it was sent is not known, so it cannot be used again, also if it never was.
    drop(dispatch);
    broker.clock.advance(1);
    refused_as(&broker, "used", &handed, Unspent::Used).await;
    assert_eq!(row(&broker, &handed).await, used);
}

/// What is spent goes through the same steps as the call of an agent.
#[tokio::test]
async fn a_spent_call_is_sent_while_its_project_may_ask_for_it() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    for is_withdrawn in [false, true] {
        let broker = scenes.next().await;
        let launcher = launcher.on(&broker);
        let handed = approved(&broker, &launcher, &launch).await;
        let dispatch = handed.spend(&broker).await.unwrap();
        if is_withdrawn {
            let other = json!([may_ask(PROJECT, "example/other", "issues:write")]);
            launcher.enrol(&other).await;
        }
        let live = async || Some(handed.live.clone());
        let mut is_sent = false;
        let send = async |guard: warden_broker::operation::Guard<'_>| {
            guard.before_send().await.unwrap();
            is_sent = true;
            Sent::Answered(201_u16)
        };
        let answer = dispatch.run(live, send).await;
        let status = Ledger::new(broker.state()).status(&handed.op).await;
        if is_withdrawn {
            assert!(matches!(answer, Err(Error::Refused)));
            assert!(!is_sent);
            assert_eq!(status.unwrap(), Some(Status::Uncertain));
        } else {
            assert_eq!(answer.unwrap().http_status(), 201);
            assert!(is_sent);
            assert_eq!(status.unwrap(), Some(Status::Completed));
        }
    }
}

/// All of it happens after the broker read what it needs to make the scope again.
#[tokio::test]
async fn a_call_is_not_spent_once_its_approval_does_not_hold() {
    use Unspent::{Ended, Late, LaunchOver, NotEnrolled};
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (launcher, _) = with_calls(&broker, "desk-app").await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    let mut broker = scenes.next().await;
    for (what, expected, is_kept) in [
        ("withdrawn", NotEnrolled, true),
        ("given again", NotEnrolled, true),
        ("narrowed", NotEnrolled, true),
        ("lapsed", LaunchOver, true),
        ("closed", LaunchOver, false),
        ("late", Late, true),
        ("cancelled", Ended, false),
        ("revoked", Ended, false),
        ("without the role", LaunchOver, false),
        ("removed", LaunchOver, false),
    ] {
        if what == "removed" {
            // Nothing else gives the app its role back.
            drop(broker);
            broker = scenes.next().await;
        }
        let launcher = launcher.on(&broker);
        let may = |repository, right| json!([may_ask(PROJECT, repository, right)]);
        // What the last one did to the app or to its launch is not why this one is refused.
        launcher
            .enrol(&may("example/service", "issues:write"))
            .await;
        let launch = launcher.register(&Id::random()).await;
        if what == "lapsed" {
            broker.clock.advance(LEASE - 1);
        }
        let handed = approved(&broker, &launcher, &launch).await;
        match what {
            "withdrawn" => launcher.enrol(&may("example/other", "issues:write")).await,
            "given again" => {
                launcher.enrol(&may("example/other", "issues:write")).await;
                launcher
                    .enrol(&may("example/service", "issues:write"))
                    .await;
            }
            "narrowed" => launcher.enrol(&may("example/service", "issues:read")).await,
            "lapsed" => broker.clock.advance(1),
            "closed" => close(&broker, &launch).await,
            "without the role" => remove(&broker, Some(AppRole::Launcher)).await,
            "removed" => remove(&broker, None).await,
            "late" => broker.clock.advance(LIVE_SECS),
            "cancelled" => {
                let operation = &handed.op.scope().operation;
                let answer = name_call(&broker, &launch, CANCEL, operation).await;
                assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            }
            _ => {
                let ledger = Ledger::new(broker.state());
                ledger.revoke(&handed.op).await.unwrap();
            }
        }
        assert_eq!(row(&broker, &handed).await == unused(), is_kept, "{what}");
        refused_as(&broker, what, &handed, expected).await;
        assert_eq!(uses(&broker).await, 0, "{what}");
    }
}

/// Each part of what let the project ask counts by itself. The operator's command changes the
/// revision with any of them, so these are written past it.
#[tokio::test]
async fn each_part_of_an_enrolment_is_compared() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    for change in [
        "UPDATE proxy_launcher_policy SET repository_id = 2002",
        "UPDATE proxy_launcher_policy
         SET permission = replace(permission, 'issues:write', 'issues:read')",
        "UPDATE proxy_operations SET revision = revision + 1",
    ] {
        let broker = scenes.next().await;
        let launcher = launcher.on(&broker);
        let handed = approved(&broker, &launcher, &launch).await;
        let changed = sqlx::query(change).execute(broker.operator()).await;
        assert_eq!(changed.unwrap().rows_affected(), 1, "{change}");
        refused_as(&broker, change, &handed, Unspent::NotEnrolled).await;
        assert_eq!(row(&broker, &handed).await, unused());
    }
}

/// The last second counts, and the first after it does not.
#[tokio::test]
async fn an_approval_can_be_spent_to_its_last_second() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let handed = approved(&broker, &launcher, &launch).await;
    broker.clock.advance(LIVE_SECS - 1);
    assert!(handed.spend(&broker).await.is_ok());
}

#[tokio::test]
async fn a_call_is_not_spent_before_it_is_approved() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (handed, link) = waits(&broker, &launcher, &launch).await;
    let early = why("waits", handed.spend(&broker).await);
    assert_eq!(early, Unspent::NotApproved);
    assert_eq!(stored(&broker).await, 0);
    // It still waits, and is worth as much as before.
    approve(&broker, &link).await;
    assert!(handed.spend(&broker).await.is_ok());
}

#[tokio::test]
async fn a_call_is_spent_by_its_own_launch_only() {
    let broker = TestBroker::new().await;
    let (stranger, strange) = with_calls(&broker, "other-app").await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let sibling = launcher.register(&Id::random()).await;
    let handed = approved(&broker, &launcher, &launch).await;

    let mut by_sibling = handed.clone();
    by_sibling.live.generation = sibling.generation;
    by_sibling.live.session = sibling.session;
    let mut by_stranger = handed.clone();
    by_stranger.live.principal = Principal::Launcher(stranger.id().await);
    by_stranger.live.generation = strange.generation;
    by_stranger.live.session = strange.session;
    let mut by_agent = handed.clone();
    by_agent.live.principal = Principal::Agent(AGENT.parse().unwrap());
    for (who, other) in [
        ("another launch", by_sibling),
        ("another app", by_stranger),
        ("an agent", by_agent),
    ] {
        refused_as(&broker, who, &other, Unspent::NotThisLaunch).await;
        // Nor does it find the call by naming it as its own.
        let mut forged = other.clone();
        let bytes = Digest::of(&handed.bytes);
        let own = Operation::bind_bytes(&other.live, &bytes, broker.clock.now());
        assert_eq!(own.is_ok(), who != "an agent");
        if let Ok(op) = own {
            forged.op = op;
            refused_as(&broker, who, &forged, Unspent::NotApproved).await;
        }
        assert_eq!(row(&broker, &handed).await, unused(), "{who}");
    }
    assert!(handed.spend(&broker).await.is_ok());
}

#[tokio::test]
async fn an_approval_is_not_spent_for_another_call() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let handed = approved(&broker, &launcher, &launch).await;
    let another = issue("a new two").to_string().into_bytes();
    assert_eq!(another.len(), handed.bytes.len());
    let other = Digest::of(b"other");
    let mut bytes = handed.clone();
    bytes.bytes = another;
    let mut destination = handed.clone();
    destination.live.destination = other.clone();
    let mut output = handed.clone();
    output.live.output = other.clone();
    let mut shown = handed.clone();
    shown.live.call = Some(other);
    for (what, changed) in [
        ("bytes", bytes),
        ("destination", destination),
        ("output", output),
        ("what was shown", shown),
    ] {
        refused_as(&broker, what, &changed, Unspent::Changed).await;
        assert_eq!(row(&broker, &handed).await, unused(), "{what}");
    }
    // An agent's way to spend an approval does not take that of an app.
    let request = Request {
        transport: Transport::Http,
        method: &http::Method::GET,
        host: None,
        path_and_query: &http::uri::PathAndQuery::from_static("/"),
        headers: &[],
        body: &handed.bytes,
    };
    let ledger = Ledger::new(broker.state());
    let spent = ledger.consume(&handed.op, &handed.live, request).await;
    assert!(matches!(spent, Err(Error::Refused)));
    assert!(handed.spend(&broker).await.is_ok());
}

#[tokio::test]
async fn one_of_two_uses_at_once_wins() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let handed = approved(&broker, &launcher, &launch).await;
    let (first, second) = in_line(&broker, handed.spend(&broker), handed.spend(&broker)).await;
    assert!(first.is_ok());
    assert_eq!(why("second", second), Unspent::Used);
    assert_eq!(uses(&broker).await, 1);
}

/// What changes while the call waits for the write lock counts.
#[tokio::test]
async fn an_approval_is_judged_when_it_is_spent() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    for (what, expected) in [("withdrawn", Unspent::NotEnrolled), ("late", Unspent::Late)] {
        let broker = scenes.next().await;
        let launcher = launcher.on(&broker);
        let handed = approved(&broker, &launcher, &launch).await;
        let spent = overtaken(&broker, handed.spend(&broker), async |conn| {
            if what == "late" {
                broker.clock.advance(LIVE_SECS);
            } else {
                let withdraw = sqlx::query("DELETE FROM proxy_launcher_policy");
                withdraw.execute(conn).await.unwrap();
            }
        });
        assert_eq!(why(what, spent.await), expected, "{what}");
        assert_eq!(row(&broker, &handed).await, unused(), "{what}");
    }
}

#[tokio::test]
async fn an_app_has_the_limit_of_an_agent() {
    let broker = TestBroker::with_github(GithubApi::public(), 1).await;
    let (other, other_launch) = with_calls(&broker, "other-app").await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let first = approved(&broker, &launcher, &launch).await;
    let second = approved(&broker, &launcher, &launch).await;
    assert!(first.spend(&broker).await.is_ok());
    refused_as(&broker, "over the limit", &second, Unspent::Busy).await;
    assert_eq!(row(&broker, &second).await, unused());

    // Neither another app nor another limit is affected.

    let others = approved(&broker, &other, &other_launch).await;
    assert!(others.spend(&broker).await.is_ok());
    let third = approved(&broker, &launcher, &launch).await;
    let as_call = Ledger::new(broker.state())
        .consume_bytes(&third.op, &third.live, &third.bytes, Budget::Api)
        .await;
    assert!(as_call.is_ok());

    // The use is an hour old, to the second.
    let age = "UPDATE proxy_operations SET used_at = $1 WHERE operation = $2";
    let hour_ago = broker.clock.now() - 3_600;
    for (used_at, is_free) in [(hour_ago + 1, false), (hour_ago, true)] {
        let aged = sqlx::query(age)
            .bind(used_at)
            .bind(first.op.scope().operation.as_str());
        aged.execute(broker.operator()).await.unwrap();
        assert_eq!(second.spend(&broker).await.is_ok(), is_free, "{used_at}");
    }
}
