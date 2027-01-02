//! What comes after the removal of whoever approved an app's call does not hide the removal, and the
//! removal hides nothing that came before it.

use serde_json::Value;
use warden_broker::requests::remove_approver_device;
use warden_broker::testkit::upstream::Scripted;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::github::{ISSUES, mints};
use super::board::{Asked, Cell};
use super::every_way::used;
use super::*;

/// What `entries`, those of the audit log, have of the call `operation`: what happened to it, and by
/// what.
fn audited(entries: &[Value], operation: &Id) -> Vec<(String, Option<String>)> {
    let of = |entry: &Value| {
        let text = |field: &str| entry[field].as_str().map(str::to_owned);
        (text("outcome").unwrap(), text("by"))
    };
    let named = json!(operation);
    let entries = entries.iter().filter(|entry| entry["operation"] == named);
    entries.map(of).collect()
}

/// What can come after the removal, within the time of the approval or by its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Later {
    Ended(Cause),
    TimeOver,
}

const LATER: [Later; 5] = [
    Later::Ended(Cause::Cancelled),
    Later::Ended(Cause::LaunchClosed),
    Later::Ended(Cause::Revoked),
    Later::Ended(Cause::BrokerRestarted),
    Later::TimeOver,
];

/// A stolen phone approves a call, and its owner removes the phone. An app that works with the thief
/// could have the call end otherwise after that.
#[tokio::test]
async fn nothing_that_comes_later_hides_that_the_approver_was_removed() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (launcher, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = asking(Kind::Issue, &broker, &launch).await;
    let removals = [
        Cause::DeviceRemoved,
        Cause::DeviceRemovedByCommand,
        Cause::PasskeyRemoved,
    ];
    let each = removals.map(|removal| LATER.map(|later| (removal, later)));
    let each = each.as_flattened();
    let wanted: Vec<_> = each
        .iter()
        .map(|(removal, _)| (State::Approved, Some(*removal)))
        .collect();
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let removed: Vec<_> = each.iter().map(|(cause, _)| *cause).zip(&cells).collect();
    happen_to(&broker, &removed).await;
    for ((_, later), cell) in each.iter().zip(&cells) {
        if let Later::Ended(cause) = later {
            comes_later(*cause, &broker, &cell.asked).await;
        }
    }

    // A restart and the end of the time come to all of them, so those two are last.
    let asked = cells.into_iter().map(|cell| cell.asked);
    let asked: Vec<_> = each.iter().copied().zip(asked).collect();
    let by = |is: fn(Later) -> bool| -> Vec<_> {
        asked.iter().filter(|((_, later), _)| is(*later)).collect()
    };
    let restarted = by(|later| later == Later::Ended(Cause::BrokerRestarted));
    let over = by(|later| later == Later::TimeOver);
    let others = by(|later| {
        !matches!(
            later,
            Later::TimeOver | Later::Ended(Cause::BrokerRestarted)
        )
    });
    let mut failed = Failed::default();
    still_say_so(&broker, &others, &mut failed).await;
    let broker = broker.restart().await;
    still_say_so(&broker, &restarted, &mut failed).await;
    broker.clock.advance(LIVE_SECS);
    broker.state().requests.sweep_expired().await.unwrap();
    sweep(&broker).await;
    still_say_so(&broker, &over, &mut failed).await;
    assert!(upstream.received().is_empty());
    failed.report();
}

/// Have `cause` come to a call whose approver is gone.
async fn comes_later(cause: Cause, broker: &TestBroker, asked: &Asked) {
    let (launch, operation) = asked.named();
    let answer = match cause {
        Cause::Revoked => {
            let path = format!("/requests/{}/revoke", asked.request);
            let answer = broker.post_json(&path, &json!({})).await;
            assert!(!answer.status.is_server_error(), "{}", answer.body);
            return;
        }
        Cause::Cancelled => {
            let named = json!({"generation": launch.generation, "operation": operation});
            launch.post(broker, "/v1/launch/cancel", &named).await
        }
        Cause::LaunchClosed => {
            let end = json!({"generation": launch.generation});
            launch.post(broker, "/v1/launch/close", &end).await
        }
        _ => return,
    };
    assert!(answer.status.is_success(), "{}", answer.body);
}

/// That each of `cells` is still known to have ended by the removal of its approver. Adds what is not
/// to `failed`.
async fn still_say_so(
    broker: &TestBroker,
    cells: &[&((Cause, Later), Asked)],
    failed: &mut Failed,
) {
    broker.state().requests.flush_waiting_entries().await;
    let entries = &broker.audit_events("proxy_operation").await;
    let pages = &told::Pages::of_calls(broker).await;
    let checks = cells.iter().map(|((removal, later), asked)| {
        let says_so = async move {
            let used = if *later == Later::Ended(Cause::LaunchClosed) {
                OVER
            } else {
                ENDED
            };
            let ended = ("revoked", NO_APPROVER);
            let left = left(used, Some(ended), ended);
            is_left(Kind::Issue, broker, asked.named(), left).await;
            let entry = pages.entry(&asked.app);
            let says = entry.matches("· approver removed</span>").count();
            assert_eq!(says, 1, "{entry}");
            let revoked = ("revoked".to_owned(), NO_APPROVER.map(str::to_owned));
            let recorded = audited(entries, &asked.operation);
            assert_eq!(recorded, [("approved".to_owned(), None), revoked]);
        };
        (format!("{removal:?}, {later:?}"), says_so)
    });
    failed.look_at(checks.collect()).await;
}

/// What became of a call before that stays as it is.
#[tokio::test]
async fn the_removal_of_an_approver_changes_nothing_that_was_over() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (launcher, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = asking(Kind::Issue, &broker, &launch).await;
    let removals = [Cause::DeviceRemoved, Cause::PasskeyRemoved];
    let wanted = [removals, removals];
    let wanted = wanted.as_flattened();
    let wanted: Vec<_> = wanted
        .iter()
        .map(|removal| (State::Approved, Some(*removal)))
        .collect();
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let (sent, unsent) = cells.split_at(removals.len());
    for cell in sent {
        mints(&broker, &upstream, &[("issues", "write")]);
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
        let answer = used(&broker, &cell.asked).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    let mut failed = Failed::default();
    // The time of those that were sent is not over yet.
    for (cells, words) in [(sent, "Completed"), (unsent, "Never sent")] {
        if words == "Never sent" {
            broker.clock.advance(LIVE_SECS);
        }
        let before = known(&broker, cells).await;
        let removed: Vec<_> = removals.into_iter().zip(cells).collect();
        happen_to(&broker, &removed).await;
        let after = known(&broker, cells).await;
        let pages = &told::Pages::of_calls(&broker).await;
        let all = removed.iter().zip(before.into_iter().zip(after));
        let checks = all.map(|((removal, cell), (before, after))| {
            let stays = async move {
                assert_eq!(after, before);
                let entry = pages.entry(&cell.asked.app);
                assert!(entry.contains(words), "{entry}");
                assert!(!entry.contains("approver removed"), "{entry}");
            };
            (format!("{removal:?}, {words}"), stays)
        });
        failed.look_at(checks.collect()).await;
    }
    failed.report();
}

/// What the app is told of a call, how the database has it, and what the audit log has of it.
type Known = (
    Value,
    (String, Option<String>),
    Vec<(String, Option<String>)>,
);

async fn known(broker: &TestBroker, cells: &[Cell<'_>]) -> Vec<Known> {
    let entries = broker.audit_events("proxy_operation").await;
    let mut known = Vec::new();
    for cell in cells {
        let (launch, operation) = cell.asked.named();
        known.push((
            told(broker, launch, operation).await,
            stored(broker, operation).await,
            audited(&entries, operation),
        ));
    }
    known
}

/// Have `cause` end the trust in `approver`.
pub(super) async fn end_approver(cause: Cause, broker: &TestBroker, approver: Option<&Approver>) {
    let approver = approver.expect("what approved it");
    if let (Cause::DeviceRemovedByCommand, Approver::Device(id)) = (cause, approver) {
        let removed = remove_approver_device(&broker.state().pool, id, broker.clock.now()).await;
        assert!(removed.is_ok());
    } else {
        approver.remove(broker).await;
    }
}
