//! What comes after the removal of whoever approved an app's call does not hide the removal, and the
//! removal hides nothing that came before it.

use warden_broker::requests::remove_approver_device;
use warden_broker::testkit::upstream::Scripted;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::github::{ISSUES, mints};
use super::*;

/// What the audit log has of the one approved call: what happened to it, and by what.
async fn audited(broker: &TestBroker) -> Vec<(String, Option<String>)> {
    let entries = broker.audit_events("proxy_operation").await;
    let of = |entry: &serde_json::Value| {
        let text = |field: &str| entry[field].as_str().map(str::to_owned);
        (text("outcome").unwrap(), text("by"))
    };
    entries.iter().map(of).collect()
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
    let mut cells = Vec::new();
    for removal in [
        Cause::DeviceRemoved,
        Cause::DeviceRemovedByCommand,
        Cause::PasskeyRemoved,
    ] {
        for later in LATER {
            cells.push((
                format!("{removal:?}, {later:?}"),
                Box::pin(hides(removal, later)),
            ));
        }
    }
    each_holds(cells).await;
}

async fn hides(removal: Cause, later: Later) {
    let (mut broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (operation, approver) = asked_until(State::Approved, removal, &broker, &launch).await;
    let named = (&launch, &operation);
    let request = told(&broker, &launch, &operation).await["request"].clone();
    end_approver(removal, &broker, approver).await;
    match later {
        Later::Ended(Cause::BrokerRestarted) => broker = broker.restart().await,
        Later::Ended(Cause::Revoked) => {
            let path = format!("/requests/{}/revoke", request.as_str().unwrap());
            let answer = broker.post_json(&path, &json!({})).await;
            assert!(!answer.status.is_server_error(), "{}", answer.body);
        }
        Later::Ended(cause) => {
            let route = if cause == Cause::Cancelled {
                "cancel"
            } else {
                "close"
            };
            let mut body = json!({"generation": launch.generation});
            if cause == Cause::Cancelled {
                body["operation"] = json!(operation);
            }
            let path = format!("/v1/launch/{route}");
            let answer = launch.post(&broker, &path, &body).await;
            assert!(answer.status.is_success(), "{}", answer.body);
        }
        Later::TimeOver => {
            broker.clock.advance(LIVE_SECS);
            broker.state().requests.sweep_expired().await.unwrap();
            sweep(&broker).await;
        }
    }

    let used = if later == Later::Ended(Cause::LaunchClosed) {
        OVER
    } else {
        ENDED
    };
    let ended = ("revoked", NO_APPROVER);
    is_left(Kind::Issue, &broker, named, left(used, Some(ended), ended)).await;
    let history = broker.get("/history").await.body;
    assert_eq!(
        history.matches("· approver removed</span>").count(),
        1,
        "{history}"
    );
    broker.state().requests.flush_waiting_entries().await;
    let revoked = ("revoked".to_owned(), NO_APPROVER.map(str::to_owned));
    let recorded = audited(&broker).await;
    assert_eq!(recorded, [("approved".to_owned(), None), revoked]);
    assert!(upstream.received().is_empty());
}

/// What became of a call before that stays as it is.
#[tokio::test]
async fn the_removal_of_an_approver_changes_nothing_that_was_over() {
    let mut cells = Vec::new();
    for removal in [Cause::DeviceRemoved, Cause::PasskeyRemoved] {
        for is_sent in [true, false] {
            cells.push((
                format!("{removal:?}, sent: {is_sent}"),
                Box::pin(stays(removal, is_sent)),
            ));
        }
    }
    each_holds(cells).await;
}

async fn stays(removal: Cause, is_sent: bool) {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (operation, approver) = asked_until(State::Approved, removal, &broker, &launch).await;
    let words = if is_sent {
        mints(&broker, &upstream, &[("issues", "write")]);
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
        let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        "Completed"
    } else {
        broker.clock.advance(LIVE_SECS);
        "Never sent"
    };
    let before = (
        told(&broker, &launch, &operation).await,
        stored(&broker, &operation).await,
        audited(&broker).await,
    );
    end_approver(removal, &broker, approver).await;
    let after = (
        told(&broker, &launch, &operation).await,
        stored(&broker, &operation).await,
        audited(&broker).await,
    );
    assert_eq!(after, before);
    let history = broker.get("/history").await.body;
    assert!(history.contains(words), "{history}");
    assert!(!history.contains("approver removed"), "{history}");
}

/// Have `cause` end the trust in `approver`.
pub(super) async fn end_approver(cause: Cause, broker: &TestBroker, approver: Option<Approver>) {
    let approver = approver.expect("what approved it");
    if let (Cause::DeviceRemovedByCommand, Approver::Device(id)) = (cause, &approver) {
        let removed = remove_approver_device(&broker.state().pool, id, broker.clock.now()).await;
        assert!(removed.is_ok());
    } else {
        approver.remove(broker).await;
    }
}
