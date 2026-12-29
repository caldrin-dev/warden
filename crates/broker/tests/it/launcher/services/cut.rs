//! A call that ends while the service has it. Whether it was carried out is not known then, so nobody
//! is told that it was or that it was not, and nothing sends it again.

use warden_broker::proxy::ProxyLimits;
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::{Cause, Kind, each_holds, happen, is_left_sent};
use super::super::github::approver::approved_call_on;
use super::super::github::held::until_called;
use super::super::launches::LEASE;
use super::*;

/// What ends the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Ended(Cause),
    /// Only the entry for its path, and the project may still ask for other things.
    PrefixWithdrawn,
    /// The 5 minutes of the approval.
    TimeOver,
}

const CUTS: [Cut; 12] = [
    Cut::Ended(Cause::LaunchClosed),
    Cut::Ended(Cause::LaunchLapsed),
    Cut::Ended(Cause::Revoked),
    Cut::Ended(Cause::AppRemoved),
    Cut::Ended(Cause::AppRemovedByCommand),
    Cut::Ended(Cause::RoleRemoved),
    Cut::Ended(Cause::Withdrawn),
    Cut::PrefixWithdrawn,
    Cut::Ended(Cause::DeviceRemoved),
    Cut::Ended(Cause::DeviceRemovedByCommand),
    Cut::Ended(Cause::PasskeyRemoved),
    Cut::TimeOver,
];

impl Cut {
    /// The cause that leaves of a call that is being sent what this leaves.
    const fn leaves_as(self) -> Cause {
        match self {
            Self::Ended(cause) => cause,
            // The approval is spent, and nothing that a use looks at before that is over.
            Self::PrefixWithdrawn | Self::TimeOver => Cause::PasskeyRemoved,
        }
    }
}

#[tokio::test]
async fn a_service_call_cut_in_the_middle_is_uncertain() {
    let cells = CUTS.map(|cut| (format!("{cut:?}"), Box::pin(is_cut(cut))));
    each_holds(cells.into()).await;
}

async fn is_cut(cut: Cut) {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let (launcher, launch) = reader(&broker).await;
    let approver = match cut {
        Cut::Ended(Cause::DeviceRemoved | Cause::DeviceRemovedByCommand) => "a device",
        _ => "a passkey",
    };
    if cut == Cut::Ended(Cause::LaunchLapsed) {
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
    }
    let (asked, bytes) = reading(&launch);
    let (operation, approver) = approved_call_on(approver, &broker, &launch, &asked).await;
    let named = (&launch, &operation);
    let gate = Gate::new();
    upstream.script_route(STATUS, Scripted::with_body(200, "up").held_by(&gate));
    let change = async {
        until_called(&upstream).await;
        match cut {
            Cut::Ended(cause) => {
                happen(cause, &launcher, &broker, named, Some(approver)).await;
            }
            Cut::PrefixWithdrawn => launcher.enrol(&may_call(&[("GET", "/v1/other")])).await,
            Cut::TimeOver => broker.clock.advance(LIVE_SECS),
        }
    };
    // The answer comes once the broker is done with the call.
    let using = hand_over(&broker, &launch, operation.as_str(), bytes);
    let (answer, ()) = tokio::join!(using, change);
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    gate.open();
    is_left_sent(Kind::Service, &broker, named, cut.leaves_as()).await;
    assert_eq!(upstream.received().len(), 1);
    is_not_completed(&broker).await;
}

/// That the audit log has the use of a call, and that none was completed.
async fn is_not_completed(broker: &TestBroker) {
    let entries = broker.audit_events("proxy_operation").await;
    let has = |what: &str| entries.iter().any(|entry| entry["outcome"] == what);
    assert!(has("consumed") && !has("completed"), "{entries:?}");
}

/// Nobody waits for the answer any more, so the broker leaves the service, and the next call of the
/// app gets the only place that there is.
#[tokio::test]
async fn a_service_call_whose_app_goes_away_is_uncertain_and_leaves_its_place() {
    let upstream = HttpsUpstream::start().await;
    let one = ProxyLimits {
        max_calls_per_agent: 1,
        ..ProxyLimits::default()
    };
    let broker = TestBroker::with_proxy_limits(one).await;
    serves(&broker, &upstream);
    let entries = may_call(&[("GET", "/v1/status"), ("GET", "/hang")]);
    let launcher = TestLauncher::new(&broker, APP, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let (asked, bytes) = plain(&launch, "GET", "/hang");
    let asked = serde_json::from_value(asked).unwrap();
    let operation = approved_as(&broker, &launch, &asked).await;
    tokio::select! {
        answer = hand_over(&broker, &launch, operation.as_str(), bytes) => {
            panic!("answered: {}", answer.body)
        }
        () = until_called(&upstream) => {}
    }
    within_hang("the end of the connection", upstream.wait_for_abandoned(1)).await;
    let named = (&launch, &operation);
    is_left_sent(Kind::Service, &broker, named, Cause::PasskeyRemoved).await;
    is_not_completed(&broker).await;

    let (next, bytes) = approved_reading(&broker, &launch).await;
    let answer = hand_over(&broker, &launch, next.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(upstream.received().len(), 2);
}
