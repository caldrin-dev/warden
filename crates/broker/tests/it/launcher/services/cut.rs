//! A call that ends while the service has it. Whether it was carried out is not known then, so nobody
//! is told that it was or that it was not, and nothing sends it again.

use futures_util::FutureExt as _;
use futures_util::future::join_all;
use warden_broker::proxy::ProxyLimits;
use warden_broker::testkit::looking_again;
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::board::{
    Cell, SENT_AT_ONCE, happen_to, in_waves, none_is_completed, placed,
};
use super::super::endings::{Cause, Failed, Kind, State, is_left_sent};
use super::super::github::held::until_called;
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
    const fn cause(self) -> Option<Cause> {
        match self {
            Self::Ended(cause) => Some(cause),
            Self::PrefixWithdrawn | Self::TimeOver => None,
        }
    }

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
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    serves(&broker, &upstream);
    let (launcher, launch) = reader(&broker).await;
    let wanted = CUTS.map(|cut| (State::Approved, cut.cause()));
    let (asked, _) = reading(&launch);
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let cells: Vec<_> = CUTS.into_iter().zip(cells).collect();
    let waves = in_waves(cells, SENT_AT_ONCE, |(cut, _)| {
        matches!(cut, Cut::Ended(Cause::LaunchLapsed) | Cut::TimeOver)
    });
    for wave in &waves {
        Box::pin(are_cut(&broker, &upstream, wave)).await;
    }
    let cells: Vec<_> = waves.iter().flatten().collect();
    let checks = cells.iter().map(|(cut, cell)| {
        let named = cell.asked.named();
        let of = is_left_sent(Kind::Service, &broker, named, cut.leaves_as());
        (format!("{cut:?}"), of)
    });
    let mut failed = Failed::default();
    failed.look_at(checks.collect()).await;
    let operations = cells
        .iter()
        .map(|(cut, cell)| (format!("{cut:?}"), &cell.asked.operation));
    let audited = none_is_completed(&broker, operations);
    failed.look_at_one("the audit log", audited).await;
    assert_eq!(upstream.received().len(), CUTS.len());
    failed.report();
}

/// Cut the calls of `wave` once the service has them.
async fn are_cut(broker: &TestBroker, upstream: &HttpsUpstream, wave: &[(Cut, Cell<'_>)]) {
    let (gate, before) = (Gate::new(), upstream.received().len());
    for _ in wave {
        upstream.script_route(STATUS, Scripted::with_body(200, "up").held_by(&gate));
    }
    // The answer comes once the broker is done with the call.
    let answers = |is_timed: bool| {
        let of = wave
            .iter()
            .filter(move |(cut, _)| (*cut == Cut::TimeOver) == is_timed);
        join_all(of.map(async |(cut, cell)| {
            let (launch, operation) = cell.asked.named();
            let bytes = reading(launch).1;
            let answer = hand_over(broker, launch, operation.as_str(), bytes).await;
            assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{cut:?}");
            refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        }))
    };
    let (are_cut, are_over) = (Gate::new(), Gate::new());
    let change = async {
        let sent = upstream.wait_for_requests(before + wave.len(), |_| true);
        within_hang("the calls", sent).await;
        let ended = wave.iter().filter_map(|(cut, cell)| match cut {
            Cut::Ended(cause) => Some((*cause, cell)),
            _ => None,
        });
        happen_to(broker, &ended.collect::<Vec<_>>()).await;
        for (cut, cell) in wave {
            if *cut == Cut::PrefixWithdrawn {
                let other = may_call(&[("GET", "/v1/other")]);
                cell.launcher.enrol(&other).await;
            }
        }
        looking_again(are_cut.opened()).await;
    };
    // The end of their time would cut the others too, so that comes once the others are cut.
    let others = async {
        tokio::join!(answers(false).map(|_| are_cut.open()), change);
        if wave.iter().any(|(cut, _)| *cut == Cut::TimeOver) {
            broker.clock.advance(LIVE_SECS);
            looking_again(are_over.opened()).await;
        }
    };
    tokio::join!(answers(true).map(|_| are_over.open()), others);
    gate.open();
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
    let broker = TestBroker::with_sessions(2, TestBroker::with_proxy_limits(one)).await;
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
    none_is_completed(&broker, [("the call".to_owned(), &operation)]).await;

    let (next, bytes) = approved_reading(&broker, &launch).await;
    let answer = hand_over(&broker, &launch, next.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(upstream.received().len(), 2);
}
