//! A call that a rule approved ends with all that ends one of the owner's, and leaves the same. Only
//! the removal of an approver does not end it: see `bounds`. That stopping the rule ends it is in
//! `rules`.

use super::super::endings::{
    APP as LAUNCHER, Cause, Kind, each_holds, happen, is_left_approved, is_left_sent,
};
use super::super::launches::LEASE;
use super::*;

/// What ends a call and leaves the broker running.
const CAUSES: [Cause; 9] = [
    Cause::LaunchClosed,
    Cause::LaunchLapsed,
    Cause::AppRemoved,
    Cause::AppRemovedByCommand,
    Cause::RoleRemoved,
    Cause::RoleOver,
    Cause::Revoked,
    Cause::Withdrawn,
    Cause::BrokerRestarted,
];

/// The operation of a fetch that a rule approved.
async fn fetch_by_rule(broker: &TestBroker, launch: &TestLaunch, cause: Cause) -> Id {
    always(broker, launch, &fetching(launch, ADVERTISE), "session").await;
    if cause == Cause::LaunchLapsed {
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
    }
    passed(broker, launch, &fetching(launch, ADVERTISE)).await.0
}

#[tokio::test]
async fn all_that_ends_a_call_ends_one_that_a_rule_approved() {
    let causes = CAUSES.into_iter().chain([Cause::Cancelled]);
    let cells = causes.map(|cause| (format!("{cause:?}"), Box::pin(ends_unused(cause))));
    each_holds(cells.collect()).await;
}

async fn ends_unused(cause: Cause) {
    let (mut broker, upstream) = at_github(10).await;
    let (app, launch) = fetcher(&broker, LAUNCHER).await;
    let operation = fetch_by_rule(&broker, &launch, cause).await;
    let named = (&launch, &operation);
    if cause == Cause::BrokerRestarted {
        broker = broker.restart().await;
    } else {
        happen(cause, &app, &broker, named, None).await;
    }
    is_left_approved(Kind::Fetch, &broker, named, cause).await;
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn all_that_cuts_a_fetch_cuts_one_that_a_rule_approved() {
    let cells = CAUSES.map(|cause| (format!("{cause:?}"), Box::pin(is_cut(cause))));
    each_holds(cells.into()).await;
}

async fn is_cut(cause: Cause) {
    let (mut broker, upstream) = at_github(10).await;
    let (app, launch) = fetcher(&broker, LAUNCHER).await;
    let operation = fetch_by_rule(&broker, &launch, cause).await;
    // Whatever git still sends, only the broker closes the connection.
    let held = Held::endless();
    answers(&broker, &upstream, held.answer(START, "b"));
    let body = started(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    let named = (&launch, &operation);
    if cause == Cause::BrokerRestarted {
        broker = broker.restart().await;
        held.gate.open();
    } else {
        happen(cause, &app, &broker, named, None).await;
        within_hang("the end of the connection to git", held.done.opened()).await;
    }
    within_hang("the end of the stream", ends_in_error(body)).await;
    is_left_sent(Kind::Fetch, &broker, named, cause).await;
}
