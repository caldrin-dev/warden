use futures_util::FutureExt as _;

use super::*;
use crate::testkit::ManualClock;

fn scope() -> Scope {
    Scope {
        agent: "build-agent".parse().unwrap(),
        identity: "device-a".to_owned(),
        grant: Id::random(),
        destination: "digest".to_owned(),
        repository: GrantRepository {
            name: "example-owner/example-repo".to_owned().try_into().unwrap(),
            id: 1001,
        },
        permissions: PermissionSet::legacy(),
        names_nothing: true,
    }
}

fn refusal() -> Refusal {
    Refusal {
        status: StatusCode::CONFLICT,
        message: "refused for a reason".to_owned(),
    }
}

async fn reserve(cache: &Cache, scope: &Scope, clock: &ManualClock) -> Reservation {
    match cache.lookup(scope.clone(), clock, false).await {
        Lookup::Miss(reservation) => *reservation,
        _ => panic!("the mint was not this call's to make"),
    }
}

/// Neither the refusal of one agent's mint nor of one grant's reaches a call for another:
/// that call does not even wait.
#[tokio::test]
async fn a_refusal_stays_within_its_agent_identity_and_grant() {
    let (cache, clock, first) = (Cache::default(), ManualClock::new(1_000), scope());
    let reservation = reserve(&cache, &first, &clock).await;
    let mut agent = first.clone();
    agent.agent = "other".parse().unwrap();
    let mut identity = first.clone();
    identity.identity = "device-b".to_owned();
    let mut grant = first.clone();
    grant.grant = Id::random();
    for other in [agent, identity, grant] {
        let lookup = cache.lookup(other, &clock, false).now_or_never();
        assert!(matches!(lookup, Some(Lookup::Miss(_))));
    }

    let mut waiter = Box::pin(cache.lookup(first.clone(), &clock, false));
    assert!(waiter.as_mut().now_or_never().is_none(), "it waits");
    cache.settle(reservation, Err(refusal())).await;
    let Lookup::Refused(told) = waiter.await else {
        panic!("the waiting call was not told of the refusal");
    };
    assert_eq!(told, refusal());
    // The refusal was for those who waited: the next call makes its own attempt.
    reserve(&cache, &first, &clock).await;
}

/// A minting call that ends without an answer gives no refusal to share: one waiting call
/// takes its place, and the others wait for that one.
#[tokio::test]
async fn a_waiting_call_takes_over_a_mint_that_ended_without_an_answer() {
    let (cache, clock, scope) = (Cache::default(), ManualClock::new(1_000), scope());
    let reservation = reserve(&cache, &scope, &clock).await;
    let mut second = Box::pin(cache.lookup(scope.clone(), &clock, false));
    let mut third = Box::pin(cache.lookup(scope.clone(), &clock, false));
    assert!(second.as_mut().now_or_never().is_none());
    assert!(third.as_mut().now_or_never().is_none());
    drop(reservation);
    let Lookup::Miss(taken) = second.await else {
        panic!("no waiting call took over");
    };
    assert!(third.as_mut().now_or_never().is_none(), "one at a time");
    cache.settle(*taken, Err(refusal())).await;
    assert!(matches!(third.await, Lookup::Refused(told) if told == refusal()));
}

#[tokio::test]
async fn busy_is_said_only_to_a_refresh_during_a_mint_or_past_the_waiting_places() {
    let (cache, clock, scope) = (Cache::default(), ManualClock::new(1_000), scope());
    let reservation = reserve(&cache, &scope, &clock).await;
    let refresh = cache.lookup(scope.clone(), &clock, true).await;
    assert!(matches!(refresh, Lookup::Busy));
    let mut waiting = Vec::new();
    for _ in 0..MAX_WAITERS {
        let mut waiter = Box::pin(cache.lookup(scope.clone(), &clock, false));
        assert!(waiter.as_mut().now_or_never().is_none());
        waiting.push(waiter);
    }
    let over = cache.lookup(scope.clone(), &clock, false).await;
    assert!(matches!(over, Lookup::Busy));
    cache.settle(reservation, Err(refusal())).await;
    for waiter in waiting {
        assert!(matches!(waiter.await, Lookup::Refused(_)));
    }
}
