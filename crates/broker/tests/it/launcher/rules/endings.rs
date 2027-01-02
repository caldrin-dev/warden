//! A call that a rule approved ends with all that ends one of the owner's, and leaves the same. Only
//! the removal of an approver does not end it: see `bounds`. That stopping the rule ends it is in
//! `rules`.

use futures_util::future::join_all;
use warden_broker::testkit::looking_again;

use super::super::endings::board::{Asked, Cell, SENT_AT_ONCE, apps, happen_to, in_waves};
use super::super::endings::{APP as LAUNCHER, Cause, Failed, Kind, is_left_approved, is_left_sent};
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

/// For each of `causes` a fetch of an app of its own, which a rule of that app approved. The owner
/// saves one for `launcher`, and those of the others are copies of it.
async fn fetches_by_rule<'a>(
    broker: &'a TestBroker,
    (launcher, launch): (&TestLauncher<'a>, &TestLaunch),
    causes: &[Cause],
) -> Vec<(Cause, Cell<'a>)> {
    let wanted = causes.iter().map(|cause| Some(*cause));
    let (launchers, begun) = apps(broker, (launcher, launch), wanted).await;
    always(broker, launch, &fetching(launch, ADVERTISE), "session").await;
    let to: Vec<_> = launchers.iter().zip(&begun).collect();
    launcher.copies_of_rule(launch, &to).await;
    let each = causes.iter().zip(launchers).zip(begun);
    let cells = each.map(|((cause, launcher), launch)| async move {
        let (operation, _) = passed(broker, &launch, &fetching(&launch, ADVERTISE)).await;
        let request = told(broker, &launch, &operation).await["request"].clone();
        let asked = Asked {
            app: launcher.name().to_string(),
            app_id: launcher.id().await,
            launch,
            operation,
            request: serde_json::from_value(request).unwrap(),
        };
        let cell = Cell {
            launcher,
            approver: None,
            asked,
        };
        (*cause, cell)
    });
    join_all(cells).await
}

/// What ends each of `cells` but those that a restart is to end.
fn without_restart<'c, 'a>(cells: &'c [(Cause, Cell<'a>)]) -> Vec<(Cause, &'c Cell<'a>)> {
    let others = cells
        .iter()
        .filter(|(cause, _)| *cause != Cause::BrokerRestarted);
    others.map(|(cause, cell)| (*cause, cell)).collect()
}

#[tokio::test]
async fn all_that_ends_a_call_ends_one_that_a_rule_approved() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (launcher, launch) = fetcher(&broker, LAUNCHER).await;
    let causes: Vec<_> = CAUSES.into_iter().chain([Cause::Cancelled]).collect();
    let cells = fetches_by_rule(&broker, (&launcher, &launch), &causes).await;
    let others = without_restart(&cells);
    happen_to(&broker, &others).await;
    let checks = others.iter().map(|(cause, cell)| {
        let of = is_left_approved(Kind::Fetch, &broker, cell.asked.named(), *cause);
        (format!("{cause:?}"), of)
    });
    let mut failed = Failed::default();
    failed.look_at(checks.collect()).await;
    let restarted = cells
        .into_iter()
        .find(|(cause, _)| *cause == Cause::BrokerRestarted);
    let (cause, Cell { asked, .. }) = restarted.unwrap();
    let broker = broker.restart().await;
    let of = is_left_approved(Kind::Fetch, &broker, asked.named(), cause);
    failed.look_at_one("BrokerRestarted", of).await;
    assert!(upstream.received().is_empty());
    failed.report();
}

#[tokio::test]
async fn all_that_cuts_a_fetch_cuts_one_that_a_rule_approved() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(100)).await;
    let (launcher, launch) = fetcher(&broker, LAUNCHER).await;
    let cells = fetches_by_rule(&broker, (&launcher, &launch), &CAUSES).await;
    let waves = in_waves(cells, SENT_AT_ONCE, |(cause, _)| {
        matches!(
            cause,
            Cause::LaunchLapsed | Cause::RoleOver | Cause::BrokerRestarted
        )
    });
    let fetched = async |cell: &Cell<'_>| {
        let (launch, operation) = cell.asked.named();
        started(fetch(&broker, launch, operation, ADVERTISE).await).await
    };
    let holds = || {
        // Whatever git still sends, only the broker closes the connection.
        let held = Held::endless();
        answers(&broker, &upstream, held.answer(START, "b"));
        held
    };
    let mut under_way = None;
    for wave in &waves {
        let restarted = wave
            .iter()
            .find(|(cause, _)| *cause == Cause::BrokerRestarted);
        if let Some((_, cell)) = restarted {
            under_way = Some((holds(), fetched(cell).await));
        }
        let ended = without_restart(wave);
        let held: Vec<_> = ended.iter().map(|_| holds()).collect();
        let bodies = join_all(ended.iter().map(|&(_, cell)| fetched(cell))).await;
        happen_to(&broker, &ended).await;
        let closed = join_all(held.iter().map(|held| held.done.opened()));
        within_hang("the end of each connection to git", looking_again(closed)).await;
        for ((cause, _), body) in ended.iter().zip(bodies) {
            let what = format!("the end of the stream: {cause:?}");
            within_hang(&what, ends_in_error(body)).await;
        }
    }
    let cells: Vec<_> = waves.into_iter().flatten().collect();
    let others = without_restart(&cells);
    let checks = others.iter().map(|(cause, cell)| {
        let of = is_left_sent(Kind::Fetch, &broker, cell.asked.named(), *cause);
        (format!("{cause:?}"), of)
    });
    let mut failed = Failed::default();
    failed.look_at(checks.collect()).await;
    let restarted = cells
        .into_iter()
        .find(|(cause, _)| *cause == Cause::BrokerRestarted);
    let (cause, Cell { asked, .. }) = restarted.unwrap();
    let broker = broker.restart().await;
    let (held, body) = under_way.unwrap();
    held.gate.open();
    let of = async {
        within_hang("the end of the stream", ends_in_error(body)).await;
        is_left_sent(Kind::Fetch, &broker, asked.named(), cause).await;
    };
    failed.look_at_one("BrokerRestarted", of).await;
    failed.report();
}
