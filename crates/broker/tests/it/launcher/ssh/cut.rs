//! A command that is ended while it runs. The broker closes its connection, and nobody is told that
//! the command did all that it was to do, or that it did nothing.

use std::pin::pin;

use futures_util::future::{LocalBoxFuture, join_all};
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt as _, StreamExt as _};
use warden_broker::load::COMMANDS;
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::{TestResponse, looking_again};
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::board::{Cell, happen_to, in_waves, none_is_completed, placed};
use super::super::endings::{Cause, Failed, Kind, State, is_left_sent};
use super::*;

/// What ends the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Ended(Cause),
    /// The 5 minutes of the approval.
    TimeOver,
    AppGone,
}

const CUTS: [Cut; 11] = [
    Cut::Ended(Cause::LaunchLapsed),
    Cut::Ended(Cause::Revoked),
    Cut::Ended(Cause::AppRemoved),
    Cut::Ended(Cause::AppRemovedByCommand),
    Cut::Ended(Cause::RoleRemoved),
    Cut::Ended(Cause::Withdrawn),
    Cut::Ended(Cause::DeviceRemoved),
    Cut::Ended(Cause::DeviceRemovedByCommand),
    Cut::Ended(Cause::PasskeyRemoved),
    Cut::TimeOver,
    Cut::AppGone,
];

impl Cut {
    const fn cause(self) -> Option<Cause> {
        match self {
            Self::Ended(cause) => Some(cause),
            Self::TimeOver | Self::AppGone => None,
        }
    }

    /// The cause that leaves of a call that is being sent what this leaves.
    const fn leaves_as(self) -> Cause {
        match self {
            Self::Ended(cause) => cause,
            // The approval is spent, and nothing that a use looks at before that is over.
            Self::TimeOver | Self::AppGone => Cause::PasskeyRemoved,
        }
    }
}

#[tokio::test]
async fn a_closed_launch_cuts_a_running_command() {
    Box::pin(each_is_uncertain(&[Cut::Ended(Cause::LaunchClosed)])).await;
}

#[tokio::test]
async fn a_command_cut_in_the_middle_is_uncertain() {
    Box::pin(each_is_uncertain(&CUTS)).await;
}

/// A host on which every command says that it started in a line of its own.
struct Counting {
    host: Host,
    between: Between,
    user: String,
}

impl Counting {
    /// It does not end by itself before the directory of the host is gone.
    fn command(&self) -> String {
        let started = quoted(&self.host.marker());
        format!("echo >> {started} && while [ -e {started} ]; do sleep 0.1; done")
    }

    fn started(&self) -> usize {
        let lines = std::fs::read_to_string(self.host.marker());
        lines.map_or(0, |lines| lines.lines().count())
    }
}

/// That a command that each of `cuts` ended is uncertain, and nothing runs it again.
async fn each_is_uncertain(cuts: &[Cut]) {
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let host = Host::start();
    let between = Between::before(&host).await;
    host.logs_in(&broker, host.at(between.port()));
    let on = Counting {
        host,
        between,
        user: current_user(),
    };
    let (launcher, launch) = commander(&broker, &on.user).await;
    let wanted: Vec<_> = cuts
        .iter()
        .map(|cut| (State::Approved, cut.cause()))
        .collect();
    let (asked, _) = running(&launch, &on.user, &on.command(), "");
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let cells: Vec<_> = cuts.iter().copied().zip(cells).collect();
    let waves = in_waves(cells, COMMANDS, |(cut, _)| {
        let by_clock = matches!(cut, Cut::Ended(Cause::LaunchLapsed) | Cut::TimeOver);
        by_clock || *cut == Cut::AppGone
    });
    let checks = |wave: &'_ [(Cut, Cell<'_>)]| {
        let checks = wave.iter().map(|(cut, cell)| {
            let (named, leaves_as) = (cell.asked.named(), cut.leaves_as());
            let broker = &broker;
            let of = async move {
                is_left_sent(Kind::Ssh, broker, named, leaves_as).await;
                let consumed = ("consumed".to_owned(), None);
                assert_eq!(kept_of(broker, named.1).await, consumed);
            };
            (format!("{cut:?}"), of.boxed_local())
        });
        checks.collect::<Vec<_>>()
    };
    let mut failed = Failed::default();
    // What a wave left is looked at while the host starts the commands of the next.
    are_cut(&broker, &on, &waves[0]).await;
    for two in waves.windows(2) {
        let looks = failed.look_at(checks(&two[0]));
        tokio::join!(are_cut(&broker, &on, &two[1]), looks);
    }
    if let Some(last) = waves.last() {
        failed.look_at(checks(last)).await;
    }
    let operations = waves
        .iter()
        .flatten()
        .map(|(cut, cell)| (format!("{cut:?}"), &cell.asked.operation));
    let audited = none_is_completed(&broker, operations);
    failed.look_at_one("the audit log", audited).await;
    assert_eq!(logins(&on.host.sshd.log()), cuts.len());
    failed.report();
}

/// Cut the commands of `wave` while they run.
async fn are_cut(broker: &TestBroker, on: &Counting, wave: &[(Cut, Cell<'_>)]) {
    let before = on.started();
    let mut sent: Vec<_> = wave
        .iter()
        .map(|(cut, cell)| {
            let (launch, operation) = cell.asked.named();
            let bytes = running(launch, &on.user, &on.command(), "").1;
            let using = async move { hand_over(broker, launch, operation.as_str(), bytes).await };
            (*cut, using.boxed_local())
        })
        .collect();
    let all = join_all(sent.iter_mut().map(|(_, using)| using));
    let started = async {
        let mut passing = Vec::new();
        for _ in wave {
            let connected = on.between.connected().await;
            passing.push(on.between.pass(connected).await);
        }
        let count = before + wave.len();
        until("the commands started", || on.started() == count).await;
        passing
    };
    let passing = tokio::select! {
        answers = all => {
            let said: Vec<_> = answers.iter().map(|answer| &answer.body).collect();
            panic!("answered: {said:?}")
        }
        passing = started => passing,
    };
    let ended = wave.iter().filter_map(|(cut, cell)| match cut {
        Cut::Ended(cause) => Some((*cause, cell)),
        Cut::TimeOver | Cut::AppGone => None,
    });
    let ended: Vec<_> = ended.collect();
    sent.retain(|(cut, _)| *cut != Cut::AppGone);
    // The end of their time would cut the others too, so that comes once the others are cut.
    let (timed, others): (Vec<_>, Vec<_>) =
        sent.into_iter().partition(|(cut, _)| *cut == Cut::TimeOver);
    let still_open = timed.len();
    // The host keeps a connection for as long as its command runs, so the broker closes them. Which
    // one is whose is not known, but how many are to be closed is.
    let mut closing: FuturesUnordered<_> = passing.into_iter().map(closed).collect();
    let others = async {
        let are_over = Gate::new();
        let change = async {
            happen_to(broker, &ended).await;
            looking_again(are_over.opened()).await;
        };
        tokio::join!(are_uncertain(others).map(|()| are_over.open()), change);
        while closing.len() > still_open {
            closing.next().await;
        }
    };
    if timed.is_empty() {
        others.await;
        return;
    }
    let mut timed = pin!(are_uncertain(timed));
    tokio::select! {
        () = &mut timed => panic!("ended before its time was over"),
        () = others => {}
    }
    broker.clock.advance(LIVE_SECS);
    looking_again(timed).await;
    while closing.next().await.is_some() {}
}

/// That the app of each of `sent` is told that nobody knows what its command did.
async fn are_uncertain(sent: Vec<(Cut, LocalBoxFuture<'_, TestResponse>)>) {
    let (cuts, sent): (Vec<_>, Vec<_>) = sent.into_iter().unzip();
    for (cut, answer) in cuts.into_iter().zip(join_all(sent).await) {
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{cut:?}");
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    }
}

/// How the ledger has `operation`: its phase, and its exit status.
async fn kept_of(broker: &TestBroker, operation: &Id) -> (String, Option<i64>) {
    sqlx::query_as("SELECT phase, exit_status FROM proxy_operations WHERE operation = $1")
        .bind(operation.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}
