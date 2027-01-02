//! The matrix of what ends a call, for one kind of call. Each cell has an app of its own on one broker,
//! where everything happens to all of them before anything is asked about one.

use warden_broker::testkit::looking_again;

use super::board::{Asked, Cell, SENT_AT_ONCE, has_its_places};
use super::*;

/// A cell of the matrix.
struct Row {
    cause: Cause,
    state: State,
    left: Left,
    words: Option<told::Said>,
}

impl Row {
    fn is_sent(&self) -> bool {
        self.state == State::Sent
    }

    fn name(&self, kind: Kind) -> String {
        format!("{kind:?}, {:?}, {:?}", self.cause, self.state)
    }
}

/// The cells for calls of `kind` that are in one of `of`.
fn rows(kind: Kind, of: &[State]) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut history = told::Expectations::for_kind(kind, of);
    for (cause, states) in MATRIX {
        for &(state, left) in states {
            if of.contains(&state) {
                let words = history.take(kind, cause, state);
                rows.push(Row {
                    cause,
                    state,
                    left,
                    words,
                });
            }
        }
    }
    history.check_consumed();
    rows
}

/// For calls of `kind` that are in one of `of`. A restart ends every call, so it comes last. Until then
/// its cells are calls that nothing else ends.
pub(super) async fn ends_every_way(kind: Kind, of: &[State]) {
    let rows = rows(kind, of);
    let sent = rows.iter().filter(|row| row.is_sent()).count();
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(100)).await;
    let (launcher, launch) = asker(kind, &broker, &upstream).await;
    let asked = asking(kind, &broker, &launch).await;
    let another = launch.asking(&broker, &issue("another one")).await;
    let wanted: Vec<_> = rows
        .iter()
        .map(|row| (row.state, Some(row.cause)))
        .collect();
    let (cells, original) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let cells = rows.into_iter().zip(cells);
    let (restarted, others): (Vec<_>, Vec<_>) =
        cells.partition(|(row, _)| row.cause == Cause::BrokerRestarted);
    // Before a use not even a credential was asked for.
    assert!(upstream.received().is_empty());

    let gate = Gate::new();
    for (_, cell) in restarted.iter().filter(|(row, _)| row.is_sent()) {
        holds_by(&gate, &broker, &upstream);
        tokio::select! {
            answer = used(&broker, &cell.asked) => panic!("answered: {}", answer.body),
            () = until_called(&upstream) => {}
        }
    }
    // One step of the clock ends calls wherever they are, so those that it is to end go together.
    let (mut last, mut first): (Vec<_>, Vec<_>) = others.iter().partition(|(row, _)| {
        !row.is_sent() || matches!(row.cause, Cause::LaunchLapsed | Cause::RoleOver)
    });
    last.extend(first.split_off(first.len().min(SENT_AT_ONCE)));
    let mut ended = Vec::new();
    for batch in [first, last].into_iter().filter(|batch| !batch.is_empty()) {
        let nexts = end_all(&broker, &upstream, &batch).await;
        let of = batch.into_iter().zip(nexts);
        ended.extend(of.map(|((row, cell), next)| (row, &cell.asked, next)));
    }
    let mut failed = Failed::default();
    are_left((kind, &another), &broker, &ended, &mut failed).await;

    let of_original = is_untouched(&broker, &original, State::Approved);
    let mut untouched = vec![("the original".to_owned(), of_original)];
    untouched.extend(restarted.iter().map(|(row, cell)| {
        let of = is_untouched(&broker, &cell.asked.operation, row.state);
        (format!("{}, before it", row.name(kind)), of)
    }));
    failed.look_at(untouched).await;
    let kept: Vec<_> = restarted.iter().map(|(_, cell)| &cell.asked).collect();
    forget_the_others(&broker, &kept).await;
    let restarted: Vec<_> = restarted
        .into_iter()
        .map(|(row, cell)| (row, cell.asked))
        .collect();
    let broker = broker.restart().await;
    gate.open();
    assert!(!broker.holds_calls());
    let same = restarted
        .iter()
        .map(|(row, asked)| (row, asked, Next::TheSame));
    let same: Vec<_> = same.collect();
    are_left((kind, &another), &broker, &same, &mut failed).await;
    // Nothing more, and no credential that nothing used.
    assert_eq!(calls(&upstream).len(), sent);
    assert_eq!(upstream.received().len(), 2 * sent);
    failed.report();
}

/// Withdraw the calls that wait, but for `kept`. Those that showed how many can wait are nothing that a
/// restart is to end, which it would do for each of them.
async fn forget_the_others(broker: &TestBroker, kept: &[&Asked]) {
    let kept: Vec<_> = kept.iter().map(|asked| asked.request.as_str()).collect();
    sqlx::query(
        "UPDATE requests SET status = 'cancelled', ended_by = 'agent', decided_at = $1
         WHERE status = 'pending' AND id <> ALL($2)",
    )
    .bind(broker.clock.now())
    .bind(kept)
    .execute(broker.operator())
    .await
    .unwrap();
}

/// That nothing ended the call `operation`, which is in `state`.
async fn is_untouched(broker: &TestBroker, operation: &Id, state: State) {
    let state = match state {
        State::Waiting => "pending",
        State::Approved => "approved",
        State::Sent => "consumed",
    };
    assert_eq!(stored(broker, operation).await, (state.to_owned(), None));
}

/// Hand over the call that creates an issue.
pub(super) async fn used(broker: &TestBroker, asked: &Asked) -> TestResponse {
    let (launch, operation) = asked.named();
    use_call(broker, launch, operation, &issue("a new one")).await
}

/// Have what ends each of `batch` happen to it, once GitHub has those that are to be sent. Returns who
/// can ask after that, in their order.
async fn end_all(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    batch: &[&(Row, Cell<'_>)],
) -> Vec<Next> {
    let _t = warden_broker::testkit::timed("END_ALL");
    let sent: Vec<_> = batch.iter().filter(|(row, _)| row.is_sent()).collect();
    let (gate, before) = (Gate::new(), calls(upstream).len());
    for _ in &sent {
        holds_by(&gate, broker, upstream);
    }
    let are_cut = Gate::new();
    let using = join_all(sent.iter().map(|(_, cell)| used(broker, &cell.asked)));
    let using = using.inspect(|_| are_cut.open());
    let change = async {
        let called = upstream.wait_for_requests(before + sent.len(), is_call);
        within_hang("the calls", called).await;
        let cells = batch.iter().map(|(row, cell)| (row.cause, cell));
        let nexts = happen_to(broker, &cells.collect::<Vec<_>>()).await;
        looking_again(are_cut.opened()).await;
        gate.open();
        nexts
    };
    let (answers, nexts) = tokio::join!(using, change);
    for ((row, _), answer) in sent.iter().zip(&answers) {
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{:?}", row.cause);
        refused(answer, StatusCode::BAD_GATEWAY, "uncertain");
    }
    nexts
}

/// That of each of `cells` is left what its row says, with who can ask now, also for as many calls like
/// `asked` as there are places. Adds what is not to `failed`.
async fn are_left(
    (kind, asked): (Kind, &CreateCall),
    broker: &TestBroker,
    cells: &[(&Row, &Asked, Next)],
    failed: &mut Failed,
) {
    let _t = warden_broker::testkit::timed("ARE_LEFT");
    // Read History before any retry, and report both failures independently. It has no expectation for
    // most kinds.
    let pages = if cells.iter().any(|(row, _, _)| row.words.is_some()) {
        Some(told::Pages::of(broker).await)
    } else {
        None
    };
    let mut checks = Vec::new();
    for (row, cell, next) in cells {
        let name = row.name(kind);
        if let (Some(pages), Some(words)) = (&pages, row.words) {
            let history = async move { pages.have(&cell.app, words) };
            checks.push((format!("{name}, History"), history.boxed_local()));
        }
        let retry = async move {
            is_left(kind, broker, cell.named(), row.left).await;
            let is_waiting = row.left.stored.0 == "pending";
            has_its_places(broker, cell, is_waiting, next).await;
        };
        checks.push((format!("{name}, retry and capacity"), retry.boxed_local()));
    }
    failed.look_at(checks).await;
    // The routes count the same, for a launch that goes on and for one that came after.
    let whose = |row: &Row| format!("{}, every place", row.name(kind));
    let same = cells.iter().find_map(|(row, cell, next)| match next {
        Next::TheSame => Some((whose(row), &cell.launch)),
        Next::Another(_) | Next::Nobody => None,
    });
    let another = cells.iter().find_map(|(row, _, next)| match next {
        Next::Another(launch) => Some((whose(row), launch)),
        Next::TheSame | Next::Nobody => None,
    });
    let launches = [same, another].into_iter().flatten();
    let places = launches.map(|(name, launch)| (name, has_every_place(broker, launch, asked)));
    failed.look_at(places.collect()).await;
}
