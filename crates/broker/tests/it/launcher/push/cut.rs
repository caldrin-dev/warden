//! A push that ends while git has its pack. Whether the branch moved is not known then, so nobody is
//! told that it did or that it did not, and nothing sends the pack again.

use axum::http::Request;
use futures_util::FutureExt as _;
use futures_util::future::{LocalBoxFuture, join_all, select_all};
use warden_broker::testkit::look_at_calls_every;
use warden_broker::testkit::upstream::{Gate, Received};
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::board::{
    Asked, Cell, SENT_AT_ONCE, happen_to, in_waves, none_is_completed, placed,
};
use super::super::endings::{APP, Cause, Failed, Kind, State, happen, is_left_sent};
use super::super::git::cut::ends_in_error;
use super::super::git::limits::{every_place_is_free, soon};
use super::super::git::{Held, START, started};
use super::super::github::is_call;
use super::*;

/// What ends the push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Ended(Cause),
    /// Only the entry for its branch, and the project may still ask for other things.
    PrefixWithdrawn,
    /// The 5 minutes of the approval.
    TimeOver,
    AppGone,
}

const CUTS: [Cut; 13] = [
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
    Cut::AppGone,
];

impl Cut {
    const fn cause(self) -> Option<Cause> {
        match self {
            Self::Ended(cause) => Some(cause),
            _ => None,
        }
    }

    /// The cause that leaves of a call that is being sent what this leaves.
    const fn leaves_as(self) -> Cause {
        match self {
            Self::Ended(cause) => cause,
            // The approval is spent, and nothing that a use looks at before that is over.
            Self::PrefixWithdrawn | Self::TimeOver | Self::AppGone => Cause::PasskeyRemoved,
        }
    }
}

/// How far git is with the pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// It has all of it, and did not answer.
    Unanswered,
    /// The start of its answer reached the app.
    Answering,
}

#[tokio::test]
async fn a_push_cut_in_the_middle_is_uncertain() {
    let (broker, upstream) = at_github(100).await;
    upstream.answer_in_any_order();
    let _sooner = look_at_calls_every(50);
    let (launcher, launch) = pusher(&broker, APP).await;
    let each = [At::Unanswered, At::Answering].map(|at| CUTS.map(|cut| (cut, at)));
    let each = each.as_flattened();
    let wanted: Vec<_> = each
        .iter()
        .map(|(cut, _)| (State::Approved, cut.cause()))
        .collect();
    let asked = pushing(&launch, &pack());
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let cells: Vec<_> = each.iter().copied().zip(cells).collect();
    let waves = in_waves(cells, SENT_AT_ONCE, |((cut, _), _)| {
        let by_clock = matches!(cut, Cut::Ended(Cause::LaunchLapsed) | Cut::TimeOver);
        by_clock || *cut == Cut::AppGone
    });
    let mut failed = Failed::default();
    for wave in &waves {
        are_cut(&broker, &upstream, wave, &mut failed).await;
    }
    let cells: Vec<_> = waves.iter().flatten().collect();
    let checks = cells.iter().map(|((cut, at), cell)| {
        let of = is_left_sent(Kind::Push, &broker, cell.asked.named(), cut.leaves_as());
        (format!("{cut:?}, {at:?}"), of)
    });
    failed.look_at(checks.collect()).await;
    let operations = cells
        .iter()
        .map(|((cut, at), cell)| (format!("{cut:?}, {at:?}"), &cell.asked.operation));
    let audited = none_is_completed(&broker, operations);
    failed.look_at_one("the audit log", audited).await;
    assert_eq!(packs(&upstream), each.len());
    failed.report();
}

/// Return once git has what was sent to `path`.
async fn until_sent(upstream: &HttpsUpstream, path: &str) {
    let sent = upstream.wait_for_request(|call| is_call(call) && call.path_and_query == path);
    within_hang("the request to git", sent).await;
}

/// What hands over the pack of `asked` and says how long it is, as an app does. Without that it takes
/// the room of the longest until git answers, and there is room for two of those.
fn of_known_length(asked: &Asked) -> Request<Body> {
    let ((launch, operation), bytes) = (asked.named(), pack());
    let length = bytes.len().into();
    let mut request = handing_over(launch, operation.as_str(), Body::from(bytes));
    request.headers_mut().insert(header::CONTENT_LENGTH, length);
    request
}

/// A push, what ends it, and how far git is with it then.
type Sending<'a> = ((Cut, At), Cell<'a>);

/// Pushes that git has, each with what ends it.
#[derive(Default)]
struct Sent<'a> {
    /// What the app of each waits for.
    unanswered: Vec<(Cut, LocalBoxFuture<'a, TestResponse>)>,
    /// The answer of each, which began.
    answering: Vec<(Cut, Body)>,
    /// What git holds of those that it answers. Any of them can have any of these.
    held: Vec<Held>,
}

impl<'a> Sent<'a> {
    /// Send those of `cells` that are to be unanswered, all at once. Git answers them once `gate` opens.
    async fn leave_unanswered(
        &mut self,
        broker: &'a TestBroker,
        upstream: &HttpsUpstream,
        cells: &[&'a Sending<'a>],
        gate: &Gate,
    ) {
        let of = cells
            .iter()
            .copied()
            .filter(|((_, at), _)| *at == At::Unanswered);
        let of: Vec<&'a Sending<'a>> = of.collect();
        if of.is_empty() {
            return;
        }
        let count = packs(upstream) + of.len();
        for _ in &of {
            let answer = Scripted::with_body(200, "0000").held_by(gate);
            takes(broker, upstream, answer);
        }
        let using = of.into_iter().map(|((cut, _), cell)| {
            let using = async move {
                loop {
                    let answer = broker.api_send(of_known_length(&cell.asked)).await;
                    // What ended before can have its place for a moment still.
                    if answer.status != StatusCode::TOO_MANY_REQUESTS {
                        return answer;
                    }
                    tokio::task::yield_now().await;
                }
            };
            (*cut, using.boxed_local())
        });
        let mut using: Vec<_> = using.collect();
        let is_pack = |call: &Received| is_call(call) && call.path_and_query == RECEIVE;
        let sent = upstream.wait_for_requests(count, is_pack);
        tokio::select! {
            (answer, ..) = select_all(using.iter_mut().map(|(_, using)| using)) => {
                panic!("answered: {}", answer.body)
            }
            () = within_hang("the packs", sent) => {}
        }
        self.unanswered.extend(using);
    }

    /// Send those of `cells` that git is to begin to answer, all at once.
    async fn have_answered(
        &mut self,
        broker: &TestBroker,
        upstream: &HttpsUpstream,
        cells: &[&Sending<'_>],
    ) {
        let of = cells.iter().filter(|((_, at), _)| *at == At::Answering);
        let beginning = of.map(|((cut, _), cell)| {
            // Whatever git still sends, only the broker closes the connection.
            let held = Held::endless();
            takes(broker, upstream, held.answer(START, "b"));
            self.held.push(held);
            async move {
                let using = async || broker.api_stream(of_known_length(&cell.asked)).await;
                (*cut, started(soon(using).await).await)
            }
        });
        let beginning: Vec<_> = beginning.collect();
        self.answering.extend(join_all(beginning).await);
    }

    /// That each ends by the broker alone, which closes the connection to git, unless its app leaves it.
    async fn end(self) {
        for (cut, using) in self.unanswered {
            if cut == Cut::AppGone {
                drop(using);
            } else {
                let answer = within_hang(&format!("the answer: {cut:?}"), using).await;
                assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{cut:?}");
                refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
            }
        }
        for (cut, body) in self.answering {
            if cut == Cut::AppGone {
                drop(body);
            } else {
                let what = format!("the end of the stream: {cut:?}");
                within_hang(&what, ends_in_error(body)).await;
            }
        }
        let closed = join_all(self.held.iter().map(|held| held.done.opened()));
        within_hang("the end of each connection to git", closed).await;
    }
}

/// Cut the pushes of `wave` once git has them. Adds to `failed` each that its app left and that still
/// has its place.
async fn are_cut(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    wave: &[Sending<'_>],
    failed: &mut Failed,
) {
    // The end of their time would cut the others too, so that comes once the others are cut.
    let (timed, others): (Vec<_>, Vec<_>) =
        wave.iter().partition(|((cut, _), _)| *cut == Cut::TimeOver);
    let gate = Gate::new();
    let mut sent = [Sent::default(), Sent::default()];
    for (sent, cells) in sent.iter_mut().zip([&others, &timed]) {
        sent.leave_unanswered(broker, upstream, cells, &gate).await;
        sent.have_answered(broker, upstream, cells).await;
    }
    let ended = wave.iter().filter_map(|((cut, _), cell)| match cut {
        Cut::Ended(cause) => Some((*cause, cell)),
        _ => None,
    });
    happen_to(broker, &ended.collect::<Vec<_>>()).await;
    for ((cut, _), cell) in wave {
        if *cut == Cut::PrefixWithdrawn {
            cell.launcher.enrol(&may_push(&["other/"])).await;
        }
    }
    let [others, by_time] = sent;
    others.end().await;
    for ((cut, at), cell) in wave.iter().filter(|((cut, _), _)| *cut == Cut::AppGone) {
        // Nobody else sees when the broker is done with it: it has its place until then. The end of
        // its time would give that back too.
        let is_free = every_place_is_free(broker, upstream, &cell.asked.launch);
        failed
            .look_at_one(&format!("{cut:?}, {at:?}, every place"), is_free)
            .await;
    }
    if !timed.is_empty() {
        broker.clock.advance(LIVE_SECS);
    }
    by_time.end().await;
    gate.open();
}

/// The list changes nothing, and is still given for one use alone.
#[tokio::test]
async fn a_list_for_a_push_that_is_revoked_while_git_holds_it_is_uncertain() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = pusher(&broker, APP).await;
    let operation = approved_as(&broker, &launch, &listing(&launch)).await;
    let named = (&launch, &operation);
    let gate = Gate::new();
    mints(&broker, &upstream, &[("contents", "write")]);
    let refs = Scripted::with_body(200, "0000").header("content-type", REFS_MEDIA);
    upstream.script_route(REFS, refs.held_by(&gate));
    let revoke = async {
        until_sent(&upstream, REFS).await;
        happen(Cause::Revoked, &launcher, &broker, named, None).await;
    };
    let using = use_push(&broker, &launch, &operation, ADVERTISE);
    let (answer, ()) = tokio::join!(using, revoke);
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    gate.open();
    is_left_sent(Kind::PushRefs, &broker, named, Cause::Revoked).await;
    assert_eq!(calls(&upstream).len(), 1);
    none_is_completed(&broker, [("the list".to_owned(), &operation)]).await;
}
