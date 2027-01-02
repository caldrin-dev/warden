//! A push that ends while git has its pack. Whether the branch moved is not known then, so nobody is
//! told that it did or that it did not, and nothing sends the pack again.

use axum::http::Request;
use futures_util::FutureExt as _;
use futures_util::future::LocalBoxFuture;
use warden_broker::testkit::look_at_calls_sooner;
use warden_broker::testkit::upstream::{Gate, Received};
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::board::{
    Asked, Cell, SENT_AT_ONCE, happen_to, in_waves, none_is_completed, placed,
};
use super::super::endings::{APP, Cause, Kind, State, each_holds, happen, is_left_sent};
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
    let _sooner = look_at_calls_sooner();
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
    for wave in &waves {
        are_cut(&broker, &upstream, wave).await;
    }
    let cells: Vec<_> = waves.iter().flatten().collect();
    let checks = cells.iter().map(|((cut, at), cell)| {
        let of = is_left_sent(Kind::Push, &broker, cell.asked.named(), cut.leaves_as());
        (format!("{cut:?}, {at:?}"), of)
    });
    each_holds(checks.collect()).await;
    assert_eq!(packs(&upstream), each.len());
    for (_, cell) in cells.iter().filter(|((cut, _), _)| *cut == Cut::AppGone) {
        // Nobody else sees when the broker is done with it: it has its place until then.
        every_place_is_free(&broker, &upstream, &cell.asked.launch).await;
    }
    let operations = cells.iter().map(|(_, cell)| &cell.asked.operation);
    none_is_completed(&broker, operations).await;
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

/// A push that git has.
enum Sent<'a> {
    /// What its app waits for, and what holds the answer of git back.
    Unanswered(LocalBoxFuture<'a, TestResponse>, Gate),
    Answering(Body, Held),
}

impl<'a> Sent<'a> {
    /// The push `asked`, once git is as far `at` it.
    async fn to(
        at: At,
        broker: &'a TestBroker,
        upstream: &HttpsUpstream,
        asked: &'a Asked,
    ) -> Self {
        match at {
            At::Unanswered => {
                let (gate, before) = (Gate::new(), packs(upstream));
                let answer = Scripted::with_body(200, "0000").held_by(&gate);
                takes(broker, upstream, answer);
                let using = async move {
                    loop {
                        let answer = broker.api_send(of_known_length(asked)).await;
                        // What ended before can have its place for a moment still.
                        if answer.status != StatusCode::TOO_MANY_REQUESTS {
                            return answer;
                        }
                        tokio::task::yield_now().await;
                    }
                };
                let mut using = using.boxed_local();
                let is_pack = |call: &Received| is_call(call) && call.path_and_query == RECEIVE;
                let sent = upstream.wait_for_requests(before + 1, is_pack);
                tokio::select! {
                    answer = &mut using => panic!("answered: {}", answer.body),
                    () = within_hang("the pack", sent) => {}
                }
                Self::Unanswered(using, gate)
            }
            At::Answering => {
                // Whatever git still sends, only the broker closes the connection.
                let held = Held::endless();
                takes(broker, upstream, held.answer(START, "b"));
                let using = async || broker.api_stream(of_known_length(asked)).await;
                let body = started(soon(using).await).await;
                Self::Answering(body, held)
            }
        }
    }

    /// That it ends by the broker alone, which closes the connection to git, unless its app left it.
    async fn ends(self, is_left: bool) {
        match self {
            Self::Unanswered(using, gate) => {
                if is_left {
                    drop(using);
                } else {
                    let answer = within_hang("the answer", using).await;
                    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
                }
                gate.open();
            }
            Self::Answering(body, held) => {
                if is_left {
                    drop(body);
                } else {
                    within_hang("the end of the stream", ends_in_error(body)).await;
                }
                within_hang("the end of the connection to git", held.done.opened()).await;
            }
        }
    }
}

/// Cut the pushes of `wave` once git has them.
async fn are_cut(broker: &TestBroker, upstream: &HttpsUpstream, wave: &[((Cut, At), Cell<'_>)]) {
    let mut sent = Vec::new();
    for ((cut, at), cell) in wave {
        sent.push((*cut, Sent::to(*at, broker, upstream, &cell.asked).await));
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
    // The end of their time would cut the others too, so those wait for it until the others are cut.
    let (timed, others): (Vec<_>, Vec<_>) =
        sent.into_iter().partition(|(cut, _)| *cut == Cut::TimeOver);
    for (cut, sent) in others {
        sent.ends(cut == Cut::AppGone).await;
    }
    if !timed.is_empty() {
        broker.clock.advance(LIVE_SECS);
    }
    for (_, sent) in timed {
        sent.ends(false).await;
    }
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
    none_is_completed(&broker, [&operation]).await;
}
