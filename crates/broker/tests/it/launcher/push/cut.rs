//! A push that ends while git has its pack. Whether the branch moved is not known then, so nobody is
//! told that it did or that it did not, and nothing sends the pack again.

use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::{APP, Cause, Kind, each_holds, happen, is_left_sent};
use super::super::git::cut::ends_in_error;
use super::super::git::limits::every_place_is_free;
use super::super::git::{Held, START, started};
use super::super::github::approver::{Approver, approved_call_on};
use super::super::launches::LEASE;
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
    let mut cells = Vec::new();
    for at in [At::Unanswered, At::Answering] {
        for cut in CUTS {
            cells.push((format!("{cut:?}, {at:?}"), Box::pin(is_cut(cut, at))));
        }
    }
    each_holds(cells).await;
}

/// Return once git has what was sent to `path`.
async fn until_sent(upstream: &HttpsUpstream, path: &str) {
    within_hang("the request to git", async {
        let is_sent = || {
            calls(upstream)
                .iter()
                .any(|call| call.path_and_query == path)
        };
        while !is_sent() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

async fn is_cut(cut: Cut, at: At) {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = pusher(&broker, APP).await;
    let kind = match cut {
        Cut::Ended(Cause::DeviceRemoved | Cause::DeviceRemovedByCommand) => "a device",
        _ => "a passkey",
    };
    if cut == Cut::Ended(Cause::LaunchLapsed) {
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
    }
    let bytes = pack();
    let asked = pushing(&launch, &bytes);
    let (operation, approver) = approved_call_on(kind, &broker, &launch, &asked).await;
    let named = (&launch, &operation);
    let ends = |approver: Approver| async {
        match cut {
            Cut::Ended(cause) => {
                happen(cause, &launcher, &broker, named, Some(approver)).await;
            }
            Cut::PrefixWithdrawn => launcher.enrol(&may_push(&["other/"])).await,
            Cut::TimeOver => broker.clock.advance(LIVE_SECS),
            Cut::AppGone => {}
        }
    };
    match at {
        At::Unanswered => {
            let gate = Gate::new();
            takes(
                &broker,
                &upstream,
                Scripted::with_body(200, "0000").held_by(&gate),
            );
            let using = use_push(&broker, &launch, &operation, &bytes);
            if cut == Cut::AppGone {
                tokio::select! {
                    answer = using => panic!("answered: {}", answer.body),
                    () = until_sent(&upstream, RECEIVE) => {}
                }
            } else {
                let change = async {
                    until_sent(&upstream, RECEIVE).await;
                    ends(approver).await;
                };
                let (answer, ()) = tokio::join!(using, change);
                refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
            }
            gate.open();
        }
        At::Answering => {
            // Whatever git still sends, only the broker closes the connection.
            let held = Held::endless();
            takes(&broker, &upstream, held.answer(START, "b"));
            let body = Body::from(bytes.clone());
            let request = handing_over(&launch, operation.as_str(), body);
            let body = started(broker.api_stream(request).await).await;
            if cut == Cut::AppGone {
                drop(body);
            } else {
                ends(approver).await;
                within_hang("the end of the stream", ends_in_error(body)).await;
            }
            within_hang("the end of the connection to git", held.done.opened()).await;
        }
    }

    if cut == Cut::AppGone {
        // Nobody else sees when the broker is done with it: it has its place until then.
        every_place_is_free(&broker, &upstream, &launch).await;
    }
    is_left_sent(Kind::Push, &broker, named, cut.leaves_as()).await;
    assert_eq!(packs(&upstream), 1);
    is_not_completed(&broker).await;
}

/// That the audit log has the use of a call, and that none was completed.
async fn is_not_completed(broker: &TestBroker) {
    let entries = broker.audit_events("proxy_operation").await;
    let has = |what: &str| entries.iter().any(|entry| entry["outcome"] == what);
    assert!(has("consumed") && !has("completed"), "{entries:?}");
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
    is_not_completed(&broker).await;
}
