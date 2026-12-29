//! A fetch that ends before its last byte. The app gets an error and no end, nobody is told that the
//! fetch was completed, and the approval is worth nothing more.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::token_answer;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::{APP, Cause, each_holds, happen};
use super::super::github::approver::approved_call_on;
use super::super::github::{hand_over, minted};
use super::super::launches::LEASE;
use super::*;

/// What cuts a stream in its middle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Ended(Cause),
    /// The 5 minutes of the approval.
    TimeOver,
    AppGone,
    UpstreamGone,
    /// The credential of the fetch is in what git answers.
    Credential,
    /// So it is as git sends it, in base64.
    EncodedCredential,
}

const CUTS: [Cut; 15] = [
    Cut::Ended(Cause::Revoked),
    Cut::Ended(Cause::LaunchClosed),
    Cut::Ended(Cause::LaunchLapsed),
    Cut::TimeOver,
    Cut::Ended(Cause::AppRemoved),
    Cut::Ended(Cause::AppRemovedByCommand),
    Cut::Ended(Cause::RoleRemoved),
    Cut::Ended(Cause::Withdrawn),
    Cut::Ended(Cause::DeviceRemoved),
    Cut::Ended(Cause::DeviceRemovedByCommand),
    Cut::Ended(Cause::PasskeyRemoved),
    Cut::AppGone,
    Cut::UpstreamGone,
    Cut::Credential,
    Cut::EncodedCredential,
];

/// What another use gets after `cut`.
const fn after(cut: Cut) -> (StatusCode, &'static str) {
    match cut {
        Cut::Ended(
            Cause::LaunchClosed
            | Cause::LaunchLapsed
            | Cause::AppRemoved
            | Cause::AppRemovedByCommand
            | Cause::RoleRemoved,
        ) => (StatusCode::GONE, "launch_over"),
        Cut::Ended(Cause::Withdrawn) => (StatusCode::FORBIDDEN, "not_enrolled"),
        _ => (StatusCode::CONFLICT, "conflict"),
    }
}

#[tokio::test]
async fn a_cut_fetch_never_looks_complete() {
    let cells = CUTS.map(|cut| (format!("{cut:?}"), Box::pin(is_cut(cut))));
    each_holds(cells.into()).await;
}

async fn is_cut(cut: Cut) {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = fetcher(&broker, APP).await;
    let kind = match cut {
        Cut::Ended(Cause::DeviceRemoved | Cause::DeviceRemovedByCommand) => "a device",
        _ => "a passkey",
    };
    if cut == Cut::Ended(Cause::LaunchLapsed) {
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
    }
    let asked = fetching(&launch, ADVERTISE);
    let (operation, approver) = approved_call_on(kind, &broker, &launch, &asked).await;
    // Whatever git still sends, only the broker closes the connection.
    let held = Held::endless();
    // What follows a credential fills the part in which the broker looks for one.
    let more = "b".repeat(START);
    let rest = match cut {
        Cut::Credential => format!("{MINTED}{more}"),
        Cut::EncodedCredential => {
            let encoded = STANDARD.encode(format!("x-access-token:{MINTED}"));
            format!("{encoded}{more}")
        }
        _ => "b".to_owned(),
    };
    let mut answer = held.answer(START, rest);
    if cut == Cut::UpstreamGone {
        answer = answer.cut();
    }
    answers(&broker, &upstream, answer);
    let mut body = started(fetch(&broker, &launch, &operation, ADVERTISE).await).await;

    let named = (&launch, &operation);
    match cut {
        Cut::Ended(cause) => {
            happen(cause, &launcher, &broker, named, Some(approver)).await;
        }
        Cut::TimeOver => broker.clock.advance(LIVE_SECS),
        Cut::AppGone => body = Body::empty(),
        Cut::UpstreamGone | Cut::Credential | Cut::EncodedCredential => held.gate.open(),
    }
    within_hang("the end of the connection to git", held.done.opened()).await;
    if cut != Cut::AppGone {
        within_hang("the end of the stream", ends_in_error(body)).await;
    }

    let consumed = ("consumed".to_owned(), None);
    assert_eq!(ledger(&broker, &operation).await, consumed);
    let has_status = !matches!(
        cut,
        Cut::Ended(Cause::AppRemoved | Cause::AppRemovedByCommand | Cause::RoleRemoved)
    );
    if has_status {
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "uncertain");
    }
    let again = hand_over(&broker, &launch, operation.as_str(), ADVERTISE.to_vec()).await;
    let (status, code) = after(cut);
    refused(&again, status, code);
    assert_eq!(calls(&upstream).len(), 1);
    if cut == Cut::AppGone {
        // Nobody else sees when the broker is done with it: it has its place until then.
        limits::every_place_is_free(&broker, &upstream, &launch).await;
        assert_eq!(ledger(&broker, &operation).await, consumed);
    }
    let entries = broker.audit_events("proxy_operation").await;
    let has = |what: &str| entries.iter().any(|entry| entry["outcome"] == what);
    assert!(has("consumed") && !has("completed"), "{entries:?}");
}

/// That `body` ends in an error, and gives nothing of git's rest before that.
pub(in crate::launcher) async fn ends_in_error(mut body: Body) {
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                let data = frame.into_data().unwrap();
                assert!(data.iter().all(|byte| *byte == b'a'));
            }
            Some(Err(_)) => return,
            None => panic!("it looks complete"),
        }
    }
}

/// What the broker had taken from git, and the app not yet, is not given out either.
#[tokio::test]
async fn what_waits_for_a_slow_reader_is_withheld_once_the_fetch_is_over() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = fetcher(&broker, APP).await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let held = Held::new();
    answers(&broker, &upstream, held.answer(8 * 1024 * 1024, "b"));
    let mut body = started(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    let named = (&launch, &operation);
    happen(Cause::Revoked, &launcher, &broker, named, None).await;
    within_hang("the end of the connection to git", held.done.opened()).await;
    assert!(body.frame().await.unwrap().is_err());
}

/// Nor once the credential of the fetch is over, although nothing has cut the stream yet.
#[tokio::test]
async fn nothing_is_given_out_once_the_credential_is_over() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, APP).await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let held = Held::endless();
    answers(&broker, &upstream, held.answer(8 * 1024 * 1024, "b"));
    upstream.clear_github_tokens();
    let (ends, reads) = (broker.clock.now() + 60, [("contents", "read")]);
    let minted = token_answer(MINTED, ends, &[(1001, REPOSITORY)], &reads, "selected");
    upstream.script_github_token(minted);
    let mut body = started(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    broker.clock.advance(60);
    assert!(body.frame().await.unwrap().is_err());
    within_hang("the end of the connection to git", held.done.opened()).await;
}

/// A broker that starts again takes the approval of a fetch that was under way as used, and does
/// not fetch again. The test's broker runs in-process, so what cuts the old stream here is that its
/// restart closes the database pool: this says nothing of a connection whose process dies.
#[tokio::test]
async fn after_a_restart_a_fetch_that_was_under_way_counts_as_used() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, APP).await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let held = Held::endless();
    answers(&broker, &upstream, held.answer(START, "b"));
    let body = started(fetch(&broker, &launch, &operation, ADVERTISE).await).await;
    let broker = broker.restart().await;
    held.gate.open();
    within_hang("the end of the stream", ends_in_error(body)).await;
    let consumed = ("consumed".to_owned(), None);
    assert_eq!(ledger(&broker, &operation).await, consumed);
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "uncertain");
    let again = hand_over(&broker, &launch, operation.as_str(), ADVERTISE.to_vec()).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(calls(&upstream).len(), 1);
}

/// The broker goes on by itself, so the ledger has the use although nobody waited for it.
#[tokio::test]
async fn an_app_that_leaves_before_the_answer_begins_has_used_its_approval() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, APP).await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let gate = Gate::new();
    upstream.script_github_token(minted(&broker, &[("contents", "read")]).held_by(&gate));
    tokio::select! {
        answer = fetch(&broker, &launch, &operation, ADVERTISE) => {
            panic!("answered: {}", answer.status())
        }
        () = upstream.wait_for_github_token_calls(1) => {}
    }
    let consumed = ("consumed".to_owned(), None);
    assert_eq!(ledger(&broker, &operation).await, consumed);
    limits::every_place_is_free(&broker, &upstream, &launch).await;
    gate.open();
    assert_eq!(ledger(&broker, &operation).await, consumed);
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "uncertain");
}
