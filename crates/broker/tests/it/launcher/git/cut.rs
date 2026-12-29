//! A fetch that ends before its last byte. The app gets an error and no end, nobody is told that the
//! fetch was completed, and the approval is worth nothing more.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::super::endings::{APP, Cause, each_holds, happen};
use super::super::github::approver::approved_call_on;
use super::super::github::minted;
use super::*;

/// What cuts a stream in its middle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Ended(Cause),
    AppGone,
    UpstreamGone,
    /// The credential of the fetch is in what git answers.
    Credential,
    /// So it is as git sends it, in base64.
    EncodedCredential,
}

const CUTS: [Cut; 12] = [
    Cut::Ended(Cause::Revoked),
    Cut::Ended(Cause::LaunchClosed),
    Cut::Ended(Cause::AppRemoved),
    Cut::Ended(Cause::AppRemovedByCommand),
    Cut::Ended(Cause::RoleRemoved),
    Cut::Ended(Cause::Withdrawn),
    Cut::Ended(Cause::DeviceRemoved),
    Cut::Ended(Cause::PasskeyRemoved),
    Cut::AppGone,
    Cut::UpstreamGone,
    Cut::Credential,
    Cut::EncodedCredential,
];

#[tokio::test]
async fn a_cut_fetch_never_looks_complete() {
    let cells = CUTS.map(|cut| (format!("{cut:?}"), Box::pin(is_cut(cut))));
    each_holds(cells.into()).await;
}

async fn is_cut(cut: Cut) {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = fetcher(&broker, APP).await;
    let kind = if cut == Cut::Ended(Cause::DeviceRemoved) {
        "a device"
    } else {
        "a passkey"
    };
    let asked = fetching(&launch, ADVERTISE);
    let (operation, approver) = approved_call_on(kind, &broker, &launch, &asked).await;
    let held = Held::new();
    let rest = match cut {
        Cut::Credential => MINTED.to_owned(),
        Cut::EncodedCredential => STANDARD.encode(format!("x-access-token:{MINTED}")),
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
        Cut::AppGone => body = Body::empty(),
        Cut::UpstreamGone | Cut::Credential | Cut::EncodedCredential => held.gate.open(),
    }
    // Before the gate opens, so only the broker can have closed the connection.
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
    let again = fetch(&broker, &launch, &operation, ADVERTISE).await;
    assert!(again.status().is_client_error(), "{}", again.status());
    assert_eq!(calls(&upstream).len(), 1);
    let entries = broker.audit_events("proxy_operation").await;
    let has = |what: &str| entries.iter().any(|entry| entry["outcome"] == what);
    assert!(has("consumed") && !has("completed"), "{entries:?}");
}

/// That `body` ends in an error, and gives nothing of git's rest before that.
async fn ends_in_error(mut body: Body) {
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
