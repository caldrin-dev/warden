//! A fetch that ends before its last byte. The app gets an error and no end, nobody is told that the
//! fetch was completed, and the approval is worth nothing more.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::future::join_all;

use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::token_answer;
use warden_broker::testkit::looking_again;
use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::board::{
    Asked, Cell, SENT_AT_ONCE, happen_to, in_waves, none_is_completed, placed,
};
use super::super::endings::{APP, Cause, Failed, State, happen};
use super::super::github::{hand_over, minted};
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

impl Cut {
    const fn cause(self) -> Option<Cause> {
        match self {
            Self::Ended(cause) => Some(cause),
            _ => None,
        }
    }
}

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
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(100)).await;
    let (launcher, launch) = fetcher(&broker, APP).await;
    let wanted = CUTS.map(|cut| (State::Approved, cut.cause()));
    let asked = fetching(&launch, ADVERTISE);
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let cells: Vec<_> = CUTS.into_iter().zip(cells).collect();
    let waves = in_waves(cells, SENT_AT_ONCE, |(cut, _)| {
        matches!(cut, Cut::Ended(Cause::LaunchLapsed) | Cut::TimeOver)
    });
    for wave in &waves {
        are_cut(&broker, &upstream, wave).await;
    }
    let cells: Vec<_> = waves.iter().flatten().collect();
    let checks = cells.iter().map(|(cut, cell)| {
        let is_over = is_uncertain(*cut, &broker, &cell.asked);
        (format!("{cut:?}"), is_over)
    });
    let mut failed = Failed::default();
    failed.look_at(checks.collect()).await;
    let operations = cells
        .iter()
        .map(|(cut, cell)| (format!("{cut:?}"), &cell.asked.operation));
    let audited = none_is_completed(&broker, operations);
    failed.look_at_one("the audit log", audited).await;
    assert_eq!(calls(&upstream).len(), CUTS.len());
    failed.report();
}

/// Nobody else sees when the broker is done with it: it has its place until then.
#[tokio::test]
async fn a_fetch_whose_app_leaves_gives_its_place_back_and_stays_used() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(100)).await;
    let (_, launch) = fetcher(&broker, APP).await;
    let operation = approved(&broker, &launch, ADVERTISE).await;
    let held = git_answers(Cut::AppGone, &broker, &upstream);
    drop(started(fetch(&broker, &launch, &operation, ADVERTISE).await).await);
    within_hang("the end of the connection to git", held.done.opened()).await;
    limits::every_place_is_free(&broker, &upstream, &launch).await;
    let consumed = ("consumed".to_owned(), None);
    assert_eq!(ledger(&broker, &operation).await, consumed);
    none_is_completed(&broker, [("the fetch".to_owned(), &operation)]).await;
}

/// Cut the fetches of `wave`, each once the start of it reached its app.
async fn are_cut(broker: &TestBroker, upstream: &HttpsUpstream, wave: &[(Cut, Cell<'_>)]) {
    // What git is to say differs for some, and the end of their time is told from that of the others, so
    // those begin one after the other.
    let (alike, others): (Vec<_>, Vec<_>) = wave
        .iter()
        .partition(|(cut, _)| matches!(cut, Cut::Ended(_) | Cut::AppGone));
    let held: Vec<_> = alike
        .iter()
        .map(|(cut, _)| git_answers(*cut, broker, upstream))
        .collect();
    let bodies = join_all(alike.iter().map(|(_, cell)| streaming(broker, &cell.asked))).await;
    let alike = alike.iter().zip(held).zip(bodies);
    let mut streams: Vec<_> = alike
        .map(|(((cut, _), held), body)| (*cut, held, body))
        .collect();
    for (cut, cell) in others {
        let held = git_answers(*cut, broker, upstream);
        streams.push((*cut, held, streaming(broker, &cell.asked).await));
    }
    let ended = wave.iter().filter_map(|(cut, cell)| match cut {
        Cut::Ended(cause) => Some((*cause, cell)),
        _ => None,
    });
    happen_to(broker, &ended.collect::<Vec<_>>()).await;
    // The end of their time would cut the others too, so those wait for it until the others are cut.
    let (timed, others): (Vec<_>, Vec<_>) = streams
        .into_iter()
        .partition(|(cut, _, _)| *cut == Cut::TimeOver);
    for (streams, is_timed) in [(others, false), (timed, true)] {
        if is_timed && !streams.is_empty() {
            broker.clock.advance(LIVE_SECS);
        }
        let (mut connections, mut bodies) = (Vec::new(), Vec::new());
        for (cut, held, body) in streams {
            if matches!(
                cut,
                Cut::UpstreamGone | Cut::Credential | Cut::EncodedCredential
            ) {
                held.gate.open();
            }
            if cut == Cut::AppGone {
                drop(body);
            } else {
                bodies.push((cut, body));
            }
            connections.push(held);
        }
        // The broker closes them while nobody reads what it gives out.
        // Any of those that began together can have any of their connections.
        let closed = join_all(connections.iter().map(|held| held.done.opened()));
        within_hang("the end of each connection to git", looking_again(closed)).await;
        for (cut, body) in bodies {
            let what = format!("the end of the stream: {cut:?}");
            within_hang(&what, ends_in_error(body)).await;
        }
    }
}

/// Have git answer one more fetch as far as `cut` needs it to.
fn git_answers(cut: Cut, broker: &TestBroker, upstream: &HttpsUpstream) -> Held {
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
    answers(broker, upstream, answer);
    held
}

/// Begin the fetch `asked`.
async fn streaming(broker: &TestBroker, asked: &Asked) -> Body {
    let (launch, operation) = asked.named();
    started(limits::fetch_soon(broker, launch, operation).await).await
}

/// That nobody is told that the fetch `asked`, which `cut` ended, was completed, and nothing sends it
/// again.
async fn is_uncertain(cut: Cut, broker: &TestBroker, asked: &Asked) {
    let (launch, operation) = asked.named();
    let consumed = ("consumed".to_owned(), None);
    assert_eq!(ledger(broker, operation).await, consumed);
    let has_status = !matches!(
        cut,
        Cut::Ended(Cause::AppRemoved | Cause::AppRemovedByCommand | Cause::RoleRemoved)
    );
    if has_status {
        let status = told(broker, launch, operation).await;
        assert_eq!(status["status"], "uncertain");
    }
    let again = hand_over(broker, launch, operation.as_str(), ADVERTISE.to_vec()).await;
    let (status, code) = after(cut);
    refused(&again, status, code);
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
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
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
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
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
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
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
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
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
