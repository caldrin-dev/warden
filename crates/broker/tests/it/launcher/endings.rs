//! All that ends the call of an agent ends that of an app, wherever the call is: while it waits for
//! the owner, once it was approved, and while it is being sent.

use std::any::Any;
use std::panic::AssertUnwindSafe;

use futures_util::future::join_all;
use futures_util::{FutureExt as _, StreamExt as _, stream};
use serde_json::json;
use sqlx::Row as _;
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher, TestResponse};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CreateCall;

use super::git::{ADVERTISE, fetcher, fetching};
use super::github::approver::Approver;
use super::github::held::{holds_by, owner_revokes, until_called};
use super::push::{listing, pack, pusher, pushing};
use super::services::{may_call, reading, serves};
use super::signing::{a_commit, signer};
use super::ssh::{a_command, command_asker};
use super::{StatusCode, overtaken};

use super::github::{
    approve, at_github, calls, hand_over, is_call, issue, launcher, may, told, use_call,
    wait_for_owner, waiting_call,
};
use super::launches::{LEASE, REGISTER, refused};

mod approver;
pub(super) mod board;
mod clock;
mod every_way;
mod nonce;
mod told;

use approver::end_approver;
use board::{happen_at_once, happen_to, placed};
use every_way::ends_every_way;

/// An app that is not the one of an approver device.
pub(super) const APP: &str = "launch-app";

/// Calls of one launch that may wait at once.
const WAITING: usize = 8;

/// What ends a call, or takes away what it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    Cancelled,
    LaunchClosed,
    /// Its app did not renew the lease, and the sweep came.
    LaunchLapsed,
    BrokerRestarted,
    AppRemoved,
    /// By the operator's command, which is another process.
    AppRemovedByCommand,
    RoleRemoved,
    /// The time of the role was over, and the sweep came.
    RoleOver,
    Denied,
    Revoked,
    Withdrawn,
    DeviceRemoved,
    /// By the operator's command, which is another process.
    DeviceRemovedByCommand,
    PasskeyRemoved,
}

/// Where the call is then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Waiting,
    Approved,
    /// GitHub has the call, and did not answer yet.
    Sent,
}

/// What is left of a call.
#[derive(Clone, Copy)]
struct Left {
    /// The status and the code that a use gets.
    used: (u16, &'static str),
    /// The status that the app is told, and what ended the call. `None` if it is told that its
    /// launch is over.
    told: Option<(&'static str, Option<&'static str>)>,
    /// How the database has it, in the ledger or, for a call that was not approved, in its request:
    /// the state, and what ended it.
    stored: (&'static str, Option<&'static str>),
}

/// Who can ask for another call.
pub(super) enum Next {
    TheSame,
    /// Another launch of the app, which registers one. The launch of the call is over, so it can ask
    /// for nothing: whether the call gave its place back shows only in what the broker holds.
    Another(TestLaunch),
    Nobody,
}

const OVER: (u16, &str) = (410, "launch_over");
const NOT_ENROLLED: (u16, &str) = (403, "not_enrolled");
const NOT_APPROVED: (u16, &str) = (409, "not_approved");
const ENDED: (u16, &str) = (409, "ended");
const SPENT: (u16, &str) = (409, "conflict");
/// Nobody knows whether GitHub carried it out, whatever ended it.
const UNCERTAIN: Option<(&str, Option<&str>)> = Some(("uncertain", None));

const CLOSED: Option<&str> = Some("launch closed");
const LAPSED: Option<&str> = Some("launch not renewed");
const RESTARTED: Option<&str> = Some("broker restarted");
const AGENT: Option<&str> = Some("agent");
const OWNER: Option<&str> = Some("owner");
const NO_APPROVER: Option<&str> = Some("approver removed");

/// Of an app that is no launcher any more.
const NO_LAUNCHER: [(State, Left); 3] = [
    (State::Waiting, left(OVER, None, ("cancelled", CLOSED))),
    (State::Approved, left(OVER, None, ("revoked", CLOSED))),
    (State::Sent, left(OVER, None, ("consumed", CLOSED))),
];

/// The removal of whoever approved a call ends the approval, if it was not used.
const NO_LONGER_TRUSTED: [(State, Left); 2] = [
    (
        State::Approved,
        left(
            ENDED,
            Some(("revoked", NO_APPROVER)),
            ("revoked", NO_APPROVER),
        ),
    ),
    (State::Sent, left(SPENT, UNCERTAIN, ("consumed", None))),
];

const MATRIX: [(Cause, &[(State, Left)]); 14] = [
    (
        Cause::Cancelled,
        &[
            (
                State::Waiting,
                left(
                    NOT_APPROVED,
                    Some(("cancelled", AGENT)),
                    ("cancelled", AGENT),
                ),
            ),
            (
                State::Approved,
                left(ENDED, Some(("cancelled", AGENT)), ("revoked", AGENT)),
            ),
        ],
    ),
    (
        Cause::LaunchClosed,
        &[
            (
                State::Waiting,
                left(OVER, Some(("cancelled", CLOSED)), ("cancelled", CLOSED)),
            ),
            (
                State::Approved,
                left(OVER, Some(("revoked", CLOSED)), ("revoked", CLOSED)),
            ),
            (State::Sent, left(OVER, UNCERTAIN, ("consumed", CLOSED))),
        ],
    ),
    (
        Cause::LaunchLapsed,
        &[
            // It waits until the lease ends, so its own time is over by then.
            (
                State::Waiting,
                left(
                    OVER,
                    Some(("expired", Some("no answer"))),
                    ("expired", Some("no answer")),
                ),
            ),
            (
                State::Approved,
                left(OVER, Some(("revoked", LAPSED)), ("revoked", LAPSED)),
            ),
            (State::Sent, left(OVER, UNCERTAIN, ("consumed", LAPSED))),
        ],
    ),
    (
        Cause::BrokerRestarted,
        &[
            (
                State::Waiting,
                left(
                    NOT_APPROVED,
                    Some(("cancelled", RESTARTED)),
                    ("cancelled", RESTARTED),
                ),
            ),
            (
                State::Approved,
                left(ENDED, Some(("revoked", RESTARTED)), ("revoked", RESTARTED)),
            ),
            (State::Sent, left(SPENT, UNCERTAIN, ("consumed", RESTARTED))),
        ],
    ),
    (Cause::AppRemoved, &NO_LAUNCHER),
    (Cause::AppRemovedByCommand, &NO_LAUNCHER),
    (Cause::RoleRemoved, &NO_LAUNCHER),
    (Cause::RoleOver, &NO_LAUNCHER),
    (
        Cause::Revoked,
        &[
            (
                State::Approved,
                left(ENDED, Some(("revoked", OWNER)), ("revoked", OWNER)),
            ),
            (State::Sent, left(SPENT, UNCERTAIN, ("consumed", OWNER))),
        ],
    ),
    (
        // This ends no call: none is sent for as long as the project may not ask for it.
        Cause::Withdrawn,
        &[
            (
                State::Waiting,
                left(NOT_ENROLLED, Some(("pending", None)), ("pending", None)),
            ),
            (
                State::Approved,
                left(NOT_ENROLLED, Some(("approved", None)), ("approved", None)),
            ),
            (
                State::Sent,
                left(NOT_ENROLLED, UNCERTAIN, ("consumed", None)),
            ),
        ],
    ),
    (
        Cause::Denied,
        &[(
            State::Waiting,
            left(NOT_APPROVED, Some(("denied", OWNER)), ("denied", OWNER)),
        )],
    ),
    (Cause::DeviceRemoved, &NO_LONGER_TRUSTED),
    (Cause::DeviceRemovedByCommand, &NO_LONGER_TRUSTED),
    (Cause::PasskeyRemoved, &NO_LONGER_TRUSTED),
];

const fn left(
    used: (u16, &'static str),
    told: Option<(&'static str, Option<&'static str>)>,
    stored: (&'static str, Option<&'static str>),
) -> Left {
    Left { used, told, stored }
}

/// What a failed assertion said.
fn said(panic: &(dyn Any + Send)) -> &str {
    let text = panic.downcast_ref::<String>().map(String::as_str);
    let text = text.or_else(|| panic.downcast_ref::<&str>().copied());
    text.unwrap_or("no message")
}

/// How many of its cells [`each_holds`] looks at side by side: fewer than the calls that the broker
/// takes at once.
const SIDE_BY_SIDE: usize = 4;

/// What `what` gives, or what a failed assertion in it said, with `name` before that.
async fn tried<T>(name: &str, what: impl Future<Output = T>) -> Result<T, String> {
    let given = AssertUnwindSafe(what).catch_unwind().await;
    given.map_err(|panic| format!("{name}: {}", said(&*panic)))
}

/// What failed so far in a test that looks at some cells, does more, and looks at others. One that
/// fails hides no other, whichever of them comes first.
#[derive(Default)]
pub(super) struct Failed(Vec<String>);

impl Failed {
    /// Look at whether each of `cells`, which has a name, holds.
    pub(super) async fn look_at<F: Future<Output = ()>>(&mut self, cells: Vec<(String, F)>) {
        let cells = cells
            .into_iter()
            .map(|(name, cell)| async move { tried(&name, cell).await.err() });
        let cells = stream::iter(cells).buffered(SIDE_BY_SIDE);
        let failed: Vec<_> = cells.filter_map(std::future::ready).collect().await;
        self.0.extend(failed);
    }

    /// As [`Failed::look_at`], at one.
    pub(super) async fn look_at_one(&mut self, name: &str, cell: impl Future<Output = ()>) {
        self.0.extend(tried(name, cell).await.err());
    }

    /// Fail with all of them, if there are any.
    pub(super) fn report(mut self) {
        let failed = std::mem::take(&mut self.0);
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }
}

impl Drop for Failed {
    /// What stops the test before it can report them hides none of them either.
    fn drop(&mut self) {
        if !self.0.is_empty() {
            eprintln!("failed before that:\n{}", self.0.join("\n"));
        }
    }
}

/// That each of `cells`, which has a name, holds. One that fails hides no other.
async fn each_holds<F: Future<Output = ()>>(cells: Vec<(String, F)>) {
    let mut failed = Failed::default();
    failed.look_at(cells).await;
    failed.report();
}

/// A test for each kind of call, so that they run side by side. A kind without one does not compile.
macro_rules! a_test_for_each_kind {
    ($($kind:ident: $test:ident,)*) => {
        $(
            #[tokio::test]
            async fn $test() {
                ends_every_way(Kind::$kind, &[State::Waiting, State::Approved]).await;
            }
        )*

        const _: fn(Kind) = |kind| match kind {
            $(Kind::$kind)|* => {}
        };
    };
}

a_test_for_each_kind! {
    Issue: everything_that_ends_a_call_ends_a_github_call,
    Fetch: everything_that_ends_a_call_ends_a_git_fetch,
    PushRefs: everything_that_ends_a_call_ends_the_listing_for_a_git_push,
    Push: everything_that_ends_a_call_ends_a_git_push,
    Service: everything_that_ends_a_call_ends_a_service_call,
    Ssh: everything_that_ends_a_call_ends_an_ssh_command,
    Commit: everything_that_ends_a_call_ends_a_signing,
}

/// Once GitHub has the call, nobody knows whether it was carried out, and nothing that ends it says
/// that it was not. The other kinds have a test of their own for that too: see [`Kind`].
#[tokio::test]
async fn everything_that_ends_a_github_call_that_was_sent_leaves_it_uncertain() {
    ends_every_way(Kind::Issue, &[State::Sent]).await;
}

/// Which call it happens to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Its state [`State::Sent`] has a test of its own, as that of the others has.
    Issue,
    /// Its answer is a stream, so its state [`State::Sent`] is in `launcher::git::cut`, with what a
    /// later use and the status answer after each ending.
    Fetch,
    /// It is sent as a fetch is.
    PushRefs,
    /// As for a fetch, its state [`State::Sent`] is in `launcher::push::cut`.
    Push,
    /// Its state [`State::Sent`] is in `launcher::services`.
    Service,
    /// Its state [`State::Sent`] is in `launcher::ssh::cut`.
    Ssh,
    /// Nothing of it is sent. That the owner, the end of its launch or the removal of its app ends it
    /// between the spend and the signature is in `launcher::signing`, and so is an end after that.
    Commit,
}

/// The call of `kind` that `launch` asks for.
async fn asking(kind: Kind, broker: &TestBroker, launch: &TestLaunch) -> CreateCall {
    match kind {
        Kind::Issue => launch.asking(broker, &issue("a new one")).await,
        Kind::Fetch => fetching(launch, ADVERTISE),
        Kind::PushRefs => listing(launch),
        Kind::Push => pushing(launch, &pack()),
        Kind::Service => reading(launch).0,
        Kind::Ssh => a_command(launch).0,
        Kind::Commit => a_commit(launch).0,
    }
}

/// A launcher that may read the service at `upstream`, and what [`has_every_place`] asks for.
async fn service_reader<'a>(
    broker: &'a TestBroker,
    upstream: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch) {
    serves(broker, upstream);
    let mut entries = may(&["issues:write"]);
    let reads = may_call(&[("GET", "/v1/status")]);
    let all = entries.as_array_mut().unwrap();
    all.extend(reads.as_array().unwrap().iter().cloned());
    let launcher = TestLauncher::stored(broker, APP, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// A launcher that may ask for calls of `kind`, and one launch of it.
async fn asker<'a>(
    kind: Kind,
    broker: &'a TestBroker,
    upstream: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch) {
    match kind {
        Kind::Issue => launcher(broker, APP, &["issues:write"]).await,
        Kind::Fetch => fetcher(broker, APP).await,
        Kind::PushRefs | Kind::Push => pusher(broker, APP).await,
        Kind::Service => service_reader(broker, upstream).await,
        Kind::Ssh => command_asker(broker).await,
        Kind::Commit => signer(broker).await,
    }
}

/// A call of `launch` that is in `state` but for being sent.
async fn asked_until(state: State, broker: &TestBroker, launch: &TestLaunch) -> Id {
    let asked = asking(Kind::Issue, broker, launch).await;
    let (operation, link) = wait_for_owner(broker, launch, &asked).await;
    if state != State::Waiting {
        approve(broker, &link).await;
    }
    operation
}

/// Have `cause` happen to the call that is named by its launch and its operation. Returns who can
/// ask after that.
pub(super) async fn happen(
    cause: Cause,
    launcher: &TestLauncher<'_>,
    broker: &TestBroker,
    (launch, operation): (&TestLaunch, &Id),
    approver: Option<&Approver>,
) -> Next {
    match cause {
        Cause::Cancelled => {
            let named = json!({"generation": launch.generation, "operation": operation});
            let answer = launch.post(broker, "/v1/launch/cancel", &named).await;
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            Next::TheSame
        }
        Cause::LaunchClosed => {
            let end = json!({"generation": launch.generation});
            let closed = launch.post(broker, "/v1/launch/close", &end).await;
            assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
            Next::Another(launcher.register(&Id::random()).await)
        }
        Cause::LaunchLapsed | Cause::AppRemovedByCommand | Cause::RoleOver => {
            let mut next = happen_at_once(cause, broker, &[launcher]).await;
            next.pop().unwrap()
        }
        Cause::AppRemoved | Cause::RoleRemoved => {
            let app = launcher.id().await;
            let (path, status) = if cause == Cause::AppRemoved {
                (format!("/apps/{app}/remove"), StatusCode::UNAUTHORIZED)
            } else {
                let path = format!("/apps/{app}/roles/launcher/remove");
                (path, StatusCode::FORBIDDEN)
            };
            let removed = broker.post_json(&path, &json!({})).await;
            assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
            registers_nothing(launcher, status).await
        }
        Cause::Denied => {
            let status = told(broker, launch, operation).await;
            let path = format!("/pending/{}/deny", status["request"].as_str().unwrap());
            let denied = broker.post_json(&path, &json!({})).await;
            assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
            Next::TheSame
        }
        Cause::Revoked => {
            owner_revokes(broker, launch, operation).await;
            Next::TheSame
        }
        Cause::Withdrawn => {
            launcher.enrol(&json!([])).await;
            let payload = issue("a new one");
            let answer = launch.describe(broker, &payload).await;
            refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
            Next::Nobody
        }
        Cause::DeviceRemoved | Cause::DeviceRemovedByCommand | Cause::PasskeyRemoved => {
            end_approver(cause, broker, approver).await;
            Next::TheSame
        }
        Cause::BrokerRestarted => unreachable!("a broker that is borrowed cannot be restarted"),
    }
}

/// Nothing says which launch it is of, so the end of the launch leaves it. That of the app does not.
#[tokio::test]
async fn a_waiting_call_that_cannot_be_read_ends_with_its_app() {
    let causes = [
        Cause::AppRemoved,
        Cause::AppRemovedByCommand,
        Cause::RoleRemoved,
    ];
    let (broker, _) = TestBroker::with_sessions(2, at_github(10)).await;
    let (launcher, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = asking(Kind::Issue, &broker, &launch).await;
    let wanted = causes.map(|cause| (State::Waiting, Some(cause)));
    let (cells, _) = placed(&broker, (&launcher, &launch), &asked, &wanted).await;
    let cells: Vec<_> = causes.into_iter().zip(&cells).collect();
    sqlx::query("UPDATE requests SET body = 'planted' WHERE launcher_app IS NOT NULL")
        .execute(broker.operator())
        .await
        .unwrap();
    happen_to(&broker, &cells).await;
    broker.state().requests.flush_waiting_entries().await;
    let (broker, entries) = (&broker, &broker.audit_events("request_ended").await);
    let checks = cells.iter().map(|(cause, cell)| {
        let is_ended = async move {
            let ended = ("cancelled".to_owned(), CLOSED.map(str::to_owned));
            assert_eq!(stored(broker, &cell.asked.operation).await, ended);
            assert!(!broker.apps_with_held_calls().contains(&cell.asked.app_id));
            let request = json!(cell.asked.request);
            let of = entries.iter().filter(|entry| entry["id"] == request);
            let of: Vec<_> = of.collect();
            assert_eq!(of.len(), 1, "{entries:?}");
            assert_eq!(of[0]["by"], "launch closed");
        };
        (format!("{cause:?}"), is_ended)
    });
    each_holds(checks.collect()).await;
    assert_eq!(entries.len(), causes.len(), "{entries:?}");
}

/// Two calls can wait by one nonce, and the ledger takes one. The approval of that one ends the other,
/// in the same transaction.
#[tokio::test]
async fn a_waiting_call_ends_once_another_call_with_its_nonce_is_approved() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (_, other) = launcher(&broker, "other-app", &["issues:write"]).await;
    let first = launch.asking(&broker, &issue("a new one")).await;
    let mut second = other.asking(&broker, &issue("a new one")).await;
    second.nonce = first.nonce.clone();
    let (approved, link) = wait_for_owner(&broker, &launch, &first).await;
    let (operation, lost) = wait_for_owner(&broker, &other, &second).await;
    approve(&broker, &link).await;

    let named = (&other, &operation);
    let by = Some("nonce used");
    let ended = ("cancelled", by);
    is_left(
        Kind::Issue,
        &broker,
        named,
        left(NOT_APPROVED, Some(ended), ended),
    )
    .await;
    assert!(!broker.holds_calls());
    let entries = broker.audit_events("request_ended").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["by"], "nonce used");
    let page = broker.get(&format!("/approve/{lost}")).await.body;
    assert!(
        page.contains("Another call with its nonce was approved"),
        "{page}"
    );
    let another = other.asking(&broker, &issue("another one")).await;
    has_every_place(&broker, &other, &another).await;
    assert_eq!(
        told(&broker, &launch, &approved).await["status"],
        "approved"
    );
    assert!(upstream.received().is_empty());
}

/// That approval found no call to end yet, so the other one is not stored after it.
#[tokio::test]
async fn a_call_whose_nonce_is_used_while_it_is_asked_for_never_waits() {
    let (broker, _) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (_, other) = launcher(&broker, "other-app", &["issues:write"]).await;
    let first = launch.asking(&broker, &issue("a new one")).await;
    let (_, link) = wait_for_owner(&broker, &launch, &first).await;
    approve(&broker, &link).await;
    let asked = other.asking(&broker, &issue("a new one")).await;
    let body = json!(asked);
    let create = other.post(&broker, "/v1/launch/create", &body);
    let answer = overtaken(&broker, create, async |conn| {
        let used = sqlx::query("UPDATE proxy_operations SET nonce = $1");
        used.bind(asked.nonce.as_str()).execute(conn).await.unwrap();
    })
    .await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    assert!(!broker.holds_calls());
    let another = other.asking(&broker, &issue("another one")).await;
    has_every_place(&broker, &other, &another).await;
}

async fn sweep(broker: &TestBroker) -> usize {
    broker.state().requests.sweep_launches().await.unwrap()
}

/// That the app of `launcher` cannot begin another launch.
async fn registers_nothing(launcher: &TestLauncher<'_>, status: StatusCode) -> Next {
    let body = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &body).await;
    assert_eq!(answer.status, status, "{}", answer.body);
    Next::Nobody
}

/// That `left` is left of the call that is named by its launch and its operation, also after a use
/// was tried.
async fn is_left(
    kind: Kind,
    broker: &TestBroker,
    (launch, operation): (&TestLaunch, &Id),
    left: Left,
) {
    let _t = warden_broker::testkit::timed("is_left");
    let bytes = match kind {
        Kind::Issue => issue("a new one").to_string().into_bytes(),
        Kind::Fetch | Kind::PushRefs => ADVERTISE.to_vec(),
        Kind::Push => pack(),
        Kind::Service => reading(launch).1,
        Kind::Ssh => a_command(launch).1,
        Kind::Commit => a_commit(launch).1,
    };
    for _ in 0..2 {
        let answer = hand_over(broker, launch, operation.as_str(), bytes.clone()).await;
        let (status, code) = left.used;
        refused(&answer, StatusCode::from_u16(status).unwrap(), code);
        if let Some((status, by)) = left.told {
            let said = told(broker, launch, operation).await;
            assert_eq!(said["status"], status, "{said}");
            assert_eq!(said["ended"]["by"].as_str(), by, "{said}");
        } else {
            let named = json!({"generation": launch.generation, "operation": operation});
            let answer = launch.post(broker, "/v1/launch/status", &named).await;
            refused(&answer, StatusCode::GONE, "launch_over");
        }
        let (state, by) = stored(broker, operation).await;
        assert_eq!((state.as_str(), by.as_deref()), left.stored);
    }
}

/// That what the matrix says is left of a call of `kind` that was being sent when `cause` happened.
pub(super) async fn is_left_sent(
    kind: Kind,
    broker: &TestBroker,
    named: (&TestLaunch, &Id),
    cause: Cause,
) {
    is_left(kind, broker, named, left_of(State::Sent, cause)).await;
}

/// As [`is_left_sent`], for a call that was approved and not sent.
pub(super) async fn is_left_approved(
    kind: Kind,
    broker: &TestBroker,
    named: (&TestLaunch, &Id),
    cause: Cause,
) {
    is_left(kind, broker, named, left_of(State::Approved, cause)).await;
}

fn left_of(state: State, cause: Cause) -> Left {
    let (_, states) = MATRIX.iter().find(|(of, _)| *of == cause).unwrap();
    let mut states = states.iter();
    states.find(|(of, _)| *of == state).unwrap().1
}

/// How the database has the call `operation`.
async fn stored(broker: &TestBroker, operation: &Id) -> (String, Option<String>) {
    let row = sqlx::query(
        "SELECT COALESCE(o.phase, r.status) AS state, COALESCE(o.ended_by, r.ended_by) AS by
         FROM requests r LEFT JOIN proxy_operations o ON o.request_id = r.id
         WHERE r.launcher_app IS NOT NULL AND r.dedupe_key LIKE '%|' || $1",
    )
    .bind(operation.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    (row.get("state"), row.get("by"))
}

/// That as many calls of `launch` can wait as if there never was another: what ended took no place
/// with it, and gave back no more than its own.
///
/// Each call asks for the same as `asked`, which the broker described for any launch of the project.
/// Those between the first and the last that fit are copies of the first.
async fn has_every_place(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) {
    let ask = async || {
        let mut asked = json!(asked);
        asked["generation"] = json!(launch.generation);
        asked["nonce"] = json!(Id::random());
        launch.post(broker, "/v1/launch/create", &asked).await
    };
    let waits = async || {
        let answer = ask().await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.json()["status"], "waiting", "{}", answer.body);
        serde_json::from_value::<Id>(answer.json()["request"].clone()).unwrap()
    };
    let first = broker.held_call(&waits().await);
    broker.more_of_call(&first, launch, WAITING - 2).await;
    waits().await;
    refused(&ask().await, StatusCode::TOO_MANY_REQUESTS, "busy");
}
