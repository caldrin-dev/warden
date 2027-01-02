//! All that ends the call of an agent ends that of an app, wherever the call is: while it waits for
//! the owner, once it was approved, and while it is being sent.

use std::any::Any;
use std::panic::AssertUnwindSafe;

use futures_util::FutureExt as _;
use serde_json::json;
use sqlx::Row as _;
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CreateCall;

use super::git::{ADVERTISE, fetcher, fetching};
use super::github::approver::{Approver, approved_call_on};
use super::github::held::{holds_the_call, owner_revokes, until_called};
use super::push::{listing, pack, pusher, pushing};
use super::services::{may_call, reading, serves};
use super::signing::{a_commit, signer};
use super::ssh::{a_command, command_asker};
use super::{StatusCode, overtaken};

use super::github::{
    approve, at_github, calls, hand_over, issue, launcher, may, told, use_call, wait_for_owner,
};
use super::launches::{LEASE, REGISTER, refused};

mod approver;
mod clock;
mod nonce;
mod told;

use approver::end_approver;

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
enum State {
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

/// That each of `cells`, which has a name, holds. One that fails hides no other.
pub(super) async fn each_holds<F: Future<Output = ()>>(cells: Vec<(String, F)>) {
    let mut failed = Vec::new();
    for (name, cell) in cells {
        if let Err(panic) = AssertUnwindSafe(cell).catch_unwind().await {
            failed.push(format!("{name}: {}", said(&*panic)));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The cells of the matrix for calls of `kind`. Each has a broker of its own, and one that fails
/// hides no other.
async fn ends_every_way(kind: Kind) {
    let mut cells = Vec::new();
    let mut history = told::Expectations::for_kind(kind);
    for (cause, states) in MATRIX {
        for (state, left) in states {
            if kind != Kind::Issue && *state == State::Sent {
                continue;
            }
            let name = format!("{kind:?}, {cause:?}, {state:?}");
            let words = history.take(kind, cause, *state);
            cells.push((name, Box::pin(ends(kind, cause, *state, *left, words))));
        }
    }
    history.check_consumed();
    each_holds(cells).await;
}

/// A test for each kind of call, so that they run side by side. A kind without one does not compile.
macro_rules! a_test_for_each_kind {
    ($($kind:ident: $test:ident,)*) => {
        $(
            #[tokio::test]
            async fn $test() {
                ends_every_way(Kind::$kind).await;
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

/// Have `cause` happen to a call in `state`, and check that `left` is left of it.
async fn ends(kind: Kind, cause: Cause, state: State, left: Left, words: Option<told::Said>) {
    let scene = Box::pin(brought(kind, cause, state)).await;
    let retry = after_ending(&scene, kind, state, left);
    if let Some(words) = words {
        // Read History before any retry, and report both failures independently.
        each_holds(vec![
            (
                "History".into(),
                told::is_in_history(&scene, words).boxed_local(),
            ),
            ("Retry and capacity".into(), retry.boxed_local()),
        ])
        .await;
    } else {
        retry.await;
    }
}

async fn after_ending(scene: &Scene, kind: Kind, state: State, left: Left) {
    let Scene {
        broker,
        upstream,
        launch,
        operation,
        next,
    } = scene;
    is_left(kind, broker, (launch, operation), left).await;
    // Nothing more, and before a use not even a credential was asked for.
    if state == State::Sent {
        assert_eq!(calls(upstream).len(), 1);
    } else {
        assert!(upstream.received().is_empty());
    }
    // One that still waits keeps its room, as the owner can be asked about it.
    assert_eq!(broker.holds_calls(), left.stored.0 == "pending");
    match next {
        Next::TheSame => has_every_place(broker, launch).await,
        Next::Another(launch) => has_every_place(broker, launch).await,
        Next::Nobody => {}
    }
    assert_eq!(calls(upstream).len(), usize::from(state == State::Sent));
}

/// A broker on which something happened to the only call.
struct Scene {
    broker: TestBroker,
    upstream: HttpsUpstream,
    launch: TestLaunch,
    operation: Id,
    next: Next,
}

/// Which call it happens to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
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
    let launcher = TestLauncher::new(broker, APP, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// A broker on which `cause` happened to a call of `kind` in `state`.
async fn brought(kind: Kind, cause: Cause, state: State) -> Scene {
    let (mut broker, upstream) = at_github(10).await;
    let (launcher, launch) = match kind {
        Kind::Issue => launcher(&broker, APP, &["issues:write"]).await,
        Kind::Fetch => fetcher(&broker, APP).await,
        Kind::PushRefs | Kind::Push => pusher(&broker, APP).await,
        Kind::Service => service_reader(&broker, &upstream).await,
        Kind::Ssh => command_asker(&broker).await,
        Kind::Commit => signer(&broker).await,
    };
    if cause == Cause::LaunchLapsed {
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
    }
    let payload = issue("a new one");
    let asked = asking(kind, &broker, &launch).await;
    let (operation, approver) = call_until(state, cause, &broker, &launch, &asked).await;
    let gate = (state == State::Sent).then(|| holds_the_call(&broker, &upstream));
    let named = (&launch, &operation);
    let next = if cause == Cause::BrokerRestarted {
        if state == State::Sent {
            tokio::select! {
                answer = use_call(&broker, &launch, &operation, &payload) => {
                    panic!("answered: {}", answer.body)
                }
                () = until_called(&upstream) => {}
            }
        }
        broker = broker.restart().await;
        Next::TheSame
    } else if let Some(gate) = &gate {
        let change = async {
            until_called(&upstream).await;
            let next = happen(cause, &launcher, &broker, named, approver).await;
            gate.open();
            next
        };
        let using = use_call(&broker, &launch, &operation, &payload);
        let (answer, next) = tokio::join!(using, change);
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        next
    } else {
        happen(cause, &launcher, &broker, named, approver).await
    };
    if let Some(gate) = gate {
        gate.open();
    }
    Scene {
        broker,
        upstream,
        launch,
        operation,
        next,
    }
}

/// A call of `launch` that is in `state` but for being sent, and what approved it if `cause` removes
/// that.
async fn asked_until(
    state: State,
    cause: Cause,
    broker: &TestBroker,
    launch: &TestLaunch,
) -> (Id, Option<Approver>) {
    let asked = asking(Kind::Issue, broker, launch).await;
    call_until(state, cause, broker, launch, &asked).await
}

/// As [`asked_until`], for the call `asked`.
async fn call_until(
    state: State,
    cause: Cause,
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
) -> (Id, Option<Approver>) {
    let kind = match cause {
        Cause::DeviceRemoved | Cause::DeviceRemovedByCommand => Some("a device"),
        Cause::PasskeyRemoved => Some("a passkey"),
        _ => None,
    };
    if let Some(kind) = kind {
        let (operation, approver) = approved_call_on(kind, broker, launch, asked).await;
        return (operation, Some(approver));
    }
    let (operation, link) = wait_for_owner(broker, launch, asked).await;
    if state != State::Waiting {
        approve(broker, &link).await;
    }
    (operation, None)
}

/// Have `cause` happen to the call that is named by its launch and its operation. Returns who can
/// ask after that.
pub(super) async fn happen(
    cause: Cause,
    launcher: &TestLauncher<'_>,
    broker: &TestBroker,
    (launch, operation): (&TestLaunch, &Id),
    approver: Option<Approver>,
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
        Cause::LaunchLapsed => {
            broker.clock.advance(1);
            broker.state().requests.sweep_expired().await.unwrap();
            assert_eq!(sweep(broker).await, 1);
            Next::Another(launcher.register(&Id::random()).await)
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
        Cause::AppRemovedByCommand => {
            let (name, now) = (APP.parse().unwrap(), broker.clock.now());
            let removed = remove_app(&broker.state().pool, &name, None, now).await;
            assert!(removed.is_ok());
            // The command ended the launch, so the sweep only forgets the call.
            assert_eq!(sweep(broker).await, 0);
            registers_nothing(launcher, StatusCode::UNAUTHORIZED).await
        }
        Cause::RoleOver => {
            sqlx::query("UPDATE trusted_app_roles SET ends_at = $1 WHERE role = 'launcher'")
                .bind(broker.clock.now() + 1)
                .execute(broker.operator())
                .await
                .unwrap();
            broker.clock.advance(1);
            assert_eq!(sweep(broker).await, 1);
            registers_nothing(launcher, StatusCode::FORBIDDEN).await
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
    let cells = causes.map(|cause| (format!("{cause:?}"), Box::pin(ends_unread(cause))));
    each_holds(cells.into()).await;
}

async fn ends_unread(cause: Cause) {
    let (broker, _) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (operation, _) = asked_until(State::Waiting, cause, &broker, &launch).await;
    sqlx::query("UPDATE requests SET body = 'planted' WHERE launcher_app IS NOT NULL")
        .execute(broker.operator())
        .await
        .unwrap();
    happen(cause, &launcher, &broker, (&launch, &operation), None).await;
    let ended = ("cancelled".to_owned(), CLOSED.map(str::to_owned));
    assert_eq!(stored(&broker, &operation).await, ended);
    assert!(!broker.holds_calls());
    broker.state().requests.flush_waiting_entries().await;
    let entries = broker.audit_events("request_ended").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["by"], "launch closed");
}

/// Two calls can wait by one nonce, and the ledger takes one. The approval of that one ends the other,
/// in the same transaction.
#[tokio::test]
async fn a_waiting_call_ends_once_another_call_with_its_nonce_is_approved() {
    let (broker, upstream) = at_github(10).await;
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
    has_every_place(&broker, &other).await;
    assert_eq!(
        told(&broker, &launch, &approved).await["status"],
        "approved"
    );
    assert!(upstream.received().is_empty());
}

/// That approval found no call to end yet, so the other one is not stored after it.
#[tokio::test]
async fn a_call_whose_nonce_is_used_while_it_is_asked_for_never_waits() {
    let (broker, _) = at_github(10).await;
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
    has_every_place(&broker, &other).await;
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
async fn has_every_place(broker: &TestBroker, launch: &TestLaunch) {
    // The payload and launch stay the same. Describe them once and give each
    // independent capacity check its own nonce.
    let mut asked = launch.asking(broker, &issue("another one")).await;
    let mut ask = async || {
        let answer = launch
            .post(broker, "/v1/launch/create", &json!(asked))
            .await;
        asked.nonce = Id::random();
        answer
    };
    for _ in 0..WAITING {
        let answer = ask().await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.json()["status"], "waiting", "{}", answer.body);
    }
    refused(&ask().await, StatusCode::TOO_MANY_REQUESTS, "busy");
}
