//! What the owner is told of an app's call on Access and in History.

use super::*;

/// What History says: how the request ended or how far the call went, and who or what revoked it.
pub(super) type Said = (&'static str, Option<&'static str>);

const NEVER_SENT: &str = "Never sent";
const UNKNOWN: Said = ("Call outcome unknown: it may have been carried out", None);
const LAUNCH_ENDED: &str = "Its launch ended before you answered.";

/// Of an app that is no launcher any more.
const NO_LAUNCHER: [(State, Said); 3] = [
    (State::Waiting, (LAUNCH_ENDED, None)),
    (State::Approved, (NEVER_SENT, CLOSED)),
    (State::Sent, UNKNOWN),
];

const NO_LONGER_TRUSTED: [(State, Said); 2] = [
    (State::Approved, (NEVER_SENT, NO_APPROVER)),
    (State::Sent, UNKNOWN),
];

const HISTORY: [(Cause, &[(State, Said)]); 13] = [
    (
        Cause::Cancelled,
        &[
            (State::Waiting, ("Cancelled by the launcher.", None)),
            (State::Approved, (NEVER_SENT, AGENT)),
        ],
    ),
    (Cause::LaunchClosed, &NO_LAUNCHER),
    (
        Cause::LaunchLapsed,
        &[
            // It waits until the lease ends, so its own time is over by then.
            (
                State::Waiting,
                ("You did not answer within 1 second.", None),
            ),
            (State::Approved, (NEVER_SENT, LAPSED)),
            (State::Sent, UNKNOWN),
        ],
    ),
    (
        Cause::BrokerRestarted,
        &[
            (
                State::Waiting,
                ("The broker restarted before you answered.", None),
            ),
            (State::Approved, (NEVER_SENT, RESTARTED)),
            (
                State::Sent,
                (
                    "Call outcome unknown, and the broker restarted: it may have been carried out",
                    None,
                ),
            ),
        ],
    ),
    (Cause::AppRemoved, &NO_LAUNCHER),
    (Cause::AppRemovedByCommand, &NO_LAUNCHER),
    (Cause::RoleRemoved, &NO_LAUNCHER),
    (Cause::RoleOver, &NO_LAUNCHER),
    (
        Cause::Revoked,
        &[
            (State::Approved, (NEVER_SENT, OWNER)),
            (State::Sent, UNKNOWN),
        ],
    ),
    (
        Cause::Denied,
        &[(State::Waiting, ("Denied by owner", None))],
    ),
    (Cause::DeviceRemoved, &NO_LONGER_TRUSTED),
    (Cause::DeviceRemovedByCommand, &NO_LONGER_TRUSTED),
    (Cause::PasskeyRemoved, &NO_LONGER_TRUSTED),
];

/// Each expectation belongs to exactly one GitHub call in the endings matrix.
#[derive(Default)]
pub(super) struct Expectations(Vec<((Cause, State), Said)>);

impl Expectations {
    /// Those of a call of `kind` that is in one of `of`.
    pub(super) fn for_kind(kind: Kind, of: &[State]) -> Self {
        let mut pending = Self::default();
        if kind == Kind::Issue {
            for (cause, states) in HISTORY {
                for &(state, words) in states.iter().filter(|(state, _)| of.contains(state)) {
                    pending.0.push(((cause, state), words));
                }
            }
        }
        pending
    }

    pub(super) fn take(&mut self, kind: Kind, cause: Cause, state: State) -> Option<Said> {
        // Withdrawing the project leaves its call open.
        if kind != Kind::Issue || cause == Cause::Withdrawn {
            return None;
        }
        let index = self
            .0
            .iter()
            .position(|(key, _)| *key == (cause, state))
            .unwrap_or_else(|| panic!("missing History expectation for {cause:?}, {state:?}"));
        Some(self.0.swap_remove(index).1)
    }

    pub(super) fn check_consumed(self) {
        assert!(
            self.0.is_empty(),
            "unused History expectations: {:?}",
            self.0
        );
    }
}

/// History, for the calls of many apps.
pub(super) struct Pages {
    calls: String,
    /// What the filter for revoked requests leaves, once [`Pages::of`] read it.
    revoked: String,
}

impl Pages {
    pub(super) async fn of(broker: &TestBroker) -> Self {
        let revoked = broker.get("/history?outcome=revoked");
        let (pages, revoked) = tokio::join!(Self::of_calls(broker), revoked);
        Self {
            revoked: revoked.body,
            ..pages
        }
    }

    /// For [`Pages::entry`] alone.
    pub(super) async fn of_calls(broker: &TestBroker) -> Self {
        let page = broker.get("/history?repository=example/service").await;
        Self {
            calls: page.body,
            revoked: String::new(),
        }
    }

    /// The only entry for a call of `app`.
    pub(super) fn entry(&self, app: &str) -> &str {
        let mut entries = entries(&self.calls, app);
        let entry = entries.next().unwrap_or_else(|| panic!("nothing of {app}"));
        assert!(entries.next().is_none(), "more than one entry of {app}");
        entry
    }

    /// That it says of the only call of `app` how it ended, in `words`, and who revoked it.
    pub(super) fn have(&self, app: &str, (words, revoked_by): Said) {
        let entry = self.entry(app);
        assert_eq!(entry.matches(words).count(), 1, "{entry}");
        let revoked = entry.matches("<span>Revoked ").count();
        assert_eq!(revoked, usize::from(revoked_by.is_some()), "{entry}");
        if let Some(by) = revoked_by {
            assert!(entry.contains(&format!("· {by}</span>")), "{entry}");
            // It does not go on until the end of its time.
            assert!(!entry.contains("<span>Expires "), "{entry}");
            let is_filtered = entries(&self.revoked, app).any(|entry| entry.contains(words));
            assert!(is_filtered, "{app} is not in {}", self.revoked);
        }
    }
}

/// The entries of `page` that name `app`.
fn entries<'a>(page: &'a str, app: &str) -> impl Iterator<Item = &'a str> {
    let named = format!("<bdi>{app}</bdi>");
    let entries = page.split("<tr>").skip(1);
    entries.filter(move |entry| entry.contains(&named))
}

/// The lease ends by the clock alone, and the sweep comes later. What the app is told by then is in
/// History too.
#[tokio::test]
async fn history_names_the_end_of_a_launch_that_nothing_recorded_yet() {
    let (broker, _) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    broker.clock.advance(LEASE - 1);
    let operation = asked_until(State::Approved, &broker, &launch).await;
    broker.clock.advance(1);
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["ended"]["by"].as_str(), LAPSED);
    assert_eq!(stored(&broker, &operation).await.1, None);
    let history = broker.get("/history").await.body;
    assert!(history.contains("· launch not renewed</span>"), "{history}");
}

/// The owner finds an approved call on Access, by what the app said of it, and takes it back there.
#[tokio::test]
async fn access_lists_an_approved_call_and_ends_it() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let operation = asked_until(State::Approved, &broker, &launch).await;
    let status = told(&broker, &launch, &operation).await;
    let request = status["request"].as_str().unwrap();
    let access = broker.get("/grants").await.body;
    for shown in [
        request,
        APP,
        "example/service",
        r#"<div>Project (from the launcher) <bdi class="said">service</bdi></div>"#,
        r#"<span>Session (from the launcher)</span><bdi class="said">fix the build</bdi>"#,
    ] {
        assert!(access.contains(shown), "{shown}: {access}");
    }

    owner_revokes(&broker, &launch, &operation).await;
    let ended = ("revoked", OWNER);
    is_left(
        Kind::Issue,
        &broker,
        (&launch, &operation),
        left(ENDED, Some(ended), ended),
    )
    .await;
    let access = broker.get("/grants").await.body;
    assert!(!access.contains(request), "{access}");
    assert!(upstream.received().is_empty());
}
