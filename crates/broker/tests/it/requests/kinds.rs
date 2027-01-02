//! Every kind of access is asked for, shown and ended in the same way.

use std::ptr;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TestBroker, TestResponse, TrustedAppKey,
};
use warden_broker_proto::{Access, AppRole, CreateRequest, Window};

use crate::native::nomad::exchange::launch::Fixture;

/// The kinds of access. A new one does not compile until it is added here.
const fn kind(access: &Access) -> &'static str {
    match access {
        Access::Ssh { .. } => "ssh",
        Access::Api { .. } => "api",
        Access::CommitSigning {} => "commit_signing",
        Access::GithubToken(_) => "github_token",
        Access::Release { .. } => "release",
        Access::ReleasePermission { .. } => "release_permission",
        Access::Operation(_) => "operation",
        // Refused by every route that makes a request, so these are not in `KINDS`. The tests in
        // `launcher/kinds.rs` are about a call of a trusted app.
        Access::Permission(_) => "permission",
        Access::Call(_) => "call",
        Access::TrustedApp(_) => "trusted_app",
    }
}

const KINDS: [&str; 8] = [
    "ssh",
    "api",
    "commit_signing",
    "github_token",
    "release",
    "release_permission",
    "trusted_app",
    // At a broker of its own, so the others, who share one, are next to each other.
    "operation",
];

/// Where agents with a key ask for every kind but `operation`.
struct Ready {
    broker: TestBroker,
    github: HttpsUpstream,
}

impl Ready {
    async fn new() -> Self {
        let (broker, _, github) = super::ready_for_every_kind().await;
        Self { broker, github }
    }

    /// Who asks for each of [`KINDS`], in that order.
    async fn askers(&self) -> Vec<(&'static str, Asker<'_>)> {
        let mut askers = Vec::new();
        for kind in KINDS {
            askers.push((kind, Box::pin(Asker::of(kind, self)).await));
        }
        askers
    }
}

/// An agent that asks for one kind of access.
enum Asker<'a> {
    Key(Keyed<'a>),
    Launcher(Box<Fixture>),
}

/// An agent with a key, where it asks and what for.
struct Keyed<'a> {
    at: &'a Ready,
    /// That of an agent of its own, as so many requests of one agent could not wait at once.
    key: String,
    /// Only the requests of its kind say this.
    goal: String,
    request: CreateRequest,
}

impl<'a> Asker<'a> {
    async fn of(kind: &str, at: &'a Ready) -> Self {
        let window = Window::M15;
        let goal = &*format!("check that {kind} is ordinary");
        let request = match kind {
            "operation" => return Self::Launcher(Box::new(Fixture::new().await)),
            "ssh" => TestBroker::pi_request(goal, window),
            "api" => TestBroker::api_request("github", goal, window),
            "commit_signing" => TestBroker::commit_signing_request(goal, window),
            "github_token" => {
                // For the one page of a request that is shown.
                let names = [(1001, "acme/home-lab")];
                let answer = crate::github_token::resolved(&at.broker, &names);
                at.github.script_github_token(answer);
                TestBroker::github_token_request(goal, window, &["acme/home-lab"])
            }
            "trusted_app" => CreateRequest {
                goal: goal.parse().unwrap(),
                ..TrustedAppKey::new(&at.broker, "desk-app").ask(AppRole::Launcher, window)
            },
            "release_permission" => crate::release::asked_for_two(goal),
            _ => crate::release::asked(goal),
        };
        // No name of an agent has the underscore of a kind.
        let agent = kind.replace('_', "-");
        Self::Key(Keyed {
            at,
            key: at.broker.add_agent(&agent).await,
            goal: goal.to_owned(),
            request,
        })
    }

    fn broker(&self) -> &TestBroker {
        match self {
            Self::Key(keyed) => &keyed.at.broker,
            Self::Launcher(f) => &f.broker,
        }
    }

    /// What its requests say in the lists.
    fn goal(&self) -> &str {
        match self {
            Self::Key(keyed) => &keyed.goal,
            Self::Launcher(_) => "check &lt;script&gt; status",
        }
    }

    /// Ask, and return the id of the request and the token of its link.
    async fn ask(&self) -> (String, String) {
        match self {
            Self::Key(keyed) => {
                let (broker, key) = (&keyed.at.broker, &keyed.key);
                let body = serde_json::to_value(&keyed.request).unwrap();
                let created = broker.api_post_json(key, "/v1/requests", &body).await;
                assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
                let id = created.json()["id"].as_str().unwrap().to_owned();
                (id, CapturingNotifier::token(&broker.capture.next().await))
            }
            Self::Launcher(f) => {
                let (_, url, _) = f.propose().await;
                let token = url.strip_prefix("/approve/").unwrap().to_owned();
                (f.pending().await.remove(0), token)
            }
        }
    }

    async fn cancel(&self, id: &str) -> StatusCode {
        let path = format!("/v1/requests/{id}/cancel");
        match self {
            Self::Key(Keyed { at, key, .. }) => at.broker.api_post(key, &path).await.status,
            Self::Launcher(f) => f.api("POST", &path).await.status,
        }
    }

    /// The kind of access of the request `id`, as it is stored.
    async fn stored_kind(&self, id: &str) -> &'static str {
        let body: String = sqlx::query_scalar("SELECT body FROM requests WHERE id = $1")
            .bind(id)
            .fetch_one(&self.broker().state().pool)
            .await
            .unwrap();
        let request: CreateRequest = serde_json::from_str(&body).unwrap();
        kind(&request.access)
    }

    /// The status of request `id`, as it is stored.
    async fn stored_status(&self, id: &str) -> String {
        sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
            .bind(id)
            .fetch_one(&self.broker().state().pool)
            .await
            .unwrap()
    }
}

/// The brokers of `askers`, each once: who share one are next to each other in [`KINDS`].
fn brokers<'a>(askers: &'a [(&'static str, Asker<'_>)]) -> Vec<&'a TestBroker> {
    let mut brokers: Vec<&TestBroker> = askers.iter().map(|(_, asker)| asker.broker()).collect();
    brokers.dedup_by(|one, other| ptr::eq(*one, *other));
    brokers
}

/// What a page shows at the broker of each asker, by broker. All who share one read the same page.
struct Shown<'a>(Vec<(&'a TestBroker, TestResponse)>);

impl<'a> Shown<'a> {
    async fn at(path: &str, askers: &'a [(&'static str, Asker<'_>)]) -> Self {
        let mut pages = Vec::new();
        for broker in brokers(askers) {
            let page = broker.get(path).await;
            assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
            pages.push((broker, page));
        }
        Self(pages)
    }

    fn to(&self, asker: &Asker<'_>) -> &str {
        let broker = asker.broker();
        let mut pages = self.0.iter();
        &pages.find(|(at, _)| ptr::eq(*at, broker)).unwrap().1.body
    }

    /// Whether this is Pending with request `id` of `asker` and a way to review it.
    fn is_pending(&self, asker: &Asker<'_>, id: &str) -> bool {
        let page = self.to(asker);
        page.contains(asker.goal()) && page.contains(id)
    }
}

/// The request in `ids` of each of `askers` is stored as `stored`, and History finds it as
/// `outcome`.
async fn assert_ended_as(
    askers: &[(&'static str, Asker<'_>)],
    ids: &[String],
    stored: &str,
    outcome: &str,
) {
    assert_eq!(ids.len(), askers.len());
    let pending = Shown::at("/pending", askers).await;
    let history = Shown::at(&format!("/history?outcome={outcome}"), askers).await;
    for ((kind, asker), id) in askers.iter().zip(ids) {
        let is_pending = pending.is_pending(asker, id);
        assert!(!is_pending, "{kind}: {outcome} and still pending");
        let page = history.to(asker);
        assert!(page.contains(asker.goal()), "{kind}: {outcome}: {page}");
        assert_eq!(asker.stored_status(id).await, stored, "{kind}");
    }
}

#[tokio::test]
async fn every_kind_is_an_ordinary_request() {
    let ready = Ready::new().await;
    let github = ready.github.github_release();
    github.end_tokens_at(ready.broker.clock.now() + 3600);
    let askers = &*ready.askers().await;
    let rung = |asker: &Asker<'_>| asker.broker().capture.rung().len();

    // The link of each is replaced by Review, and the new one denies it.
    let (mut ids, mut links) = (Vec::new(), Vec::new());
    for (kind, asker) in askers {
        let before = rung(asker);
        let (id, link) = asker.ask().await;
        assert_eq!(asker.stored_kind(&id).await, *kind);
        assert_eq!(rung(asker), before + 1, "{kind}");
        ids.push(id);
        links.push(link);
    }
    let pending = Shown::at("/pending", askers).await;
    for (((kind, asker), id), old) in askers.iter().zip(&ids).zip(&links) {
        assert!(pending.is_pending(asker, id), "{kind}");
        let broker = asker.broker();
        let before = rung(asker);
        let opened = broker
            .post_json(&format!("/pending/{id}/open"), &json!({}))
            .await;
        assert_eq!(opened.status, StatusCode::OK, "{kind}: {}", opened.body);
        let link = opened.json()["link"].as_str().unwrap().to_owned();
        let (_, new) = link.rsplit_once('/').unwrap();
        let page = broker.get(&format!("/approve/{old}")).await;
        assert_eq!(page.status, StatusCode::NOT_FOUND, "{kind}");
        let page = broker.get(&format!("/approve/{new}")).await;
        assert_eq!(page.status, StatusCode::OK, "{kind}: {}", page.body);
        let denied = broker.deny(new).await;
        assert_eq!(denied.status, StatusCode::OK, "{kind}: {}", denied.body);
        assert_eq!(rung(asker), before, "{kind}");
    }
    assert_ended_as(askers, &ids, "denied", "denied").await;

    // Its agent withdraws it.
    let mut ids = Vec::new();
    for (kind, asker) in askers {
        let before = rung(asker);
        let (id, _) = asker.ask().await;
        assert_eq!(asker.cancel(&id).await, StatusCode::NO_CONTENT, "{kind}");
        assert_eq!(rung(asker), before + 1, "{kind}");
        ids.push(id);
    }
    assert_ended_as(askers, &ids, "cancelled", "cancelled").await;

    // Nobody decides.
    let mut ids = Vec::new();
    for (kind, asker) in askers {
        let before = rung(asker);
        let (id, _) = asker.ask().await;
        assert_eq!(rung(asker), before + 1, "{kind}");
        ids.push(id);
    }
    for broker in brokers(askers) {
        let before = broker.capture.rung().len();
        broker.clock.advance(1800);
        broker.state().requests.sweep_expired().await.unwrap();
        assert_eq!(broker.capture.rung().len(), before);
    }
    assert_ended_as(askers, &ids, "expired", "expired").await;
}

#[tokio::test]
async fn every_kind_ends_as_a_caller_timeout() {
    let ready = Ready::new().await;
    let askers = &*ready.askers().await;
    let mut ids = Vec::new();
    for (kind, asker) in askers {
        let (id, _) = asker.ask().await;
        let requests = asker.broker().state().requests.clone();
        let requests = requests.with_unheard_after(Duration::ZERO);
        drop(requests.listen(&id.parse().unwrap()).await);
        assert_eq!(requests.cancel_unheard().await.unwrap(), 1, "{kind}");
        ids.push(id);
    }
    assert_ended_as(askers, &ids, "cancelled", "caller_timeout").await;
}
