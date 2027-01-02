//! Every kind of access is asked for, shown and ended in the same way.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{CapturingNotifier, HttpsUpstream, TestBroker, TrustedAppKey};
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
        let until = broker.clock.now() + 3600;
        github.github_release().end_tokens_at(until);
        Self { broker, github }
    }
}

/// Those who ask for some of [`KINDS`] at one broker.
struct Askers<'a> {
    broker: &'a TestBroker,
    each: Vec<(&'static str, Asker<'a>)>,
}

/// Run `check` for every one of [`KINDS`]. A launch has a broker of its own, and nothing that
/// happens there is for the others, so both go on at once.
async fn for_every_kind(check: impl AsyncFn(&Askers<'_>)) {
    let (launched, with_key): (Vec<_>, Vec<_>) =
        KINDS.into_iter().partition(|kind| *kind == "operation");
    let of_a_launch = async {
        let f = Fixture::new().await;
        let each = launched.into_iter().map(|kind| (kind, Asker::Launcher(&f)));
        let broker = &*f.broker;
        let each = each.collect();
        check(&Askers { broker, each }).await;
    };
    let of_agents = async {
        let ready = Ready::new().await;
        let mut each = Vec::new();
        for kind in with_key {
            each.push((kind, Asker::with_key(kind, &ready).await));
        }
        let broker = &ready.broker;
        check(&Askers { broker, each }).await;
    };
    tokio::join!(Box::pin(of_a_launch), Box::pin(of_agents));
}

/// An agent that asks for one kind of access.
enum Asker<'a> {
    Key(Box<Keyed<'a>>),
    Launcher(&'a Fixture),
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
    async fn with_key(kind: &str, at: &'a Ready) -> Self {
        let window = Window::M15;
        let goal = &*format!("check that {kind} is ordinary");
        let request = match kind {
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
        Self::Key(Box::new(Keyed {
            at,
            key: at.broker.add_agent(&agent).await,
            goal: goal.to_owned(),
            request,
        }))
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
            Self::Key(keyed) => keyed.at.broker.api_post(&keyed.key, &path).await.status,
            Self::Launcher(f) => f.api("POST", &path).await.status,
        }
    }

    /// Whether `page` is Pending with its request `id` and a way to review it.
    fn is_pending(&self, page: &str, id: &str) -> bool {
        page.contains(self.goal()) && page.contains(id)
    }
}

impl Askers<'_> {
    /// How often the owner was notified.
    fn rung(&self) -> usize {
        self.broker.capture.rung().len()
    }

    async fn page(&self, path: &str) -> String {
        let page = self.broker.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        page.body
    }

    /// The kind of access of the request `id`, as it is stored.
    async fn stored_kind(&self, id: &str) -> &'static str {
        let body: String = sqlx::query_scalar("SELECT body FROM requests WHERE id = $1")
            .bind(id)
            .fetch_one(&self.broker.state().pool)
            .await
            .unwrap();
        let request: CreateRequest = serde_json::from_str(&body).unwrap();
        kind(&request.access)
    }

    /// The status of request `id`, as it is stored.
    async fn stored_status(&self, id: &str) -> String {
        sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
            .bind(id)
            .fetch_one(&self.broker.state().pool)
            .await
            .unwrap()
    }

    /// The request in `ids` of each is stored as `stored`, and History finds it as `outcome`.
    async fn assert_ended_as(&self, ids: &[String], stored: &str, outcome: &str) {
        assert_eq!(ids.len(), self.each.len());
        let pending = self.page("/pending").await;
        let history = self.page(&format!("/history?outcome={outcome}")).await;
        for ((kind, asker), id) in self.each.iter().zip(ids) {
            let is_pending = asker.is_pending(&pending, id);
            assert!(!is_pending, "{kind}: {outcome} and still pending");
            let is_listed = history.contains(asker.goal());
            assert!(is_listed, "{kind}: {outcome}: {history}");
            assert_eq!(self.stored_status(id).await, stored, "{kind}");
        }
    }

    /// The link of each is replaced by Review, and the new one denies it.
    async fn are_denied(&self) {
        let (mut ids, mut links) = (Vec::new(), Vec::new());
        for (kind, asker) in &self.each {
            let before = self.rung();
            let (id, link) = asker.ask().await;
            assert_eq!(self.stored_kind(&id).await, *kind);
            assert_eq!(self.rung(), before + 1, "{kind}");
            ids.push(id);
            links.push(link);
        }
        let pending = self.page("/pending").await;
        let broker = self.broker;
        for (((kind, asker), id), old) in self.each.iter().zip(&ids).zip(&links) {
            assert!(asker.is_pending(&pending, id), "{kind}");
            let before = self.rung();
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
            assert_eq!(self.rung(), before, "{kind}");
        }
        self.assert_ended_as(&ids, "denied", "denied").await;
    }

    /// The agent of each withdraws it.
    async fn are_withdrawn(&self) {
        let mut ids = Vec::new();
        for (kind, asker) in &self.each {
            let before = self.rung();
            let (id, _) = asker.ask().await;
            assert_eq!(asker.cancel(&id).await, StatusCode::NO_CONTENT, "{kind}");
            assert_eq!(self.rung(), before + 1, "{kind}");
            ids.push(id);
        }
        self.assert_ended_as(&ids, "cancelled", "cancelled").await;
    }

    /// Nobody decides.
    async fn run_out(&self) {
        let mut ids = Vec::new();
        for (kind, asker) in &self.each {
            let before = self.rung();
            let (id, _) = asker.ask().await;
            assert_eq!(self.rung(), before + 1, "{kind}");
            ids.push(id);
        }
        let before = self.rung();
        self.broker.clock.advance(1800);
        let requests = &self.broker.state().requests;
        requests.sweep_expired().await.unwrap();
        assert_eq!(self.rung(), before);
        self.assert_ended_as(&ids, "expired", "expired").await;
    }
}

#[tokio::test]
async fn every_kind_is_an_ordinary_request() {
    for_every_kind(async |askers: &Askers<'_'>| {
        askers.are_denied().await;
        askers.are_withdrawn().await;
        askers.run_out().await;
    })
    .await;
}

#[tokio::test]
async fn every_kind_ends_as_a_caller_timeout() {
    for_every_kind(async |askers: &Askers<'_'>| {
        let mut ids = Vec::new();
        for (kind, asker) in &askers.each {
            let (id, _) = asker.ask().await;
            let requests = askers.broker.state().requests.clone();
            let requests = requests.with_unheard_after(Duration::ZERO);
            drop(requests.listen(&id.parse().unwrap()).await);
            assert_eq!(requests.cancel_unheard().await.unwrap(), 1, "{kind}");
            ids.push(id);
        }
        let outcome = "caller_timeout";
        askers.assert_ended_as(&ids, "cancelled", outcome).await;
    })
    .await;
}
