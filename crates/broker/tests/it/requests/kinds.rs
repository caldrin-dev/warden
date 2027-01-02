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
    "operation",
    "trusted_app",
];

/// Where an agent with a key asks for every kind but `operation`.
struct Ready {
    broker: TestBroker,
    key: String,
    github: HttpsUpstream,
}

impl Ready {
    async fn new() -> Self {
        let (broker, key, github) = super::ready_for_every_kind().await;
        Self {
            broker,
            key,
            github,
        }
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
        Self::Key(Keyed {
            at,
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
                let Ready { broker, key, .. } = keyed.at;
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
            Self::Key(Keyed { at, .. }) => at.broker.api_post(&at.key, &path).await.status,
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

    /// Whether Pending shows request `id` with a way to review it.
    async fn is_pending(&self, id: &str) -> bool {
        let page = self.broker().get("/pending").await;
        page.body.contains(self.goal()) && page.body.contains(id)
    }

    /// Request `id` is stored as `stored`, and History finds it as `outcome`.
    async fn assert_ended_as(&self, id: &str, stored: &str, outcome: &str) {
        assert!(!self.is_pending(id).await, "{outcome} and still pending");
        let path = format!("/history?outcome={outcome}");
        let page = self.broker().get(&path).await;
        assert!(page.body.contains(self.goal()), "{outcome}: {}", page.body);
        let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
            .bind(id)
            .fetch_one(&self.broker().state().pool)
            .await
            .unwrap();
        assert_eq!(status, stored);
    }
}

#[tokio::test]
async fn every_kind_is_an_ordinary_request() {
    let ready = Ready::new().await;
    for kind in KINDS {
        let github = ready.github.github_release();
        github.end_tokens_at(ready.broker.clock.now() + 3600);
        let asker = Box::pin(Asker::of(kind, &ready)).await;
        let broker = asker.broker();
        let rung = broker.capture.rung().len();

        // Its link is replaced by Review, and the new one denies it.
        let (id, old) = asker.ask().await;
        assert_eq!(asker.stored_kind(&id).await, kind);
        assert_eq!(broker.capture.rung().len(), rung + 1, "{kind}");
        assert!(asker.is_pending(&id).await, "{kind}");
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
        asker.assert_ended_as(&id, "denied", "denied").await;

        // Its agent withdraws it.
        let (id, _) = asker.ask().await;
        assert_eq!(asker.cancel(&id).await, StatusCode::NO_CONTENT, "{kind}");
        asker.assert_ended_as(&id, "cancelled", "cancelled").await;

        // Nobody decides.
        let (id, _) = asker.ask().await;
        broker.clock.advance(1800);
        broker.state().requests.sweep_expired().await.unwrap();
        asker.assert_ended_as(&id, "expired", "expired").await;
        assert_eq!(broker.capture.rung().len(), rung + 3, "{kind}");
    }
}

#[tokio::test]
async fn every_kind_ends_as_a_caller_timeout() {
    let ready = Ready::new().await;
    for kind in KINDS {
        let asker = Box::pin(Asker::of(kind, &ready)).await;
        let (id, _) = asker.ask().await;
        let requests = asker.broker().state().requests.clone();
        let requests = requests.with_unheard_after(Duration::ZERO);
        drop(requests.listen(&id.parse().unwrap()).await);
        assert_eq!(requests.cancel_unheard().await.unwrap(), 1, "{kind}");
        asker
            .assert_ended_as(&id, "cancelled", "caller_timeout")
            .await;
    }
}
