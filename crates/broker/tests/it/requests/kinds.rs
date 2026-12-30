//! Every kind of access is asked for, shown and ended in the same way.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::{
    CapturingNotifier, FakeBackend, HttpsUpstream, TestBroker, TrustedAppKey,
};
use warden_broker_proto::{Access, AppRole, CreateRequest, Window};

use crate::native::nomad::exchange::launch::Fixture;

const GOAL: &str = "check that this kind is ordinary";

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

/// An agent that asks for one kind of access.
enum Asker {
    Key(Box<Keyed>),
    Launcher(Box<Fixture>),
}

/// An agent with a key, what it asks for and where.
struct Keyed {
    broker: TestBroker,
    key: String,
    request: CreateRequest,
    _github: Option<HttpsUpstream>,
}

impl Asker {
    async fn of(kind: &str) -> Self {
        let window = Window::M15;
        let (broker, key, github) = match kind {
            "operation" => return Self::Launcher(Box::new(Fixture::new().await)),
            "github_token" => {
                let (broker, key, github) = crate::github_token::configured_on_fake().await;
                // For the one page of a request that is shown.
                let names = [(1001, "acme/home-lab")];
                github.script_github_token(crate::github_token::resolved(&broker, &names));
                (broker, key, Some(github))
            }
            "release" | "release_permission" => crate::release::ready().await,
            _ => {
                let broker = TestBroker::new().await;
                let policy = FakeBackend::example_api_secret();
                broker.backend.set_api_secret(policy, "not-a-real-secret");
                let key = broker.add_agent("bot").await;
                (broker, key, None)
            }
        };
        let request = match kind {
            "ssh" => TestBroker::pi_request(GOAL, window),
            "api" => TestBroker::api_request("github", GOAL, window),
            "commit_signing" => TestBroker::commit_signing_request(GOAL, window),
            "github_token" => TestBroker::github_token_request(GOAL, window, &["acme/home-lab"]),
            "trusted_app" => CreateRequest {
                goal: GOAL.parse().unwrap(),
                ..TrustedAppKey::new(&broker, "desk-app").ask(AppRole::Launcher, window)
            },
            "release_permission" => crate::release::asked_for_two(GOAL),
            _ => crate::release::asked(GOAL),
        };
        Self::Key(Box::new(Keyed {
            broker,
            key,
            request,
            _github: github,
        }))
    }

    fn broker(&self) -> &TestBroker {
        match self {
            Self::Key(keyed) => &keyed.broker,
            Self::Launcher(f) => &f.broker,
        }
    }

    /// What its requests say in the lists.
    const fn goal(&self) -> &'static str {
        match self {
            Self::Key(_) => GOAL,
            Self::Launcher(_) => "check &lt;script&gt; status",
        }
    }

    /// Ask, and return the id of the request and the token of its link.
    async fn ask(&self) -> (String, String) {
        match self {
            Self::Key(keyed) => {
                let broker = &keyed.broker;
                let body = serde_json::to_value(&keyed.request).unwrap();
                let created = broker
                    .api_post_json(&keyed.key, "/v1/requests", &body)
                    .await;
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
            Self::Key(keyed) => keyed.broker.api_post(&keyed.key, &path).await.status,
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
    for kind in KINDS {
        let asker = Box::pin(Asker::of(kind)).await;
        let broker = asker.broker();

        // Its link is replaced by Review, and the new one denies it.
        let (id, old) = asker.ask().await;
        assert_eq!(asker.stored_kind(&id).await, kind);
        assert_eq!(broker.capture.rung().len(), 1, "{kind}");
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
        assert_eq!(broker.capture.rung().len(), 3, "{kind}");
    }
}

#[tokio::test]
async fn every_kind_ends_as_a_caller_timeout() {
    for kind in KINDS {
        let asker = Box::pin(Asker::of(kind)).await;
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
