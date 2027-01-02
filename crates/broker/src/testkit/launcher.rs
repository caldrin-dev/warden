//! A trusted app that starts sessions, and the launches that it registers.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use warden_broker_proto::launch::LaunchRegistered;
use warden_broker_proto::{AppName, AppRole, Id, Window};

use super::{TestBroker, TestResponse, TrustedAppKey};
use crate::launcher::configure;

mod asks;
mod call;
mod copies;
mod spend;

pub use asks::{AskEvent, TestAsks, read_asks_again_soon};
pub use call::{TestCall, github_payload};
pub use copies::{Copied, CopiedApprover, CopiedCall, HeldCall, Places};
pub use spend::HandedOver;

/// The agent that asks to trust the apps.
const ASKING: &str = "build-agent";

/// What the apps are trusted as.
const ROLES: [AppRole; 2] = [AppRole::Launcher, AppRole::ApprovalScreen];

/// Have the agent [`ASKING`], unless it is there.
async fn asks_for_apps(broker: &TestBroker) {
    let is_there: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE name = $1)")
        .bind(ASKING)
        .fetch_one(&broker.state().pool)
        .await
        .expect("read the agents");
    if !is_there {
        broker.add_agent(ASKING).await;
    }
}

/// A trusted app with both roles, for a day, and what it may ask for.
pub struct TestLauncher<'a> {
    broker: &'a TestBroker,
    /// Its key.
    pub app: TrustedAppKey,
    /// The project of its first entry, for [`TestLauncher::registration`].
    pub project: String,
    /// How the broker names its app, once [`TestLauncher::id`] read it. A key is never trusted
    /// twice, so it stays.
    id: OnceCell<Id>,
}

/// A launcher without its broker, for [`TestScenes`](super::TestScenes).
pub struct KeptLauncher {
    app: TrustedAppKey,
    project: String,
}

impl KeptLauncher {
    /// The launcher on `broker`, which has its app.
    #[must_use]
    pub fn on<'a>(&self, broker: &'a TestBroker) -> TestLauncher<'a> {
        TestLauncher {
            broker,
            app: self.app.clone(),
            project: self.project.clone(),
            id: OnceCell::new(),
        }
    }
}

/// A launch that is registered. It outlives its launcher and the broker, as a session does.
#[derive(Clone)]
pub struct TestLaunch {
    /// What its calls show.
    pub credential: String,
    /// The session.
    pub session: Id,
    /// Which launch of the session it is.
    pub generation: Id,
    /// When its lease ends.
    pub end_before: i64,
}

impl<'a> TestLauncher<'a> {
    /// A new key trusted as `name`, which may ask for `entries`, a list as the operator gives it.
    ///
    /// # Panics
    /// If it cannot be trusted or enrolled.
    pub async fn new(broker: &'a TestBroker, name: &str, entries: &Value) -> Self {
        asks_for_apps(broker).await;
        let app = TrustedAppKey::new(broker, name);
        for role in ROLES {
            let ask = app.ask(role, Window::D1);
            let (_, link) = broker.create_request(ASKING, ask).await;
            let approved = broker.approve(&link, Window::D1).await;
            assert_eq!(approved.status, StatusCode::OK, "the app was not trusted");
        }
        Self::enrolled(broker, app, entries).await
    }

    /// As [`TestLauncher::new`], with the app stored as [`TrustedAppKey::store_trust`] does instead
    /// of through the requests and the page, so that nobody is notified.
    ///
    /// # Panics
    /// If it cannot be stored or enrolled.
    pub async fn stored(broker: &'a TestBroker, name: &str, entries: &Value) -> Self {
        let _t = crate::testkit::timed("L_STORED");
        asks_for_apps(broker).await;
        let app = TrustedAppKey::new(broker, name);
        app.store_trust(broker, ASKING, (&ROLES, Window::D1)).await;
        Self::enrolled(broker, app, entries).await
    }

    async fn enrolled(broker: &'a TestBroker, app: TrustedAppKey, entries: &Value) -> Self {
        let project = entries[0]["project"]
            .as_str()
            .expect("the project of the first entry");
        let launcher = Self {
            broker,
            app,
            project: project.to_owned(),
            id: OnceCell::new(),
        };
        launcher.enrol(entries).await;
        launcher
    }

    /// The name of the app.
    #[must_use]
    pub fn name(&self) -> &AppName {
        &self.app.app
    }

    /// It without its broker.
    #[must_use]
    pub fn kept(self) -> KeptLauncher {
        KeptLauncher {
            app: self.app,
            project: self.project,
        }
    }

    /// Replace what it may ask for.
    ///
    /// # Panics
    /// If that is refused.
    pub async fn enrol(&self, entries: &Value) {
        let _t = crate::testkit::timed("enrol");
        let state = self.broker.state();
        let (input, clock) = (entries.to_string(), &*self.broker.clock);
        configure(
            self.broker.operator(),
            &state.audit,
            &self.app.app,
            input.as_bytes(),
            clock,
        )
        .await
        .expect("enrol the launcher");
    }

    /// Send `body` to `path`, signed by the app.
    ///
    /// # Panics
    /// If the call cannot be made.
    pub async fn post(&self, path: &str, body: &Value) -> TestResponse {
        let (name, body) = (self.app.app.as_str(), body.to_string());
        self.broker
            .api_signed(&self.app.key, name, "POST", path, body.as_bytes())
            .await
    }

    /// What registers a new launch of `session` in its project.
    #[must_use]
    pub fn registration(&self, session: &Id) -> Value {
        json!({
            "protocol": 3,
            "session": session,
            "generation": Id::random(),
            "project": self.project,
            "provider": "claude",
            "labels": {"project": "service", "session": "fix the build"},
        })
    }

    /// Register a new launch of `session`.
    ///
    /// # Panics
    /// If it is refused.
    pub async fn register(&self, session: &Id) -> TestLaunch {
        self.register_as(&self.registration(session)).await
    }

    /// Register the launch that `body` describes.
    ///
    /// # Panics
    /// If it is refused.
    pub async fn register_as(&self, body: &Value) -> TestLaunch {
        let answer = self.post("/v1/launch/register", body).await;
        // The answer to a registration that worked is not for a message.
        assert_eq!(answer.status, StatusCode::OK, "not registered");
        let given: LaunchRegistered =
            serde_json::from_value(answer.json()).expect("the answer to a registration");
        let id = |field: &str| body[field].as_str().and_then(|id| id.parse().ok());
        TestLaunch {
            credential: given.credential,
            session: id("session").expect("a session"),
            generation: id("generation").expect("a generation"),
            end_before: given.end_before,
        }
    }
}

impl TestLaunch {
    /// A call of the launch to `path`, not sent yet.
    ///
    /// # Panics
    /// If it cannot be built.
    #[must_use]
    pub fn call(&self, method: &str, path: &str, body: &Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(
                header::AUTHORIZATION,
                format!("WardenLaunch {}", self.credential),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request")
    }

    /// Send `body` to `path` of `broker`, as a call of the launch.
    ///
    /// # Panics
    /// If the call cannot be made.
    pub async fn post(&self, broker: &TestBroker, path: &str, body: &Value) -> TestResponse {
        broker.api_send(self.call("POST", path, body)).await
    }
}
