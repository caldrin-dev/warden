//! Calls that a [`TestLauncher`] asks for: through the routes, by what [`TestLaunch::asking`] gives,
//! or stored as the route stores them, for any launch, path and right, and without the owner being
//! notified.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction, CreateCall, Shown};
use warden_broker_proto::operation::{Digest, Operation, Principal, Scope};
use warden_broker_proto::{Access, CreateRequest, Id, Window};

use super::{TestBroker, TestLaunch, TestLauncher, TestResponse};
use crate::operation::{Ledger, Origin, approved_event};
use crate::requests::{ActingApp, Clock as _, RequestError, begin, commit_recorded};

/// How long the calls can be sent once they are approved, in seconds.
const SENT_WITHIN: i64 = 300;

/// A call that was asked for.
#[derive(Clone)]
pub struct TestCall {
    /// Its request.
    pub request: Id,
    /// The secret of the link to its page.
    pub link: String,
    /// What its request stores.
    pub access: CallAccess,
    operation: Id,
    nonce: Id,
    issued: i64,
}

/// A digest of bytes that nobody knows.
fn random_digest() -> Digest {
    hex::encode(Sha256::digest(Id::random().as_str()))
        .parse()
        .expect("a digest")
}

/// What `access` shows, for a call without a query and a body, and what an operation for it
/// commits to: the same check that a route makes.
fn commitment(access: &CallAccess) -> Digest {
    let shown = match access.action.clone() {
        CallAction::Github {
            method,
            path,
            right,
        } => Call::Github {
            method,
            path,
            query: String::new(),
            right,
            body: Shown::of(b""),
        },
        CallAction::Fetch {} => Call::Fetch {},
        CallAction::PushRefs {} => Call::PushRefs {},
        CallAction::Push { branch } => Call::Push {
            branch,
            old: "b".repeat(40),
            new: "a".repeat(40),
            pack: Shown::unshown(b"PACK"),
        },
        CallAction::Api {
            service,
            method,
            path,
        } => Call::Api {
            service,
            method,
            path,
            query: String::new(),
            headers: Vec::new(),
            body: Shown::of(b""),
        },
        CallAction::Ssh { target, user } => Call::Ssh {
            target,
            user,
            command: "uptime".to_owned(),
            stdin: Shown::of(b""),
        },
        CallAction::Commit {} => Call::Commit {
            object: Shown::unshown(b"a commit"),
        },
    };
    access.commitment(&shown).expect("a call")
}

/// The bytes of a call of GitHub on `example/service`, as an app hands them over: this in compact
/// JSON. An empty `body` is none.
#[must_use]
pub fn github_payload(method: &str, path: &str, query: &str, body: &str) -> Value {
    json!({
        "repository": "example/service",
        "method": method,
        "path": path,
        "query": query,
        "body_b64": STANDARD.encode(body),
    })
}

impl TestLaunch {
    /// Have `broker` describe the call that `payload` makes.
    ///
    /// # Panics
    /// If the call cannot be made.
    pub async fn describe(&self, broker: &TestBroker, payload: &Value) -> TestResponse {
        self.post(broker, "/v1/launch/describe", payload).await
    }

    /// What asks for the call that `payload` makes, as `broker` describes it, by a new nonce.
    ///
    /// # Panics
    /// If the broker does not describe it, or not as one that can be asked for.
    pub async fn asking(&self, broker: &TestBroker, payload: &Value) -> CreateCall {
        let answer = self.describe(broker, payload).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let mut asked = answer.json();
        asked["generation"] = json!(self.generation);
        asked["nonce"] = json!(Id::random());
        serde_json::from_value(asked).expect("what asks for the call")
    }
}

impl TestLauncher<'_> {
    /// How the broker names its app.
    ///
    /// # Panics
    /// If the app is not in the database.
    pub async fn id(&self) -> Id {
        let read = async || {
            let id: String = sqlx::query_scalar(
                "SELECT id FROM trusted_apps WHERE key_fingerprint = $1 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(self.app.fingerprint())
            .fetch_one(&self.broker.state().pool)
            .await
            .expect("the trusted app");
            id.parse().expect("the ID of the app")
        };
        self.id.get_or_init(read).await.clone()
    }

    /// What a call of GitHub by this app for `launch` stores, on the repository `example/service`.
    /// Nothing is checked before [`Self::ask`].
    ///
    /// # Panics
    /// If the launcher has no project or its app is not in the database.
    pub async fn call(
        &self,
        launch: &TestLaunch,
        method: &str,
        path: &str,
        right: &str,
    ) -> CallAccess {
        CallAccess {
            app: self.id().await,
            project: self.project.parse().expect("the project"),
            project_label: "service".parse().expect("a label"),
            repository: "example/service".parse().expect("a repository"),
            repository_id: Some(1),
            session: launch.session.clone(),
            generation: launch.generation.clone(),
            action: CallAction::Github {
                method: method.to_owned(),
                path: path.to_owned(),
                right: right.to_owned(),
            },
            digest: random_digest(),
        }
    }

    /// Ask for a call of GitHub for `launch`: see [`Self::call`].
    ///
    /// # Errors
    /// If the broker does not store it.
    pub async fn ask_call(
        &self,
        launch: &TestLaunch,
        method: &str,
        path: &str,
        right: &str,
    ) -> Result<TestCall, RequestError> {
        self.ask(self.call(launch, method, path, right).await).await
    }

    /// Ask for the call `access`.
    ///
    /// # Errors
    /// If the broker does not store it.
    ///
    /// # Panics
    /// If its method, path or right cannot be of a call, which no route would take.
    pub async fn ask(&self, access: CallAccess) -> Result<TestCall, RequestError> {
        self.ask_because("fix the build", access).await
    }

    /// As [`Self::ask`], for the reason `why`.
    ///
    /// # Errors
    /// Those of [`Self::ask`].
    ///
    /// # Panics
    /// As [`Self::ask`], and if `why` cannot be a goal.
    pub async fn ask_because(
        &self,
        why: &str,
        access: CallAccess,
    ) -> Result<TestCall, RequestError> {
        // Only for its check: nothing is approved yet.
        commitment(&access);
        let app = ActingApp {
            id: self.id().await,
            name: self.app.app.clone(),
        };
        let request = CreateRequest {
            goal: why.parse().expect("a goal"),
            access: Access::Call(Box::new(access.clone())),
            window: Window::M15,
            session: None,
            link: None,
        };
        let (operation, nonce) = (Id::random(), Id::random());
        let state = self.broker.state();
        let (stored, link) = state
            .requests
            .store_test_call(&app, &request, &operation, &nonce, &random_digest())
            .await?;
        Ok(TestCall {
            request: stored.id,
            link,
            access,
            operation,
            nonce,
            issued: self.broker.clock.now(),
        })
    }

    /// The operation of `asked`.
    ///
    /// # Panics
    /// If it cannot be made.
    #[must_use]
    pub fn operation(&self, asked: &TestCall) -> Operation {
        let access = &asked.access;
        let part = |name: &str| {
            let hash = hex::encode(Sha256::digest(name));
            hash.parse().expect("a digest")
        };
        let scope = Scope {
            audience: self.broker.state().audience.clone(),
            principal: Principal::Launcher(access.app.clone()),
            session: access.session.clone(),
            generation: access.generation.clone(),
            project: access.project.clone(),
            repository: access.repository.clone(),
            target: None,
            provider: None,
            destination: part("destination"),
            authority: part("authority"),
            output: part("output"),
            operation: asked.operation.clone(),
            nonce: asked.nonce.clone(),
            issued: asked.issued,
            call: Some(commitment(access)),
            deployment: None,
            dispatch_before: asked.issued + SENT_WITHIN,
            end_before: asked.issued + SENT_WITHIN,
        };
        Operation::bind_bytes(&scope, &access.digest, asked.issued).expect("an operation")
    }

    /// Approve `asked` as the owner will: the request, its row in the ledger and the audit entry
    /// are one commit.
    ///
    /// # Panics
    /// If it cannot be approved.
    pub async fn approve_call(&self, asked: &TestCall) {
        let (state, op) = (self.broker.state(), self.operation(asked));
        let decider = self.broker.enrolled_passkey().await;
        let mut tx = begin(&state.pool).await.expect("a transaction");
        let approved = sqlx::query(
            "UPDATE requests SET status = 'approved', decided_at = $1
             WHERE id = $2 AND status = 'pending'",
        )
        .bind(self.broker.clock.now())
        .bind(asked.request.as_str())
        .execute(&mut *tx)
        .await
        .expect("approve the request");
        assert_eq!(approved.rows_affected(), 1, "it does not wait any more");
        Ledger::new(state)
            .insert_approved(
                &mut tx,
                &op,
                Origin::Request(&asked.request),
                &decider,
                op.scope().end_before,
            )
            .await
            .expect("store the operation");
        let event = approved_event(&op, &asked.request, &decider);
        commit_recorded(&state.audit, tx, vec![event])
            .await
            .expect("commit the approval");
    }
}
