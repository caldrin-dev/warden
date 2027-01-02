//! A signed launcher whose target is the fake's tailnet, for the tests of calls to it.

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::operation::Ledger;
use warden_broker::testkit::tailscale::{FakeTailscale, Identity, issuer};
use warden_broker::testkit::upstream::Received;
use warden_broker::testkit::wait::{HANG, until, within_hang};
use warden_broker::testkit::{CapturingNotifier, TestBroker, TestResponse};
use warden_broker_proto::operation::Operation;
use warden_broker_proto::{Id, TargetName, Window};

/// What the parent of most tests holds.
pub(crate) const SCOPES: &[&str] = &[
    "federated_keys",
    "auth_keys",
    "devices:core",
    "dns:read",
    "oauth_keys",
    "users:read",
];

/// The path of [`devices`].
pub(crate) const DEVICES: &str = "/api/v2/tailnet/-/devices";
/// Where a child is made. The fake takes the end of a path.
pub(crate) const CREATE: &str = "/keys";
pub(crate) const EXCHANGE: &str = "/token-exchange";

/// The only body that creates an auth key of these tests, with its tag and its lifetime.
pub(crate) fn auth_key(tag: &str, seconds: i64) -> String {
    json!({"keyType":"auth","description":"ci-runners","expirySeconds":seconds,
        "capabilities":{"devices":{"create":{"reusable":false,"ephemeral":true,
        "preauthorized":false,"tags":[tag]}}}})
    .to_string()
}

pub(crate) fn target() -> TargetName {
    "tailnet-01".parse().unwrap()
}

pub(crate) fn request(method: &str, path: &str, body: &str) -> Value {
    json!({"transport":"http","method":method,"path_and_query":path,
        "headers":[["accept","Ki8q"]],"body_b64":STANDARD.encode(body)})
}

/// The read of most tests.
pub(crate) fn devices() -> Value {
    request("GET", DEVICES, "")
}

pub(crate) struct Calls {
    pub(crate) broker: TestBroker,
    pub(crate) fake: FakeTailscale,
    pub(crate) parent: String,
    pub(crate) key: PrivateKey,
    pub(crate) project: Id,
    pub(crate) generation: Id,
    registration: Value,
}

impl Calls {
    /// A launch whose parent has `scopes` and two tags, which the broker has read.
    pub(crate) async fn new(scopes: &[&str]) -> Self {
        let calls = Self::unread(scopes).await;
        calls.read_ceiling().await;
        calls
    }

    /// [`Self::new`], before the broker has read what the parent holds.
    pub(crate) async fn unread(scopes: &[&str]) -> Self {
        let broker = Box::pin(TestBroker::with_sessions(2, TestBroker::new())).await;
        Self::unread_on(broker, scopes).await
    }

    /// [`Self::unread`], of `broker`.
    pub(crate) async fn unread_on(broker: TestBroker, scopes: &[&str]) -> Self {
        let clock = broker.clock.clone();
        let fake = FakeTailscale::start_at(&issuer().jwks(None).unwrap(), clock).await;
        let parent = fake.add_parent(scopes, &["tag:ci", "tag:web"]);
        broker.backend.set_issuer(true);
        let target = fake.target(&parent);
        broker.backend.set_tailscale("tailnet-01", Some(target));
        let key = broker
            .add_signing_agent("launcher", Algorithm::Ed25519)
            .await;
        let (project, generation) = (Id::random(), Id::random());
        sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
            SELECT name,key_fingerprint,$1,'example/service','tailnet-01',$2 FROM agents WHERE name='launcher'")
            .bind(project.as_str())
            .bind(fake.origin())
            .execute(broker.operator())
            .await
            .unwrap();
        let registration = json!({"protocol":2,"session":Id::random(),"generation":generation,
            "project":project,"repository":"example/service","target":"tailnet-01",
            "goal":"look at the devices"});
        let calls = Self {
            broker,
            fake,
            parent,
            key,
            project,
            generation,
            registration,
        };
        calls.renew().await;
        calls
    }

    pub(crate) async fn read_ceiling(&self) {
        let state = self.broker.state();
        let (backend, clock) = (state.backend.as_ref(), state.clock.as_ref());
        state.ceilings.refresh(backend, clock).await;
    }

    pub(crate) async fn renew(&self) {
        let registered = self.register().await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
    }

    /// Register the launch, or renew its lease.
    pub(crate) async fn register(&self) -> TestResponse {
        self.post("register", &self.registration).await
    }

    pub(crate) async fn post(&self, action: &str, body: &Value) -> TestResponse {
        let bytes = serde_json::to_vec(body).unwrap();
        let path = format!("/v1/launch/{action}");
        self.broker
            .api_signed(&self.key, "launcher", "POST", &path, &bytes)
            .await
    }

    /// The answer to a proposal of `raw`.
    pub(crate) async fn create(&self, raw: &Value) -> TestResponse {
        let body = json!({"generation":self.generation,"request":raw});
        self.post("create", &body).await
    }

    /// The operation of a call that waits for the owner, and the token of its link.
    pub(crate) async fn propose(&self, raw: &Value) -> (Value, String) {
        let created = self.create(raw).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        assert_eq!(created.json()["status"], "pending");
        let token = CapturingNotifier::token(&self.broker.capture.next().await);
        (created.json()["operation_b64"].clone(), token)
    }

    /// The operation of `raw`, which the owner approved.
    pub(crate) async fn approved(&self, raw: &Value) -> Value {
        let (operation, token) = self.propose(raw).await;
        let done = self.broker.approve(&token, Window::M15).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        operation
    }

    /// [`Self::approved`], and the page that the owner approved it on.
    pub(crate) async fn approved_page(&self, raw: &Value) -> (Value, String) {
        let (operation, token) = self.propose(raw).await;
        let page = self.broker.get(&format!("/approve/{token}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let done = self.broker.approve(&token, Window::M15).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        (operation, page.body)
    }

    /// The ID of the only request.
    pub(crate) async fn request_id(&self) -> String {
        sqlx::query_scalar("SELECT id FROM requests")
            .fetch_one(&self.broker.state().pool)
            .await
            .unwrap()
    }

    /// Send the approved call `raw`.
    pub(crate) async fn send(&self, operation: &Value, raw: &Value) -> TestResponse {
        let body = json!({"operation_b64":operation,"request":raw});
        self.post("use", &body).await
    }

    /// Approve `raw`, send it, and return the answer once nothing works on it any more.
    pub(crate) async fn run(&self, raw: &Value) -> TestResponse {
        let operation = self.approved(raw).await;
        self.send(&operation, raw).await
    }

    pub(crate) async fn revoke(&self, operation: &Value) {
        let bytes = STANDARD.decode(operation.as_str().unwrap()).unwrap();
        let operation = Operation::decode(&bytes).unwrap();
        let ledger = Ledger::new(self.broker.state());
        ledger.revoke(&operation).await.unwrap();
    }

    /// What History says of the newest call.
    pub(crate) async fn history(&self) -> String {
        let page = self.broker.get("/history").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        page.body
    }

    /// The identities that the fake has besides the parent.
    pub(crate) fn children(&self) -> Vec<Identity> {
        let mut identities = self.fake.identities();
        identities.retain(|identity| identity.id != self.parent);
        identities
    }

    /// Have Tailscale refuse to delete the next child, with `status` and `headers`.
    pub(crate) fn fail_deletion(&self, status: u16, headers: &[(&str, &str)]) {
        self.fake.fail_next_with_headers("/keys/", status, headers);
    }

    /// The clients that the broker asked Tailscale for a token of, oldest first.
    pub(crate) fn exchanged(&self) -> Vec<String> {
        let mut calls = self.fake.calls();
        calls.retain(|call| call.path_and_query.ends_with(EXCHANGE));
        let client = |call: Received| {
            let mut fields = url::form_urlencoded::parse(&call.body);
            let id = fields.find(|(name, _)| name == "client_id");
            id.unwrap().1.into_owned()
        };
        calls.into_iter().map(client).collect()
    }

    /// How often the broker listed the identities.
    pub(crate) fn listings(&self) -> usize {
        let mut calls = self.fake.calls();
        calls.retain(|call| call.method == "GET" && call.path_and_query.ends_with(CREATE));
        calls.len()
    }

    /// Send the approved `raw`, and do `meanwhile` once Tailscale has made its child and before
    /// the broker knows that.
    pub(crate) async fn send_with(
        &self,
        operation: &Value,
        raw: &Value,
        meanwhile: impl AsyncFnOnce(),
    ) -> TestResponse {
        let gate = self.fake.hold_next(CREATE);
        let made = async {
            until("the child", || self.children().len() == 1).await;
            meanwhile().await;
            gate.open();
        };
        tokio::join!(self.send(operation, raw), made).0
    }

    /// How often the broker tried to delete a child.
    pub(crate) fn deletions(&self) -> usize {
        let mut calls = self.fake.calls();
        calls.retain(|call| call.method == "DELETE" && call.path_and_query.contains("/keys/"));
        calls.len()
    }

    /// Wait for all that the broker does in the background.
    pub(crate) async fn settled(&self) {
        let deadline = tokio::time::Instant::now() + HANG;
        let requests = &self.broker.state().requests;
        within_hang("the background", requests.finish_at_shutdown(deadline)).await;
    }

    /// Wait until no child is left and the broker has recorded that.
    pub(crate) async fn childless(&self) {
        self.rows("deleted_at IS NULL", 0).await;
        assert_eq!(self.children().len(), 0);
    }

    /// Wait until the broker has `count` records of children for which `condition` holds.
    pub(crate) async fn rows(&self, condition: &str, count: i64) {
        let query = format!("SELECT count(*) FROM tailscale_children WHERE {condition}");
        let counted = async {
            loop {
                let found: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(query.clone()))
                    .fetch_one(&self.broker.state().pool)
                    .await
                    .unwrap();
                if found == count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        within_hang(condition, counted).await;
    }

    /// What the broker asked Tailscale to create, oldest first.
    pub(crate) fn created(&self) -> Vec<Value> {
        let made = |call: &Received| {
            let own = call.path_and_query == "/api/v2/tailnet/example.ts.net/keys";
            own && call.method == "POST"
        };
        let calls = self.fake.calls().into_iter().filter(made);
        calls
            .map(|call| serde_json::from_slice(&call.body).unwrap())
            .collect()
    }

    /// The calls to `path`, which are those that the owner approved.
    pub(crate) fn sent(&self, path: &str) -> Vec<Received> {
        let mut calls = self.fake.calls();
        calls.retain(|call| call.path_and_query == path);
        calls
    }

    /// How many requests are stored.
    pub(crate) async fn requests(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM requests")
            .fetch_one(&self.broker.state().pool)
            .await
            .unwrap()
    }
}

/// The token that `call` carries.
pub(crate) fn bearer(call: &Received) -> String {
    let value = call.headers["authorization"].to_str().unwrap();
    value.strip_prefix("Bearer ").unwrap().to_owned()
}
