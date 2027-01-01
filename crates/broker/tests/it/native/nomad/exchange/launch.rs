//! Full signed launcher → owner listener → local TLS Nomad service.
use super::{Scripted, jobs, setup, token, token_at};
use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderValue, Request, StatusCode, uri::PathAndQuery};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::operation::Ledger;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TEST_START, TestBroker, TestResponse,
};
use warden_broker_proto::{Id, Window, operation::Operation};

mod abandoned;
mod access;
mod ahead;
mod asked_ahead;
pub(crate) mod by_device;
mod causes;
mod credential;
mod credential_over;
mod deploy;
mod device;
mod device_credential;
mod endings;
mod job;
mod key_change;
mod not_sent;
#[expect(
    clippy::async_yields_async,
    reason = "a change is prepared, then refused something, and only then made"
)]
mod recorded;
mod removed_passkey;
mod requests;
mod rule_limits;
pub(crate) mod rules;
mod streaming;
mod times;
mod unconfirmed;

/// The operation that a launcher knows as `encoded`.
fn operation(encoded: &Value) -> Operation {
    let bytes = STANDARD.decode(encoded.as_str().unwrap()).unwrap();
    Operation::decode(&bytes).unwrap()
}

pub(crate) struct Fixture {
    catalog: wiremock::MockServer,
    /// The target's item in `catalog`.
    item: Value,
    upstream: HttpsUpstream,
    pub(crate) broker: TestBroker,
    key: PrivateKey,
    generation: Id,
    /// What the launch was registered with, and is renewed with.
    registration: Value,
    /// Whether the launcher is a trusted device, not an agent with a key.
    is_device: bool,
    /// What the calls of a launch of protocol 3 show, in place of a signature.
    credential: Option<String>,
}

impl Fixture {
    /// The launch of an agent with a key, or that of a trusted device.
    async fn of(is_device: bool) -> Self {
        let mut fixture = Self::new().await;
        if is_device {
            device::enroll(&fixture).await;
            device::allow(&fixture).await;
            let project: String =
                sqlx::query_scalar("SELECT project FROM proxy_launcher_policy LIMIT 1")
                    .fetch_one(&fixture.broker.state().pool)
                    .await
                    .unwrap();
            fixture.is_device = true;
            fixture.generation = Id::random();
            fixture.registration = json!({"protocol":2,"session":Id::random(),
                "generation":fixture.generation,"project":project,"repository":"example/service",
                "target":"scheduler","goal":"check status"});
            fixture.renew().await;
        }
        fixture
    }

    pub(crate) async fn new() -> Self {
        Box::pin(Self::speaking(Some(2))).await
    }

    /// The launch of an agent with a key whose launcher speaks `protocol`.
    async fn speaking(protocol: Option<u8>) -> Self {
        let path = PathAndQuery::from_static("/v1/jobs");
        let (catalog, upstream, broker, scope, item) = setup(jobs(&path)).await;
        let key = broker
            .add_signing_agent("launcher", Algorithm::Ed25519)
            .await;
        sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
            SELECT name,key_fingerprint,$1,'example/service','scheduler',$2 FROM agents WHERE name='launcher'")
            .bind(scope.project.as_str()).bind(upstream.origin()).execute(&broker.state().pool).await.unwrap();
        let mut registration = json!({
            "session":scope.session,"generation":scope.generation,"project":scope.project,
            "repository":"example/service","target":"scheduler","goal":"check <script> status"
        });
        if let Some(protocol) = protocol {
            registration["protocol"] = json!(protocol);
        }
        let mut fixture = Self {
            catalog,
            item,
            upstream,
            broker,
            key,
            generation: scope.generation,
            registration,
            is_device: false,
            credential: None,
        };
        if protocol == Some(3) {
            Box::pin(credential::register(&mut fixture)).await;
        } else {
            fixture.renew().await;
        }
        fixture
    }

    /// Register the launch, or renew its lease.
    pub(crate) async fn renew(&self) {
        if self.credential.is_some() {
            let renewed = self.post("renew", &json!({})).await;
            assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
            return;
        }
        let registered = self.post("register", &self.registration).await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
    }

    /// The token of a login to the fixture's Nomad now.
    fn token(&self) -> Value {
        token_at(self.broker.clock.now() - TEST_START)
    }

    /// Let `minutes` pass, in which the launcher renews its lease every five.
    async fn wait(&self, minutes: i64) {
        for _ in 0..minutes / 5 {
            self.broker.clock.advance(300);
            self.renew().await;
        }
    }

    async fn post(&self, action: &str, body: &Value) -> TestResponse {
        if let Some(shown) = &self.credential {
            let path = format!("/v1/launch/{action}");
            let call = self.shown(shown, "POST", &path, body);
            return self.broker.api_send(call).await;
        }
        Box::pin(self.authenticated(action, body)).await
    }

    /// A call that shows the credential `shown`, as it arrives from where the launcher runs.
    fn shown(&self, shown: &str, method: &str, path: &str, body: &Value) -> Request<Body> {
        let mut call = credential::call(shown, method, path, body);
        if self.is_device {
            let value = HeaderValue::from_static(device::CAP);
            call.headers_mut().insert(device::CAPABILITY, value);
        }
        call
    }

    /// A call that the agent authenticates itself.
    async fn authenticated(&self, action: &str, body: &Value) -> TestResponse {
        if self.is_device {
            return device::post(self, action, body).await;
        }
        self.broker
            .api_signed(
                &self.key,
                "launcher",
                "POST",
                &format!("/v1/launch/{action}"),
                &serde_json::to_vec(body).unwrap(),
            )
            .await
    }

    /// A signed call of the agent to the rest of the agent API.
    pub(crate) async fn api(&self, method: &str, path: &str) -> TestResponse {
        self.broker
            .api_signed(&self.key, "launcher", method, path, b"")
            .await
    }

    /// The ids of the agent's pending requests, calls included.
    pub(crate) async fn pending(&self) -> Vec<String> {
        let listed = self.api("GET", "/v1/requests?operations=true").await.json();
        let requests = listed.as_array().unwrap().iter();
        requests
            .map(|request| request["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Approve the request at `url` as the owner does.
    pub(crate) async fn approve(&self, url: &str) {
        let token = url.strip_prefix("/approve/").unwrap();
        let done = self.broker.approve(token, Window::M15).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    }

    pub(crate) async fn status(&self, reference: &Value) -> String {
        let answer = self.post("status", reference).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        answer.json()["status"].as_str().unwrap().to_owned()
    }

    async fn revoke(&self, encoded: &Value) {
        Ledger::new(self.broker.state())
            .revoke(&operation(encoded))
            .await
            .unwrap();
    }

    pub(crate) async fn propose(&self) -> (Value, String, String) {
        self.propose_request(&request()).await
    }

    async fn propose_request(&self, raw: &Value) -> (Value, String, String) {
        let created = self
            .post(
                "create",
                &json!({"generation":self.generation,"request":raw}),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        assert_eq!(created.json()["status"], "pending");
        let encoded = created.json()["operation_b64"].clone();
        let op = operation(&encoded);
        // 30 minutes for the owner, and five to send it.
        assert_eq!(op.scope().end_before - op.scope().issued, 2100);
        let token = CapturingNotifier::token(&self.broker.capture.next().await);
        assert!(!created.body.contains(&token));
        (
            json!({"operation_b64":encoded}),
            format!("/approve/{token}"),
            op.digest().to_string(),
        )
    }
}

fn request() -> Value {
    json!({"transport":"http","method":"GET","path_and_query":"/v1/jobs?namespace=build&region=west",
        "headers":[["accept","Ki8q"]],"body_b64":""})
}

#[tokio::test]
async fn concurrent_proposals_share_pending_and_durable_rate_limits() {
    // warden-wnic.11: no ledger churn or provider reads past either limit.
    let f = rule_limits::limited_fixture().await;
    let body = json!({"generation":f.generation,"request":request()});
    let proposals = futures_util::future::join_all((0..6).map(|_| f.post("create", &body))).await;
    let mut accepted = Vec::new();
    for reply in proposals {
        match reply.status {
            StatusCode::OK => accepted.push(reply.json()["operation_b64"].clone()),
            status => assert_eq!(status, StatusCode::TOO_MANY_REQUESTS),
        }
    }
    assert_eq!(accepted.len(), 5);
    for operation in accepted {
        assert_eq!(
            f.post("cancel", &json!({"operation_b64":operation}))
                .await
                .status,
            StatusCode::OK
        );
    }
    // Each accepted proposal holds a place of the ten, and so does the refused one if it took
    // its place before the others were stored.
    let held: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM requests) + (SELECT count(*) FROM automatic_checks)",
    )
    .fetch_one(&f.broker.state().pool)
    .await
    .unwrap();
    assert!((5..=6).contains(&held), "{held}");
    for _ in held..10 {
        assert_eq!(f.post("create", &body).await.status, StatusCode::OK);
    }
    let before = f.catalog.received_requests().await.unwrap().len();
    assert_eq!(
        f.post("create", &body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(f.catalog.received_requests().await.unwrap().len(), before);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM requests")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(count, 5 + (10 - held));
}

#[tokio::test]
async fn undeliverable_reviews_are_cancelled() {
    let f = Fixture::new().await;
    let create = json!({"generation": f.generation, "request": request()});
    f.broker.capture.set_outage(true);
    let mut ended = f.broker.state().requests.bus().subscribe();
    let untold = f.post("create", &create).await;
    assert_eq!(untold.status, StatusCode::OK, "{}", untold.body);
    // The owner is notified after the answer, as for any other request.
    within_hang("the notification to fail", ended.recv())
        .await
        .unwrap();
    let reference = json!({"operation_b64": untold.json()["operation_b64"]});
    assert_eq!(f.status(&reference).await, "cancelled");
}

#[tokio::test]
async fn passkey_authorizes_one_signed_request_and_only_the_reviewed_output() {
    let f = Fixture::new().await;
    let broker = &f.broker;
    let mut auth = broker.enroll_soft_passkey().await;
    let (reference, url, digest) = f.propose().await;
    let page = broker.get(&url).await;
    assert_eq!(page.status, StatusCode::OK);
    for marker in [
        &digest,
        "&lt;script&gt;",
        "query metadata",
        "GET /v1/jobs?namespace=build&amp;region=west",
        "accept: */*",
    ] {
        assert!(page.body.contains(marker), "{marker}");
    }
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    assert_eq!(f.post("use", &send).await.status, StatusCode::FORBIDDEN);
    let begin = format!("{url}/begin");
    let other = json!({"window":"15m","target":"0".repeat(64)});
    assert_eq!(
        broker.post_json(&begin, &other).await.status,
        StatusCode::CONFLICT
    );
    let choice = json!({"window":"15m","target":digest});
    let started = broker.post_json(&begin, &choice).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &started);
    let finish = broker
        .post_json(
            &format!("{url}/finish"),
            &json!({"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK);
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "approved"
    );
    let mut changed = send.clone();
    changed["request"]["path_and_query"] = json!("/v1/jobs?namespace=other&region=west");
    assert_eq!(f.post("use", &changed).await.status, StatusCode::FORBIDDEN);
    assert!(f.upstream.received().is_empty());
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream.script_route(
        "/v1/jobs?namespace=build&region=west",
        Scripted::with_body(200, "[]").header("x-nomad-index", "42"),
    );
    let reply = f.post("use", &send).await;
    assert_eq!(
        f.upstream.received().last().unwrap().headers["accept"],
        "*/*"
    );
    assert_eq!(
        reply.json(),
        json!({"status":200,"headers":[["x-nomad-index","NDI="]],"body_b64":"W10="})
    );
    assert_eq!(f.post("use", &send).await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "completed"
    );
}

#[tokio::test]
async fn stale_review_links_cannot_authorize_a_replacement_policy() {
    let f = Fixture::new().await;
    let mut auth = f.broker.enroll_soft_passkey().await;
    let (reference, url, digest) = f.propose().await;
    let begin = f
        .broker
        .post_json(
            &format!("{url}/begin"),
            &json!({"window":"15m","target":digest}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    sqlx::query(
        "UPDATE proxy_launcher_policy SET origin='https://other.example' WHERE agent='launcher'",
    )
    .execute(&f.broker.state().pool)
    .await
    .unwrap();
    let finish = f
        .broker
        .post_json(
            &format!("{url}/finish"),
            &json!({"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::CONFLICT);
    assert_eq!(
        f.post("cancel", &reference).await.json()["status"],
        "cancelled"
    );
}

#[tokio::test]
async fn signer_and_owner_rejections_never_forward_an_operation() {
    let f = Fixture::new().await;
    for headers in [
        json!([]),
        json!([["z", ""], ["accept", "Ki8q"]]),
        json!([["accept", "Ki8q"], ["accept-encoding", ""]]),
        json!([["accept", "Ki8q"], ["sec-websocket-protocol", ""]]),
        json!([["accept", "Ki8q"], ["accept-encoding", "Z3ppcA=="]]),
        json!([["X-Test", ""], ["accept", "Ki8q"]]),
        json!([["accept", "??"]]),
    ] {
        let mut raw = request();
        raw["headers"] = headers;
        let response = f
            .post("create", &json!({"generation":f.generation,"request":raw}))
            .await;
        assert_eq!(response.status, StatusCode::FORBIDDEN);
    }
    let mut long = request();
    long["method"] = json!("X".repeat(33));
    assert_eq!(
        f.post("create", &json!({"generation":f.generation,"request":long}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let other = f
        .broker
        .add_signing_agent("other", Algorithm::Ed25519)
        .await;
    for status in ["denied", "revoked"] {
        let (reference, url, _) = f.propose().await;
        let refused = f
            .broker
            .api_signed(
                &other,
                "other",
                "POST",
                "/v1/launch/cancel",
                &serde_json::to_vec(&reference).unwrap(),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        if status == "denied" {
            let denied = f.broker.post_json(&format!("{url}/deny"), &json!({})).await;
            assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
        } else {
            f.approve(&url).await;
            f.revoke(&reference["operation_b64"]).await;
        }
        assert_eq!(f.status(&reference).await, status);
    }
    assert!(f.upstream.received().is_empty());
}

#[tokio::test]
async fn a_node_probe_returns_only_its_status() {
    let f = Fixture::new().await;
    let path = "/v1/node/abcd1234-5678-4e90-8f12-3456789abcde";
    let mut raw = request();
    raw["path_and_query"] = json!(path);
    let (reference, url, _) = f.propose_request(&raw).await;
    f.approve(&url).await;
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream.script_route(
        path,
        Scripted::with_body(200, r#"{"HTTPAddr":"192.0.2.1"}"#).header("x-nomad-index", "42"),
    );
    let send = json!({"operation_b64":reference["operation_b64"],"request":raw});
    assert_eq!(
        f.post("use", &send).await.json(),
        json!({"status":200,"headers":[],"body_b64":""})
    );
}
