//! Full signed launcher → owner listener → local TLS Nomad service.
use super::{Scripted, jobs, setup, token};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{StatusCode, uri::PathAndQuery};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::testkit::{HttpsUpstream, TEST_START, TestBroker, TestResponse};
use warden_broker_proto::{Id, operation::Operation};

mod automatic;
mod deploy;
mod device;
#[expect(
    clippy::async_yields_async,
    reason = "a change is prepared, then refused something, and only then made"
)]
mod recorded;
mod removed_passkey;
mod streaming;
mod unconfirmed;

struct Fixture {
    catalog: wiremock::MockServer,
    upstream: HttpsUpstream,
    broker: TestBroker,
    key: PrivateKey,
    generation: Id,
    /// Whether the launcher is a trusted device, not an agent with a key.
    is_device: bool,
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
            let registration = json!({"session":Id::random(),"generation":fixture.generation,
                "project":project,"repository":"example/service","target":"scheduler",
                "goal":"check status"});
            let registered = fixture.post("register", &registration).await;
            assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        }
        fixture
    }

    async fn new() -> Self {
        let path = PathAndQuery::from_static("/v1/jobs");
        let (catalog, upstream, broker, scope, _) = setup(jobs(&path)).await;
        let key = broker
            .add_signing_agent("launcher", Algorithm::Ed25519)
            .await;
        sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
            SELECT name,key_fingerprint,$1,'example/service','scheduler',$2 FROM agents WHERE name='launcher'")
            .bind(scope.project.as_str()).bind(upstream.origin()).execute(&broker.state().pool).await.unwrap();
        let fixture = Self {
            catalog,
            upstream,
            broker,
            key,
            generation: scope.generation,
            is_device: false,
        };
        let registered=fixture.post("register",&json!({
            "session":scope.session,"generation":fixture.generation,"project":scope.project,
            "repository":"example/service","target":"scheduler","goal":"check <script> status"
        })).await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        fixture
    }

    async fn post(&self, action: &str, body: &Value) -> TestResponse {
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

    async fn propose(&self) -> (Value, String, String) {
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
        let op = Operation::parse(
            &STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
            TEST_START,
        )
        .unwrap();
        assert_eq!(op.scope().end_before, TEST_START + 300);
        let url = self.broker.capture.next().await.url;
        assert!(
            !created
                .body
                .contains(url.path().strip_prefix("/operation/").unwrap())
        );
        (
            json!({"operation_b64":encoded}),
            url.path().into(),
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
    let f = Fixture::new().await;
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
    f.broker.capture.set_outage(true);
    for _ in 0..5 {
        assert_eq!(
            f.post("create", &body).await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    f.broker.capture.set_outage(false);
    let before = f.catalog.received_requests().await.unwrap().len();
    assert_eq!(
        f.post("create", &body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(f.catalog.received_requests().await.unwrap().len(), before);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_operations")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(count, 10);
}

#[tokio::test]
async fn undeliverable_reviews_are_cancelled_and_short_leases_bound_review_lifetime() {
    let f = Fixture::new().await;
    let create = json!({"generation": f.generation, "request": request()});
    f.broker.capture.set_outage(true);
    assert_eq!(
        f.post("create", &create).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let phase: String = sqlx::query_scalar("SELECT phase FROM proxy_operations")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(phase, "cancelled");

    f.broker.capture.set_outage(false);
    f.broker.clock.advance(890);
    let created = f.post("create", &create).await;
    let encoded = created.json()["operation_b64"].clone();
    let op = Operation::parse(
        &STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
        TEST_START + 890,
    )
    .unwrap();
    assert_eq!(op.scope().dispatch_before, TEST_START + 900);
    let url = f.broker.capture.next().await.url;
    f.broker.clock.advance(10);
    f.broker.state().requests.sweep_expired().await.unwrap();
    assert_eq!(f.broker.get(url.path()).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        f.post("create", &create).await.status,
        StatusCode::FORBIDDEN
    );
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
    assert_eq!(
        broker
            .post_json(&begin, &json!({"target":"0".repeat(64)}))
            .await
            .status,
        StatusCode::CONFLICT
    );
    let started = broker.post_json(&begin, &json!({"target":digest})).await;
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
        .post_json(&format!("{url}/begin"), &json!({"target":digest}))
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
    for (action, status) in [("deny", "denied"), ("revoke", "revoked")] {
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
        assert_eq!(
            f.broker
                .post_json(&format!("{url}/{action}"), &json!({}))
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(f.post("status", &reference).await.json()["status"], status);
    }
    assert!(f.upstream.received().is_empty());
}
