use super::{CREATE, Clock, DelegateName, PROJECT, REPO, approve, delegate, intent, use_once};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use std::sync::Arc;
use warden_broker::testkit::github_app::{RSA2048_PKCS8, RSA2048_PUBLIC_DER};
use warden_broker::testkit::{HttpsUpstream, TestBroker, upstream::Scripted};

const TOKEN: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

pub(crate) mod exchange;
mod issuer;
mod management;

async fn fixture() -> (HttpsUpstream, Value) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let upstream = HttpsUpstream::with_client_ca(ca.der().clone()).await;
    let issuer = Issuer::new(params, key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["broker.example".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let item = json!({"id":"nomad1","tags":["warden:nomad"],"title":"scheduler","fields":[
        {"label":"origin","value":upstream.origin()},
        {"label":"ca_pem","value":upstream.ca_pem()},
        {"label":"identity_pem","value":format!("{}{}",cert.pem(),key.serialize_pem())},
        {"label":"auth_method","value":"native"},
        {"label":"mode","value":"job"},
        {"label":"audience","value":"scheduler"},
        {"label":"jwt_key","value":std::str::from_utf8(RSA2048_PKCS8).unwrap()},
        {"label":"namespace","value":"build"},
        {"label":"job","value":"runner"}
    ]});
    (upstream, item)
}

fn action(op: &str) -> Value {
    json!({"kind":"nomad","rights":["policy:read","role:run"],"request":{"target":"scheduler","namespace":"build","job":"runner","operation":op}})
}

async fn configure(b: &TestBroker, actions: &[Value]) -> anyhow::Result<()> {
    let mut permissions = vec![
        json!({"kind":"nomad_acl","target":"scheduler","right":"policy:read"}),
        json!({"kind":"nomad_acl","target":"scheduler","right":"role:run"}),
    ];
    for action in actions {
        permissions.push(json!({"kind":"nomad","request":action["request"]}));
    }
    let scopes:Vec<_>=permissions.iter().map(|p|json!({"project":PROJECT,"repository":REPO,"session":"11111111-1111-4111-8111-111111111111","generation":"22222222-2222-4222-8222-222222222222","permission":p})).collect();
    delegate::configure(
        &b.state().pool,
        &b.state().audit,
        &DelegateName::try_from("controller".to_owned())?,
        &serde_json::to_vec(&scopes)?,
        b.clock.now(),
    )
    .await
}

#[tokio::test]
async fn api_name_is_ambiguous_only_when_nomad_offers_an_agent_operation() {
    use warden_broker::policy::SecretBackend as _;
    let (_, mut job) = fixture().await;
    let (_, mut health) = health_fixture().await;
    for (item, expected) in [(&mut job, true), (&mut health, false)] {
        item["title"] = json!("github");
        let (_server, backend) = crate::policy::with_api_item(item).await;
        let name = "github".parse().unwrap();
        assert_eq!(backend.api_secret(&name).await.is_ok(), expected);
        assert_eq!(
            backend
                .list_api_secrets()
                .await
                .unwrap()
                .iter()
                .any(|s| s.name == name),
            expected
        );
    }
}

async fn health_fixture() -> (HttpsUpstream, Value) {
    let (upstream, mut item) = fixture().await;
    item["fields"][4]["value"] = json!("health");
    let fields = item["fields"].as_array_mut().unwrap();
    fields.truncate(7);
    fields.push(json!({"label":"health_policy","value":"read"}));
    (upstream, item)
}

#[tokio::test]
async fn health_rule_saved_from_request_keeps_its_limit_and_detects_policy_changes() {
    use crate::common::automatic::{AGENT, create, enable};
    use warden_broker_proto::Window;
    let (_upstream, mut item) = health_fixture().await;
    let (server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b
        .add_signing_agent(AGENT, ssh_key::Algorithm::Ed25519)
        .await;
    let request = TestBroker::api_request("scheduler", "Check workload health", Window::M15);
    let (_, rule) = enable(&b, &key, &request).await;
    // warden-rrq.20: the generic editor must preserve the reviewed limit.
    let edit = format!("/automatic/review?agent={AGENT}&repositories=&extras=&replace={rule}&cap=");
    assert_eq!(b.get(&format!("{edit}10m")).await.status, 200);
    assert!(b.get(&format!("{edit}30m")).await.status.is_client_error());
    b.clock.advance(900);
    let another = TestBroker::api_request(
        "scheduler",
        "Check health from another checkout",
        Window::M15,
    );
    assert!(create(&b, &key, &another).await.automatic.is_some());
    b.clock.advance(900);
    item["fields"][7]["value"] = json!("different");
    crate::policy::replace_single_item(&server, &item).await;
    assert!(b.get(&format!("{edit}30m")).await.status.is_client_error());
    assert_eq!(create(&b, &key, &request).await.automatic, None);
    // The review names what a provider's digest covers, not an ordinary API's settings.
    let review = b.get(&format!("{edit}10m")).await;
    assert!(review.body.contains("provider's login"), "{}", review.body);
    assert!(!review.body.contains("header format"), "{}", review.body);
}

#[tokio::test]
async fn declining_or_approving_one_health_request_never_enables_the_next_one() {
    use crate::common::automatic::{AGENT, create};
    use warden_broker::testkit::CapturingNotifier;
    use warden_broker_proto::Window;
    let (_upstream, item) = health_fixture().await;
    let (_server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b
        .add_signing_agent(AGENT, ssh_key::Algorithm::Ed25519)
        .await;
    let request = TestBroker::api_request("scheduler", "Read job counts", Window::M15);
    let mut auth = b.enroll_soft_passkey().await;
    for approve in [false, true] {
        assert_eq!(create(&b, &key, &request).await.automatic, None);
        let token = CapturingNotifier::token(&b.capture.next().await);
        if approve {
            assert_eq!(b.begin_approval(&token, Window::M30).await.status, 400);
            assert_eq!(
                b.approve_with(&mut auth, &token, Window::M15).await.status,
                200
            );
        } else {
            assert!(b.deny(&token).await.status.is_success());
        }
    }
    b.clock.advance(900);
    assert_eq!(create(&b, &key, &request).await.automatic, None);
}

#[tokio::test]
async fn health_cannot_be_used_for_raw_delegate_reads() {
    let (_upstream, item) = health_fixture().await;
    let (_server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    let path = "/warden/nomad/health";
    super::configure(
        &b,
        &[json!({"kind":"api","secret":"scheduler","method":"GET","prefix":path})],
    )
    .await
    .unwrap();
    let api = json!({"kind":"api","secret":"scheduler","method":"GET","path":path});
    assert_eq!(
        b.api_post_json(&key, CREATE, &intent(&b, 1, api, b"{}"))
            .await
            .status,
        403
    );
    configure(&b, &[]).await.unwrap();
    let raw = json!({"kind":"nomad_api","target":"scheduler","method":"GET","path":"/v1/jobs","rights":["policy:read"]});
    assert!(
        b.api_post_json(&key, CREATE, &intent(&b, 2, raw, b"{}"))
            .await
            .status
            .is_client_error()
    );
}

#[tokio::test]
async fn health_returns_only_names_states_and_counts_for_fifteen_minutes() {
    use crate::common::automatic::{AGENT, create, enable, submit};
    use base64::engine::general_purpose::STANDARD;
    use warden_broker_proto::{RequestStatus, Window};
    let (upstream, item) = health_fixture().await;
    let (_server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b
        .add_signing_agent(AGENT, ssh_key::Algorithm::Ed25519)
        .await;
    let request = TestBroker::api_request("scheduler", "Check workload health", Window::M15);
    let mut longer = request.clone();
    longer.window = Window::M30;
    assert!(submit(&b, &key, &longer).await.status.is_client_error());
    let (id, _) = enable(&b, &key, &request).await;
    let agent = AGENT.to_owned().try_into().unwrap();
    let RequestStatus::Approved(view) = b
        .state()
        .requests
        .status(&agent, &id, std::time::Duration::ZERO)
        .await
        .unwrap()
    else {
        panic!("missing grant")
    };
    let path = format!("/v1/grants/{}/http", view.grant_id);
    let url = upstream.url("/warden/nomad/health");
    let get = |suffix: &str| {
        json!({"method":"GET","url":format!("{url}{suffix}"),"headers":[],"body_b64":null})
            .to_string()
    };
    for data in [
        get("?meta=true"),
        get("/jobs"),
        json!({"method":"GET","url":url,"headers":[["accept","text/plain"]],"body_b64":null})
            .to_string(),
    ] {
        assert!(
            b.api_signed(&key, AGENT, "POST", &path, data.as_bytes())
                .await
                .status
                .is_client_error()
        );
    }
    assert!(upstream.received().is_empty());
    let mut token = issued(&b);
    token["Roles"] = json!([]);
    upstream.script_route("/v1/acl/login", Scripted::with_body(200, token.to_string()));
    script_health_jobs(&upstream);
    let reply = b
        .api_signed(&key, AGENT, "POST", &path, get("").as_bytes())
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let result = reply.json();
    assert_eq!(
        result["headers"],
        json!([["content-type", "application/json"]])
    );
    let decoded = STANDARD
        .decode(result["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&decoded).unwrap(),
        json!({"pending":1,"running":2,"dead":0,"jobs":[
            {"name":"worker","status":"running"},{"name":"batch/periodic-1734984300","status":"pending"},{"name":"web-1/dispatch-1734984300-a1b2c3d4","status":"running"}
        ]})
    );
    for invalid in [
        Scripted::with_body(200, r#"[{"Name":"web","Status":"private"}]"#),
        Scripted::with_body(200, r#"[{"Name":"invalid\nname","Status":"dead"}]"#),
        Scripted::with_body(200, r#"[{"Name":"bad/name","Status":"dead"}]"#),
        Scripted::with_body(200, r#"[{"Name":"bad/dispatch-","Status":"dead"}]"#),
        Scripted::with_body(200, r#"[{"Name":"bad/periodic-1/extra","Status":"dead"}]"#),
        Scripted::with_body(200, r#"[{"Name":"../dispatch-1","Status":"dead"}]"#),
        Scripted::with_body(200, r#"[{"Name":"/dispatch-1","Status":"dead"}]"#),
        Scripted::with_body(
            200,
            json!([{"Name":"a".repeat(257),"Status":"running"}]).to_string(),
        ),
        Scripted::with_body(200, json!([{"Name":TOKEN,"Status":"running"}]).to_string()),
        Scripted::with_body(200, "[]").header("X-Nomad-NextToken", "next"),
    ] {
        upstream.script_route("/v1/acl/login", Scripted::with_body(200, token.to_string()));
        upstream.script_route("/v1/jobs?namespace=*", invalid);
        let denied = b
            .api_signed(&key, AGENT, "POST", &path, get("").as_bytes())
            .await;
        assert!(denied.status.is_server_error());
        assert!(!denied.body.contains("private"));
    }
    b.clock.advance(900);
    assert!(
        b.api_signed(&key, AGENT, "POST", &path, get("").as_bytes())
            .await
            .status
            .is_client_error()
    );
    assert!(create(&b, &key, &request).await.automatic.is_some());
}

fn script_health_jobs(upstream: &HttpsUpstream) {
    upstream.script_route(
        "/v1/jobs?namespace=*",
        Scripted::with_body(
            200,
            json!([
                {"Status":"running","Name":"worker","Meta":{"password":TOKEN}},
                {"Status":"pending","Name":"batch/periodic-1734984300","StatusDescription":"sensitive"},
                {"Status":"running","Name":"web-1/dispatch-1734984300-a1b2c3d4"}
            ])
            .to_string(),
        )
        .header("x-private", TOKEN),
    );
}

#[tokio::test]
async fn agent_write_binds_the_approved_acl_set_method_and_endpoint() {
    use crate::common::automatic::{AGENT, create, enable, submit};
    use warden_broker_proto::{Access, RequestStatus, Window};
    let (upstream, mut item) = fixture().await;
    item["fields"].as_array_mut().unwrap().truncate(7);
    item["fields"][4]["value"] = json!("agent-api");
    item["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"return_body","value":"yes"}));
    let (_server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_backend_and_budget(Arc::new(backend), 1).await;
    let key = b
        .add_signing_agent(AGENT, ssh_key::Algorithm::Ed25519)
        .await;
    let request = |scope: &str| {
        let mut req = TestBroker::api_request("scheduler", "Run reviewed job", Window::M15);
        req.access = Access::Api {
            secret: "scheduler".to_owned().try_into().unwrap(),
            methods: Some(vec!["POST".into()]),
            path_prefix: Some(scope.into()),
        };
        req
    };
    for bad in [
        "/warden/nomad/acl/",
        "/warden/nomad/acl/policy:read,policy:read/v1/jobs",
        "/warden/nomad/acl/role:/v1/jobs",
        "/warden/nomad/acl/policy:read/api/jobs",
    ] {
        assert!(
            submit(&b, &key, &request(bad))
                .await
                .status
                .is_client_error()
        );
    }
    let scope = "/warden/nomad/acl/policy:read,role:run/v1/job/worker/dispatch";
    let (id, _) = enable(&b, &key, &request(scope)).await;
    let agent = AGENT.to_owned().try_into().unwrap();
    let RequestStatus::Approved(view) = b
        .state()
        .requests
        .status(&agent, &id, std::time::Duration::ZERO)
        .await
        .unwrap()
    else {
        panic!("missing grant")
    };
    let path = format!("/v1/grants/{}/http", view.grant_id);
    let send = |method: &str, endpoint: &str| {
        serde_json::to_vec(
            &json!({"method":method,"url":upstream.url(endpoint),"headers":[],"body_b64":"e30="}),
        )
        .unwrap()
    };
    for data in [
        send("PUT", scope),
        send("POST", &format!("{scope}/extra")),
        send("POST", &scope.replace("role:run", "role:admin")),
        send("POST", &format!("{scope}?token=bad")),
    ] {
        assert!(
            b.api_signed(&key, AGENT, "POST", &path, &data)
                .await
                .status
                .is_client_error()
        );
    }
    assert!(upstream.received().is_empty());
    login(&upstream, &b);
    upstream.script_route(
        "/v1/job/worker/dispatch",
        Scripted::with_body(200, format!("ok {TOKEN}")),
    );
    let reply = b
        .api_signed(&key, AGENT, "POST", &path, &send("POST", scope))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let result: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(result["status"], 200);
    assert_eq!(result["redactions"], 1);
    let calls = upstream.received();
    let claims = signed_claims(&calls[0].body);
    assert_eq!(claims["policy_0"], "read");
    assert_eq!(claims["role_1"], "run");
    assert_eq!(claims["rights"], json!(["policy:read", "role:run"]));
    assert_eq!(calls[1].body, b"{}");
    assert_eq!(calls[1].headers["x-nomad-token"], TOKEN);
    b.clock.advance(900);
    let other = request(&scope.replace("role:run", "role:admin"));
    assert_eq!(create(&b, &key, &other).await.automatic, None);
}

fn issued(b: &TestBroker) -> Value {
    json!({"Type":"client","Global":false,"Policies":["read"],"Roles":[{"Name":"run"}],"SecretID":TOKEN,"ExpirationTime":jiff::Timestamp::from_second(b.clock.now()+180).unwrap().to_string()})
}

fn login(upstream: &HttpsUpstream, b: &TestBroker) {
    upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, issued(b).to_string()),
    );
}

#[tokio::test]
async fn api_login_rejects_any_change_to_the_requested_acl_and_never_forwards_the_jwt() {
    use base64::engine::general_purpose::STANDARD;
    let (upstream, mut item) = fixture().await;
    item["fields"][4]["value"] = json!("api");
    item["fields"].as_array_mut().unwrap().truncate(7);
    item["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"return_body","value":"yes"}));
    let (_server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[]).await.unwrap();
    let a = json!({"kind":"nomad_api","target":"scheduler","method":"GET","path":"/v1/jobs","rights":["policy:read","role:run"]});
    let body = br#"{"query":[["namespace","build"]],"body_b64":""}"#;
    let mut extra = a.clone();
    extra["rights"] = json!(["policy:admin", "policy:read", "role:run"]);
    assert_eq!(
        b.api_post_json(&key, CREATE, &intent(&b, 1, extra, body))
            .await
            .status,
        403
    );
    for (n, field, value) in [
        (2, "Type", json!("management")),
        (3, "Policies", json!(["read", "other"])),
        (4, "Roles", json!([])),
        (5, "Global", json!(true)),
        (
            6,
            "ExpirationTime",
            json!(
                jiff::Timestamp::from_second(b.clock.now() + 3600)
                    .unwrap()
                    .to_string()
            ),
        ),
        (7, "ExpirationTime", Value::Null),
        (8, "SecretID", json!("not-a-client-token")),
    ] {
        let approved = approve(&b, &key, &intent(&b, n, a.clone(), body)).await;
        let mut wrong = issued(&b);
        wrong[field] = value;
        upstream.script_route("/v1/acl/login", Scripted::with_body(200, wrong.to_string()));
        let response = use_once(&b, &key, &approved, body).await;
        assert_eq!(response.status, 503);
        assert!(!response.body.contains(TOKEN));
    }
    assert!(
        upstream.received().iter().all(
            |c| c.path_and_query == "/v1/acl/login" && !c.headers.contains_key("x-nomad-token")
        )
    );
    for (n, result) in [(9, TOKEN), (10, "[]")] {
        login(&upstream, &b);
        upstream.script_route("/v1/jobs?namespace=build", Scripted::with_body(200, result));
        let approved = approve(&b, &key, &intent(&b, n, a.clone(), body)).await;
        let response = use_once(&b, &key, &approved, body).await;
        assert!(!response.body.contains(TOKEN));
        if n == 9 {
            assert_eq!(response.status, 503);
        } else {
            assert_eq!(
                response.json(),
                json!({"status":200,"body_b64":STANDARD.encode("[]")})
            );
        }
    }
}

fn signed_claims(body: &[u8]) -> Value {
    use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    let request: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(request["AuthMethodName"], "native");
    let (message, sig) = request["LoginToken"]
        .as_str()
        .unwrap()
        .rsplit_once('.')
        .unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, RSA2048_PUBLIC_DER)
        .verify(message.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).unwrap())
        .unwrap();
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(message.split_once('.').unwrap().1)
            .unwrap(),
    )
    .unwrap();
    claims
}

fn verify_login(body: &[u8], fingerprint: &Value, now: i64) {
    let claims = signed_claims(body);
    assert_eq!(claims["rights"], json!(["policy:read", "role:run"]));
    assert_eq!(&claims["jti"], fingerprint);
    assert_eq!(claims["aud"], "scheduler");
    assert_eq!(claims["exp"], now + 60);
}

#[tokio::test]
async fn api_returns_only_a_receipt_by_default_and_job_targets_require_both_permissions() {
    for api in [true, false] {
        let (upstream, mut item) = fixture().await;
        if api {
            item["fields"][4]["value"] = json!("api");
            item["fields"].as_array_mut().unwrap().truncate(7);
        }
        let (_server, backend) = crate::policy::single_item(&item).await;
        let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
        let key = b.add_delegate("controller").await;
        configure(&b, &[action("status")]).await.unwrap();
        let a = json!({"kind":"nomad_api","target":"scheduler","method":"GET","path":"/v1/jobs","rights":["policy:read","role:run"]});
        let body = br#"{"query":[],"body_b64":""}"#;
        let wrong_mode = if api {
            intent(&b, 1, action("status"), b"{}")
        } else {
            intent(&b, 1, a.clone(), body)
        };
        assert_eq!(b.api_post_json(&key, CREATE, &wrong_mode).await.status, 403);
        if api {
            login(&upstream, &b);
            upstream.script_route("/v1/jobs", Scripted::with_body(200, "private"));
            let grant = approve(&b, &key, &intent(&b, 2, a, body)).await;
            assert_eq!(
                use_once(&b, &key, &grant, body).await.json(),
                json!({"status":200})
            );
        } else {
            let mut denied = action("status");
            denied["rights"] = json!(["policy:admin"]);
            assert_eq!(
                b.api_post_json(&key, CREATE, &intent(&b, 2, denied, b"{}"))
                    .await
                    .status,
                403
            );
            assert!(upstream.received().is_empty());
        }
    }
}

#[tokio::test]
async fn only_the_approved_nomad_job_and_operation_reach_the_mutual_tls_server() {
    let (upstream, item) = fixture().await;
    let (_server, backend) = crate::policy::single_item(&item).await;
    assert_eq!(backend.probe_items().await.nomad, 1);
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[action("status")]).await.unwrap();
    for (n, field, value) in [
        (1, "operation", "dispatch"),
        (2, "job", "another"),
        (3, "namespace", "other"),
        (4, "target", "other"),
    ] {
        let mut a = action("status");
        a["request"][field] = json!(value);
        assert_eq!(
            b.api_post_json(&key, CREATE, &intent(&b, n, a, b"{}"))
                .await
                .status,
            403
        );
    }
    let read = approve(&b, &key, &intent(&b, 5, action("status"), b"{}")).await;
    login(&upstream, &b);
    let path = "/v1/job/runner?namespace=build";
    upstream.script_route(
        path,
        Scripted::with_body(
            200,
            json!({"ID":"runner","Namespace":"build","Status":"running","Meta":{"private":TOKEN}})
                .to_string(),
        ),
    );
    let response = use_once(&b, &key, &read, b"{}").await;
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(
        response.json(),
        json!({"status":200,"job_status":"running"})
    );
    configure(&b, &[action("dispatch")]).await.unwrap();
    let bad = approve(&b, &key, &intent(&b, 6, action("dispatch"), b"[]")).await;
    assert_eq!(use_once(&b, &key, &bad, b"[]").await.status, 400);
    login(&upstream, &b);
    let dispatch = approve(&b, &key, &intent(&b, 7, action("dispatch"), b"{}")).await;
    let route = format!(
        "/v1/job/runner/dispatch?namespace=build&idempotency_token={}",
        dispatch["fingerprint"].as_str().unwrap()
    );
    upstream.script_route(
        &route,
        Scripted::with_body(
            200,
            r#"{"DispatchedJobID":"runner/dispatch-1730920906-81821d1f"}"#,
        ),
    );
    let answer = use_once(&b, &key, &dispatch, b"{}").await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(
        answer.json()["dispatched_job_id"],
        "runner/dispatch-1730920906-81821d1f"
    );
    assert_eq!(use_once(&b, &key, &dispatch, b"{}").await.status, 409);
    login(&upstream, &b);
    let uncertain = approve(&b, &key, &intent(&b, 8, action("dispatch"), b"{}")).await;
    let route = format!(
        "/v1/job/runner/dispatch?namespace=build&idempotency_token={}",
        uncertain["fingerprint"].as_str().unwrap()
    );
    upstream.script_route(
        &route,
        Scripted::with_body(
            200,
            json!({"DispatchedJobID":"wrong/dispatch-1730920906-81821d1f","private":TOKEN})
                .to_string(),
        ),
    );
    let failure = use_once(&b, &key, &uncertain, b"{}").await;
    assert_eq!(failure.status, 503);
    assert!(!failure.body.contains(TOKEN));
    assert_eq!(use_once(&b, &key, &uncertain, b"{}").await.status, 409);
    let all = upstream.received();
    assert_eq!(all.len(), 6);
    verify_login(&all[0].body, &read["fingerprint"], b.clock.now());
    let calls: Vec<_> = all
        .iter()
        .filter(|c| c.path_and_query != "/v1/acl/login")
        .collect();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].path_and_query, route);
    assert_eq!(calls[0].method, "GET");
    assert_eq!(calls[1].method, "POST");
    assert_eq!(calls[1].body, b"{}");
    assert!(
        calls
            .iter()
            .all(|c| c.headers.get("x-nomad-token").is_some_and(|v| v == TOKEN))
    );
}

#[tokio::test]
async fn nomad_target_refuses_ambiguous_secrets_and_wrong_job_responses() {
    let (upstream, mut item) = fixture().await;
    let (server, backend) = crate::policy::single_item(&item).await;
    let b = TestBroker::with_secret_backend(Arc::new(backend)).await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[action("status")]).await.unwrap();
    for (n, status, body) in [
        (
            1,
            200,
            r#"{"ID":"other","Namespace":"build","Status":"running"}"#,
        ),
        (2, 302, TOKEN),
        (3, 200, TOKEN),
    ] {
        login(&upstream, &b);
        let read = approve(&b, &key, &intent(&b, n, action("status"), b"{}")).await;
        upstream.script_route(
            "/v1/job/runner?namespace=build",
            Scripted::with_body(status, body),
        );
        let answer = use_once(&b, &key, &read, b"{}").await;
        assert_eq!(answer.status, 503);
        assert!(!answer.body.contains(TOKEN));
    }
    let before_rotation = approve(&b, &key, &intent(&b, 4, action("status"), b"{}")).await;
    item["fields"][3]["value"] = json!("rotated");
    crate::policy::replace_single_item(&server, &item).await;
    assert_eq!(
        use_once(&b, &key, &before_rotation, b"{}").await.status,
        403
    );
    assert_eq!(upstream.received().len(), 6);
    item["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"auth_method","value":TOKEN}));
    let (_server, backend) = crate::policy::single_item(&item).await;
    let result = backend.probe_items().await;
    assert_eq!(result.nomad, 0);
    assert_eq!(result.unread, Vec::<String>::new());
    assert_eq!(result.problems.len(), 1);
    assert!(!format!("{result:?}").contains(TOKEN));
}
