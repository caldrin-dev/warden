//! Real approval, signed use and persistence. Only Cloudflare is a scripted upstream.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::{
    requests::Clock as _,
    testkit::{
        CapturingNotifier, TestBroker, TestResponse,
        upstream::{HttpsUpstream, Scripted},
    },
};
use warden_broker_proto::{Id, Window, operation::Operation};

const ACCOUNT: &str = "11111111111111111111111111111111";
const ZONE: &str = "22222222222222222222222222222222";
const GROUP: &str = "33333333333333333333333333333333";
const TOKEN: &str = "44444444444444444444444444444444";
const ISSUER: &str = "cfat_example_issuer_for_local_test_only";
const CHILD: &str = "cfat_example_child_for_local_test_only";

fn invalid_uploads() -> impl Iterator<Item = (&'static str, Value)> {
    [
        ("create", 1024 * 1024 + 1, 1),
        ("cloudflare/create", 5 * 1024 * 1024 + 1, 1),
        ("cloudflare/create", 1, 101),
    ]
    .into_iter()
    .map(|(endpoint, size, count)| {
        (
            endpoint,
            json!({"transport":"http","method":"PUT",
            "path_and_query":format!("/client/v4/accounts/{ACCOUNT}/workers/scripts/example"),
            "headers":vec![["accept","Ki8q"];count],
            "body_b64":STANDARD.encode(vec![0;size])}),
        )
    })
}

fn answer(value: Value) -> Scripted {
    let mut envelope = json!({"success":true});
    envelope["result"] = value;
    Scripted::with_body(200, envelope.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn cloudflare_catalog_requires_one_concealed_issuer_per_account() {
    use crate::common::own_database::OwnDatabase;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};
    for (names, kind, valid) in [
        (&["cloud"][..], "CONCEALED", true),
        (&["cloud"], "STRING", false),
        (&["cloud", "duplicate"], "CONCEALED", false),
    ] {
        let server = MockServer::start().await;
        let mut items = Vec::new();
        for name in names {
            let mut item = json!({"id":name,"title":name,"tags":["warden:cloudflare"]});
            items.push(item.clone());
            item["version"] = json!(1);
            item["vault"] = json!({"id":"vault1"});
            item["fields"] = json!([
                {"id":"a","type":"STRING","label":"account","value":ACCOUNT},
                {"id":"z","type":"STRING","label":"zones","value":ZONE},
                {"id":"c","type":kind,"label":"credential","value":ISSUER}
            ]);
            Mock::given(path(format!("/v1/vaults/vault1/items/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(item))
                .mount(&server)
                .await;
        }
        for (at, body) in [
            ("/v1/vaults", json!([{"id":"vault1","name":"Warden"}])),
            ("/v1/vaults/vault1/items", json!(items)),
        ] {
            Mock::given(path(at))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        let database = OwnDatabase::new().await;
        let output = database.run(
            &[
                ("WARDEN_OP_CONNECT_URL", &server.uri()),
                ("WARDEN_OP_CONNECT_TOKEN", "test-connect"),
            ],
            &["stage-catalog", "--commit"],
        );
        let both = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&both);
        assert!(!text.contains(ISSUER));
        assert_eq!(output.status.success(), valid, "{text}");
    }
}

/// Only a call to AWS has a host, so the upload route takes none and stores nothing of it.
async fn a_host_is_refused(broker: &TestBroker, key: &PrivateKey, generation: &Id) {
    let stored = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM requests) + (SELECT count(*) FROM proxy_operations)
                  + (SELECT count(*) FROM automatic_checks)",
        )
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
    };
    let before = stored().await;
    let hosted = json!({"transport":"http","method":"PUT","host":"iam.amazonaws.com",
        "path_and_query":format!("/client/v4/accounts/{ACCOUNT}/workers/scripts/example"),
        "headers":[["accept","Ki8q"]],"body_b64":""});
    let body = json!({"generation":generation,"request":hosted});
    let refused = broker
        .api_signed(
            key,
            "launcher",
            "POST",
            "/v1/launch/cloudflare/create",
            &serde_json::to_vec(&body).unwrap(),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(stored().await, before);
}

fn launcher<'a>(
    broker: &'a TestBroker,
    key: &'a PrivateKey,
) -> impl AsyncFn(&str, Value) -> TestResponse + 'a {
    async move |action: &str, body: Value| {
        broker
            .api_signed(
                key,
                "launcher",
                "POST",
                &format!("/v1/launch/{action}"),
                &serde_json::to_vec(&body).unwrap(),
            )
            .await
    }
}

/// warden-qr43: Wrangler must be able to finish approved calls even when
/// the approval itself took the last place in the request window.
#[tokio::test]
async fn approved_cloudflare_calls_use_the_rule_budget_when_the_request_window_is_full() {
    let broker = TestBroker::with_request_limits(warden_broker::requests::RequestLimits {
        max_pending: 1,
        max_new: 1,
        window_secs: 600,
    })
    .await;
    let api = HttpsUpstream::start().await;
    broker
        .backend
        .set_cloudflare("cloud", &api, ACCOUNT, ZONE, ISSUER);
    let key = broker
        .add_signing_agent("launcher", Algorithm::Ed25519)
        .await;
    let (project, generation) = (Id::random(), Id::random());
    sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        SELECT name,key_fingerprint,$1,'example/service','cloud','https://api.cloudflare.com' FROM agents WHERE name='launcher'")
        .bind(project.as_str()).execute(broker.operator()).await.unwrap();
    let post = async |path: &str, body: Value| {
        broker
            .api_signed(&key, "launcher", "POST", path, body.to_string().as_bytes())
            .await
    };
    let path = format!("/client/v4/accounts/{ACCOUNT}/workers/scripts/example/deployments");
    let ahead = json!({"goal":"inspect deployments","window":"15m","access":{
        "kind":"permission","target":"cloud","project":project,"repository":"example/service",
        "provider":{"cloudflare":{"account":ACCOUNT}},
        "action":{"cloudflare":{"account":ACCOUNT,"method":"GET","path":path,"group":"Workers Scripts Read"}}}});
    let asked = post("/v1/requests", ahead).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(
        broker.approve(&token, Window::M15).await.status,
        StatusCode::OK
    );
    let registered = post(
        "/v1/launch/register",
        json!({"protocol":2,"session":Id::random(),
        "generation":generation,"project":project,"repository":"example/service",
        "target":"cloud","goal":"inspect deployments"}),
    )
    .await;
    assert_eq!(registered.json()["cloudflare_account"], ACCOUNT);
    let call = |path: String| {
        json!({"generation":generation,"request":{"transport":"http",
        "method":"GET","path_and_query":path,"headers":[["accept","Ki8q"]],"body_b64":""}})
    };
    let approved = post("/v1/launch/create", call(path)).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(approved.json()["status"], "approved");
    let other = format!("/client/v4/accounts/{ACCOUNT}/workers/scripts/other/deployments");
    assert_eq!(
        post("/v1/launch/create", call(other)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(api.received().is_empty());
}

async fn signed_launch() -> (TestBroker, HttpsUpstream, PrivateKey, Id) {
    let broker = TestBroker::new().await;
    let api = HttpsUpstream::start().await;
    broker
        .backend
        .set_cloudflare("cloud", &api, ACCOUNT, ZONE, ISSUER);
    let key = broker
        .add_signing_agent("launcher", Algorithm::Ed25519)
        .await;
    let project = Id::random();
    let generation = Id::random();
    sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        SELECT name,key_fingerprint,$1,'example/service','cloud','https://api.cloudflare.com' FROM agents WHERE name='launcher'")
        .bind(project.as_str()).execute(broker.operator()).await.unwrap();
    let registered=launcher(&broker,&key)("register",json!({"protocol":2,"session":Id::random(),"generation":generation,
        "project":project,"repository":"example/service","target":"cloud","goal":"inspect records"})).await;
    assert_eq!(registered.json()["cloudflare_account"], ACCOUNT);
    (broker, api, key, generation)
}

// warden-wvll.4: the scripted upstream has the token immediately. Wait for
// the broker to store it before advancing just the propagation timer.
async fn after_propagation(
    broker: &TestBroker,
    request: impl Future<Output = TestResponse>,
) -> TestResponse {
    use std::time::Duration;

    let issued = async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let stored: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM cloudflare_tokens WHERE token_id = $1)",
            )
            .bind(TOKEN)
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
            if stored {
                break;
            }
        }
    };
    tokio::pin!(request);
    tokio::select! {
        biased;
        answer = &mut request => return answer,
        () = issued => {}
    }
    warden_broker::test_wait::pass(Duration::from_secs(5)).await;
    request.await
}

// warden-iqus: a previous CLI can still use R2 without accepting new headers.
#[tokio::test]
async fn r2_metadata_is_bound_at_approval_and_omitted_for_legacy_launchers() {
    let (broker, api, key, generation) = signed_launch().await;
    let tokens = format!("/client/v4/accounts/{ACCOUNT}/tokens");
    let post = launcher(&broker, &key);
    let legacy = warden_broker_proto::operation::Digest::of(
        b"cloudflare-v1/body-content-type-etag-retry-after",
    );
    for (method, scripted, expected) in [
        (
            "HEAD",
            Scripted::status(200).header("content-length", "11"),
            StatusCode::OK,
        ),
        (
            "GET",
            Scripted::with_body(206, "x").header("content-range", "bytes 0-0/11"),
            StatusCode::OK,
        ),
        (
            "GET",
            Scripted::with_body(206, "x"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let raw = json!({"transport":"http","method":method,"path_and_query":"/r2-s3/bucket/test","headers":[["accept","Ki8q"]],"body_b64":""});
        let created = post("create", json!({"generation":generation,"request":raw})).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        let encoded = created.json()["operation_b64"].clone();
        let op = Operation::decode(&STANDARD.decode(encoded.as_str().unwrap()).unwrap()).unwrap();
        assert_ne!(op.scope().output, legacy);
        let link = CapturingNotifier::token(&broker.capture.next().await);
        let done = broker.approve(&link, Window::M15).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        let group = json!({"name":"Workers R2 Storage Bucket Item Read","id":"66666666666666666666666666666666"});
        api.script_route(
            &format!("{tokens}/permission_groups"),
            answer(json!([group])),
        );
        api.script_route("/bucket/test", scripted);
        api.script_route(&format!("{tokens}/{TOKEN}"), answer(json!({"id":TOKEN})));
        let call = post("use", json!({"operation_b64":encoded,"request":raw}));
        let sent = after_propagation(&broker, call).await;
        assert_eq!(sent.status, expected, "{}", sent.body);
        if expected == StatusCode::OK {
            assert!(
                sent.json()["headers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|pair| !matches!(
                        pair[0].as_str(),
                        Some("content-length" | "content-range")
                    ))
            );
        }
    }
}

#[tokio::test]
async fn only_the_approved_zone_gets_a_dns_read_token_and_it_is_deleted() {
    let (broker, api, key, generation) = signed_launch().await;
    let post = launcher(&broker, &key);
    let request = |zone: &str| json!({"transport":"http","method":"GET","path_and_query":format!("/client/v4/zones/{zone}/dns_records"),"headers":[["accept","Ki8q"]],"body_b64":""});
    let rejected = post(
        "create",
        json!({"generation":generation,"request":request(ACCOUNT)}),
    )
    .await;
    assert!(rejected.status.is_client_error());
    let raw = request(ZONE);
    let wrong_method = post(
        "cloudflare/create",
        json!({"generation":generation,"request":raw}),
    )
    .await;
    assert!(wrong_method.status.is_client_error());
    a_host_is_refused(&broker, &key, &generation).await;
    for (endpoint, upload) in invalid_uploads() {
        let refused = post(endpoint, json!({"generation":generation,"request":upload})).await;
        assert!(refused.status.is_client_error(), "{endpoint}");
    }
    let created = post("create", json!({"generation":generation,"request":raw})).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    assert!(api.received().is_empty());
    let link = CapturingNotifier::token(&broker.capture.next().await);
    let done = broker.approve(&link, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let encoded = created.json()["operation_b64"].clone();
    let operation =
        Operation::decode(&STANDARD.decode(encoded.as_str().unwrap()).unwrap()).unwrap();
    let name = format!("warden-{}", operation.scope().operation);
    let expires = jiff::Timestamp::from_second(broker.clock.now() + 180)
        .unwrap()
        .to_string();
    let tokens = format!("/client/v4/accounts/{ACCOUNT}/tokens");
    let group = json!({"id":GROUP,"name":"DNS Read"});
    api.script_route(
        &format!("{tokens}/permission_groups"),
        answer(json!([group])),
    );
    api.script_route(&tokens,answer(json!({"id":TOKEN,"value":CHILD,"name":name,"status":"active","expires_on":expires,
        "policies":[{"effect":"allow","resources":{"com.cloudflare.api.account.zone.22222222222222222222222222222222":"*"},"permission_groups":[group]}]})));
    api.script_route(raw["path_and_query"].as_str().unwrap(), answer(json!([])));
    api.script_route(&format!("{tokens}/{TOKEN}"), answer(json!({"id":TOKEN})));
    let call = post("use", json!({"operation_b64":encoded,"request":raw}));
    let sent = after_propagation(&broker, call).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(sent.json()["status"], 200);
    let calls = api.received();
    let [_, mint, data, revoke] = calls.as_slice() else {
        panic!("unexpected request count {}", calls.len())
    };
    assert_eq!(mint.headers["authorization"], format!("Bearer {ISSUER}"));
    let issued: Value = serde_json::from_slice(&mint.body).unwrap();
    assert_eq!(
        issued["policies"][0]["permission_groups"],
        json!([{"id":GROUP}])
    );
    assert_eq!(data.headers["authorization"], format!("Bearer {CHILD}"));
    assert_eq!(revoke.method, "DELETE");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM cloudflare_tokens")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let replay = post("use", json!({"operation_b64":encoded,"request":raw})).await;
    assert!(!replay.status.is_success());
    assert_eq!(api.received().len(), 4);
}

/// Both phases of an upload take the credential of a launch, within the room of an upload.
#[tokio::test]
async fn a_launch_uploads_with_its_credential() {
    let broker = TestBroker::new().await;
    let api = HttpsUpstream::start().await;
    broker
        .backend
        .set_cloudflare("cloud", &api, ACCOUNT, ZONE, ISSUER);
    let key = broker
        .add_signing_agent("launcher", Algorithm::Ed25519)
        .await;
    let (project, generation) = (Id::random(), Id::random());
    sqlx::query("INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        SELECT name,key_fingerprint,$1,'example/service','cloud','https://api.cloudflare.com' FROM agents WHERE name='launcher'")
        .bind(project.as_str()).execute(broker.operator()).await.unwrap();
    let registration = json!({"protocol":3,"session":Id::random(),"generation":generation,
        "project":project,"repository":"example/service","target":"cloud","goal":"upload a script"});
    let path = "/v1/launch/register";
    let body = registration.to_string();
    let registered = broker
        .api_signed(&key, "launcher", "POST", path, body.as_bytes())
        .await
        .json();
    assert_eq!(registered["cloudflare_account"], ACCOUNT);
    let shown = registered["credential"].as_str().unwrap();
    let post = async |action: &str, body: Value| {
        let request = http::Request::post(format!("/v1/launch/{action}"))
            .header("authorization", format!("WardenLaunch {shown}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        broker.api_send(request).await
    };
    // Longer than any other call can be.
    let raw = json!({"transport":"http","method":"PUT",
        "path_and_query":format!("/client/v4/accounts/{ACCOUNT}/workers/scripts/example"),
        "headers":[["accept","Ki8q"]],"body_b64":STANDARD.encode(vec![0; 3 * 1024 * 1024])});
    let create = json!({"generation":generation,"request":raw});
    let too_long = post("create", create.clone()).await;
    assert_eq!(too_long.status, StatusCode::PAYLOAD_TOO_LARGE);
    let created = post("cloudflare/create", create).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let link = CapturingNotifier::token(&broker.capture.next().await);
    let done = broker.approve(&link, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let call = json!({"operation_b64":created.json()["operation_b64"],"request":raw});
    // Warden asks for a token for it, which this Cloudflare does not give.
    let sent = post("cloudflare/use", call).await;
    assert_eq!(
        sent.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        sent.body
    );
    assert_eq!(api.received().len(), 1);
    let mut manifest = vec![0; 40 + 6 * 32];
    let size = 5 * 1024 * 1024 + 1u64;
    manifest[..8].copy_from_slice(&size.to_be_bytes());
    let mut raw = raw;
    raw["path_and_query"] = json!(format!(
        "/client/v4/accounts/{ACCOUNT}/workers/scripts/large"
    ));
    raw["headers"] = json!([
        ["accept", "Ki8q"],
        ["warden-cloudflare-upload", STANDARD.encode("sha256-v1")]
    ]);
    raw["body_b64"] = json!(STANDARD.encode(&manifest[..manifest.len() - 1]));
    let invalid = post("create", json!({"generation":generation,"request":raw})).await;
    assert!(invalid.status.is_client_error());
    raw["body_b64"] = json!(STANDARD.encode(manifest));
    let created = post("create", json!({"generation":generation,"request":raw})).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let call = json!({"operation_b64":created.json()["operation_b64"],"request":raw});
    let stream = async |payload_size: u64| {
        let data = serde_json::to_vec(&call).unwrap();
        let mut wire = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
        wire.extend(data);
        let request = http::Request::post("/v1/launch/cloudflare/stream")
            .header("authorization", format!("WardenLaunch {shown}"))
            .header("content-type", "application/octet-stream")
            .header("content-length", wire.len() as u64 + payload_size)
            .body(axum::body::Body::from(wire))
            .unwrap();
        broker.api_send(request).await
    };
    assert!(stream(size).await.status.is_client_error());
    let link = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(
        broker.approve(&link, Window::M15).await.status,
        StatusCode::OK
    );
    assert!(post("use", call.clone()).await.status.is_client_error());
    assert!(stream(size - 1).await.status.is_client_error());
    assert_eq!(api.received().len(), 1);
}

#[tokio::test]
async fn sweep_recovers_an_abandoned_child_without_reusing_a_rebound_target() {
    use std::time::Duration;
    let broker = TestBroker::new().await;
    let api = HttpsUpstream::start().await;
    broker
        .backend
        .set_cloudflare("cloud", &api, ACCOUNT, ZONE, ISSUER);
    let state = broker.state();
    let now = broker.clock.now();
    for (op, account, token, end) in [
        ("orphan", ACCOUNT, Some(TOKEN), now + 80),
        ("rebound", ZONE, Some(GROUP), now + 80),
        ("lost-response", ACCOUNT, None, now - 1),
        ("unconfirmed", ACCOUNT, None, now + 10),
    ] {
        sqlx::query("INSERT INTO cloudflare_tokens(operation,target,account,token_id,expires_at,retry_at) VALUES($1,'cloud',$2,$3,$4,$5)")
            .bind(op).bind(account).bind(token).bind(end).bind(now).execute(&state.pool).await.unwrap();
    }
    api.script_route(
        &format!("/client/v4/accounts/{ACCOUNT}/tokens/{TOKEN}"),
        answer(json!({"id":TOKEN})),
    );
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweep = tokio::spawn(warden_broker::requests::sweep_with_step(
        state.requests.clone(),
        Duration::from_millis(10),
        stopped,
        Duration::ZERO,
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let rows: Vec<String> =
                sqlx::query_scalar("SELECT operation FROM cloudflare_tokens ORDER BY operation")
                    .fetch_all(&state.pool)
                    .await
                    .unwrap();
            if rows == ["rebound", "unconfirmed"] {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    sweep.await.unwrap();
    assert_eq!(api.received().len(), 1);
    assert_eq!(api.received()[0].method, "DELETE");
}
