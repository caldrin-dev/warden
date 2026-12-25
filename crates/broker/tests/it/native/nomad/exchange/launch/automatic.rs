use super::{
    Fixture, Id, Operation, STANDARD, StatusCode, TEST_START, TestBroker, Value, json, request,
};
use base64::Engine as _;

pub(super) async fn save(f: &Fixture, url: &str, digest: &str, advance: bool) {
    let mut auth = f.broker.enroll_soft_passkey().await;
    let choice = json!({"target":digest,"advance":advance,"uses":1,"duration":900});
    let begin = f
        .broker
        .post_json(&format!("{url}/automatic/begin"), &choice)
        .await;
    assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    let mut finish = choice;
    finish["ceremony"] = json!(ceremony);
    finish["credential"] = json!(credential);
    let saved = f
        .broker
        .post_json(&format!("{url}/automatic/finish"), &finish)
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
}

pub(super) async fn launch(f: &Fixture, encoded: &Value) -> Id {
    let op = Operation::parse(
        &STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
        TEST_START,
    )
    .unwrap();
    let generation = Id::random();
    let registered=f.post("register",&json!({"session":Id::random(),"generation":generation,
        "project":op.scope().project,"repository":"example/service","target":"scheduler","goal":"new check"})).await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
    generation
}

#[tokio::test]
async fn conflicting_rule_saves_leave_the_other_request_available_for_one_time_approval() {
    // warden-wnic.17: an owner reviewing equivalent requests concurrently.
    let f = Fixture::new().await;
    let mut auth = [
        f.broker.enroll_soft_passkey().await,
        f.broker.enroll_soft_passkey().await,
    ];
    let proposals = [f.propose().await, f.propose().await];
    let mut answers = Vec::new();
    for (auth, (_, url, digest)) in auth.iter_mut().zip(&proposals) {
        let mut choice = json!({"target":digest,"advance":false,"uses":1,"duration":900});
        let begin = f
            .broker
            .post_json(&format!("{url}/automatic/begin"), &choice)
            .await;
        let (ceremony, credential) = TestBroker::sign(auth, &begin);
        choice["ceremony"] = ceremony;
        choice["credential"] = json!(credential);
        answers.push((format!("{url}/automatic/finish"), choice));
    }
    let (a, b) = tokio::join!(
        f.broker.post_json(&answers[0].0, &answers[0].1),
        f.broker.post_json(&answers[1].0, &answers[1].1)
    );
    let loser = match (a.status, b.status) {
        (StatusCode::OK, StatusCode::CONFLICT) => 1,
        (StatusCode::CONFLICT, StatusCode::OK) => 0,
        pair => panic!("unexpected results {pair:?}"),
    };
    let (_, url, digest) = &proposals[loser];
    let begin = f
        .broker
        .post_json(&format!("{url}/begin"), &json!({"target":digest}))
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut auth[loser], &begin);
    let finish = f
        .broker
        .post_json(
            &format!("{url}/finish"),
            &json!({"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK);
}

#[tokio::test]
async fn a_saved_node_probe_returns_only_status_for_the_same_uuid() {
    let f = Fixture::new().await;
    let path = "/v1/node/abcd1234-5678-4e90-8f12-3456789abcde";
    let mut raw = request();
    raw["path_and_query"] = json!(path);
    let (reference, url, digest) = f.propose_request(&raw).await;
    save(&f, &url, &digest, false).await;
    let generation = launch(&f, &reference["operation_b64"]).await;
    let mut other = raw.clone();
    other["path_and_query"] = json!("/v1/node/22222222-2222-4222-8222-222222222222");
    let changed = f
        .post("create", &json!({"generation":generation,"request":other}))
        .await;
    assert_eq!(changed.json()["status"], "pending");
    let eligible = f
        .post("create", &json!({"generation":generation,"request":raw}))
        .await;
    assert_eq!(eligible.json()["status"], "approved");
    f.upstream.script_route(
        "/v1/acl/login",
        super::Scripted::with_body(200, super::token().to_string()),
    );
    f.upstream.script_route(
        path,
        super::Scripted::with_body(200, r#"{"HTTPAddr":"192.0.2.1"}"#)
            .header("x-nomad-index", "42"),
    );
    let reply = f
        .post(
            "use",
            &json!({"operation_b64":eligible.json()["operation_b64"],"request":raw}),
        )
        .await;
    assert_eq!(
        reply.json(),
        json!({"status":200,"headers":[],"body_b64":""})
    );
}

#[tokio::test]
async fn node_probe_rules_reject_noncanonical_or_non_read_operations() {
    let f = Fixture::new().await;
    let _auth = f.broker.enroll_soft_passkey().await;
    let path = "/v1/node/11111111-1111-4111-8111-111111111111";
    for (method, route, body) in [
        (
            "GET",
            "/v1/node/abcd1234-5678-4e90-8f12-3456789abcd".into(),
            "",
        ),
        (
            "GET",
            "/v1/node/abcd1234-5678-4e90-8F12-3456789abcde".into(),
            "",
        ),
        (
            "GET",
            "/v1/node/abcd123-45678-4e90-8f12-3456789abcde".into(),
            "",
        ),
        ("GET", path.replace("4111", "4g11"), ""),
        ("GET", format!("{path}?index=1"), ""),
        ("GET", format!("{path}/allocations"), ""),
        ("GET", path.to_string(), "e30="),
        ("DELETE", path.to_string(), ""),
    ] {
        let mut raw = request();
        raw["path_and_query"] = json!(route);
        raw["method"] = json!(method);
        raw["body_b64"] = json!(body);
        let (reference, url, digest) = f.propose_request(&raw).await;
        let choice = json!({"target":digest,"advance":false,"uses":1,"duration":900});
        let reply = f
            .broker
            .post_json(&format!("{url}/automatic/begin"), &choice)
            .await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{raw}");
        assert_eq!(f.post("cancel", &reference).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn only_one_fresh_launch_spends_the_last_use_and_revocation_stops_it() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    save(&f, &url, &digest, false).await;
    let listing = f.broker.get("/grants/live").await.json();
    let id = listing["proxy_rules"][0]["id"].as_str().unwrap();
    assert_eq!(listing["proxy_rules"][0]["remaining"], 1);
    let link = format!("/grants#proxy-{id}");
    assert!(f.broker.get(&url).await.body.contains(&link));
    assert_eq!(
        f.broker
            .post_json(&format!("{url}/revoke"), &json!({}))
            .await
            .status,
        StatusCode::OK
    );
    assert!(f.broker.get(&url).await.body.contains(&link));
    let generation = launch(&f, &reference["operation_b64"]).await;
    let mut changed = request();
    changed["headers"] = json!([["accept", STANDARD.encode("application/json")]]);
    let changed = f
        .post(
            "create",
            &json!({"generation":generation,"request":changed}),
        )
        .await;
    assert_eq!(changed.json()["status"], "pending");
    let body = json!({"generation":generation,"request":request()});
    let (a, b) = tokio::join!(f.post("create", &body), f.post("create", &body));
    let (approved, pending) = if a.json()["status"] == "approved" {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(pending.json()["status"], "pending");
    assert_eq!(approved.json()["status"], "approved");
    assert_eq!(
        f.broker.get("/grants/live").await.json()["proxy_rules"][0]["remaining"],
        0
    );
    let path = format!("/proxy-rules/{id}/delete");
    let page = f.broker.get("/grants").await;
    for marker in [&path, "/v1/jobs", "build", "west", "query metadata"] {
        assert!(page.body.contains(marker));
    }
    assert_eq!(
        f.broker.post_json(&path, &json!({})).await.status,
        StatusCode::OK
    );
    let op = json!({"operation_b64":approved.json()["operation_b64"]});
    assert_eq!(f.post("status", &op).await.json()["status"], "revoked");
    assert!(!f.broker.get(&url).await.body.contains(&link));
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "revoked"
    );
}

#[tokio::test]
async fn saved_window_ends_even_when_the_new_launch_is_still_live() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    save(&f, &url, &digest, false).await;
    f.broker.clock.advance(800);
    let generation = launch(&f, &reference["operation_b64"]).await;
    let body = json!({"generation":generation,"request":request()});
    let reply = f.post("create", &body).await;
    assert_eq!(reply.json()["status"], "approved");
    f.broker.clock.advance(100);
    let op = json!({"operation_b64":reply.json()["operation_b64"]});
    assert_eq!(f.post("status", &op).await.json()["status"], "expired");
    assert_eq!(
        f.post(
            "use",
            &json!({"operation_b64":op["operation_b64"],"request":request()})
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn passkey_cannot_increase_the_accepted_budget() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    let mut auth = f.broker.enroll_soft_passkey().await;
    let mut choice = json!({"target":digest,"advance":false,"uses":1,"duration":900});
    let begin = f
        .broker
        .post_json(&format!("{url}/automatic/begin"), &choice)
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    choice["ceremony"] = json!(ceremony);
    choice["credential"] = json!(credential);
    choice["uses"] = json!(100);
    assert!(
        !f.broker
            .post_json(&format!("{url}/automatic/finish"), &choice)
            .await
            .status
            .is_success()
    );
    assert_eq!(
        f.post("status", &reference).await.json()["status"],
        "pending"
    );
}

#[tokio::test]
async fn polling_allows_only_validated_cursors_for_the_same_scope() {
    let f = Fixture::new().await;
    let mut raw = request();
    raw["path_and_query"] = json!("/v1/jobs?namespace=build&index=1&wait=1s");
    let (_, url, digest) = f.propose_request(&raw).await;
    save(&f, &url, &digest, true).await;
    for (query, status) in [
        ("namespace=other&index=2&wait=1s", "pending"),
        ("namespace=build&index=2&wait=301s", "pending"),
        ("namespace=build&index=2&wait=300s", "approved"),
    ] {
        raw["path_and_query"] = json!(format!("/v1/jobs?{query}"));
        let reply = f
            .post("create", &json!({"generation":f.generation,"request":raw}))
            .await;
        assert_eq!(reply.json()["status"], status);
    }
}

// warden-wnic.21: stock clients express their blocking interval in milliseconds.
#[tokio::test]
async fn polling_preserves_the_reviewed_whole_second_range_in_milliseconds() {
    let f = Fixture::new().await;
    let mut raw = request();
    raw["path_and_query"] = json!("/v1/jobs?index=1&wait=60000ms");
    let (_, url, digest) = f.propose_request(&raw).await;
    save(&f, &url, &digest, true).await;
    for (wait, status) in [
        ("0ms", "pending"),
        ("60s", "pending"),
        ("1001ms", "pending"),
        ("301000ms", "pending"),
        ("300000ms", "approved"),
    ] {
        raw["path_and_query"] = json!(format!("/v1/jobs?index=2&wait={wait}"));
        let reply = f
            .post("create", &json!({"generation":f.generation,"request":raw}))
            .await;
        assert_eq!(reply.json()["status"], status, "{wait}");
    }
}
