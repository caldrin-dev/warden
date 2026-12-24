use super::{CREATE, approve, configure, intent, use_once};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use std::sync::Arc;
use warden_broker::testkit::{HttpsUpstream, TestBroker, upstream::Scripted};

const TOKEN: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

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
        {"label":"token","value":TOKEN},
        {"label":"namespace","value":"build"},
        {"label":"job","value":"runner"}
    ]});
    (upstream, item)
}

fn action(op: &str) -> Value {
    json!({"kind":"nomad","request":{"target":"scheduler","namespace":"build","job":"runner","operation":op}})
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
    let calls = upstream.received();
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
    item["fields"][3]["value"] = json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    crate::policy::replace_single_item(&server, &item).await;
    assert_eq!(
        use_once(&b, &key, &before_rotation, b"{}").await.status,
        403
    );
    assert_eq!(upstream.received().len(), 3);
    item["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"token","value":TOKEN}));
    let (_server, backend) = crate::policy::single_item(&item).await;
    let result = backend.probe_items().await;
    assert_eq!(result.nomad, 0);
    assert_eq!(result.unread, Vec::<String>::new());
    assert_eq!(result.problems.len(), 1);
    assert!(!format!("{result:?}").contains(TOKEN));
}
