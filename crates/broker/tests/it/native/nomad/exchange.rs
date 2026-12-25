use super::{Scripted, TOKEN, TestBroker, fixture, signed_claims};
use http::{Method, uri::PathAndQuery};
use serde_json::json;
use std::sync::Arc;
use warden_broker::{
    operation::{
        Ledger,
        nomad::{classify, execute},
    },
    policy::SecretBackend as _,
    testkit::{TEST_ORIGIN, TEST_START},
};
use warden_broker_proto::{
    Id,
    operation::{Principal, Provider, Request, Scope, Transport},
};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;

mod disclosure;
mod launch;
mod streams;

fn jobs(path: &PathAndQuery) -> Request<'_> {
    Request {
        transport: Transport::Http,
        method: &Method::GET,
        path_and_query: path,
        headers: &[],
        body: b"",
    }
}

#[test]
fn routing_uses_nomad_defaults_and_rejects_ambiguous_credentials_or_scope() {
    let target = PathAndQuery::from_static("/v1/jobs");
    assert!(
        classify(Request {
            headers: &[(
                &http::header::ACCEPT_ENCODING,
                &http::HeaderValue::from_static("gzip")
            )],
            ..jobs(&target)
        })
        .is_err()
    );
    assert_eq!(
        classify(jobs(&target)).unwrap().provider,
        Provider::Nomad {
            namespace: "default".into(),
            region: "global".into()
        }
    );
    for query in [
        "namespace=x&name%73pace=y",
        "region=local&region=global",
        "T%6fken=test",
        "namespace=",
        "region=*",
        "namespace=a;b",
    ] {
        let target = format!("/v1/jobs?{query}").parse().unwrap();
        assert!(classify(jobs(&target)).is_err(), "{query}");
    }
}

// warden-wnic.10: a body can change Nomad's effective job routing.
#[test]
fn job_scope_includes_body_routing_and_fails_closed_on_conflict() {
    let plain = PathAndQuery::from_static("/v1/jobs");
    let query = PathAndQuery::from_static("/v1/job/demo/plan?region=west&namespace=build");
    let classify_job = |path: &PathAndQuery, body: &[u8]| {
        classify(Request {
            method: &Method::PUT,
            body,
            ..jobs(path)
        })
    };
    let registration = classify_job(
        &plain,
        br#"{"Job":{"ID":"service"},"EnforceIndex":true,"JobModifyIndex":91}"#,
    )
    .unwrap();
    assert!(registration.effects.contains("service"));
    assert!(registration.effects.contains("91"));
    for (path, body) in [
        (&plain, r#"{"Namespace":"build","Region":"west","Job":{}}"#),
        (&plain, r#"{"Job":{"namespace":"build","region":"west"}}"#),
        (
            &query,
            r#"{"Region":"west","Job":{"Namespace":"build","Multiregion":null}}"#,
        ),
    ] {
        assert_eq!(
            classify_job(path, body.as_bytes()).unwrap().provider,
            Provider::Nomad {
                namespace: "build".into(),
                region: "west".into()
            }
        );
    }
    for body in [
        r#"{"Job":{"ID":"different"}}"#,
        r#"{"Job":{"ID":"demo","id":"different"}}"#,
        r#"{"Namespace":"other"}"#,
        r#"{"Region":"east"}"#,
        r#"{"Job":{"Region":"east"}}"#,
        r#"{"Namespace":"build","Job":{"Namespace":"other"}}"#,
        r#"{"Job":{"multiregion":{"Regions":[{"Name":"east"}]}}}"#,
        r#"{"Namespace":"other","namespace":"build"}"#,
        r#"{"Job":{"Region":"east"},"job":{}}"#,
        r#"{"Region":{}}"#,
        "bad",
    ] {
        assert!(classify_job(&query, body.as_bytes()).is_err(), "{body}");
    }
}

// warden-wnic.10: dispatch/payload reads opaque bytes, even valid JSON.
#[test]
fn raw_dispatch_payload_cannot_supply_scope() {
    let json = br#"{"Namespace":"other","Region":"east"}"#;
    for method in [&Method::POST, &Method::PUT] {
        for (path, body, namespace, region) in [
            ("/v1/job/demo/dispatch", json.as_slice(), "other", "east"),
            ("/v1/job/demo/scale", json.as_slice(), "default", "global"),
            ("/v1/jobs/parse", json.as_slice(), "default", "global"),
            (
                "/v1/validate/job",
                br#"{"Region":"west","Job":{"Namespace":"build","Region":"east"}}"#.as_slice(),
                "build",
                "west",
            ),
            (
                "/v1/job/demo/dispatch/payload",
                json.as_slice(),
                "default",
                "global",
            ),
            (
                "/v1/job/demo/dispatch/payload?namespace=build&region=west",
                json,
                "build",
                "west",
            ),
            (
                "/v1/job/demo/dispatch/payload?namespace=build",
                b"\0\xff",
                "build",
                "global",
            ),
        ] {
            let path = PathAndQuery::from_static(path);
            let request = Request {
                method,
                body,
                ..jobs(&path)
            };
            assert_eq!(
                classify(request).unwrap().provider,
                Provider::Nomad {
                    namespace: namespace.into(),
                    region: region.into(),
                }
            );
        }
    }
}

async fn setup(
    request: Request<'_>,
) -> (
    wiremock::MockServer,
    warden_broker::testkit::HttpsUpstream,
    TestBroker,
    Scope,
    serde_json::Value,
) {
    let (upstream, mut item) = fixture().await;
    item["fields"][4]["value"] = json!("management");
    item["fields"].as_array_mut().unwrap().truncate(7);
    let (server, backend) = crate::policy::single_item(&item).await;
    let target = "scheduler".parse().unwrap();
    let identity = backend.nomad_management(&target).await.unwrap();
    let broker = TestBroker::with_secret_backend(Arc::new(backend)).await;
    broker.add_agent("worker").await;
    let policy = classify(request).unwrap();
    let scope = Scope {
        audience: broker.state().audience.clone(),
        principal: Principal::Agent("worker".parse().unwrap()),
        session: Id::random(),
        generation: Id::random(),
        project: Id::random(),
        repository: "example/service".parse().unwrap(),
        target,
        provider: Provider::Nomad {
            namespace: "build".into(),
            region: "west".into(),
        },
        destination: identity.destination().parse().unwrap(),
        authority: policy.authority,
        deployment: None,
        output: policy.output,
        operation: Id::random(),
        nonce: Id::random(),
        issued: TEST_START,
        dispatch_before: TEST_START + 300,
        end_before: TEST_START + 300,
    };
    (server, upstream, broker, scope, item)
}

fn token() -> serde_json::Value {
    json!({"Type":"management","Global":false,"SecretID":TOKEN,"CreateTime":time(0),"ExpirationTime":time(120)})
}

#[tokio::test]
async fn rotated_destination_or_expired_token_stops_final_send() {
    use warden_broker::testkit::upstream::Gate;
    let path = PathAndQuery::from_static("/v1/jobs?namespace=build&region=west");
    let request = jobs(&path);
    for rotate in [true, false] {
        let (server, upstream, broker, scope, mut item) = setup(request).await;
        let mut auth = broker.enroll_soft_passkey().await;
        let ledger = Ledger::new(broker.state());
        let op = ledger.create(&scope, request).await.unwrap();
        let (id, options) = ledger.begin(&op).await.unwrap();
        let assertion = auth
            .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
            .unwrap();
        ledger.approve(&op, &id, &assertion).await.unwrap();
        let gate = Gate::new();
        upstream.script_route(
            "/v1/acl/login",
            Scripted::with_body(200, token().to_string()).held_by(&gate),
        );
        upstream.script_route(path.as_str(), Scripted::status(200));
        let dispatch = ledger.consume(&op, &scope, request).await.unwrap();
        let change = async {
            tokio::time::timeout(warden_broker::test_wait::HANG, async {
                while upstream.received().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            // The next catalog lookup is the final check after JWT login.
            // Replacing the response here keeps both races deterministic.
            let clock = broker.clock.clone();
            if rotate {
                item["fields"][5]["value"] = json!("rotated");
            }
            wiremock::Mock::given(wiremock::matchers::path_regex("/items/nomad1$"))
                .respond_with(move |_: &wiremock::Request| {
                    if !rotate {
                        clock.advance(120);
                    }
                    wiremock::ResponseTemplate::new(200).set_body_json(&item)
                })
                .with_priority(1)
                .mount(&server)
                .await;
            gate.open();
        };
        let send = dispatch.run(
            || async { Some(scope.clone()) },
            async |guard| execute(guard, request).await,
        );
        let (result, ()) = tokio::join!(send, change);
        assert!(result.is_err());
        assert!(
            upstream
                .received()
                .iter()
                .all(|r| r.path_and_query == "/v1/acl/login")
        );
    }
}

fn time(seconds: i64) -> String {
    jiff::Timestamp::from_second(TEST_START + seconds)
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn new_operation_is_status_only_and_cannot_be_substituted_at_send() {
    let path = PathAndQuery::from_static("/v1/new-service?region=west&namespace=build");
    let request = Request {
        method: &Method::POST,
        body: b"approved",
        ..jobs(&path)
    };
    let (_server, upstream, broker, mut scope, _) = setup(request).await;
    let mut auth = broker.enroll_soft_passkey().await;
    let ledger = Ledger::new(broker.state());
    upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    upstream.script_route(
        path.as_str(),
        Scripted::with_body(201, TOKEN).header("x-nomad-index", "42"),
    );
    for changed in [true, false] {
        scope.operation = Id::random();
        scope.nonce = Id::random();
        let op = ledger.create(&scope, request).await.unwrap();
        let (id, options) = ledger.begin(&op).await.unwrap();
        let assertion = auth
            .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
            .unwrap();
        ledger.approve(&op, &id, &assertion).await.unwrap();
        let dispatch = ledger.consume(&op, &scope, request).await.unwrap();
        let actual = if changed {
            Request {
                body: b"changed",
                ..request
            }
        } else {
            request
        };
        let result = dispatch
            .run(
                || async { Some(scope.clone()) },
                async |guard| execute(guard, actual).await,
            )
            .await;
        if changed {
            assert!(result.is_err());
        } else {
            let reply = result.unwrap();
            assert_eq!(reply.status, 201);
            assert_eq!(reply.body, [] as [u8; 0]);
            assert_eq!(reply.headers, [] as [(String, String); 0]);
        }
    }
}

#[tokio::test]
async fn owner_bound_login_limits_management_lifetime_and_disclosure() {
    let path = PathAndQuery::from_static("/v1/jobs?namespace=build&region=west");
    let request = jobs(&path);
    let (_server, upstream, broker, mut scope, _) = setup(request).await;
    let mut auth = broker.enroll_soft_passkey().await;
    let ledger = Ledger::new(broker.state());
    for (field, value) in [
        ("Type", json!("client")),
        ("Global", json!(true)),
        ("ExpirationTime", json!(time(121))),
        ("ExpirationTime", json!(time(0))),
        ("CreateTime", json!(time(-1))),
        ("Policies", json!(["read"])),
        ("Roles", json!([{"Name":"run"}])),
        ("SecretID", json!("bad")),
        ("", json!(null)),
    ] {
        scope.operation = Id::random();
        scope.nonce = Id::random();
        let op = ledger.create(&scope, request).await.unwrap();
        let (id, options) = ledger.begin(&op).await.unwrap();
        let assertion = auth
            .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
            .unwrap();
        ledger.approve(&op, &id, &assertion).await.unwrap();
        let mut response = token();
        if !field.is_empty() {
            response[field] = value;
        }
        upstream.script_route(
            "/v1/acl/login",
            Scripted::with_body(200, response.to_string()),
        );
        if field.is_empty() {
            upstream.script_route(
                path.as_str(),
                Scripted::with_body(409, TOKEN)
                    .header("x-nomad-index", "42")
                    .header("x-secret", TOKEN),
            );
        }
        let dispatch = ledger.consume(&op, &scope, request).await.unwrap();
        let result = dispatch
            .run(
                || async { Some(scope.clone()) },
                async |guard| execute(guard, request).await,
            )
            .await;
        let calls = upstream.received();
        if field.is_empty() {
            let reply = result.unwrap();
            assert_eq!(reply.status, 409);
            assert_eq!(reply.body, [] as [u8; 0]);
            assert_eq!(
                reply.headers,
                vec![("x-nomad-index".to_owned(), "42".to_owned())]
            );
            assert_eq!(calls.last().unwrap().headers["x-nomad-token"], TOKEN);
            let claims = signed_claims(&calls[calls.len() - 2].body);
            assert_eq!(claims["authority"], "management");
            assert_eq!(claims["jti"], json!(op.digest()));
            assert_eq!(claims["exp"], TEST_START + 60);
        } else {
            assert!(result.is_err(), "{field}");
            assert!(calls.iter().all(|c| c.path_and_query == "/v1/acl/login"));
        }
    }
}
