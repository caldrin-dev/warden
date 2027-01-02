//! Launch protocol 3: a launch of an agent is called with the credential that it got when it was
//! registered, and with nothing else.

use axum::body::Body;
use futures_util::future::join_all;
use futures_util::{SinkExt as _, StreamExt as _};
use http::{Request, header};
use tokio_tungstenite::tungstenite::Message;
use warden_broker::agents;
use warden_broker::requests::sha256_hex;
use warden_broker::test_keys::random_key;
use warden_broker::testkit::{TestLauncher, break_audit_log};
use warden_broker_proto::launch::Registered;

use super::access::close;
use super::deploy::execute;
use super::key_change::set_key;
use super::rules::{deployment, proposal};
use super::streaming::{self, LOGS, control, listener, open};
use super::{
    Algorithm, Fixture, Id, Ledger, Scripted, StatusCode, TEST_START, TestResponse, Value, json,
    operation, request, within_hang,
};
use crate::common::logs::Logs;

const V3: Option<u8> = Some(3);

/// A call to `path` that shows the credential `shown`.
pub(super) fn call(shown: &str, method: &str, path: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("WardenLaunch {shown}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(if body.is_null() {
            String::new()
        } else {
            body.to_string()
        }))
        .unwrap()
}

/// Register the launch of `f`, whose calls show its credential from then on.
pub(super) async fn register(f: &mut Fixture) {
    let answer = f.authenticated("register", &f.registration).await;
    // The answer holds the credential, so it is in no message.
    assert_eq!(answer.status, StatusCode::OK, "not registered");
    let given: Registered = serde_json::from_value(answer.json()).unwrap();
    f.credential = Some(given.credential.unwrap());
}

/// Have `f` register another launch for the same project. Returns the credential of the first.
async fn register_another(f: &mut Fixture) -> String {
    f.generation = Id::random();
    f.registration["generation"] = json!(f.generation);
    let first = f.credential.take().unwrap();
    register(f).await;
    first
}

fn script_login(f: &Fixture) {
    let login = Scripted::with_body(200, f.token().to_string());
    f.upstream.script_route("/v1/acl/login", login);
}

/// Whether the call `action` only ends the launch or a call of it.
pub(super) fn only_ends(action: &str) -> bool {
    matches!(action, "cancel" | "abandon" | "close")
}

/// Whether the call `action` gives something, so that only a live launch has it.
fn needs_live(action: &str) -> bool {
    !only_ends(action) && action != "status"
}

/// Every call that a launcher makes for its launch, with a body for the call in `sent`.
pub(super) fn calls(f: &Fixture, sent: &Value) -> Vec<(&'static str, Value)> {
    let reference = json!({"operation_b64": sent["operation_b64"]});
    let create = proposal(f, &request());
    vec![
        ("create", create.clone()),
        ("cloudflare/create", create),
        ("deploy", deployment(f, "one", false)),
        ("status", reference.clone()),
        ("use", sent.clone()),
        ("cloudflare/use", sent.clone()),
        ("cancel", reference.clone()),
        ("abandon", reference),
        ("close", json!({"generation": f.generation})),
    ]
}

/// The operations and closed launches in the database, and the requests.
pub(super) async fn recorded(f: &Fixture) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM proxy_operations), (SELECT count(*) FROM proxy_closed),
             (SELECT count(*) FROM requests WHERE status IN ('pending', 'approved'))",
    )
    .fetch_one(&f.broker.state().pool)
    .await
    .unwrap()
}

pub(super) async fn lease_end(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT confirmed_before FROM proxy_launches WHERE generation = $1")
        .bind(f.generation.as_str())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

pub(super) fn is_denied(answer: &TestResponse, what: &str) {
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
    assert_eq!(answer.json(), json!({"error": "launch refused"}), "{what}");
}

#[tokio::test]
async fn a_protocol_3_launch_uses_its_credential() {
    let f = Fixture::speaking(V3).await;
    let (addr, listener) = listener(&f).await;
    let (reference, url, _) = f.propose().await;
    assert_eq!(f.status(&reference).await, "pending");
    f.approve(&url).await;
    script_login(&f);
    let jobs = request()["path_and_query"].as_str().unwrap().to_owned();
    f.upstream
        .script_route(&jobs, Scripted::with_body(200, "[]"));
    let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
    let reply = f.post("use", &send).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(f.status(&reference).await, "completed");

    let (streamed, exact) = streaming::approved(&f, "http", LOGS).await;
    script_login(&f);
    f.upstream
        .script_route(LOGS, Scripted::with_body(200, "running\n"));
    let exact = exact.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert_eq!(control(&mut ws).await["status"], 200);
    let Message::Binary(logs) = ws.next().await.unwrap().unwrap() else {
        panic!("expected the logs")
    };
    assert_eq!(&logs[..], b"running\n");
    assert_eq!(control(&mut ws).await["kind"], "end");
    assert_eq!(f.status(&streamed).await, "completed");

    let (cancelled, _, _) = f.propose().await;
    assert_eq!(
        f.post("cancel", &cancelled).await.json()["status"],
        "cancelled"
    );
    let (abandoned, _, _) = f.propose().await;
    let answer = f.post("abandon", &abandoned).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // As for protocol 2, it says what ended the call.
    assert!(answer.json()["ended"].is_object(), "{}", answer.body);

    close(&f).await;
    // Again, as an answer can be lost.
    close(&f).await;
    is_denied(&f.post("create", &proposal(&f, &request())).await, "closed");
    listener.shutdown().await;
}

#[tokio::test]
async fn a_protocol_3_launch_deploys_with_its_credential() {
    let f = Fixture::speaking(V3).await;
    let body = deployment(&f, "one", false);
    let asked = f.post("deploy", &body).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let link = super::CapturingNotifier::token(&f.broker.capture.next().await);
    f.approve(&format!("/approve/{link}")).await;
    let encoded = asked.json()["operation_b64"].clone();
    let plan = json!({"JobModifyIndex": 8, "Diff": {"ID": "demo", "Type": "Edited"},
        "FailedTGAllocs": null});
    assert_eq!(
        execute(&f, &encoded, &body["plan"], plan).await,
        StatusCode::OK
    );
    let run = f.post("create", &proposal(&f, &body["run"])).await;
    assert_eq!(run.json()["status"], "approved", "{}", run.body);
}

/// A launcher that never had the answer to its registration has no credential to close with.
#[tokio::test]
async fn an_agent_closes_its_launch_without_the_credential() {
    for is_device in [false, true] {
        let mut f = Fixture::of(is_device).await;
        f.registration["protocol"] = json!(3);
        f.generation = Id::random();
        f.registration["generation"] = json!(f.generation);
        register(&mut f).await;
        let (reference, url, _) = f.propose().await;
        f.approve(&url).await;
        let end = json!({"generation": f.generation});
        // Again, as an answer can be lost.
        for _ in 0..2 {
            let closed = f.authenticated("close", &end).await;
            assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
        }
        let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
        for (action, body) in calls(&f, &send) {
            if needs_live(action) {
                is_denied(&f.post(action, &body).await, action);
            }
        }
        assert_eq!(f.status(&reference).await, "revoked");
        is_denied(&f.post("renew", &json!({})).await, "renew");
        // Nor does its generation come back.
        is_denied(
            &f.authenticated("register", &f.registration).await,
            "register",
        );
        assert!(f.upstream.received().is_empty());
    }
}

/// Who else signs a close ends nothing, whether the launch has a credential or not.
#[tokio::test]
async fn only_its_enrolled_agent_closes_a_launch_by_signature() {
    for protocol in [Some(2), V3] {
        let f = Fixture::speaking(protocol).await;
        let end = json!({"generation": f.generation});
        let other = f
            .broker
            .add_signing_agent("other", Algorithm::Ed25519)
            .await;
        let body = end.to_string();
        let close = "/v1/launch/close";
        let by_other = f
            .broker
            .api_signed(&other, "other", "POST", close, body.as_bytes())
            .await;
        is_denied(&by_other, &format!("{protocol:?}"));

        lose(&f, Lost::Agent).await;
        let by_revoked = f.authenticated("close", &end).await;
        assert!(
            matches!(
                by_revoked.status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "{protocol:?}: {}",
            by_revoked.status
        );
        assert_eq!(recorded(&f).await.1, 0, "{protocol:?}");
    }
}

/// The key that registered the launch can do nothing with it but end it.
#[tokio::test]
async fn a_signature_does_not_call_a_launch_that_has_a_credential() {
    for is_device in [false, true] {
        let mut f = Fixture::of(is_device).await;
        f.registration["protocol"] = json!(3);
        f.generation = Id::random();
        f.registration["generation"] = json!(f.generation);
        register(&mut f).await;
        let (reference, url, _) = f.propose().await;
        f.approve(&url).await;
        let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
        let before = recorded(&f).await;
        for (action, body) in calls(&f, &send) {
            if action != "close" {
                is_denied(&f.authenticated(action, &body).await, action);
            }
        }
        let renewal = f.authenticated("renew", &json!({})).await;
        assert_eq!(renewal.status, StatusCode::UNAUTHORIZED);
        assert_eq!(recorded(&f).await, before);
        assert_eq!(f.status(&reference).await, "approved");
        assert!(f.upstream.received().is_empty());
    }
}

/// A signed stream of a call that was made by the credential ends before anything is sent.
#[tokio::test]
async fn a_signed_stream_does_not_send_a_call_of_a_credential() {
    let mut f = Fixture::speaking(V3).await;
    let (addr, listener) = listener(&f).await;
    let (reference, exact) = streaming::approved(&f, "http", LOGS).await;
    let credential = f.credential.take();
    let exact = exact.to_string();
    let mut ws = open(&f, addr, &exact).await;
    ws.send(Message::Text(exact.into())).await.unwrap();
    assert!(!matches!(
        ws.next().await,
        Some(Ok(Message::Text(_) | Message::Binary(_)))
    ));
    f.credential = credential;
    assert_eq!(f.status(&reference).await, "approved");
    assert!(f.upstream.received().is_empty());
    listener.shutdown().await;
}

#[tokio::test]
async fn an_agents_credential_makes_agents_calls_only() {
    let f = Fixture::speaking(V3).await;
    let shown = f.credential.as_deref().unwrap();
    let id = Id::random();
    let ssh = json!({"generation": f.generation, "repository": "example/service",
        "call": {"kind": "git", "method": "GET", "path": "/repos/example/service"}});
    for (method, path, status) in [
        ("POST", "/v1/launch/describe".to_owned(), 401),
        ("POST", format!("/v1/launch/use/{id}"), 401),
        ("POST", "/v1/launch/check".to_owned(), 401),
        ("GET", "/v1/launch/rules".to_owned(), 401),
        ("POST", format!("/v1/launch/rules/{id}/pause"), 401),
        ("POST", format!("/v1/launch/rules/{id}/remove"), 401),
        ("GET", "/v1/launch/requests".to_owned(), 401),
        ("POST", "/v1/launch/register".to_owned(), 403),
        // What an app asks for by a launch, on the route that takes both.
        ("POST", "/v1/launch/create".to_owned(), 403),
        // Nor is it the agent, or an app, on any other route.
        ("GET", "/v1/requests".to_owned(), 403),
        ("POST", "/v1/requests".to_owned(), 403),
        ("GET", "/v1/grants".to_owned(), 403),
        ("GET", "/v1/offers".to_owned(), 403),
        ("GET", "/v1/apps/self".to_owned(), 401),
        ("GET", "/v1/approver/devices".to_owned(), 401),
        ("GET", "/v1/delegate/requests".to_owned(), 401),
    ] {
        let body = if path.ends_with("/register") {
            let mut other = f.registration.clone();
            other["generation"] = json!(Id::random());
            other
        } else {
            ssh.clone()
        };
        let answer = f.broker.api_send(call(shown, method, &path, &body)).await;
        assert_eq!(answer.status.as_u16(), status, "{method} {path}");
    }
    assert_eq!(recorded(&f).await, (0, 0, 0));
    let launches: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_launches")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(launches, 1);
}

#[tokio::test]
async fn an_apps_credential_makes_no_call_of_an_agent() {
    let f = Fixture::speaking(V3).await;
    let project = Id::random();
    let entries = json!([{"project": project, "repository": "example/service",
        "permission": {"kind": "commit"}}]);
    let launcher = TestLauncher::new(&f.broker, "desk-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
    let before = recorded(&f).await;
    for (action, body) in calls(&f, &send) {
        let path = format!("/v1/launch/{action}");
        let answer = launch.post(&f.broker, &path, &body).await;
        assert!(
            answer.status.is_client_error(),
            "{action}: {}",
            answer.status
        );
        if matches!(
            action,
            "deploy" | "use" | "cloudflare/create" | "cloudflare/use"
        ) {
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{action}");
        }
    }
    let stream = format!("/v1/launch/stream/{}", sha256_hex("{}"));
    let answer = f
        .broker
        .api_send(launch.call("GET", &stream, &Value::Null))
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(recorded(&f).await, before);
    assert_eq!(f.status(&reference).await, "approved");
}

/// The other launch is of the same agent, key, project and target.
#[tokio::test]
async fn a_credential_calls_its_own_launch_only() {
    let mut f = Fixture::speaking(V3).await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
    let of_first = calls(&f, &send);
    let first = register_another(&mut f).await;
    let before = recorded(&f).await;
    for (action, body) in of_first {
        is_denied(&f.post(action, &body).await, action);
    }
    assert_eq!(recorded(&f).await, before);
    f.credential = Some(first);
    assert_eq!(f.status(&reference).await, "approved");
}

/// A credential that is not whole, or not alone, is of nobody.
#[tokio::test]
async fn an_unknown_credential_is_refused_on_every_route() {
    let mut f = Fixture::speaking(V3).await;
    let shown = f.credential.take().unwrap();
    let body = json!({"generation": f.generation, "request": request()});
    let hash = sha256_hex(&shown);
    let stream = format!("stream/{hash}");
    for (method, path) in [
        ("POST", "create"),
        ("POST", "cloudflare/create"),
        ("POST", "cloudflare/use"),
        ("POST", "deploy"),
        ("POST", "status"),
        ("POST", "use"),
        ("POST", "cancel"),
        ("POST", "abandon"),
        ("POST", "renew"),
        ("POST", "close"),
        ("GET", &stream),
    ] {
        let path = format!("/v1/launch/{path}");
        for other in [hash.clone(), format!("wdl_{hash}"), format!("{shown}=")] {
            let answer = f.broker.api_send(call(&other, method, &path, &body)).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
        }
        let with_query = format!("{path}?a=b");
        let queried = call(&shown, method, &with_query, &body);
        assert_eq!(
            f.broker.api_send(queried).await.status,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        let mut twice = call(&shown, method, &path, &body);
        let value = twice.headers()[header::AUTHORIZATION].clone();
        twice.headers_mut().append(header::AUTHORIZATION, value);
        assert_eq!(
            f.broker.api_send(twice).await.status,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }
    assert_eq!(recorded(&f).await, (0, 0, 0));
}

/// What takes the right to call from a launch that goes on.
#[derive(Debug, Clone, Copy)]
enum Lost {
    Agent,
    Key,
    Policy,
    /// The policy got another key in its place, and the agent that key.
    PolicyKey,
}

async fn lose(f: &Fixture, what: Lost) {
    let state = f.broker.state();
    match what {
        Lost::Agent => {
            // In another process, so that nothing here is told.
            agents::revoke(&state.pool, &f.agent, TEST_START)
                .await
                .unwrap();
        }
        Lost::Key => set_key(f, &random_key(Algorithm::Ed25519)).await,
        Lost::Policy => {
            sqlx::query("DELETE FROM proxy_launcher_policy WHERE agent = $1")
                .bind(f.agent.as_str())
                .execute(&state.pool)
                .await
                .unwrap();
        }
        Lost::PolicyKey => {
            set_key(f, &random_key(Algorithm::Ed25519)).await;
            let changed = sqlx::query(
                "UPDATE proxy_launcher_policy p SET fingerprint = a.key_fingerprint
                 FROM agents a WHERE a.name = p.agent AND a.name = $1",
            )
            .bind(f.agent.as_str())
            .execute(&state.pool)
            .await
            .unwrap();
            assert_eq!(changed.rows_affected(), 1);
        }
    }
}

#[tokio::test]
async fn a_revoked_agent_or_a_new_key_ends_the_credential() {
    let _often = warden_broker::testkit::look_at_calls_every(50);
    let rows = [Lost::Agent, Lost::Key, Lost::Policy, Lost::PolicyKey];
    let launches = Fixture::all_speaking(&[V3; 4]).await;
    let (addr, listener) = listener(&launches[0]).await;
    let started = join_all(launches.iter().zip(rows).map(async |(f, lost)| {
        let (unsent, url, _) = f.propose().await;
        f.approve(&url).await;
        let (_, exact) = streaming::approved(f, "http", LOGS).await;
        script_login(f);
        let mut stalled = Scripted::with_body(200, "");
        stalled.stall_body = true;
        f.upstream.script_route(LOGS, stalled);
        let exact = exact.to_string();
        let mut ws = open(f, addr, &exact).await;
        ws.send(Message::Text(exact.into())).await.unwrap();
        assert_eq!(control(&mut ws).await["status"], 200);

        lose(f, lost).await;
        let send = json!({"operation_b64": unsent["operation_b64"], "request": request()});
        for (action, body) in calls(f, &send) {
            // The agent is as it was, so it is still told what became of its calls.
            let is_told = action == "status" && matches!(lost, Lost::Policy);
            if !only_ends(action) && !is_told {
                is_denied(&f.post(action, &body).await, &format!("{lost:?} {action}"));
            }
        }
        ws
    }))
    .await;
    launches[0].broker.clock.advance(300);
    join_all(
        launches
            .iter()
            .zip(rows)
            .zip(started)
            .map(async |((f, lost), mut ws)| {
                is_denied(&f.post("renew", &json!({})).await, &format!("{lost:?}"));
                assert_eq!(lease_end(f).await, TEST_START + 900);
                let cut = within_hang("the end of the stream", ws.next()).await;
                assert!(
                    !matches!(cut, Some(Ok(Message::Text(_) | Message::Binary(_)))),
                    "{lost:?}"
                );
                // Ending it is still possible, and only takes access away.
                close(f).await;
            }),
    )
    .await;
    listener.shutdown().await;
}

#[tokio::test]
async fn a_credential_renews_its_lease() {
    let f = Fixture::speaking(V3).await;
    let renew = async || f.post("renew", &json!({})).await;
    // It was registered just now, so nothing is written.
    f.broker.clock.advance(59);
    let quiet = renew().await;
    assert_eq!(quiet.status, StatusCode::OK, "{}", quiet.body);
    assert_eq!(quiet.json(), json!({"end_before": TEST_START + 900}));
    assert_eq!(f.broker.audit_events("launch_renewed").await.len(), 0);

    f.broker.clock.advance(241);
    let renewed = renew().await;
    assert_eq!(renewed.json(), json!({"end_before": TEST_START + 1200}));
    assert_eq!(lease_end(&f).await, TEST_START + 1200);
    let entries = f.broker.audit_events("launch_renewed").await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["generation"], json!(f.generation));

    // Past the first lease, and it is as live as before.
    f.broker.clock.advance(899);
    f.propose().await;
    let surplus = f.post("renew", &json!({"more": 1})).await;
    is_denied(&surplus, "a field that nobody knows");
}

/// Nothing goes on longer than the audit log says.
#[tokio::test]
async fn a_renewal_needs_the_audit_log() {
    let f = Fixture::speaking(V3).await;
    f.broker.clock.advance(300);
    break_audit_log(&f.broker.state().pool).await;
    let answer = f.post("renew", &json!({})).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(lease_end(&f).await, TEST_START + 900);
}

/// Not even a clock that is set back makes it live again.
#[tokio::test]
async fn a_launch_whose_lease_ran_out_stays_over() {
    for action in ["renew", "create"] {
        let f = Fixture::speaking(V3).await;
        f.propose().await;
        f.broker.clock.advance(900);
        let body = if action == "renew" {
            &json!({})
        } else {
            &proposal(&f, &request())
        };
        is_denied(&f.post(action, body).await, action);
        f.broker.clock.set(TEST_START + 100);
        is_denied(&f.post("renew", &json!({})).await, action);
        is_denied(&f.post("create", &proposal(&f, &request())).await, action);
        assert_eq!(recorded(&f).await, (0, 1, 0), "{action}");
    }
}

/// While nothing says the time, a launch is neither live nor over. It can still be closed.
#[tokio::test]
async fn a_clock_that_cannot_be_right_ends_no_credential() {
    let f = Fixture::speaking(V3).await;
    let now = TEST_START;
    for wrong in [warden_broker::requests::FAR_FUTURE, now - 1] {
        f.broker.clock.set(wrong);
        let renewal = f.post("renew", &json!({})).await;
        assert_eq!(renewal.status, StatusCode::SERVICE_UNAVAILABLE, "{wrong}");
        f.broker.clock.set(now);
        f.renew().await;
    }
    f.broker.clock.set(warden_broker::requests::FAR_FUTURE);
    close(&f).await;
}

/// While nobody can tell whose a credential is, the launch is not said to be over.
#[tokio::test]
async fn a_credential_that_cannot_be_looked_up_can_be_shown_again() {
    let f = Fixture::speaking(V3).await;
    let entries = json!([{"project": Id::random(), "repository": "example/service",
        "permission": {"kind": "commit"}}]);
    let launcher = TestLauncher::new(&f.broker, "desk-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let rename = async |change: &'static str| {
        let changed = sqlx::raw_sql(change).execute(f.broker.operator()).await;
        changed.unwrap();
    };
    rename("ALTER TABLE proxy_launches RENAME TO hidden_launches").await;
    let renew = "/v1/launch/renew";
    for answer in [
        f.post("renew", &json!({})).await,
        launch.post(&f.broker, renew, &json!({})).await,
    ] {
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.json()["code"], "unavailable");
    }
    rename("ALTER TABLE hidden_launches RENAME TO proxy_launches").await;
    f.renew().await;
    let renewed = launch.post(&f.broker, renew, &json!({})).await;
    assert_eq!(renewed.status, StatusCode::OK);
}

/// The body limit and the budgets of signed bodies hold for a credential as well.
#[tokio::test]
async fn a_body_shown_with_a_credential_is_bounded() {
    let f = Fixture::speaking(V3).await;
    for (action, limit) in [("status", 16 * 1024), ("use", 2 * 1024 * 1024)] {
        let long = json!({"operation_b64": "A".repeat(limit)});
        let answer = f.post(action, &long).await;
        assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE, "{action}");
    }
    // A call of a megabyte is within them, signed or not.
    let plan = super::requests::long_plan(520_000, 40_000);
    for launch in [&f, &f.another("signer").await] {
        let create = json!({"generation":launch.generation,"request":plan});
        let created = launch.post("create", &create).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    }
}

/// Only its hash is stored, and nothing that is logged, audited or shown has either.
#[tokio::test]
async fn a_credential_is_in_no_record() {
    let logs = Logs::capture_all();
    let f = Fixture::speaking(V3).await;
    let shown = f.credential.clone().unwrap();
    let hash = sha256_hex(&shown);
    let (reference, url, _) = f.propose().await;
    let page = f.broker.get(&url).await;
    assert_eq!(page.status, StatusCode::OK);
    f.approve(&url).await;
    let cancelled = f.post("cancel", &reference).await;
    assert_eq!(cancelled.status, StatusCode::OK);
    f.broker.clock.advance(300);
    f.renew().await;
    is_denied(&f.post("create", &json!({})).await, "no call");
    close(&f).await;
    is_denied(&f.post("create", &json!({})).await, "closed");
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(e)::text FROM audit_entries e
         UNION ALL SELECT row_to_json(l)::text FROM proxy_launches l
         UNION ALL SELECT row_to_json(o)::text FROM proxy_operations o
         UNION ALL SELECT row_to_json(r)::text FROM requests r",
    )
    .fetch_all(&f.broker.state().pool)
    .await
    .unwrap();
    let history = super::access::history(&f).await;
    let has = |text: &str, part: &str| text.contains(part);
    assert!(!rows.iter().any(|row| has(row, &shown)));
    assert_eq!(rows.iter().filter(|row| has(row, &hash)).count(), 1);
    for page in [&page.body, &history] {
        assert!(!has(page, &shown) && !has(page, &hash));
    }
    assert_eq!(logs.count(&shown), 0);
}

/// A device's launch is bound to it in the same way.
#[tokio::test]
async fn a_devices_launch_has_a_credential_too() {
    let mut f = Fixture::of(true).await;
    f.registration["protocol"] = json!(3);
    f.generation = Id::random();
    f.registration["generation"] = json!(f.generation);
    register(&mut f).await;
    let (reference, _, _) = f.propose().await;
    assert_eq!(f.status(&reference).await, "pending");
    let device = "workstation".parse().unwrap();
    agents::revoke(&f.broker.state().pool, &device, TEST_START)
        .await
        .unwrap();
    is_denied(&f.post("status", &reference).await, "revoked");
}

/// The owner ends one call of it as of any other launch.
#[tokio::test]
async fn a_revoked_call_is_not_sent_by_the_credential() {
    let f = Fixture::speaking(V3).await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let op = operation(&reference["operation_b64"]);
    Ledger::new(f.broker.state()).revoke(&op).await.unwrap();
    let send = json!({"operation_b64": reference["operation_b64"], "request": request()});
    is_denied(&f.post("use", &send).await, "revoked");
    assert_eq!(f.status(&reference).await, "revoked");
    assert!(f.upstream.received().is_empty());
}
