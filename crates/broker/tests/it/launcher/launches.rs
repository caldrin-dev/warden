//! Launches of trusted apps: how a launcher registers one, renews its lease and closes it, and what
//! the credential of one opens.

use axum::body::Body;
use axum::http::{HeaderValue, Request, header};
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use ssh_key::Algorithm;
use warden_broker::requests::{Clock as _, FAR_FUTURE, remove_app};
use warden_broker::testkit::{
    TestBroker, TestLaunch, TestLauncher, TestResponse, TrustedAppKey, break_audit_log,
};
use warden_broker_proto::{AppRole, Id};

use super::{StatusCode, delayed, trust};
use crate::common::logs::Logs;

const REGISTER: &str = "/v1/launch/register";
const RENEW: &str = "/v1/launch/renew";
const CLOSE: &str = "/v1/launch/close";

const PROJECT: &str = "33333333333333333333333333333333";
const OTHER_PROJECT: &str = "44444444444444444444444444444444";

/// How long a launch lives without a renewal.
const LEASE: i64 = 900;

/// Leave to sign commits in each of `projects`.
fn commits_in(projects: &[&str]) -> Value {
    projects
        .iter()
        .map(|project| {
            json!({"project": project, "repository": "example/service",
                   "permission": {"kind": "commit"}})
        })
        .collect()
}

/// What `answer` said, for a message. What it gave stays out of it.
fn said(answer: &TestResponse) -> &str {
    if answer.status.is_success() {
        "it was accepted"
    } else {
        &answer.body
    }
}

#[track_caller]
fn refused(answer: &TestResponse, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{}", said(answer));
    let body = answer.json();
    assert_eq!(body["code"], code, "{}", answer.body);
    assert!(body["error"].is_string(), "{}", answer.body);
}

/// Refused before anything of a launch is looked at, without a code.
#[track_caller]
fn plainly_refused(answer: &TestResponse, status: StatusCode) {
    assert_eq!(answer.status, status, "{}", said(answer));
    assert_eq!(answer.json().get("code"), None, "{}", answer.body);
}

async fn renew(broker: &TestBroker, launch: &TestLaunch) -> TestResponse {
    launch.post(broker, RENEW, &json!({})).await
}

#[track_caller]
fn renewed_until(answer: &TestResponse, end_before: i64) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), json!({"end_before": end_before}));
}

async fn close(broker: &TestBroker, launch: &TestLaunch) -> TestResponse {
    let body = json!({"generation": launch.generation});
    launch.post(broker, CLOSE, &body).await
}

/// The generations on record.
async fn stored(broker: &TestBroker) -> Vec<String> {
    sqlx::query_scalar("SELECT generation FROM proxy_launches ORDER BY started, generation")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

async fn closed(broker: &TestBroker) -> Vec<String> {
    sqlx::query_scalar("SELECT generation FROM proxy_closed ORDER BY 1")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

/// No launch is stored, and the audit log knows of none.
async fn nothing_is_registered(broker: &TestBroker) {
    assert_eq!(stored(broker).await, Vec::<String>::new());
    let entries = broker.audit_events("launch_registered").await;
    assert_eq!(entries, Vec::<Value>::new());
}

/// All that the database holds, the audit log with it, as text.
async fn everything_stored(broker: &TestBroker) -> String {
    let pool = &broker.state().pool;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname = current_schema()",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut all = String::new();
    for table in tables {
        let sql = format!("SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t");
        let rows: String = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .unwrap();
        all.push_str(&rows);
    }
    all
}

#[tokio::test]
async fn a_launcher_registers_an_enrolled_project() {
    let logs = Logs::capture_all();
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let session = Id::random();
    let body = launcher.registration(&session);
    let answer = launcher.post(REGISTER, &body).await;
    assert_eq!(answer.status, StatusCode::OK);
    let answer = answer.json();
    let end = broker.clock.now() + LEASE;
    assert_eq!(answer["end_before"], end);
    assert_eq!(answer["renew_after_secs"], 300);
    let fields: Vec<&String> = answer.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["credential", "end_before", "renew_after_secs"]);

    let shown = answer["credential"].as_str().unwrap();
    let random = shown.strip_prefix("wdl_").unwrap();
    let is_base64url = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    assert!(random.len() == 43 && random.chars().all(is_base64url));

    // Also not while it is used, and not beside what is on record of the launch.
    let launch = TestLaunch {
        credential: shown.to_owned(),
        session,
        generation: body["generation"].as_str().unwrap().parse().unwrap(),
        end_before: end,
    };
    renewed_until(&renew(&broker, &launch).await, end);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
    let all = everything_stored(&broker).await;
    assert!(all.contains(launch.generation.as_str()));
    let is_kept = all.contains(random) || all.contains(&hex::encode(shown));
    assert!(!is_kept, "it is in the database or in the audit log");
    assert_eq!(logs.count(random), 0, "it is in the server's log");
    assert!(logs.count(launch.generation.as_str()) > 0);

    let entries = broker.audit_events("launch_registered").await;
    let [entry] = &entries[..] else {
        panic!("{entries:?}")
    };
    let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps WHERE name = 'desk-app'")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let expected = json!({"type": "launch_registered", "app_id": id, "app": "desk-app",
        "session": launch.session, "generation": launch.generation, "project": PROJECT,
        "provider": "claude", "end_before": end});
    assert_eq!(*entry, expected);
    let entries = broker.audit_events("launch_renewed").await;
    let expected = json!({"type": "launch_renewed", "principal": {"launcher": id},
        "generation": launch.generation, "end_before": end});
    assert_eq!(entries, [expected]);
}

#[tokio::test]
async fn a_launch_outside_the_enrolment_or_the_role_is_refused() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let other = TestLauncher::new(&broker, "other-app", &commits_in(&[OTHER_PROJECT])).await;
    let mut body = launcher.registration(&Id::random());
    for project in [OTHER_PROJECT, Id::random().as_str()] {
        body["project"] = json!(project);
        let answer = launcher.post(REGISTER, &body).await;
        refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    }
    body["project"] = json!(PROJECT);
    let answer = other.post(REGISTER, &body).await;
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");

    let sent = body.to_string();
    let screen = TrustedAppKey::new(&broker, "screen-app");
    trust(&broker, &screen, AppRole::ApprovalScreen).await;
    let answer = broker
        .api_signed(&screen.key, "screen-app", "POST", REGISTER, sent.as_bytes())
        .await;
    plainly_refused(&answer, StatusCode::FORBIDDEN);
    let agent = broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    let answer = broker
        .api_signed(&agent, "signing-agent", "POST", REGISTER, sent.as_bytes())
        .await;
    plainly_refused(&answer, StatusCode::FORBIDDEN);

    let state = broker.state();
    let name = "other-app".parse().unwrap();
    remove_app(&state.pool, &name, None, broker.clock.now())
        .await
        .unwrap();
    body["project"] = json!(OTHER_PROJECT);
    plainly_refused(&other.post(REGISTER, &body).await, StatusCode::UNAUTHORIZED);
    body["project"] = json!(PROJECT);
    broker.clock.advance(86_400);
    plainly_refused(&launcher.post(REGISTER, &body).await, StatusCode::FORBIDDEN);
    nothing_is_registered(&broker).await;
}

/// The operator changed what the launcher may ask for, by the command or by hand.
#[tokio::test]
async fn an_enrolment_counts_as_it_is_now() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let body = launcher.registration(&Id::random());
    launcher.enrol(&commits_in(&[OTHER_PROJECT])).await;
    for answer in [
        launcher.post(REGISTER, &body).await,
        renew(&broker, &launch).await,
    ] {
        refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    }
    launcher.enrol(&commits_in(&[PROJECT])).await;
    renewed_until(&renew(&broker, &launch).await, launch.end_before);

    // A row that could not be enrolled gives nothing.
    for damage in [
        r#"{"kind":"commit","more":1}"#,
        r#"{"kind":"ssh","target":"nas","user":"root"}"#,
    ] {
        sqlx::query("UPDATE proxy_launcher_policy SET permission = $1")
            .bind(damage)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        for answer in [
            launcher.post(REGISTER, &body).await,
            renew(&broker, &launch).await,
        ] {
            refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        }
    }
    assert_eq!(stored(&broker).await, [launch.generation.to_string()]);
    // It ends all the same.
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_malformed_registration_is_refused() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let whole = launcher.registration(&Id::random());
    for (field, value) in [
        ("protocol", json!(2)),
        ("session", json!(PROJECT)),
        ("session", whole["generation"].clone()),
        ("generation", json!("not an id")),
        ("provider", json!("No Tool")),
        (
            "labels",
            json!({"project": "service", "session": "fix\u{a0}it"}),
        ),
        ("labels", json!({"project": "service"})),
        ("repository", json!("example/service")),
    ] {
        let mut body = whole.clone();
        body[field] = value;
        let answer = launcher.post(REGISTER, &body).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    nothing_is_registered(&broker).await;
    launcher.register_as(&whole).await;
}

#[tokio::test]
async fn a_generation_lives_once() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT, OTHER_PROJECT]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let session = Id::random();
    let body = launcher.registration(&session);
    let launch = launcher.register_as(&body).await;
    let again = async || {
        let answer = launcher.post(REGISTER, &body).await;
        refused(&answer, StatusCode::CONFLICT, "conflict");
    };
    again().await;
    renewed_until(&renew(&broker, &launch).await, launch.end_before);

    // Another launch of the session, and never of another project or tool.
    launcher.register(&session).await;
    for (field, value) in [("project", OTHER_PROJECT), ("provider", "codex")] {
        let mut moved = launcher.registration(&session);
        moved[field] = json!(value);
        let answer = launcher.post(REGISTER, &moved).await;
        refused(&answer, StatusCode::CONFLICT, "conflict");
    }

    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    again().await;
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );

    let lapsing = launcher.registration(&session);
    let lapsed = launcher.register_as(&lapsing).await;
    broker.clock.advance(LEASE);
    let answer = launcher.post(REGISTER, &lapsing).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    refused(
        &renew(&broker, &lapsed).await,
        StatusCode::GONE,
        "launch_over",
    );
    // The session stays of its project when all of its launches are over.
    let mut moved = launcher.registration(&session);
    moved["project"] = json!(OTHER_PROJECT);
    let answer = launcher.post(REGISTER, &moved).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(stored(&broker).await.len(), 3);
}

/// Two calls at once cannot both have a generation.
#[tokio::test]
async fn a_generation_that_is_registered_twice_at_once_lives_once() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let body = launcher.registration(&Id::random());
    let (one, two) = tokio::join!(
        launcher.post(REGISTER, &body),
        launcher.post(REGISTER, &body)
    );
    let mut answers = [one.status, two.status];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(broker.audit_events("launch_registered").await.len(), 1);
}

#[tokio::test]
async fn the_credential_renews_its_own_lease_until_it_is_over() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let idle = launcher.register(&Id::random()).await;
    let answer = launcher.post(RENEW, &json!({})).await;
    refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
    let answer = launch.post(&broker, RENEW, &json!({"more": 1})).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");

    broker.clock.advance(LEASE - 1);
    let renewed = broker.clock.now();
    renewed_until(&renew(&broker, &launch).await, renewed + LEASE);
    broker.clock.advance(1);
    refused(
        &renew(&broker, &idle).await,
        StatusCode::GONE,
        "launch_over",
    );
    broker.clock.set(renewed + LEASE - 1);
    let last = broker.clock.now();
    renewed_until(&renew(&broker, &launch).await, last + LEASE);
    broker.clock.advance(LEASE);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );

    // Whoever was told that it is over is told so for good, whatever the clock says later.
    broker.clock.set(last);
    for over in [&launch, &idle] {
        refused(&renew(&broker, over).await, StatusCode::GONE, "launch_over");
        assert_eq!(close(&broker, over).await.status, StatusCode::NO_CONTENT);
        refused(&renew(&broker, over).await, StatusCode::GONE, "launch_over");
    }
}

#[tokio::test]
async fn a_launch_is_over_with_the_role_of_its_app() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let left_open = launcher.register(&Id::random()).await;
    let name = "desk-app".parse().unwrap();
    let (pool, now) = (&broker.state().pool, broker.clock.now());
    remove_app(pool, &name, Some(AppRole::Launcher), now)
        .await
        .unwrap();
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
    // The app is trusted still, and no launcher.
    let body = json!({"generation": launch.generation});
    plainly_refused(&launcher.post(CLOSE, &body).await, StatusCode::FORBIDDEN);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);

    trust(&broker, &launcher.app, AppRole::Launcher).await;
    for over in [&launch, &left_open] {
        refused(&renew(&broker, over).await, StatusCode::GONE, "launch_over");
    }
    launcher.register(&Id::random()).await;
}

#[tokio::test]
async fn a_credential_opens_its_launch_and_nothing_else() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let sibling = launcher.register(&Id::random()).await;
    let id = Id::random();
    for (method, path) in [
        ("GET", "/v1/grants".to_owned()),
        ("GET", "/v1/requests".to_owned()),
        ("POST", "/v1/requests".to_owned()),
        ("GET", "/v1/offers".to_owned()),
        ("GET", "/v1/apps/self".to_owned()),
        ("GET", "/v1/approver/devices".to_owned()),
        ("POST", "/v1/approver/enrolments".to_owned()),
        ("POST", format!("/v1/approver/requests/{id}/deny")),
        ("GET", "/v1/delegate/requests".to_owned()),
        ("POST", "/v1/launch/deploy".to_owned()),
        ("POST", "/v1/launch/create".to_owned()),
        ("POST", "/v1/launch/status".to_owned()),
        ("POST", "/v1/launch/cancel".to_owned()),
        ("POST", "/v1/launch/use".to_owned()),
        ("POST", REGISTER.to_owned()),
    ] {
        let body = launcher.registration(&Id::random());
        let answer = broker.api_send(launch.call(method, &path, &body)).await;
        let is_refused = [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&answer.status);
        assert!(is_refused, "{method} {path}: {}", answer.status);
    }
    let body = json!({"generation": sibling.generation});
    let answer = launch.post(&broker, CLOSE, &body).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(stored(&broker).await.len(), 2);
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    renewed_until(&renew(&broker, &sibling).await, sibling.end_before);
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
}

#[tokio::test]
async fn a_credential_comes_alone_and_whole() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let shown = launch.credential.clone();
    let random = shown.strip_prefix("wdl_").unwrap();
    // The first character has six whole bits of what is random.
    let other = if random.starts_with('A') { "B" } else { "A" };
    let changed = format!("wdl_{other}{}", &random[1..]);
    let hash = warden_broker::requests::sha256_hex(&shown);
    let altered = [
        format!("WardenLaunch {changed}"),
        format!("WardenLaunch wdl_{hash}"),
        format!("WardenLaunch {hash}"),
        format!("WardenLaunch {random}"),
        format!("WardenLaunch  {shown}"),
        format!("WardenLaunch {shown}="),
        format!("WardenLaunch {shown},{shown}"),
        "WardenLaunch wdl_".to_owned(),
        "WardenLaunch ".to_owned(),
        "WardenLaunch".to_owned(),
    ];
    let body = json!({"generation": launch.generation});
    for path in [RENEW, CLOSE] {
        let body = if path == RENEW { &json!({}) } else { &body };
        let send = async |change: &dyn Fn(&mut Request<Body>)| {
            let mut request = launch.call("POST", path, body);
            change(&mut request);
            broker.api_send(request).await
        };
        for (which, value) in altered.iter().enumerate() {
            let value = HeaderValue::from_str(value).unwrap();
            let answer = send(&|request| {
                let headers = request.headers_mut();
                headers.insert(header::AUTHORIZATION, value.clone());
            })
            .await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path} {which}");
            refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
        }
        for second in [
            format!("WardenLaunch {shown}"),
            "WardenDevice build-agent".to_owned(),
        ] {
            let second = HeaderValue::from_str(&second).unwrap();
            let answer = send(&|request| {
                let headers = request.headers_mut();
                headers.append(header::AUTHORIZATION, second.clone());
            })
            .await;
            refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let query = launch.call("POST", &format!("{path}?x=1"), body);
        let answer = broker.api_send(query).await;
        refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");

        // Beside a signature, also a good one of its own launcher.
        let answer = send(&|request| {
            let bytes = body.to_string().into_bytes();
            let key = &launcher.app.key;
            let signed = broker.signed_request(key, "desk-app", "POST", path, bytes);
            request.headers_mut().extend(signed.headers().clone());
        })
        .await;
        plainly_refused(&answer, StatusCode::UNAUTHORIZED);
        let answer = send(&|request| {
            let reserved = HeaderValue::from_static("1");
            request.headers_mut().insert("warden-extra", reserved);
        })
        .await;
        plainly_refused(&answer, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
}

#[tokio::test]
async fn an_app_closes_its_own_launches_only() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let other = TestLauncher::new(&broker, "other-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let body = json!({"generation": launch.generation});
    let answer = other.post(CLOSE, &body).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    let unknown = json!({"generation": Id::random()});
    let answer = launcher.post(CLOSE, &unknown).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    let answer = launcher.post(CLOSE, &json!({"generation": 1})).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    renewed_until(&renew(&broker, &launch).await, launch.end_before);

    for _ in 0..2 {
        let answer = launcher.post(CLOSE, &body).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    }
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
    let entries = broker.audit_events("proxy_launch_closed").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
}

/// The time that counts is that of the change, not that of the call.
#[tokio::test]
async fn what_ends_while_a_call_waits_gives_nothing() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let answer = delayed(&broker, LEASE, renew(&broker, &launch)).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
    assert_eq!(broker.audit_events("launch_renewed").await.len(), 0);

    let body = launcher.registration(&Id::random());
    let answer = delayed(&broker, 86_400, launcher.post(REGISTER, &body)).await;
    plainly_refused(&answer, StatusCode::FORBIDDEN);
    assert_eq!(stored(&broker).await, [launch.generation.to_string()]);
    assert_eq!(broker.audit_events("launch_registered").await.len(), 1);
}

/// Two apps can choose the same generation. Each closes its own.
#[tokio::test]
async fn a_generation_is_of_one_launcher() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let other = TestLauncher::new(&broker, "other-app", &entries).await;
    let body = launcher.registration(&Id::random());
    let launch = launcher.register_as(&body).await;
    let same = other.register_as(&body).await;
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    renewed_until(&renew(&broker, &same).await, same.end_before);
}

#[tokio::test]
async fn an_app_has_256_live_launches() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let other = TestLauncher::new(&broker, "other-app", &entries).await;
    let first = launcher.register(&Id::random()).await;
    sqlx::query(
        "INSERT INTO proxy_launches (launcher_app, provider, project_label, session_label,
             credential_hash, generation, session_id, project, started, end_before,
             confirmed_before)
         SELECT launcher_app, provider, project_label, session_label,
             encode(sha256(convert_to(n::text, 'UTF8')), 'hex'), md5('generation' || n),
             md5('session' || n), project, started, end_before, confirmed_before
         FROM proxy_launches, generate_series(1, 254) n",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let last = launcher.register(&Id::random()).await;
    let next = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &next).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    // A renewal needs no place, and another app has its own.
    renewed_until(&renew(&broker, &first).await, first.end_before);
    other.register(&Id::random()).await;

    assert_eq!(close(&broker, &last).await.status, StatusCode::NO_CONTENT);
    launcher.register_as(&next).await;
    let after = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &after).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    broker.clock.advance(LEASE);
    launcher.register_as(&after).await;
}

#[tokio::test]
async fn a_restart_of_the_broker_keeps_launches() {
    let broker = TestBroker::new().await;
    let (launch, ended) = {
        let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
        let launch = launcher.register(&Id::random()).await;
        (launch, launcher.register(&Id::random()).await)
    };
    assert_eq!(close(&broker, &ended).await.status, StatusCode::NO_CONTENT);
    let broker = broker.restart().await;
    broker.clock.advance(1);
    renewed_until(&renew(&broker, &launch).await, launch.end_before + 1);
    refused(
        &renew(&broker, &ended).await,
        StatusCode::GONE,
        "launch_over",
    );
}

/// Nothing is registered or renewed that the audit log does not have. A launch ends all the same.
#[tokio::test]
async fn a_launch_needs_the_audit_log_and_its_end_does_not() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let body = launcher.registration(&Id::random());
    broker.clock.advance(60);
    break_audit_log(&broker.state().pool).await;
    for answer in [
        launcher.post(REGISTER, &body).await,
        renew(&broker, &launch).await,
    ] {
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let lease: Vec<(String, i64, i64)> =
        sqlx::query_as("SELECT generation, end_before, confirmed_before FROM proxy_launches")
            .fetch_all(&broker.state().pool)
            .await
            .unwrap();
    let end = launch.end_before;
    assert_eq!(lease, [(launch.generation.to_string(), end, end)]);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
}

/// The database did not say whether the change was made. None is said not to have been.
#[tokio::test]
async fn a_launcher_is_told_what_may_have_been_made() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let body = launcher.registration(&Id::random());
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let generation = json!({"generation": launch.generation});
    for (answer, next) in [
        (launcher.post(REGISTER, &body).await, "a new generation"),
        (renew(&broker, &launch).await, "Renew it again"),
        (launcher.post(CLOSE, &generation).await, "Close it again"),
    ] {
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unconfirmed");
        let said = crate::unconfirmed::error(&answer);
        crate::unconfirmed::assert_unknown(&said);
        assert!(said.contains(next), "{said}");
    }
}

/// Without the time nobody can say that a lease goes on. A launch ends all the same.
#[tokio::test]
async fn an_unusable_clock_gives_no_lease() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    plainly_refused(
        &renew(&broker, &launch).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    broker.clock.set(now);
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
    // Set back to before the launch began, the clock cannot be right.
    broker.clock.set(now - 1);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
    );
    broker.clock.set(FAR_FUTURE);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    broker.clock.set(now);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
}

/// What an agent sends is for an agent's launch, and what an app sends for an app's.
#[tokio::test]
async fn a_body_does_not_choose_whose_launch_it_is() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let of_agent = json!({"protocol": 2, "session": Id::random(), "generation": Id::random(),
        "project": PROJECT, "repository": "example/service", "target": "cluster",
        "goal": "check status"});
    let answer = launcher.post(REGISTER, &of_agent).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    // An agent of any name closes no launch of an app.
    let launch = launcher.register(&Id::random()).await;
    let agent = broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    let body = json!({"generation": launch.generation}).to_string();
    let answer = broker
        .api_signed(&agent, "signing-agent", "POST", CLOSE, body.as_bytes())
        .await;
    plainly_refused(&answer, StatusCode::FORBIDDEN);

    renewed_until(&renew(&broker, &launch).await, launch.end_before);
}
