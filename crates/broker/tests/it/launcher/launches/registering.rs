//! What a launcher can register, and how often.

use serde_json::json;
use ssh_key::Algorithm;
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::{TestBroker, TestLaunch, TestLauncher, TrustedAppKey};
use warden_broker_proto::{AppRole, Id};

use super::{
    CLOSE, LEASE, OTHER_PROJECT, PROJECT, REGISTER, close, commits_in, everything_stored,
    nothing_is_registered, plainly_refused, refused, renew, renewed_until, stored,
};
use crate::common::logs::Logs;
use crate::launcher::{StatusCode, trusted};

#[tokio::test]
async fn a_launcher_registers_an_enrolled_project() {
    let logs = Logs::capture_all();
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
    broker.clock.advance(300);
    renewed_until(&renew(&broker, &launch).await, end + 300);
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
        "generation": launch.generation, "end_before": end + 300});
    assert_eq!(entries, [expected]);
}

#[tokio::test]
async fn a_launch_outside_the_enrolment_or_the_role_is_refused() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let other = TestLauncher::stored(&broker, "other-app", &commits_in(&[OTHER_PROJECT])).await;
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
    trusted(&broker, &screen, AppRole::ApprovalScreen).await;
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
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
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
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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

/// Two apps can choose the same generation. Each closes its own.
#[tokio::test]
async fn a_generation_is_of_one_launcher() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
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
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
    let first = launcher.register(&Id::random()).await;
    sqlx::query(
        "INSERT INTO proxy_launches (launcher_app, provider, project_label, session_label,
             credential_hash, generation, session_id, project, started, end_before,
             confirmed_before, is_open)
         SELECT launcher_app, provider, project_label, session_label,
             encode(sha256(convert_to(n::text, 'UTF8')), 'hex'), md5('generation' || n),
             md5('session' || n), project, started, end_before, confirmed_before, is_open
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

/// What an agent sends is for an agent's launch, and what an app sends for an app's.
#[tokio::test]
async fn a_body_does_not_choose_whose_launch_it_is() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
