//! How a launcher asks for a call: the broker first describes it from the bytes that make it.

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{Request, header};
use futures_util::{FutureExt as _, StreamExt as _, stream};
use serde_json::{Value, json};
use ssh_key::Algorithm;
use tokio::sync::Notify;
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    TEST_OWNER, TestBroker, TestLaunch, TestLauncher, TestResponse, TrustedAppKey, github_payload,
};
use warden_broker_proto::launch::call::{Call, Shown};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::{AppRole, Id};

use super::launches::{LEASE, OTHER_PROJECT, PROJECT, commits_in, refused};
use super::{StatusCode, trust};

const DESCRIBE: &str = "/v1/launch/describe";
const CLASSIFY: &str = "/v1/delegate/classify";
const ISSUES: &str = "/repos/example/service/issues";

/// The most bytes of a payload.
const PAYLOAD_LIMIT: usize = 2 * 1024 * 1024;

/// A broker with the launcher `desk-app` for [`PROJECT`].
async fn with_launch(broker: &TestBroker) -> (TestLauncher<'_>, TestLaunch) {
    let launcher = TestLauncher::new(broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// Send exactly `body` to be described.
async fn describe_raw(broker: &TestBroker, launch: &TestLaunch, body: Body) -> TestResponse {
    let mut request = launch.call("POST", DESCRIBE, &json!({}));
    *request.body_mut() = body;
    broker.api_send(request).await
}

/// Send exactly `body` to be classified for the delegate whose bearer is `delegate`.
async fn classify_raw(broker: &TestBroker, delegate: &str, body: Body) -> TestResponse {
    let request = Request::post(CLASSIFY)
        .header("Tailscale-User-Login", TEST_OWNER)
        .header(header::AUTHORIZATION, format!("Bearer {delegate}"))
        .body(body)
        .unwrap();
    broker.api_send(request).await
}

#[tokio::test]
async fn a_call_is_described_as_a_delegates_is_classified() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_launch(&broker).await;
    let delegate = broker.add_delegate("controller").await;
    let comment = json!({
        "query": "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
        "variables": {"input": {"subjectId": "I_one", "body": "done"}},
    })
    .to_string();
    for (method, path, query, body, right) in [
        ("GET", ISSUES, "state=open&per_page=5", "", "issues:read"),
        ("GET", "/repos/example/service", "", "", "metadata:read"),
        ("POST", ISSUES, "", r#"{"title":"t"}"#, "issues:write"),
        (
            "POST",
            "/graphql",
            "",
            comment.as_str(),
            "issues:write,pull_requests:read",
        ),
    ] {
        let payload = github_payload(method, path, query, body);
        let bytes = payload.to_string();
        let classified = classify_raw(&broker, &delegate, bytes.clone().into()).await;
        assert_eq!(classified.status, StatusCode::OK, "{method} {path}");
        let described = launch.describe(&broker, &payload).await;
        assert_eq!(described.status, StatusCode::OK, "{}", described.body);

        let (classified, described) = (classified.json(), described.json());
        let fields: Vec<_> = described.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["call", "digest", "repository"]);
        assert_eq!(described["repository"], classified["repository"]);
        assert_eq!(described["digest"], classified["digest"]);
        assert_eq!(described["digest"], json!(Digest::of(bytes.as_bytes())));
        let call = &described["call"];
        for field in ["kind", "method", "path", "right"] {
            assert_eq!(call[field], classified["action"][field], "{field}");
        }
        assert_eq!(call["right"], right);
        assert_eq!(call["query"], query);
    }
}

/// What the app is told has the status of the delegate's answer, and its reason as the code.
#[tokio::test]
async fn what_is_not_classified_is_not_described() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_launch(&broker).await;
    let delegate = broker.add_delegate("controller").await;
    let issue = r#"{"title":"t"}"#;
    let changed = |field: &str, value: Value| {
        let mut payload = github_payload("POST", ISSUES, "", issue);
        payload[field] = value;
        payload.to_string()
    };
    let twice = r#"{"repository":"example/service","method":"GET","method":"GET","path":"/repos/example/service"}"#;
    let hooks = "/repos/example/service/hooks";
    for (what, body, reason) in [
        ("no JSON", "{".to_owned(), "invalid"),
        ("no body", String::new(), "invalid"),
        (
            "a right of the app's own",
            changed("right", json!("issues:read")),
            "invalid",
        ),
        ("a field twice", twice.to_owned(), "invalid"),
        ("no base64", changed("body_b64", json!("*")), "invalid"),
        ("an unknown route", changed("path", json!(hooks)), "denied"),
        (
            "an empty segment",
            changed("path", json!("/repos/example/service//issues")),
            "denied",
        ),
        (
            "a dot segment",
            changed("path", json!("/repos/example/service/../service/issues")),
            "denied",
        ),
        (
            "another repository",
            changed("repository", json!("example/other")),
            "denied",
        ),
        (
            "a method for another right",
            changed("method", json!("DELETE")),
            "denied",
        ),
        (
            "an unknown parameter",
            github_payload("GET", ISSUES, "access=1", "").to_string(),
            "denied",
        ),
        (
            "an unknown media type",
            changed("accept", json!("text/html")),
            "denied",
        ),
    ] {
        let classified = classify_raw(&broker, &delegate, body.clone().into()).await;
        assert_eq!(classified.json(), json!({"error": reason}), "{what}");
        let described = describe_raw(&broker, &launch, body.into()).await;
        refused(&described, classified.status, reason);
    }
}

/// A payload up to the limit is read, and one byte more is refused unread.
#[tokio::test]
async fn a_payload_has_a_limit() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_launch(&broker).await;
    let mut body = github_payload("GET", ISSUES, "", "").to_string();
    body.push_str(&" ".repeat(PAYLOAD_LIMIT - body.len()));
    let answer = describe_raw(&broker, &launch, body.clone().into()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    body.push(' ');
    let answer = describe_raw(&broker, &launch, body.into()).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
}

/// Payloads that are never sent to their end hold only so much memory.
#[tokio::test]
async fn payloads_that_are_read_at_once_have_a_limit() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_launch(&broker).await;
    let mut reading = Vec::new();
    for _ in 0..4 {
        let is_read = Arc::new(Notify::new());
        let told = Arc::clone(&is_read);
        let endless = stream::once(async move { told.notify_one() })
            .flat_map(|()| stream::pending::<Result<Bytes, Infallible>>());
        let mut answer = describe_raw(&broker, &launch, Body::from_stream(endless)).boxed();
        within_hang("a payload being read", async {
            tokio::select! {
                answer = &mut answer => panic!("it was answered: {}", answer.body),
                () = is_read.notified() => {}
            }
        })
        .await;
        reading.push(answer);
    }
    let payload = github_payload("GET", ISSUES, "", "");
    let answer = launch.describe(&broker, &payload).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    // Whoever gives up makes room.
    reading.pop();
    let answer = launch.describe(&broker, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// The answer is what `create` takes, also of a body that has no text to show.
#[tokio::test]
async fn a_body_that_cannot_be_shown_is_described_by_size_and_hash() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_launch(&broker).await;
    let hiding = "{\"title\":\"one\u{200b}two\"}";
    let long = json!({"title": "t", "body": "long ".repeat(2_000)}).to_string();
    for (sent, is_shown) in [
        (r#"{"title":"one two"}"#, true),
        (hiding, false),
        (&long, false),
    ] {
        let payload = github_payload("POST", ISSUES, "", sent);
        let asked = launch.asking(&broker, &payload).await;
        assert_eq!(asked.generation, launch.generation);
        assert_eq!(asked.repository.as_str(), "example/service");
        let Call::Github { body, .. } = asked.call;
        assert_eq!(body.text.is_some(), is_shown, "{} bytes", body.bytes);
        // Its fields are in the order in which they are sent.
        let sent: Value = serde_json::from_str(sent).unwrap();
        assert!(body == Shown::of(sent.to_string().as_bytes()));
    }
}

/// Who calls is looked at before the payload.
#[tokio::test]
async fn only_a_live_launch_has_a_call_described() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_launch(&broker).await;
    let screen = TrustedAppKey::new(&broker, "screen-app");
    trust(&broker, &screen, AppRole::ApprovalScreen).await;
    let signer = broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    let bearer = broker.add_agent("other-agent").await;
    let payload = github_payload("GET", ISSUES, "", "");
    for body in [payload.to_string(), "{".to_owned()] {
        for (key, name) in [
            (&launcher.app.key, "desk-app"),
            (&screen.key, "screen-app"),
            (&signer, "signing-agent"),
        ] {
            let answer = broker
                .api_signed(key, name, "POST", DESCRIBE, body.as_bytes())
                .await;
            refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let mut request = launch.call("POST", DESCRIBE, &json!({}));
        *request.body_mut() = body.into();
        let agent = format!("Bearer {bearer}").parse().unwrap();
        request.headers_mut().insert(header::AUTHORIZATION, agent);
        let answer = broker.api_send(request).await;
        refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
    }

    launcher.enrol(&commits_in(&[OTHER_PROJECT])).await;
    let answer = launch.describe(&broker, &payload).await;
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    launcher.enrol(&commits_in(&[PROJECT])).await;

    let closed = launcher.register(&Id::random()).await;
    let end = json!({"generation": closed.generation});
    let answer = closed.post(&broker, "/v1/launch/close", &end).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let answer = closed.describe(&broker, &payload).await;
    refused(&answer, StatusCode::GONE, "launch_over");

    let removed = launcher.register(&Id::random()).await;
    broker.clock.advance(LEASE - 1);
    let answer = launch.describe(&broker, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    broker.clock.advance(1);
    let answer = launch.describe(&broker, &payload).await;
    refused(&answer, StatusCode::GONE, "launch_over");

    let (pool, now) = (&broker.state().pool, broker.clock.now());
    let app = "desk-app".parse().unwrap();
    remove_app(pool, &app, None, now).await.unwrap();
    let answer = removed.describe(&broker, &payload).await;
    refused(&answer, StatusCode::GONE, "launch_over");
}

/// Every audit entry but those of notifications, which arrive on their own time.
async fn audited(broker: &TestBroker) -> Vec<Value> {
    let mut entries = broker.audit_entries().await;
    entries.retain(|entry| entry["event"]["type"] != "notified");
    entries
}

async fn requests(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM requests")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn describing_a_call_leaves_nothing_behind() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_launch(&broker).await;
    let before = (audited(&broker).await, requests(&broker).await);
    let reads = broker.backend.policy_reads();
    let payload = github_payload("POST", ISSUES, "", r#"{"title":"t"}"#);
    let first = launch.describe(&broker, &payload).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let again = launch.describe(&broker, &payload).await;
    assert_eq!(again.json(), first.json());
    let unknown = github_payload("GET", "/repos/example/service/hooks", "", "");
    let answer = launch.describe(&broker, &unknown).await;
    refused(&answer, StatusCode::FORBIDDEN, "denied");
    assert_eq!((audited(&broker).await, requests(&broker).await), before);
    assert_eq!(broker.backend.policy_reads(), reads);
}
