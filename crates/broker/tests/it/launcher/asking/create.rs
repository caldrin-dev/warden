//! A described call that is asked for waits for the owner, once and within limits.

use std::time::Duration;

use warden_broker::testkit::{TestCall, hold_write_lock};
use warden_broker_proto::launch::call::{CreateCall, Decided};
use warden_broker_proto::{Id as RequestId, Window};

use super::super::launches::renew;
use super::super::{AGENT, delayed};
use super::*;

mod at_once;

mod watching;

const CREATE: &str = "/v1/launch/create";

/// Calls of one launch that may wait at once.
const WAITING: usize = 8;

/// Calls that one app may ask for in a minute.
const IN_A_MINUTE: usize = 128;

/// That `project` may ask for `right` on `repository`.
fn may_ask(project: &str, repository: &str, right: &str) -> Value {
    json!({"project": project, "repository": repository, "repository_id": 1001,
           "permission": {"kind": "github", "right": right}})
}

/// A broker's launcher `name` whose project may write the issues of `example/service`, and one
/// launch of it.
async fn with_calls<'a>(broker: &'a TestBroker, name: &str) -> (TestLauncher<'a>, TestLaunch) {
    let github = warden_broker::testkit::github_app_key().0;
    broker.backend.set_github_app(Some(github));
    let entries = json!([may_ask(PROJECT, "example/service", "issues:write")]);
    let launcher = TestLauncher::stored(broker, name, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// What creates an issue called `title`.
fn issue(title: &str) -> Value {
    let body = json!({ "title": title }).to_string();
    github_payload("POST", ISSUES, "", &body)
}

async fn create(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> TestResponse {
    launch.post(broker, CREATE, &json!(asked)).await
}

/// Ask for a new call by `launch`.
async fn create_new(broker: &TestBroker, launch: &TestLaunch) -> TestResponse {
    let asked = launch.asking(broker, &issue("a new one")).await;
    create(broker, launch, &asked).await
}

/// The operation, the request and the end of the call that waits by `answer`.
#[track_caller]
fn waiting(answer: &TestResponse) -> (Id, RequestId, i64) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let Ok(Decided::Waiting {
        operation,
        request,
        expires_at,
        ..
    }) = serde_json::from_value(answer.json())
    else {
        panic!("it does not wait: {}", answer.body);
    };
    (operation, request, expires_at)
}

/// Wait until the owner's phone rang `count` times in all.
async fn until_rung(broker: &TestBroker, count: usize) {
    within_hang(
        "the phone of the owner",
        broker.capture.wait_for_rings(count),
    )
    .await;
    assert_eq!(broker.capture.rung().len(), count);
}

/// What a refused call must leave as it is.
#[derive(Debug, PartialEq)]
struct Left {
    requests: i64,
    rung: usize,
    backend_reads: usize,
}

async fn left(broker: &TestBroker) -> Left {
    Left {
        requests: requests(broker).await,
        rung: broker.capture.rung().len(),
        backend_reads: broker.backend.github_app_reads(),
    }
}

/// The entries for refused calls.
async fn refusals(broker: &TestBroker) -> Vec<Value> {
    let mut entries = audited(broker).await;
    entries.retain(|entry| entry["event"]["type"] == "calls_refused");
    entries
        .into_iter()
        .map(|entry| entry["event"].clone())
        .collect()
}

#[tokio::test]
async fn a_described_call_waits_and_rings_once() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let rung = broker.capture.rung().len();
    let asked = launch.asking(&broker, &issue("a title")).await;
    let first = create(&broker, &launch, &asked).await;
    let (_, request, expires_at) = waiting(&first);
    assert_eq!(expires_at, launch.end_before);
    until_rung(&broker, rung + 1).await;

    let (agent, app, status, body): (String, String, String, String) =
        sqlx::query_as("SELECT agent, launcher_app, status, body FROM requests WHERE id = $1")
            .bind(request.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    let id = launcher.id().await;
    assert_eq!(agent, format!("launcher:{id}"));
    assert_eq!((app.as_str(), status.as_str()), (id.as_str(), "pending"));
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["goal"], "fix the build");
    assert_eq!(body.get("session"), None);
    assert_eq!(body.get("link"), None);
    // The broker's own word, not that of the call.
    let access = &body["access"];
    assert_eq!(access["app"], json!(id));
    assert_eq!(access["project"], PROJECT);
    assert_eq!(access["project_label"], "service");
    assert_eq!(access["repository_id"], 1001);
    assert_eq!(access["session"], json!(launch.session));
    assert_eq!(access["generation"], json!(launch.generation));

    let fingerprint: String = sqlx::query_scalar("SELECT fingerprint FROM requests WHERE id = $1")
        .bind(request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(first.json()["fingerprint"], json!(fingerprint));

    let entries = audited(&broker).await;
    let created = &entries.last().unwrap()["event"];
    assert_eq!(created["type"], "request_created");
    let of_app = entries.iter().map(|entry| &entry["event"]);
    let of_app =
        of_app.filter(|event| event["type"] == "request_created" && event["agent"] == "desk-app");
    assert_eq!(of_app.count(), 1);
    assert_eq!(created["id"], json!(request));
    assert_eq!(created["agent"], "desk-app");
    assert_eq!(created["app_id"], json!(id));

    let again = create(&broker, &launch, &asked).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.json(), first.json());
    assert_eq!(audited(&broker).await, entries);
    assert_eq!(broker.capture.rung().len(), rung + 1);
}

#[tokio::test]
async fn a_call_outside_what_the_project_may_ask_asks_nobody() {
    let broker = TestBroker::new().await;
    let (launcher, _) = with_calls(&broker, "desk-app").await;
    let mut of_other = may_ask(OTHER_PROJECT, "example/other", "issues:write");
    of_other["repository_id"] = json!(1002);
    let of_this = may_ask(PROJECT, "example/service", "issues:write");
    launcher.enrol(&json!([of_this, of_other])).await;
    let launch = launcher.register(&Id::random()).await;
    let before = left(&broker).await;
    let pull = json!({"title": "t", "head": "topic", "base": "main"}).to_string();
    let elsewhere = |repository: &str| {
        let path = format!("/repos/{repository}/issues");
        let mut payload = github_payload("POST", &path, "", r#"{"title":"t"}"#);
        payload["repository"] = json!(repository);
        payload
    };
    for (what, payload) in [
        ("another level", github_payload("GET", ISSUES, "", "")),
        (
            "another right",
            github_payload("POST", "/repos/example/service/pulls", "", &pull),
        ),
        ("a repository of no project", elsewhere("example/third")),
        ("one of another project", elsewhere("example/other")),
    ] {
        let asked = launch.asking(&broker, &payload).await;
        let answer = create(&broker, &launch, &asked).await;
        assert_eq!(answer.status, StatusCode::OK, "{what}: {}", answer.body);
        let expected = json!({"status": "refused", "reason": "not_enrolled"});
        assert_eq!(answer.json(), expected, "{what}");
    }
    assert_eq!(left(&broker).await, before);
    // The first of them. The rest are counted.
    let app_id = launcher.id().await;
    let entry = json!({"type": "calls_refused", "app_id": app_id, "app": "desk-app",
                       "not_enrolled": 1, "waiting": 0, "room": 0, "lookups": 0, "rate": 0});
    assert_eq!(refusals(&broker).await, [entry]);
}

#[tokio::test]
async fn a_nonce_is_worth_one_call() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let asked = launch.asking(&broker, &issue("a title")).await;
    let first = create(&broker, &launch, &asked).await;
    let (_, _, expires_at) = waiting(&first);

    let mut other = launch.asking(&broker, &issue("another title")).await;
    other.nonce = asked.nonce.clone();
    let answer = create(&broker, &launch, &other).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    let second = launcher.register(&Id::random()).await;
    let mut same = asked.clone();
    same.generation = second.generation.clone();
    let answer = create(&broker, &second, &same).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(create(&broker, &launch, &asked).await.json(), first.json());

    // Once it does not wait any more, the nonce is used up. The launch was renewed meanwhile, which
    // does not have the call wait for longer.
    broker.clock.advance(LEASE - 1);
    assert_eq!(renew(&broker, &launch).await.status, StatusCode::OK);
    assert_eq!(create(&broker, &launch, &asked).await.json(), first.json());
    broker.clock.advance(1);
    assert!(broker.clock.now() >= expires_at);
    let answer = create(&broker, &launch, &asked).await;
    refused(&answer, StatusCode::CONFLICT, "decided");
    waiting(&create_new(&broker, &launch).await);
}

/// Whichever is stored first, both are told of the same call.
#[tokio::test]
async fn a_call_that_is_asked_for_twice_at_once_is_one() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let asked = launch.asking(&broker, &issue("a title")).await;
    let before = left(&broker).await;
    let lock = hold_write_lock(&broker.state().pool).await;
    // Both have looked for the nonce by then, and neither can store its call.
    let release = async {
        within_hang("both calls", async {
            while broker.backend.github_app_reads() < before.backend_reads + 2 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        lock.commit().await.unwrap();
    };
    let (one, two, ()) = tokio::join!(
        create(&broker, &launch, &asked),
        create(&broker, &launch, &asked),
        release
    );
    assert_eq!(waiting(&one), waiting(&two));
    assert_eq!(requests(&broker).await, before.requests + 1);
    until_rung(&broker, before.rung + 1).await;
    assert_eq!(refusals(&broker).await, Vec::<Value>::new());
}

#[tokio::test]
async fn one_launch_cannot_use_up_the_places() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let second = launcher.register(&Id::random()).await;
    let rung = broker.capture.rung().len();
    for _ in 0..WAITING {
        waiting(&create_new(&broker, &launch).await);
    }
    until_rung(&broker, rung + WAITING).await;
    let (stored, reads) = (requests(&broker).await, broker.backend.github_app_reads());
    for _ in 0..2 {
        let answer = create_new(&broker, &launch).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    assert_eq!(requests(&broker).await, stored);
    assert_eq!(broker.backend.github_app_reads(), reads);
    let refused = refusals(&broker).await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["waiting"], 1);

    waiting(&create_new(&broker, &second).await);
    // An agent has its places, whatever apps hold.
    let screen = TrustedAppKey::new(&broker, "screen-app");
    let ask = screen.ask(AppRole::ApprovalScreen, Window::H1);
    broker.create_request(AGENT, ask).await;
}

/// Store `count` more calls as `request`, which is over: of its app, and as old.
async fn copy(broker: &TestBroker, request: &RequestId, count: usize) {
    let copied = sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
             status, created_at, expires_at, decided_at, ended_by, launcher_app, call_nonce,
             call_description)
         SELECT md5('copy' || n), agent, fingerprint, 'copy' || n, body, 'copy' || n, status,
             created_at, expires_at, decided_at, ended_by, launcher_app, md5('nonce' || n),
             call_description
         FROM requests, generate_series(1, $2) n WHERE id = $1 AND status = 'cancelled'",
    )
    .bind(request.as_str())
    .bind(i32::try_from(count).unwrap())
    .execute(broker.operator())
    .await
    .unwrap();
    assert_eq!(copied.rows_affected(), u64::try_from(count).unwrap());
}

#[tokio::test]
async fn an_app_can_ask_for_so_many_calls_in_a_minute() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (launcher, _) = with_calls(&broker, "desk-app").await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let mut last = None;
    for _ in 0..2 {
        let launch = launcher.register(&Id::random()).await;
        for _ in 0..WAITING {
            last = Some(waiting(&create_new(&broker, &launch).await).1);
        }
        // Its calls wait no more, and count all the same.
        let end = json!({"generation": launch.generation});
        let answer = launch.post(&broker, "/v1/launch/close", &end).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    }
    copy(&broker, &last.unwrap(), IN_A_MINUTE - 2 * WAITING - 1).await;
    // The last one that it can ask for.
    let launch = launcher.register(&Id::random()).await;
    waiting(&create_new(&broker, &launch).await);
    let launch = launcher.register(&Id::random()).await;
    let stored = requests(&broker).await;
    let answer = create_new(&broker, &launch).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(requests(&broker).await, stored);
    assert_eq!(refusals(&broker).await[0]["rate"], 1);

    waiting(&create_new(&broker, &other).await);
    broker.clock.advance(60);
    waiting(&create_new(&broker, &launch).await);
}

#[tokio::test]
async fn a_launch_that_is_over_asks_for_nothing() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let closed = launcher.register(&Id::random()).await;
    let asked = closed.asking(&broker, &issue("a title")).await;
    let before = left(&broker).await;
    let end = json!({"generation": closed.generation});
    let answer = closed.post(&broker, "/v1/launch/close", &end).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let answer = create(&broker, &closed, &asked).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    assert_eq!(left(&broker).await, before);

    // It ends while the call waits to be stored.
    let asked = launch.asking(&broker, &issue("a title")).await;
    let answer = delayed(&broker, LEASE, create(&broker, &launch, &asked)).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    let answer = create(&broker, &launch, &asked).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    assert_eq!(requests(&broker).await, before.requests);
    assert_eq!(broker.capture.rung().len(), before.rung);
    assert!(!broker.holds_calls());
}

/// What the app says of a call must be what the broker says of it.
#[tokio::test]
async fn a_call_that_was_not_described_is_refused() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let asked = json!(launch.asking(&broker, &issue("a title")).await);
    let (before, entries) = (left(&broker).await, audited(&broker).await);
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut asked = asked.clone();
        change(&mut asked);
        asked
    };
    let (bad, forbidden) = (StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN);
    for (body, status, code) in [
        (json!({}), bad, "invalid"),
        (
            changed(&|asked| asked["project_label"] = json!("mine")),
            bad,
            "invalid",
        ),
        (
            changed(&|asked| asked["accept"] = json!("application/json")),
            bad,
            "invalid",
        ),
        (
            changed(&|asked| asked["nonce"] = json!(launch.session)),
            bad,
            "invalid",
        ),
        (
            changed(&|asked| asked["nonce"] = json!(launch.generation)),
            bad,
            "invalid",
        ),
        (
            changed(&|asked| asked["generation"] = json!(Id::random())),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            changed(&|asked| asked["call"]["right"] = json!("issues:read")),
            forbidden,
            "denied",
        ),
        (
            changed(&|asked| asked["repository"] = json!("example/other")),
            forbidden,
            "denied",
        ),
        (
            changed(&|asked| asked["nonce"] = json!("n".repeat(64 * 1024))),
            bad,
            "invalid",
        ),
    ] {
        let answer = launch.post(&broker, CREATE, &body).await;
        refused(&answer, status, code);
    }
    // The key of the app is not the credential of its launch.
    let answer = launcher.post(CREATE, &asked).await;
    assert!(answer.status.is_client_error(), "{}", answer.body);
    assert_eq!(left(&broker).await, before);
    assert_eq!(audited(&broker).await, entries);
    let answer = launch.post(&broker, CREATE, &asked).await;
    waiting(&answer);
}

#[tokio::test]
async fn a_call_that_failed_can_be_asked_for_again() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let asked = launch.asking(&broker, &issue("a title")).await;
    let before = left(&broker).await;
    broker.backend.set_github_app_outage(Some("no backend"));
    let answer = create(&broker, &launch, &asked).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    assert!(!answer.body.contains("no backend"), "{}", answer.body);
    assert_eq!(requests(&broker).await, before.requests);
    assert!(!broker.holds_calls());
    broker.backend.set_github_app_outage(None);
    waiting(&create(&broker, &launch, &asked).await);
    until_rung(&broker, before.rung + 1).await;
}

/// No call can be made then, and asking again changes nothing, so the app is not told to.
#[tokio::test]
async fn a_broker_without_a_github_app_says_so() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let before = left(&broker).await;
    broker.backend.set_github_app(None);
    let answer = create_new(&broker, &launch).await;
    refused(&answer, StatusCode::BAD_REQUEST, "not_configured");
    let said = warden_broker_proto::github_token::NOT_CONFIGURED;
    assert_eq!(answer.json()["error"], said);
    assert_eq!(requests(&broker).await, before.requests);
    assert_eq!(broker.capture.rung().len(), before.rung);
    assert!(!broker.holds_calls());
}

/// The owner is not shown in which form GitHub answers, so the app cannot choose it.
#[tokio::test]
async fn a_call_for_another_answer_than_json_is_not_described() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let mut payload = github_payload("GET", "/repos/example/service/pulls/1", "", "");
    for accept in ["", "application/json", "application/vnd.github+json"] {
        payload["accept"] = json!(accept);
        let answer = launch.describe(&broker, &payload).await;
        assert_eq!(answer.status, StatusCode::OK, "{accept}: {}", answer.body);
    }
    for accept in ["application/vnd.github.diff", "text/html"] {
        payload["accept"] = json!(accept);
        let answer = launch.describe(&broker, &payload).await;
        refused(&answer, StatusCode::BAD_REQUEST, "media_type");
    }
    // The same fields without their names.
    for accept in ["application/vnd.github.diff", ""] {
        let path = "/repos/example/service/pulls/1";
        let list = json!(["example/service", "GET", path, "", accept, ""]);
        let answer = launch.describe(&broker, &list).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
}
