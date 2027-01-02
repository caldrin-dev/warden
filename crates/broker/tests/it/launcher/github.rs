//! A call of GitHub that the owner approved is sent: once, exactly as it was shown, by a credential
//! that the broker mints for it and keeps.

use std::iter;

use axum::body::Body;
use axum::http::{Request, header};
use futures_util::future::join_all;
use serde_json::{Value, json};
use sqlx::Row as _;

use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::token_answer;
use warden_broker::testkit::upstream::{Received, Scripted};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    CapturingNotifier, CopiedCall, HeldCall, HttpsUpstream, TestBroker, TestLaunch, TestLauncher,
    TestResponse, github_app_key, github_payload,
};
use warden_broker_proto::launch::LIVE_SECS;
use warden_broker_proto::launch::call::{CreateCall, Decided};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::{Id, Window};

use super::StatusCode;
use super::launches::{PROJECT, refused};
use crate::native::github::{TOKEN as MINTED, api_of};

pub(super) mod approver;
pub(super) mod busy;
mod ended;
pub(super) mod held;
mod hidden;
mod logs;
mod under_way;
mod unprepared;
mod unrecorded;

pub(super) const ISSUES: &str = "/repos/example/service/issues";
pub(super) const REPOSITORY: &str = "example/service";
const MINT: &str = "/access_tokens";

/// A broker whose GitHub is `upstream`, where an app may use `per_hour` calls.
pub(super) async fn at_github(per_hour: u32) -> (TestBroker, HttpsUpstream) {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::with_github(api_of(&upstream), per_hour).await;
    broker.backend.set_github_app(Some(github_app_key().0));
    (broker, upstream)
}

/// What a project is enrolled for: each of `rights` on [`REPOSITORY`].
pub(super) fn may(rights: &[&str]) -> Value {
    let entries = rights.iter().map(|right| {
        json!({"project": PROJECT, "repository": REPOSITORY, "repository_id": 1001,
               "permission": {"kind": "github", "right": right}})
    });
    entries.collect()
}

/// The launcher `name` whose project may use `rights`, and one launch of it.
pub(super) async fn launcher<'a>(
    broker: &'a TestBroker,
    name: &str,
    rights: &[&str],
) -> (TestLauncher<'a>, TestLaunch) {
    let launcher = TestLauncher::stored(broker, name, &may(rights)).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// What reads the open issues.
fn reading() -> Value {
    github_payload("GET", ISSUES, "state=open&per_page=5", "")
}

/// What creates an issue called `title`.
pub(super) fn issue(title: &str) -> Value {
    let body = json!({ "title": title }).to_string();
    github_payload("POST", ISSUES, "", &body)
}

/// Comments by GraphQL, which needs two rights.
pub(super) fn comment() -> Value {
    let body = json!({
        "query": "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
        "variables": {"input": {"subjectId": "I_one", "body": "done"}},
    });
    github_payload("POST", "/graphql", "", &body.to_string())
}

/// Ask for `asked`, which then waits. Returns its operation and the owner's link.
pub(super) async fn wait_for_owner(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
) -> (Id, String) {
    let before = broker.capture.rung().len();
    let body = json!(asked);
    let answer = launch.post(broker, "/v1/launch/create", &body).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let Ok(Decided::Waiting { operation, .. }) = serde_json::from_value(answer.json()) else {
        panic!("it does not wait: {}", answer.body);
    };
    within_hang(
        "the phone of the owner",
        broker.capture.wait_for_rings(before + 1),
    )
    .await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    (operation, link)
}

pub(super) async fn approve(broker: &TestBroker, link: &str) {
    let answer = broker.approve(link, Window::M15).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// The operation of `asked`, which the owner approved.
pub(super) async fn approved_as(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
) -> Id {
    let (operation, link) = wait_for_owner(broker, launch, asked).await;
    approve(broker, &link).await;
    assert_eq!(told(broker, launch, &operation).await["status"], "approved");
    operation
}

/// As [`approved_as`], for calls that wait together. Returns their operations in the same order.
pub(super) async fn approved_at_once(
    broker: &TestBroker,
    calls: &[(&TestLaunch, CreateCall)],
) -> Vec<Id> {
    let before = broker.capture.rung().len();
    let asked = calls.iter().map(async |(launch, asked)| {
        let answer = launch
            .post(broker, "/v1/launch/create", &json!(asked))
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        match serde_json::from_value(answer.json()) {
            Ok(Decided::Waiting { operation, .. }) => operation,
            _ => panic!("it does not wait: {}", answer.body),
        }
    });
    let asked = join_all(asked).await;
    let rings = broker.capture.wait_for_rings(before + calls.len());
    within_hang("the phone of the owner", rings).await;
    for bell in &broker.capture.rung()[before..] {
        let link = CapturingNotifier::token(bell);
        approve(broker, &link).await;
    }
    let told = calls
        .iter()
        .zip(asked)
        .map(async |((launch, _), operation)| {
            let status = told(broker, launch, &operation).await;
            assert_eq!(status["status"], "approved", "{status}");
            operation
        });
    join_all(told).await
}

/// The operation of a call for each of `by`, an app and its launch, all of which do what `asked` says.
/// That is the call of the first. The owner approved it, and the others are copies of it.
pub(super) async fn approved_for_each(
    broker: &TestBroker,
    by: &[(&TestLauncher<'_>, &TestLaunch)],
    asked: &CreateCall,
) -> Vec<Id> {
    let ((_, launch), others) = by.split_first().unwrap();
    let (operation, link) = wait_for_owner(broker, launch, asked).await;
    let original = waiting_call(broker, launch, &operation).await;
    approve(broker, &link).await;
    let others = others.iter().map(|(launcher, launch)| CopiedCall {
        launcher,
        launch,
        approver: None,
    });
    let others: Vec<_> = others.collect();
    let copies = broker.copies_of_call(&original, &others).await;
    let copies = copies.into_iter().map(|copy| copy.operation);
    iter::once(operation).chain(copies).collect()
}

/// The operation of the call that `payload` makes, which its app described truly and the owner
/// approved.
async fn approved(broker: &TestBroker, launch: &TestLaunch, payload: &Value) -> Id {
    let asked = launch.asking(broker, payload).await;
    approved_as(broker, launch, &asked).await
}

/// What `launch` is told of `operation`.
pub(super) async fn told(broker: &TestBroker, launch: &TestLaunch, operation: &Id) -> Value {
    let named = json!({"generation": launch.generation, "operation": operation});
    let answer = launch.post(broker, "/v1/launch/status", &named).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

/// The call `operation` of `launch`, which waits for the owner, for copies of it.
pub(super) async fn waiting_call(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
) -> HeldCall {
    let request = told(broker, launch, operation).await["request"].clone();
    broker.held_call(&serde_json::from_value(request).unwrap())
}

/// Hand over exactly `bytes` as those of `operation`, by `launch`.
pub(super) async fn hand_over(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &str,
    bytes: Vec<u8>,
) -> TestResponse {
    let request = handing_over(launch, operation, Body::from(bytes));
    broker.api_send(request).await
}

/// What hands over `bytes` as those of `operation`, by `launch`.
pub(super) fn handing_over(launch: &TestLaunch, operation: &str, bytes: Body) -> Request<Body> {
    let path = format!("/v1/launch/use/{operation}");
    let mut request = launch.call("POST", &path, &json!({}));
    let octets = "application/octet-stream".parse().unwrap();
    request.headers_mut().insert(header::CONTENT_TYPE, octets);
    *request.body_mut() = bytes;
    request
}

pub(super) async fn use_call(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    payload: &Value,
) -> TestResponse {
    let bytes = payload.to_string().into_bytes();
    hand_over(broker, launch, operation.as_str(), bytes).await
}

/// Have the next mint give a credential for `permissions` on [`REPOSITORY`].
pub(super) fn mints(broker: &TestBroker, upstream: &HttpsUpstream, permissions: &[(&str, &str)]) {
    upstream.script_github_token(minted(broker, permissions));
}

pub(super) fn minted(broker: &TestBroker, permissions: &[(&str, &str)]) -> Scripted {
    let ends = broker.clock.now() + 3_600;
    token_answer(MINTED, ends, &[(1001, REPOSITORY)], permissions, "selected")
}

pub(super) fn is_call(request: &Received) -> bool {
    !request.path_and_query.ends_with(MINT)
}

/// What GitHub got beside the mints.
pub(super) fn calls(upstream: &HttpsUpstream) -> Vec<Received> {
    let mut received = upstream.received();
    received.retain(is_call);
    received
}

/// What the audit log says became of the call of `operation`, after its approval, and of which app.
async fn became(broker: &TestBroker, operation: &Id) -> Vec<(String, Value)> {
    let entries = broker.audit_events("proxy_operation").await;
    let of_it = entries
        .iter()
        .filter(|entry| entry["operation"] == json!(operation));
    let changes = of_it.map(|entry| {
        let outcome = entry["outcome"].as_str().unwrap().to_owned();
        (outcome, entry["principal"].clone())
    });
    changes.filter(|(what, _)| what != "approved").collect()
}

/// That nothing was sent to GitHub at all, and the approval of `operation` can still be used.
async fn kept(
    what: &str,
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    operation: &Id,
) {
    assert!(upstream.received().is_empty(), "{what}");
    let status = told(broker, launch, operation).await;
    assert_eq!(status["status"], "approved", "{what}");
    assert_eq!(became(broker, operation).await, [], "{what}");
}

#[tokio::test]
async fn an_approved_call_is_sent_once() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, "desk-app", &["issues:read"]).await;
    let payload = reading();
    let operation = approved(&broker, &launch, &payload).await;
    mints(&broker, &upstream, &[("issues", "read")]);
    let path = format!("{ISSUES}?state=open&per_page=5");
    let next = "<https://api.github.com/repos/example/service/issues?page=2>; rel=\"next\"";
    let found = Scripted::with_body(200, format!("[\"{MINTED}\"]"))
        .header("link", next)
        .header("set-cookie", "unwanted=1");
    upstream.script_route(&path, found);

    let answer = use_call(&broker, &launch, &operation, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let reply = answer.json();
    let fields: Vec<_> = reply.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["body_b64", "headers", "redactions", "status"]);
    assert_eq!(reply["status"], 200);
    assert_eq!(reply["redactions"], 1);
    assert!(reply["headers"].to_string().contains("page=2"));
    assert!(!answer.body.contains("unwanted"));

    // One credential, for that repository and that permission alone.
    let sent = upstream.received();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].path_and_query.ends_with(MINT));
    let asked: Value = serde_json::from_slice(&sent[0].body).unwrap();
    assert_eq!(asked["repository_ids"], json!([1001]));
    let permissions = json!({"issues": "read", "metadata": "read"});
    assert_eq!(asked["permissions"], permissions);
    // One call, as it was approved.
    assert_eq!(sent[1].method, "GET");
    assert_eq!(sent[1].path_and_query, path);
    assert_eq!(sent[1].body, b"");
    assert_eq!(sent[1].headers["authorization"], format!("Bearer {MINTED}"));
    let shown = launch.credential.as_str();
    for request in &sent {
        assert!(!format!("{:?}", request.headers).contains(shown));
    }

    // It is over, and the same approval gives no second one.
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "completed"
    );
    let again = use_call(&broker, &launch, &operation, &payload).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(upstream.received().len(), 2);
    let named = json!({"generation": launch.generation, "operation": operation});
    let cancelled = launch.post(&broker, "/v1/launch/cancel", &named).await;
    assert_eq!(cancelled.json()["status"], "completed");

    let app = json!({"launcher": launcher.id().await});
    let expected = ["consumed", "completed"].map(|what| (what.to_owned(), app.clone()));
    assert_eq!(became(&broker, &operation).await, expected);
    let history = broker.get("/history").await.body;
    assert!(history.contains("Completed"), "{history}");
    let status: i64 = sqlx::query_scalar("SELECT http_status FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status, 200);

    // Neither credential is in the answer or the audit log.
    let log = serde_json::to_string(&broker.audit_entries().await).unwrap();
    for text in [&answer.body, &log] {
        assert!(!text.contains(MINTED));
        assert!(!text.contains(shown));
    }
}

/// `asked` for the bytes of `payload`, whatever it says that they do.
fn lying(mut asked: CreateCall, payload: &Value) -> CreateCall {
    asked.digest = Digest::of(payload.to_string().as_bytes());
    asked
}

#[tokio::test]
async fn bytes_that_are_not_the_described_call_send_nothing() {
    let rights = ["issues:read", "issues:write", "pull_requests:read"];
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, "desk-app", &rights).await;
    let other_path = "/repos/example/service/pulls";
    let get = |path: &str, query: &str| github_payload("GET", path, query, "");
    for (what, described, real) in [
        ("one byte", issue("a new one"), issue("a new two")),
        ("no call", reading(), json!({"repository": REPOSITORY})),
    ] {
        let asked = launch.asking(&broker, &described).await;
        let operation = approved_as(&broker, &launch, &asked).await;
        let answer = use_call(&broker, &launch, &operation, &real).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        kept(what, &broker, &upstream, &launch, &operation).await;
    }
    // Here the app said the hash of what it hands over, and described something else.
    for (what, described, real) in [
        ("method", get(ISSUES, ""), issue("a new one")),
        ("path", get(ISSUES, ""), get(other_path, "")),
        ("query", get(ISSUES, "state=open"), get(ISSUES, "state=all")),
        ("body", issue("a new one"), issue("a new two")),
        (
            "the bytes make no call",
            reading(),
            json!({"method": "GET"}),
        ),
        (
            "the form of the answer",
            get(ISSUES, ""),
            json!({"repository": REPOSITORY, "method": "GET", "path": ISSUES,
                   "accept": "application/vnd.github.raw"}),
        ),
    ] {
        let asked = lying(launch.asking(&broker, &described).await, &real);
        let operation = approved_as(&broker, &launch, &asked).await;
        let answer = use_call(&broker, &launch, &operation, &real).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        // Nor does what was described count, as these are not the bytes that were asked for.
        let answer = use_call(&broker, &launch, &operation, &described).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        kept(what, &broker, &upstream, &launch, &operation).await;
    }
}

#[tokio::test]
async fn only_a_failure_before_the_call_is_never_sent() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let asked = launch.asking(&broker, &payload).await;
    let operation = approved_as(&broker, &launch, &asked).await;
    upstream.script_github_token(Scripted::status(422));
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
    assert!(calls(&upstream).is_empty());
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], json!({"never_sent": {"status": 422}}));
    let row = sqlx::query("SELECT phase, ended_by, login_status FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let text = |column: &str| row.get::<String, _>(column);
    assert_eq!(
        (text("phase"), text("ended_by"), row.get("login_status")),
        ("revoked".to_owned(), "login refused".to_owned(), 422_i64)
    );
    let history = broker.get("/history").await.body;
    let said = "Not sent: GitHub refused warden's own login (422)";
    assert!(history.contains(said), "{history}");
    let outcomes: Vec<_> = became(&broker, &operation).await;
    let outcomes: Vec<_> = outcomes.iter().map(|(what, _)| what.as_str()).collect();
    assert_eq!(outcomes, ["consumed", "never-sent"]);
    // Its approval was used all the same.
    let again = use_call(&broker, &launch, &operation, &payload).await;
    refused(&again, StatusCode::CONFLICT, "conflict");

    // A new nonce asks again. This time the call itself fails.
    let mut anew = asked.clone();
    anew.nonce = Id::random();
    let operation = approved_as(&broker, &launch, &anew).await;
    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{").cut());
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    let said = answer.json()["error"].as_str().unwrap().to_owned();
    assert!(said.contains("may have been carried out"), "{said}");
    assert!(said.contains("Never send it again"), "{said}");
    assert_eq!(calls(&upstream).len(), 1);
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "uncertain"
    );
    let again = use_call(&broker, &launch, &operation, &payload).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(calls(&upstream).len(), 1);
    // Nothing withdraws it any more.
    let named = json!({"generation": launch.generation, "operation": operation});
    let cancelled = launch.post(&broker, "/v1/launch/cancel", &named).await;
    assert_eq!(cancelled.json()["status"], "uncertain");
}

#[tokio::test]
async fn a_call_waits_neither_for_its_approval_nor_past_it() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let asked = launch.asking(&broker, &payload).await;
    let (operation, link) = wait_for_owner(&broker, &launch, &asked).await;
    let early = use_call(&broker, &launch, &operation, &payload).await;
    refused(&early, StatusCode::CONFLICT, "not_approved");
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "pending"
    );
    approve(&broker, &link).await;
    broker.clock.advance(LIVE_SECS);
    let late = use_call(&broker, &launch, &operation, &payload).await;
    refused(&late, StatusCode::GONE, "expired");
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "expired"
    );
    assert!(upstream.received().is_empty());
    assert_eq!(became(&broker, &operation).await, []);
}

#[tokio::test]
async fn an_hours_uses_are_counted_for_the_app() {
    let (broker, upstream) = at_github(1).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let (_, other) = launcher(&broker, "other-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let first = approved(&broker, &launch, &payload).await;
    let second = approved(&broker, &launch, &payload).await;
    let others = approved(&broker, &other, &payload).await;
    let sent = async |by: &TestLaunch, operation: &Id| {
        mints(&broker, &upstream, &[("issues", "write")]);
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
        let answer = use_call(&broker, by, operation, &payload).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.json()["status"], 201);
    };
    sent(&launch, &first).await;
    let busy = use_call(&broker, &launch, &second, &payload).await;
    refused(&busy, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(told(&broker, &launch, &second).await["status"], "approved");
    assert_eq!(calls(&upstream).len(), 1);
    sent(&other, &others).await;
    // The first use is an hour old.
    sqlx::query("UPDATE proxy_operations SET used_at = used_at - 3600 WHERE operation = $1")
        .bind(first.as_str())
        .execute(broker.operator())
        .await
        .unwrap();
    sent(&launch, &second).await;
    assert_eq!(calls(&upstream).len(), 3);
}
