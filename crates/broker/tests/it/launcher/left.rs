//! A call whose command stopped waiting before the owner answered: the owner can still answer it, and
//! an approval for one time then covers the next call of the same kind.

use std::time::Duration;

use serde_json::{Value, json};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TestBroker, TestLaunch, TestLauncher, TestResponse,
};
use warden_broker_proto::launch::call::{CreateCall, Decided};
use warden_broker_proto::{CreateRequest, Id, Window};

use super::github::{approve, hand_over, told};
use super::launches::refused;
use super::rules::{APP, always, ask, but, passes, rung_in_the_end, saving, state_of, the_rule};
use super::services::{may_call, reading, serves};
use super::{AGENT, StatusCode};
use crate::common::saved_rule::save;
use crate::common::still::StillClock;

mod device;
mod ends;
mod uses;

const ABANDON: &str = "/v1/launch/abandon";

/// How long a pass can be used, as `docs/launchers.md` says.
const PASS_SECS: i64 = 600;

/// A call that waits for the owner, or did.
struct Asked {
    request: Id,
    operation: Id,
    /// The token of the link that the owner got for it.
    link: String,
}

/// `asked` waits for the owner.
async fn waits(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Asked {
    match ask(broker, launch, asked).await {
        Decided::Waiting {
            request, operation, ..
        } => Asked {
            request,
            operation,
            link: CapturingNotifier::token(broker.capture.rung().last().unwrap()),
        },
        other => panic!("it does not wait: {other:?}"),
    }
}

/// The command behind `operation` stops waiting. Returns where the call stands then.
async fn abandon(broker: &TestBroker, launch: &TestLaunch, operation: &Id) -> Value {
    let named = json!({"generation": launch.generation, "operation": operation});
    let answer = launch.post(broker, ABANDON, &named).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

/// `asked` waits for the owner, and its command stopped waiting.
async fn left(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Asked {
    let call = waits(broker, launch, asked).await;
    let status = abandon(broker, launch, &call.operation).await;
    assert_eq!(
        status,
        json!({"status": "pending", "request": call.request})
    );
    call
}

/// The operation and the request of `asked` if the owner's earlier answer approves it, and `None` if
/// it waits.
async fn by_pass(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Option<(Id, Id)> {
    match ask(broker, launch, asked).await {
        Decided::Approved {
            operation,
            request,
            rule: None,
            ..
        } => Some((operation, request)),
        Decided::Waiting { .. } => None,
        other => panic!("neither a pass nor the owner: {other:?}"),
    }
}

/// `asked` once more: the same call with another nonce, by `launch`.
fn again(launch: &TestLaunch, asked: &CreateCall) -> CreateCall {
    let mut asked = json!(but(asked, &json!({})));
    asked["generation"] = json!(launch.generation);
    serde_json::from_value(asked).unwrap()
}

/// The passes: the request that was answered, that of the call that used it, and whether it was
/// ended.
async fn passes_of(broker: &TestBroker) -> Vec<(String, Option<String>, bool)> {
    sqlx::query_as(
        "SELECT request_id, used_by, revoked_at IS NOT NULL FROM launch_passes ORDER BY ends_at",
    )
    .fetch_all(&broker.state().pool)
    .await
    .unwrap()
}

/// How many operations can still be sent, whatever became of their launch.
async fn approved_operations(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM proxy_operations WHERE phase = 'approved'")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The status of `request`, and whether it is marked as left.
async fn row(broker: &TestBroker, request: &Id) -> (String, bool) {
    sqlx::query_as("SELECT status, left_at IS NOT NULL FROM requests WHERE id = $1")
        .bind(request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The launcher whose project may read the service at `upstream`, and one launch of it.
async fn reader<'a>(
    broker: &'a TestBroker,
    upstream: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch) {
    serves(broker, upstream);
    let app = TestLauncher::new(broker, APP, &may_call(&[("GET", "/v1/status")])).await;
    let launch = app.register(&Id::random()).await;
    (app, launch)
}

async fn use_it(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    bytes: &[u8],
) -> TestResponse {
    hand_over(broker, launch, operation.as_str(), bytes.to_vec()).await
}

/// Approve `call` and save a rule for the session with it.
async fn save_rule(broker: &TestBroker, call: &Asked) -> Id {
    let link = &call.link;
    let input = saving(APP, link, "session", None);
    let path = format!("/approve/{link}/automatic?reach=session");
    let saved = save(broker, &path, &input).await;
    assert!(saved.body.contains(APP), "{}", saved.body);
    the_rule(broker).await
}

#[tokio::test]
async fn a_left_call_can_still_be_answered_with_a_rule() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, bytes) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    assert_eq!(
        row(&broker, &call.request).await,
        ("pending".to_owned(), true)
    );
    let entry = json!({"type": "launch_call_left", "app_id": app.id().await,
                       "request_id": call.request});
    assert_eq!(
        broker.audit_events("launch_call_left").await,
        std::slice::from_ref(&entry)
    );
    // Said again, it changes nothing.
    abandon(&broker, &launch, &call.operation).await;
    assert_eq!(broker.audit_events("launch_call_left").await, [entry]);

    let rule = save_rule(&broker, &call).await;
    assert_eq!(state_of(&broker, &rule).await, "enabled");
    // The rule covers what comes next, so there is nothing for a pass to do.
    assert_eq!(passes_of(&broker).await, []);
    let status = told(&broker, &launch, &call.operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    assert_eq!(status["ended"]["by"], "caller timeout", "{status}");
    let answer = use_it(&broker, &launch, &call.operation, &bytes).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert!(passes(&broker, &launch, &again(&launch, &asked)).await);
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn once_after_the_caller_left_covers_one_more_call() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, bytes) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    // What the owner approved cannot be sent itself.
    assert_eq!(approved_operations(&broker).await, 0);
    let answer = use_it(&broker, &launch, &call.operation, &bytes).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    let answered = call.request.to_string();
    assert_eq!(passes_of(&broker).await, [(answered.clone(), None, false)]);

    let rung = rung_in_the_end(&broker).await;
    broker.clock.advance(PASS_SECS - 1);
    let retry = again(&launch, &asked);
    let (operation, request) = by_pass(&broker, &launch, &retry).await.unwrap();
    assert_eq!(rung_in_the_end(&broker).await, rung, "nobody is asked");
    assert_eq!(
        passes_of(&broker).await,
        [(answered.clone(), Some(request.to_string()), false)]
    );
    // Asked again by its nonce, it is the same call.
    let same = by_pass(&broker, &launch, &retry).await;
    assert_eq!(same, Some((operation.clone(), request.clone())));
    // The ledger and the audit log name who answered, as if it had been this call.
    let approver = "SELECT passkey_id FROM proxy_operations WHERE request_id = $1";
    let approver = async |request: &Id| -> Option<String> {
        let read = sqlx::query_scalar(approver).bind(request.as_str());
        read.fetch_one(&broker.state().pool).await.unwrap()
    };
    let passkey = approver(&call.request).await;
    assert!(passkey.is_some());
    assert_eq!(approver(&request).await, passkey);
    let entries = broker.audit_events("proxy_operation").await;
    let last = entries.last().unwrap();
    assert_eq!(last["outcome"], "approved");
    assert_eq!(last["request_id"], json!(request));
    assert_eq!(last["passkey_id"], json!(passkey));
    let app_id = app.id().await;
    let ends_at = broker.clock.now() + 1;
    let given = json!({"type": "launch_pass", "outcome": "given", "app_id": app_id,
                       "request_id": answered, "ends_at": ends_at});
    let used = json!({"type": "launch_pass", "outcome": "used", "app_id": app_id,
                      "request_id": answered, "ends_at": ends_at, "used_by": request});
    assert_eq!(broker.audit_events("launch_pass").await, [given, used]);

    let answer = use_it(&broker, &launch, &operation, &bytes).await;
    assert_ne!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(upstream.received().len(), 1);
    // It covered one.
    assert_eq!(
        by_pass(&broker, &launch, &again(&launch, &asked)).await,
        None
    );
}

#[tokio::test]
async fn a_pass_ends_by_itself() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    broker.clock.advance(PASS_SECS);
    assert_eq!(
        by_pass(&broker, &launch, &again(&launch, &asked)).await,
        None
    );
}

/// Only an approval for one time, of a call that was left before it, gives a pass.
#[tokio::test]
async fn nothing_else_gives_a_pass() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let denied = left(&broker, &launch, &asked).await;
    let answer = broker.deny(&denied.link).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(row(&broker, &denied.request).await.0, "denied");

    let heard = waits(&broker, &launch, &again(&launch, &asked)).await;
    approve(&broker, &heard.link).await;
    let status = told(&broker, &launch, &heard.operation).await;
    assert_eq!(status["status"], "approved", "{status}");
    // Its command leaves after the answer, and before it was sent.
    let status = abandon(&broker, &launch, &heard.operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    assert_eq!(status["ended"]["by"], "caller timeout", "{status}");

    assert_eq!(passes_of(&broker).await, []);
    assert_eq!(
        by_pass(&broker, &launch, &again(&launch, &asked)).await,
        None
    );
}

/// What was sent stays sent.
#[tokio::test]
async fn leaving_a_call_that_was_sent_changes_nothing() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, bytes) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    approve(&broker, &call.link).await;
    let sent = use_it(&broker, &launch, &call.operation, &bytes).await;
    assert_ne!(sent.status, StatusCode::CONFLICT, "{}", sent.body);
    let before = told(&broker, &launch, &call.operation).await;
    assert_eq!(abandon(&broker, &launch, &call.operation).await, before);
}

#[tokio::test]
async fn closing_the_launch_cancels_a_left_request() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let answered = left(&broker, &launch, &asked).await;
    let open = left(&broker, &launch, &again(&launch, &asked)).await;
    approve(&broker, &answered.link).await;
    let end = json!({"generation": launch.generation});
    let closed = launch.post(&broker, "/v1/launch/close", &end).await;
    assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);

    let status = told(&broker, &launch, &open.operation).await;
    assert_eq!(status["status"], "cancelled", "{status}");
    assert_eq!(status["ended"]["by"], "launch closed", "{status}");
    assert_eq!(
        passes_of(&broker).await,
        [(answered.request.to_string(), None, true)]
    );
    // The session goes on in another launch.
    let next = app.register(&launch.session).await;
    assert_eq!(by_pass(&broker, &next, &again(&next, &asked)).await, None);
}

/// Nobody listens to it any more, so it ends as before.
#[tokio::test]
async fn an_agents_abandoned_call_still_ends() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let access = warden_broker_proto::Access::CommitSigning {};
    let (created, _) = broker
        .create_request(
            AGENT,
            CreateRequest {
                goal: "sign a commit".to_owned().try_into().unwrap(),
                access,
                window: Window::M15,
                session: None,
                link: None,
            },
        )
        .await;
    let request: Id = created.id.clone();
    let requests = &broker.state().requests;
    drop(requests.listen(&request).await);
    let still = StillClock::new();
    let mut ended = 0;
    for _ in 1..=9 {
        tokio::time::advance(Duration::from_secs(15)).await;
        ended += requests.cancel_unheard().await.unwrap();
    }
    drop(still);
    assert_eq!(ended, 1);
    assert_eq!(
        row(&broker, &request).await,
        ("cancelled".to_owned(), false)
    );
}

#[tokio::test]
async fn left_requests_keep_their_places() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    for _ in 0..8 {
        left(&broker, &launch, &again(&launch, &asked)).await;
    }
    let ninth = json!(again(&launch, &asked));
    let answer = launch.post(&broker, "/v1/launch/create", &ninth).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
}

/// A left request expires when any other would, and nothing can be approved after that.
#[tokio::test]
async fn a_left_request_expires_as_any_other() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    let ends: i64 = sqlx::query_scalar("SELECT expires_at FROM requests WHERE id = $1")
        .bind(call.request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    broker.clock.advance(ends - broker.clock.now());
    let status = told(&broker, &launch, &call.operation).await;
    assert_eq!(status["status"], "expired", "{status}");
    assert_eq!(passes_of(&broker).await, []);
}

#[tokio::test]
async fn a_rule_from_a_left_request_reads_as_sound() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let once = left(&broker, &launch, &asked).await;
    let call = left(&broker, &launch, &again(&launch, &asked)).await;
    approve(&broker, &once.link).await;
    // The pass is for a call that asks after the answer, and this one had asked before.
    assert_eq!(row(&broker, &call.request).await.0, "pending");
    let rule = save_rule(&broker, &call).await;
    assert_eq!(state_of(&broker, &rule).await, "enabled");
    for path in ["/history", "/devices", "/automatic"] {
        let page = broker.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        for word in ["damaged", "cannot be read"] {
            assert!(!page.body.contains(word), "{path}: {}", page.body);
        }
    }
    let history = broker.state().requests.history(10).await.unwrap();
    for request in [&once.request, &call.request] {
        assert!(history.iter().any(|entry| entry.id == *request));
    }
}

/// A rule that was there before approves the retry too, once the pass is used.
#[tokio::test]
async fn a_pass_goes_before_a_rule() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = left(&broker, &launch, &asked).await;
    let other = waits(&broker, &launch, &again(&launch, &asked)).await;
    approve(&broker, &call.link).await;
    save_rule(&broker, &other).await;
    let first = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    assert!(first.is_some());
    assert!(passes(&broker, &launch, &again(&launch, &asked)).await);
}

/// Saves a rule as [`always`] does, which needs a call that is heard.
#[tokio::test]
async fn a_call_that_a_rule_approved_gives_no_pass_when_it_is_left() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let Decided::Approved { operation, .. } = ask(&broker, &launch, &again(&launch, &asked)).await
    else {
        panic!("no rule approved it");
    };
    let status = abandon(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    assert_eq!(passes_of(&broker).await, []);
}
