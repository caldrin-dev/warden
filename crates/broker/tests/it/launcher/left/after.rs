//! A caller that leaves after the owner approved its call for one time, and before it sent it: the
//! approval becomes a pass, which is then all that carries the answer.

use warden_broker_proto::launch::call::Shown;

use super::super::github::at_github;
use super::super::in_line;
use super::super::signing::{a_commit, signer};
use super::*;
use crate::approver_decisions::{Phone, begin, decide};

/// `asked` was approved for one time while its command waited.
async fn answered(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Asked {
    let call = waits(broker, launch, asked).await;
    // It listens, as a command that waits does.
    let status = told(broker, launch, &call.operation).await;
    assert_eq!(status["status"], "pending", "{status}");
    approve(broker, &call.link).await;
    call
}

async fn ends_at(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT ends_at FROM launch_passes")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The command of `call` leaves it, and what is left of its approval can do nothing.
async fn leaves(broker: &TestBroker, launch: &TestLaunch, call: &Asked, bytes: &[u8]) {
    let status = abandon(broker, launch, &call.operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    assert_eq!(status["ended"]["by"], "caller timeout", "{status}");
    let answer = use_it(broker, launch, &call.operation, bytes).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(approved_operations(broker).await, 0);
}

#[tokio::test]
async fn an_approval_that_its_caller_leaves_unsent_becomes_a_pass() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (later, covered) in [(PASS_SECS - 1, true), (PASS_SECS, false)] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let (asked, bytes) = reading(&launch);
        let call = answered(&broker, &launch, &asked).await;
        let answer_at = broker.clock.now();
        broker.clock.advance(100);
        leaves(&broker, &launch, &call, &bytes).await;

        let answered = call.request.to_string();
        assert_eq!(passes_of(&broker).await, [(answered.clone(), None, false)]);
        // Counted from the owner's answer, not from when the caller left.
        assert_eq!(ends_at(&broker).await, answer_at + PASS_SECS);
        let given = json!({"type": "launch_pass", "outcome": "given", "app_id": app.id().await,
                           "request_id": answered, "ends_at": answer_at + PASS_SECS});
        assert_eq!(broker.audit_events("launch_pass").await, [given]);
        // Said again, it gives no second one.
        abandon(&broker, &launch, &call.operation).await;
        assert_eq!(passes_of(&broker).await.len(), 1);

        broker.clock.advance(later - 100);
        let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
        assert_eq!(retry.is_some(), covered, "{later}");
    }
}

/// Move the time of those who listen on by `seconds`, in sweeps of 15.
async fn sweep(broker: &TestBroker, seconds: u64) {
    for _ in 0..seconds / 15 {
        tokio::time::advance(Duration::from_secs(15)).await;
        broker.state().requests.cancel_unheard().await.unwrap();
    }
}

#[tokio::test]
async fn an_approval_whose_caller_is_unheard_becomes_a_pass() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, bytes) = reading(&launch);
    let call = answered(&broker, &launch, &asked).await;
    let still = StillClock::new();
    sweep(&broker, 90).await;
    // It is there: it asks what became of its call.
    let status = told(&broker, &launch, &call.operation).await;
    assert_eq!(status["status"], "approved", "{status}");
    sweep(&broker, 105).await;
    assert_eq!(passes_of(&broker).await, []);
    assert_eq!(approved_operations(&broker).await, 1);
    // 120 s after it was last heard.
    sweep(&broker, 30).await;
    drop(still);
    let open = [(call.request.to_string(), None, false)];
    assert_eq!(passes_of(&broker).await, open);
    assert_eq!(approved_operations(&broker).await, 0);
    let answer = use_it(&broker, &launch, &call.operation, &bytes).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    assert!(retry.is_some());
}

/// One that never asked can be on its way to send it, and the approval is over soon by itself. Where
/// an approval can become no pass, silence does not end it either.
#[tokio::test]
async fn silence_ends_only_an_approval_that_can_become_a_pass() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = signer(&broker).await;
    let (never_heard, _) = a_commit(&launch);
    let call = waits(&broker, &launch, &never_heard).await;
    approve(&broker, &call.link).await;
    let (_, bytes) = a_commit(&launch);
    let unshown = but(&never_heard, &json!({"object": Shown::unshown(&bytes)}));
    answered(&broker, &launch, &again(&launch, &unshown)).await;
    let still = StillClock::new();
    sweep(&broker, 150).await;
    drop(still);
    assert_eq!(passes_of(&broker).await, []);
    assert_eq!(approved_operations(&broker).await, 2);
}

#[tokio::test]
async fn an_approval_that_saved_a_rule_gives_no_pass_when_it_is_left() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, bytes) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    save_rule(&broker, &call).await;
    leaves(&broker, &launch, &call, &bytes).await;
    assert_eq!(passes_of(&broker).await, []);
}

/// The owner answered for one call, and its pass stands for that answer: it gives no other.
#[tokio::test]
async fn a_call_that_a_pass_approved_gives_no_pass_when_it_is_left() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = answered(&broker, &launch, &asked).await;
    abandon(&broker, &launch, &call.operation).await;
    let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    let (operation, request) = retry.unwrap();
    let status = abandon(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "revoked", "{status}");
    let used = Some(request.to_string());
    let spent = [(call.request.to_string(), used, false)];
    assert_eq!(passes_of(&broker).await, spent);
    let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    assert_eq!(retry, None);
}

#[tokio::test]
async fn an_approval_of_a_device_that_is_left_becomes_a_pass_that_names_it() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let (asked, bytes) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    let begun = begin(&broker, &app.app, &phone, (&call.request, "none")).await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    leaves(&broker, &launch, &call, &bytes).await;
    let approver: Option<String> =
        sqlx::query_scalar("SELECT approver_device_id FROM launch_passes")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert_eq!(approver, Some(phone.id.to_string()));
}

/// The caller leaves as it sends: it is sent, or there is a pass, and never both.
#[tokio::test]
async fn a_give_up_and_a_send_at_once_leave_one_of_the_two() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let mut scenes = broker.into_scenes().await;
    for leaves_first in [true, false] {
        let broker = scenes.next().await;
        upstream.forget();
        let (asked, bytes) = reading(&launch);
        let call = answered(&broker, &launch, &asked).await;
        let leaving = abandon(&broker, &launch, &call.operation);
        let sending = use_it(&broker, &launch, &call.operation, &bytes);
        let answer = if leaves_first {
            in_line(&broker, leaving, sending).await.1
        } else {
            in_line(&broker, sending, leaving).await.0
        };
        let sent = upstream.received().len();
        let given = passes_of(&broker).await.len();
        assert_eq!(
            (sent, given),
            if leaves_first { (0, 1) } else { (1, 0) },
            "{}",
            answer.body
        );
    }
}

/// The owner revokes the approval as its caller leaves: nothing is left of the answer.
#[tokio::test]
async fn a_give_up_and_a_revoke_at_once_leave_nothing() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let mut scenes = broker.into_scenes().await;
    for leaves_first in [true, false] {
        let broker = scenes.next().await;
        upstream.forget();
        let (asked, _) = reading(&launch);
        let call = answered(&broker, &launch, &asked).await;
        let leaving = abandon(&broker, &launch, &call.operation);
        let path = format!("/requests/{}/revoke", call.request);
        let nothing = json!({});
        let revoking = broker.post_json(&path, &nothing);
        let revoked = if leaves_first {
            in_line(&broker, leaving, revoking).await.1
        } else {
            in_line(&broker, revoking, leaving).await.0
        };
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
        assert_eq!(approved_operations(&broker).await, 0, "{leaves_first}");
        let open = passes_of(&broker).await;
        assert!(open.iter().all(|pass| pass.2), "{leaves_first}: {open:?}");
        let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
        assert_eq!(retry, None, "{leaves_first}");
    }
}
