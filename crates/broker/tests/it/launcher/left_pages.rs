//! What the owner is told of a call that its command left, and what each page of that is good for:
//! nothing that the owner was not shown is approved.

use serde_json::{Value, json};

use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher, TestResponse};
use warden_broker_proto::launch::call::{CreateCall, Shown};
use warden_broker_proto::{Id, Window};

use super::github::{approve, at_github, told};
use super::left::{
    Asked, PASS_SECS, abandon, again, by_pass, left, passes_of, reader, row, save_rule, waits,
};
use super::rules::{APP, but, saving};
use super::services::{may_call, reading, serves};
use super::signing::{a_commit, signer};
use super::{StatusCode, in_line, overtaken};
use crate::approver_decisions::{Phone, assert_refused_with, begin, decide, receipt};
use crate::approver_display::{challenge, display_line, line, show, shown, text};

/// What the owner reads of every call whose command stopped waiting.
const STOPPED: &str = "The command that asked stopped waiting.";

/// What the owner reads of an approval of a call that is shown whole.
const ANSWERS: &str = "Approving once lets the same call through one time if this session tries again within 10 minutes.";

/// What the details say of the other answers.
const ASKS_AGAIN: &str = "the next try asks you again, unless";

/// What the details of a call that waits say of what an approval becomes.
const CARRIES_OVER: &str = "If the command that asked stops waiting before the call is sent, your \
                            approval counts for 10 minutes: the same call goes through one time if \
                            this session tries again.";

/// What Access says of a pass.
const ON_ACCESS: &str =
    "If this session tries again, the same call goes through one time without asking you.";

/// Why an owner's answer to an earlier page is refused.
const LEFT_SINCE: &str = "stopped waiting, so this request reads differently now";

async fn page(broker: &TestBroker, path: &str) -> String {
    let page = broker.get(path).await;
    assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
    page.body
}

/// The page of `call`: what is in view as it opens, up to its details, and those.
async fn page_of(broker: &TestBroker, call: &Asked) -> (String, String) {
    let page = page(broker, &format!("/approve/{}", call.link)).await;
    let (_, asked) = page.split_once("</h1>").unwrap();
    let (view, details) = asked.split_once("<details").unwrap();
    (view.to_owned(), details.to_owned())
}

/// That `answer` refuses since the command left, and that nothing came of it.
async fn refused_as_left(broker: &TestBroker, answer: &TestResponse, call: &Asked) {
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    let why = answer.json()["error"].as_str().unwrap().to_owned();
    assert!(why.contains(LEFT_SINCE), "{why}");
    let waits = ("pending".to_owned(), true);
    assert_eq!(row(broker, &call.request).await, waits);
    assert_eq!(passes_of(broker).await, []);
}

/// The answer to the owner who ends the pass of `call` on Access.
async fn end(broker: &TestBroker, call: &Asked) -> TestResponse {
    let path = format!("/requests/{}/revoke", call.request);
    broker.post_json(&path, &json!({})).await
}

/// What the pages refresh themselves by names the pass of `call`.
async fn is_live(broker: &TestBroker, call: &Asked) -> bool {
    let live = broker.get("/grants/live").await.json();
    let calls = live["operations"].as_array().cloned().unwrap_or_default();
    calls
        .iter()
        .any(|one| one["request"] == json!(call.request))
}

#[tokio::test]
async fn the_page_says_that_the_command_left_and_what_each_answer_does() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    let (view, details) = page_of(&broker, &call).await;
    assert!(!view.contains("stopped waiting"), "{view}");
    assert!(!view.contains("10 minutes"), "{view}");
    assert_eq!(details.matches(CARRIES_OVER).count(), 1, "{details}");

    abandon(&broker, &launch, &call.operation).await;
    let (view, after) = page_of(&broker, &call).await;
    assert!(!view.contains(STOPPED), "{view}");
    // Right above the buttons, as it says what they do.
    let (details, decision) = after.split_once("</details>").unwrap();
    let (before_buttons, _) = decision.split_once("<button").unwrap();
    for said in [STOPPED, ANSWERS] {
        assert_eq!(before_buttons.matches(said).count(), 1, "{said}: {after}");
        assert!(!details.contains(said), "{said}: {details}");
    }
    assert_eq!(details.matches(ASKS_AGAIN).count(), 1, "{details}");
    assert!(!details.contains(CARRIES_OVER), "{details}");
}

/// A page that was opened before the command left offers another approval than the one it would be.
#[tokio::test]
async fn a_page_from_before_the_command_left_approves_nothing() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let mut passkey = broker.enroll_soft_passkey().await;

    // It leaves before the owner taps Approve, or before the passkey answers.
    let call = waits(&broker, &launch, &asked).await;
    let target = broker.page_target_digest(&call.link).await;
    let begun = broker.begin_approval(&call.link, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    abandon(&broker, &launch, &call.operation).await;
    let link = &call.link;
    let answer = broker.begin_approval_for(link, Window::M15, &target).await;
    refused_as_left(&broker, &answer, &call).await;
    let answer = broker.finish_approval(link, &ceremony, &credential).await;
    refused_as_left(&broker, &answer, &call).await;
    let retry = again(&launch, &asked);
    assert_eq!(by_pass(&broker, &launch, &retry).await, None);

    // The page loaded again says what an approval does, and does it.
    let answer = broker.approve_with(&mut passkey, link, Window::M15).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer.json()["message"],
        "Approved: the same call goes through one time if this session tries again within 10 \
         minutes."
    );
    let open = [(call.request.to_string(), None, false)];
    assert_eq!(passes_of(&broker).await, open);
}

/// It leaves while the approval waits for the database, after every other check.
#[tokio::test]
async fn a_command_that_leaves_as_the_approval_is_stored_is_not_approved() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let mut passkey = broker.enroll_soft_passkey().await;
    let call = waits(&broker, &launch, &asked).await;
    let begun = broker.begin_approval(&call.link, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let finishing = broker.finish_approval(&call.link, &ceremony, &credential);
    let leaves = async |lock: &mut sqlx::PgConnection| {
        sqlx::query("UPDATE requests SET left_at = created_at WHERE id = $1")
            .bind(call.request.as_str())
            .execute(lock)
            .await
            .unwrap();
    };
    let answer = overtaken(&broker, finishing, leaves).await;
    refused_as_left(&broker, &answer, &call).await;
}

/// The owner was not shown all of it, so no other call can be held to the answer.
#[tokio::test]
async fn an_answer_to_a_left_call_that_is_not_shown_whole_does_nothing_and_says_so() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let asked = but(&asked, &json!({"object": Shown::unshown(&bytes)}));
    let call = waits(&broker, &launch, &asked).await;
    let (_, details) = page_of(&broker, &call).await;
    assert!(!details.contains("counts for 10 minutes"), "{details}");
    abandon(&broker, &launch, &call.operation).await;
    let (view, after) = page_of(&broker, &call).await;
    let nothing = "There is nothing to approve once now: a part of this is not shown.";
    let whatever = format!("Whatever you answer, {ASKS_AGAIN}");
    for said in [STOPPED, nothing, &whatever] {
        assert_eq!(after.matches(said).count(), 1, "{said}: {after}");
    }
    assert!(!view.contains("10 minutes"), "{view}");
    assert!(!after.contains("10 minutes"), "{after}");
    assert!(!after.contains("id=\"approve\""), "{after}");
    // The page has no such button. An answer that is sent all the same gives nothing.
    let answer = broker.approve(&call.link, Window::M15).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer.json()["message"],
        "Approved, but nothing comes of it: the command that asked stopped waiting."
    );
    assert_eq!(passes_of(&broker).await, []);
}

/// A rule saved with a left call covers the next one. The call itself is not sent, and no page says
/// that it is.
#[tokio::test]
async fn the_review_of_a_rule_does_not_say_that_a_left_call_is_sent() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let mut passkey = broker.enroll_soft_passkey().await;
    let call = waits(&broker, &launch, &asked).await;
    let path = format!("/approve/{}/automatic?reach=session", call.link);
    let digest_in = |page: &str| {
        let (_, digest) = page.split_once("data-digest=\"").unwrap();
        digest.split_once('"').unwrap().0.to_owned()
    };
    let before = page(&broker, &path).await;
    assert!(before.contains("This also approves the call that is waiting."));
    let input = saving(APP, &call.link, "session", None);
    let sign = json!({"input": input, "digest": digest_in(&before)});
    let begun = broker.post_json("/automatic/begin", &sign).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    abandon(&broker, &launch, &call.operation).await;

    let answer = broker.post_json("/automatic/begin", &sign).await;
    refused_as_left(&broker, &answer, &call).await;
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    let answer = broker.post_json("/automatic/finish", &finish).await;
    refused_as_left(&broker, &answer, &call).await;

    let after = page(&broker, &path).await;
    let truth = "The command that asked stopped waiting, so this call is not sent. If it is tried \
                 again, the rule covers it.";
    assert_eq!(after.matches(truth).count(), 1, "{after}");
    for wrong in ["also approves", "You also approve", "10 minutes"] {
        assert!(!after.contains(wrong), "{wrong}: {after}");
    }
    save_rule(&broker, &call).await;
    assert_eq!(passes_of(&broker).await, []);
}

#[tokio::test]
async fn the_display_says_that_the_command_left() {
    let _few = warden_broker::testkit::few_sessions();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let (asked, _) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    let before = shown(&show(&broker, &app.app, &call.request).await);
    assert!(!text(&before, "display").contains("caller: "));
    let begun = begin(&broker, &app.app, &phone, (&call.request, "none")).await;
    abandon(&broker, &launch, &call.operation).await;

    let answer = decide(&broker, &app.app, &phone, &begun).await;
    assert_refused_with(&phone, &begun, &answer, LEFT_SINCE);
    let old = json!({"device": phone.id, "request": call.request, "window": "none",
                     "scope": "once", "display": display_line(&before)});
    let answer = challenge(&broker, &app.app, &old).await;
    super::launches::refused(&answer, StatusCode::CONFLICT, "display_changed");
    assert_eq!(passes_of(&broker).await, []);

    let now = shown(&show(&broker, &app.app, &call.request).await);
    let said = format!("{STOPPED} {ANSWERS}");
    assert_eq!(line(text(&now, "display"), "caller"), said);
    let begun = begin(&broker, &app.app, &phone, (&call.request, "none")).await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    let (outcome, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
    assert_eq!(passes_of(&broker).await.len(), 1);
}

#[tokio::test]
async fn pending_says_which_call_was_left() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    waits(&broker, &launch, &again(&launch, &asked)).await;
    assert!(!page(&broker, "/pending").await.contains(STOPPED));
    let call = left(&broker, &launch, &asked).await;
    let list = page(&broker, "/pending").await;
    for said in [STOPPED, ANSWERS] {
        assert_eq!(list.matches(said).count(), 1, "{said}: {list}");
    }
    let card = list.split("<section ").find(|card| card.contains(STOPPED));
    assert!(card.unwrap().contains(call.request.as_str()), "{list}");
}

/// A pass of `asked`, by `launch`.
async fn given(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Asked {
    let call = left(broker, launch, asked).await;
    approve(broker, &call.link).await;
    call
}

#[tokio::test]
async fn a_pass_is_listed_and_ended_on_access() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = given(&broker, &launch, &asked).await;
    let access = page(&broker, "/grants").await;
    let revoke = format!("data-stop-rule=\"/requests/{}/revoke\"", call.request);
    for said in [
        ON_ACCESS,
        "(in 10 min)",
        "<span>Session (from the launcher)</span>",
        "End this approval?",
        &revoke,
    ] {
        assert_eq!(access.matches(said).count(), 1, "{said}: {access}");
    }
    assert!(is_live(&broker, &call).await);

    let ended = end(&broker, &call).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    assert_eq!(
        ended.json()["message"],
        "Ended. If this session tries again, it asks you, unless a saved rule or another approval covers it."
    );
    assert!(!page(&broker, "/grants").await.contains(ON_ACCESS));
    assert!(!is_live(&broker, &call).await);
    let retry = again(&launch, &asked);
    assert_eq!(by_pass(&broker, &launch, &retry).await, None);

    // One that is used is gone too, and the call that used it is there in its place.
    let call = given(&broker, &launch, &again(&launch, &asked)).await;
    assert!(page(&broker, "/grants").await.contains(ON_ACCESS));
    let used = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    let access = page(&broker, "/grants").await;
    assert!(!access.contains(ON_ACCESS), "{access}");
    assert!(access.contains(used.unwrap().1.as_str()), "{access}");
    assert!(!is_live(&broker, &call).await);

    // So is one whose time is over.
    given(&broker, &launch, &again(&launch, &asked)).await;
    broker.clock.advance(PASS_SECS);
    assert!(!page(&broker, "/grants").await.contains(ON_ACCESS));
}

/// What the owner answered for is not what a retry would be now, so the pass covers nothing.
#[tokio::test]
async fn access_does_not_offer_a_pass_that_covers_nothing_any_more() {
    let _few = warden_broker::testkit::few_sessions();
    let (upstream, elsewhere) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for what in ["enrolment", "destination"] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let (asked, _) = reading(&launch);
        let call = given(&broker, &launch, &asked).await;
        if what == "enrolment" {
            app.enrol(&json!([])).await;
            app.enrol(&may_call(&[("GET", "/v1/status")])).await;
        } else {
            serves(&broker, &elsewhere);
        }
        let access = page(&broker, "/grants").await;
        assert!(!access.contains(ON_ACCESS), "{what}: {access}");
        let truth = "This covers nothing any more: what the app may ask for, or where the call \
                 goes, changed since you answered.";
        assert_eq!(access.matches(truth).count(), 1, "{what}: {access}");
        // It can still be ended, as the change can be undone.
        let ended = end(&broker, &call).await;
        assert_eq!(ended.status, StatusCode::OK, "{what}: {}", ended.body);
        assert!(!page(&broker, "/grants").await.contains(truth), "{what}");
    }
}

/// The lease of the launch ran out, and no sweep came yet: nothing can use its pass any more.
#[tokio::test]
async fn access_leaves_out_the_pass_of_a_launch_that_is_over() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    broker.clock.advance(PASS_SECS);
    let call = given(&broker, &launch, &asked).await;
    assert!(is_live(&broker, &call).await);
    // 900 s after it was registered, and half of the time of the pass.
    broker.clock.advance(PASS_SECS / 2);
    let open = [(call.request.to_string(), None, false)];
    assert_eq!(passes_of(&broker).await, open);
    assert!(!is_live(&broker, &call).await);
    assert!(!page(&broker, "/grants").await.contains(ON_ACCESS));
}

/// What cannot be read does not hide the pass, and the owner can end it.
#[tokio::test]
async fn access_lists_a_pass_that_cannot_be_read() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let mut scenes = broker.into_scenes().await;
    for damage in [
        "UPDATE requests SET body = 'planted' WHERE id = $1",
        "UPDATE proxy_operations SET envelope = '\\x00' WHERE request_id = $1",
    ] {
        let broker = scenes.next().await;
        let (asked, _) = reading(&launch);
        let call = given(&broker, &launch, &asked).await;
        sqlx::query(damage)
            .bind(call.request.as_str())
            .execute(broker.operator())
            .await
            .unwrap();
        let access = page(&broker, "/grants").await;
        assert!(!access.contains(ON_ACCESS), "{damage}: {access}");
        let revoke = format!(
            "class=\"revoke\" type=\"button\" data-request=\"{}\"",
            call.request
        );
        assert_eq!(access.matches(&revoke).count(), 1, "{damage}: {access}");
        let ended = end(&broker, &call).await;
        assert_eq!(ended.status, StatusCode::OK, "{damage}: {}", ended.body);
        let ended = [(call.request.to_string(), None, true)];
        assert_eq!(passes_of(&broker).await, ended, "{damage}");
        assert!(
            !page(&broker, "/grants").await.contains(&revoke),
            "{damage}"
        );
    }
}

/// The row of `request` in History, alone.
async fn past(broker: &TestBroker, request: &Id) -> String {
    page(broker, &format!("/history?request={request}")).await
}

#[tokio::test]
async fn history_links_the_answer_and_the_call_that_used_it() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = given(&broker, &launch, &asked).await;
    let answered = past(&broker, &call.request).await;
    let open = "The command that asked stopped waiting. Your approval covers the same call once, \
                until ";
    assert!(answered.contains(open), "{answered}");
    assert!(!answered.contains("caller timeout"), "{answered}");

    let retry = again(&launch, &asked);
    let (_, request) = by_pass(&broker, &launch, &retry).await.unwrap();
    let answered = past(&broker, &call.request).await;
    let link = format!("href=\"/history?request={request}\"");
    assert_eq!(answered.matches(&link).count(), 1, "{answered}");
    assert!(answered.contains("A later call used your approval"));
    let used = past(&broker, &request).await;
    let link = format!("href=\"/history?request={}\"", call.request);
    assert_eq!(used.matches(&link).count(), 1, "{used}");
    assert!(used.contains("Approved by your earlier answer"), "{used}");
    assert!(!used.contains("Approved with your passkey"), "{used}");

    // Nothing used these.
    let ended = given(&broker, &launch, &again(&launch, &asked)).await;
    assert_eq!(end(&broker, &ended).await.status, StatusCode::OK);
    let over = given(&broker, &launch, &again(&launch, &asked)).await;
    broker.clock.advance(PASS_SECS);
    for call in [ended, over] {
        let answered = past(&broker, &call.request).await;
        let unused = "The command that asked stopped waiting. No later call used your approval.";
        assert!(answered.contains(unused), "{answered}");
    }
}

/// `launch` withdraws `operation`. Returns where the call stands then.
async fn cancel(broker: &TestBroker, launch: &TestLaunch, operation: &Id) -> Value {
    let named = json!({"generation": launch.generation, "operation": operation});
    let answer = launch.post(broker, "/v1/launch/cancel", &named).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

/// How the entries of the audit log say that each pass came to its end.
async fn outcomes(broker: &TestBroker) -> Vec<(Value, Value)> {
    let entries = broker.audit_events("launch_pass").await;
    let ends = entries.iter().filter(|entry| entry["outcome"] != "given");
    ends.map(|entry| (entry["outcome"].clone(), entry["by"].clone()))
        .collect()
}

#[tokio::test]
async fn a_withdrawn_request_leaves_no_pass() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch): (TestLauncher<'_>, _) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let call = given(&broker, &launch, &asked).await;
    // Another launch does not know it, and ends nothing.
    let other = app.register(&launch.session).await;
    let named = json!({"generation": other.generation, "operation": call.operation});
    let answer = other.post(&broker, "/v1/launch/cancel", &named).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
    assert!(!passes_of(&broker).await[0].2);

    let mut before = told(&broker, &launch, &call.operation).await;
    let pass = before.as_object_mut().unwrap().remove("pass");
    assert!(pass.is_some());
    assert_eq!(cancel(&broker, &launch, &call.operation).await, before);
    let ended = [(call.request.to_string(), None, true)];
    assert_eq!(passes_of(&broker).await, ended);
    let withdrawn = [(json!("revoked"), json!("agent"))];
    assert_eq!(outcomes(&broker).await, withdrawn);
    // Said again, it ends nothing more.
    cancel(&broker, &launch, &call.operation).await;
    assert_eq!(outcomes(&broker).await, withdrawn);
    let retry = again(&launch, &asked);
    assert_eq!(by_pass(&broker, &launch, &retry).await, None);
}

/// The launcher withdraws the request as a retry finds its pass: one of the two has it.
#[tokio::test]
async fn a_withdrawal_and_a_retry_at_once_use_or_end_the_pass() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let mut scenes = broker.into_scenes().await;
    for retried_first in [true, false] {
        let broker = scenes.next().await;
        let (asked, _) = reading(&launch);
        let call = given(&broker, &launch, &asked).await;
        let retry = again(&launch, &asked);
        let retrying = by_pass(&broker, &launch, &retry);
        let cancelling = cancel(&broker, &launch, &call.operation);
        let used = if retried_first {
            in_line(&broker, retrying, cancelling).await.0
        } else {
            in_line(&broker, cancelling, retrying).await.1
        };
        assert_eq!(used.is_some(), retried_first);
        let outcome = if retried_first {
            (json!("used"), Value::Null)
        } else {
            (json!("revoked"), json!("agent"))
        };
        assert_eq!(outcomes(&broker).await, [outcome], "{retried_first}");
    }
}
