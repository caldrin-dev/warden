//! A call that waits and that the broker holds, as the route makes it: only the owner approves it, by
//! what the page or an approver device showed, and whoever waits for it hears of any end.

use super::*;
use crate::approver_decisions::refused_by_device;
use crate::approver_display::{challenge, screen, show};

/// What the page of such a call offers beside approving it once: a rule, for its session at first.
const RULES: &str = "data-reach=\"session\">Always approve…</button>";

/// A new call of `launch`, and the token of the link to its page.
async fn held(broker: &TestBroker, launch: &TestLaunch) -> (Id, RequestId, String) {
    let (operation, request, link) = rung(broker, launch).await;
    assert!(broker.holds_calls());
    (operation, request, link)
}

/// How many calls were approved.
async fn approved(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn nothing_but_a_decision_on_what_was_shown_approves_a_held_call() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let screen = screen(&broker, AGENT).await;
    let mut passkey = broker.enroll_soft_passkey().await;
    let ask = TestBroker::pi_request("Check disks", Window::M15);
    let (_, other) = broker.create_request(AGENT, ask).await;
    let (_, launch) = with_calls(&broker, "launch-app").await;
    let (operation, request, link) = held(&broker, &launch).await;

    let page = broker.get(&format!("/approve/{link}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for shown in [RULES, "/repos/example/service/issues", "a new one"] {
        assert!(page.body.contains(shown), "{shown}: {}", page.body);
    }
    // What the owner signs for another request does not approve it.
    let begin = broker.begin_approval(&other, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begin);
    let finish = broker.finish_approval(&link, &ceremony, &credential).await;
    assert!(finish.status.is_client_error(), "{}", finish.body);

    let display = show(&broker, &screen, &request).await;
    assert_eq!(display.status, StatusCode::OK, "{}", display.body);
    // The IDs of these two are made up, so they only show that the routes refuse what they never
    // gave out.
    let digest = Digest::of(b"a display");
    let asked = json!({"device": Id::random(), "request": request, "window": "15m",
                       "scope": "once", "display": digest});
    let answer = challenge(&broker, &screen, &asked).await;
    assert!(answer.status.is_client_error(), "{}", answer.body);
    let decision = json!({"challenge": Id::random(), "signed_at": broker.clock.now(),
                          "signature": "AAAA"});
    let path = "/v1/approver/decisions";
    let answer = screen.call(&broker, "POST", path, Some(&decision)).await;
    assert!(answer.status.is_client_error(), "{}", answer.body);

    // Nor does one that was given count for another text than the call has.
    let rung = broker.capture.next().await;
    assert!(rung.title.contains("launch-app"), "{}", rung.title);
    refused_by_device(&broker, &screen, &request, "reads differently now").await;
    // No rule for an agent can be made from it.
    for path in ["automatic", "choose"] {
        let page = broker.get(&format!("/approve/{link}/{path}")).await;
        assert!(
            !page.body.contains("id=\"approve\""),
            "{path}: {}",
            page.body
        );
        assert!(!page.status.is_success(), "{path}: {}", page.body);
    }
    let rule = json!({"agent": "launch-app", "repositories": ["example/service"],
                      "extras": null, "cap": "15m", "expires_at": null, "replace": null});
    let input = json!({"rule": rule, "approval": {"token": link, "window": "15m"}});
    let begin = json!({"input": input, "digest": Digest::of(b"a rule")});
    let begin = broker.post_json("/automatic/begin", &begin).await;
    assert_eq!(begin.status, StatusCode::BAD_REQUEST, "{}", begin.body);
    let why = "policy changed; reload and review";
    assert!(begin.body.contains(why), "{}", begin.body);
    assert_eq!(approved(&broker).await, 0);
    assert_eq!(
        told(&broker, &launch, &operation).await["status"],
        "pending"
    );
    assert!(broker.holds_calls());
    assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
    assert!(!broker.holds_calls());
}

/// Nothing puts such a call in a set. The page of one would not approve it either.
#[tokio::test]
async fn a_held_call_cannot_be_approved_in_a_set() {
    let broker = TestBroker::new().await;
    broker.enroll_soft_passkey().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, link) = held(&broker, &launch).await;
    let target = broker.page_target_digest(&link).await;
    let in_a_set = "UPDATE requests SET set_id = $1, set_position = 0, accepts_partial = 1,
                        set_token_hash = encode(sha256(convert_to('a-set', 'UTF8')), 'hex')
                    WHERE id = $2";
    sqlx::query(in_a_set)
        .bind(Id::random().as_str())
        .bind(request.as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    // A set is one agent's, and the call has none: it cannot even be read as a part of one.
    let page = broker.get("/sets/a-set").await;
    assert!(!page.status.is_success(), "{}", page.body);
    let approve = json!({"id": request, "target": target,
                         "choice": {"approve": {"window": "15m"}}});
    let begin = json!({ "entries": [approve] });
    let begin = broker.post_json("/sets/a-set/begin", &begin).await;
    assert!(!begin.status.is_success(), "{}", begin.body);
    assert_eq!(approved(&broker).await, 0);
    let told = told(&broker, &launch, &operation).await;
    assert_eq!(told["status"], "pending");
}

/// A notification goes through other hands, so it has nothing of what the call sends. What the
/// launcher wrote is under labels that say so.
#[tokio::test]
async fn the_notification_of_a_call_says_whose_words_it_has() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, _, link) = held(&broker, &launch).await;
    let rung = broker.capture.rung();
    let rung = rung.last().unwrap();
    assert_eq!(
        rung.title,
        "warden: desk-app wants GitHub call on example/service: \
         POST /repos/example/service/issues"
    );
    assert_eq!(
        rung.message,
        "project (from the launcher): service\nsession (from the launcher): fix the build"
    );
    // The page has the same lines, with a capital letter.
    let page = broker.get(&format!("/approve/{link}")).await.body;
    for line in rung.message.lines() {
        let (label, value) = line.split_once(": ").unwrap();
        let label = format!("{}{}", label[..1].to_uppercase(), &label[1..]);
        assert!(page.contains(&label), "{label}: {page}");
        assert!(page.contains(value), "{value}: {page}");
    }
}

/// The broker has the query and the body of a call that waits, so it does not say otherwise.
#[tokio::test]
async fn the_owner_is_told_what_is_not_shown_of_a_call() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, _, link) = held(&broker, &launch).await;
    let waits = "Review opens its page, with its query and what the launcher gave of its body.";
    let over = "Its query and its body are not kept.";
    let page = broker.get("/pending").await.body;
    assert!(page.contains(waits), "{page}");
    assert!(!page.contains(over), "{page}");
    assert_eq!(broker.deny(&link).await.status, StatusCode::OK);
    let page = broker.get("/history").await.body;
    assert!(page.contains(over), "{page}");
}

/// The broker holds the call itself, so what the backend cannot say of the request before it does
/// not matter.
#[tokio::test]
async fn a_held_call_is_listed_as_held_while_the_backend_is_out() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let ask = TestBroker::pi_request("Check disks", Window::M15);
    let (first, _) = broker.create_request(AGENT, ask).await;
    // An agent's request waits for longer than a call, and what ends first is listed first.
    broker.clock.advance(20 * 60);
    let (_, launch) = with_calls(&broker, "launch-app").await;
    let (_, request, link) = held(&broker, &launch).await;
    broker.backend.set_target_outage(Some("out of reach"));
    let page = broker.get("/pending").await.body;
    let place = |id: &RequestId| page.find(id.as_str()).unwrap();
    assert!(place(&first.id) < place(&request), "{page}");
    assert!(page.contains("Review opens its page, with its query"));
    assert!(!page.contains("Warden does not hold this call"));
    let answer = broker.approve(&link, Window::M15).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// The backend is out for the whole list once it was for one request, whatever comes in between.
#[tokio::test]
async fn a_call_that_is_not_held_does_not_have_the_list_wait_for_the_backend_again() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "launch-app").await;
    for agent in ["first-agent", "second-agent"] {
        broker.add_agent(agent).await;
        let ask = TestBroker::pi_request("Check disks", Window::M15);
        broker.create_request(agent, ask).await;
        broker.clock.advance(10);
    }
    let call = launcher.ask_call(&launch, "POST", ISSUES, "issues:write");
    let call = call.await.unwrap();
    let between = "UPDATE requests SET expires_at = \
                   (SELECT min(expires_at) + 1 FROM requests WHERE launcher_app IS NULL) \
                   WHERE id = $1";
    let between = sqlx::query(between).bind(call.request.as_str());
    between.execute(&broker.state().pool).await.unwrap();
    broker.backend.set_target_outage(Some("out of reach"));
    let before = broker.backend.policy_reads();
    let page = broker.get("/pending").await.body;
    assert!(page.contains("Warden does not hold this call"), "{page}");
    assert_eq!(broker.backend.policy_reads() - before, 1);
}

/// Whoever shows more than the one credential could be anyone of them.
#[tokio::test]
async fn a_credential_beside_another_is_none() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let bearer = broker.add_agent("other-agent").await;
    let asked = json!(launch.asking(&broker, &issue("a title")).await);
    let (operation, _, _) = held(&broker, &launch).await;
    let named = json!({"generation": launch.generation, "operation": operation});
    let before = left(&broker).await;
    for (path, body) in [(CREATE, &asked), (STATUS, &named), (CANCEL, &named)] {
        let credential = launch.call("POST", path, body).headers()[header::AUTHORIZATION].clone();
        let bearer = format!("Bearer {bearer}").parse().unwrap();

        let bytes = body.to_string().into_bytes();
        let mut signed = broker.signed_request(&launcher.app.key, "desk-app", "POST", path, bytes);
        let headers = signed.headers_mut();
        headers.insert(header::AUTHORIZATION, credential.clone());
        let mut named_too = launch.call("POST", path, body);
        let agent = "desk-app".parse().unwrap();
        named_too.headers_mut().insert("warden-agent", agent);
        let mut twice = launch.call("POST", path, body);
        twice
            .headers_mut()
            .append(header::AUTHORIZATION, credential);
        let mut with_bearer = launch.call("POST", path, body);
        with_bearer
            .headers_mut()
            .append(header::AUTHORIZATION, bearer);
        for (what, request) in [
            ("signed", signed),
            ("an agent's name", named_too),
            ("twice", twice),
            ("a bearer", with_bearer),
        ] {
            let answer = broker.api_send(request).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}: {what}");
        }
    }
    assert_eq!(left(&broker).await, before);
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "pending");
}

/// Withdrawing gives nothing, so an app that is no launcher any more may still do it.
#[tokio::test]
async fn a_call_can_be_withdrawn_without_the_role() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, _) = held(&broker, &launch).await;
    let name = "desk-app".parse().unwrap();
    let now = broker.clock.now();
    let removed = remove_app(&broker.state().pool, &name, Some(AppRole::Launcher), now).await;
    removed.unwrap();
    let named = json!({"generation": launch.generation, "operation": operation});
    let answer = launch.post(&broker, CANCEL, &named).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // The end of the role ended it before.
    assert_eq!(answer.json()["status"], "cancelled");
    assert_eq!(answer.json()["request"], json!(request));
    let none = Vec::<Value>::new();
    assert_eq!(broker.audit_events("request_cancelled").await, none);
}

/// Another process ends the launch, and the sweep of this one tells whoever waits.
#[tokio::test]
async fn a_waiting_status_call_hears_of_a_launch_that_another_process_closed() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request, _) = held(&broker, &launch).await;
    let remove = async {
        until_heard(&broker, &request).await;
        let state = broker.state();
        let (name, now) = ("desk-app".parse().unwrap(), broker.clock.now());
        remove_app(&state.pool, &name, None, now).await.unwrap();
        state.requests.sweep_launches().await.unwrap();
    };
    let still = StillClock::new();
    let (answer, ()) = tokio::join!(waited(&broker, &launch, &operation, 30), remove);
    drop(still);
    assert_eq!(answer.json()["status"], "cancelled", "{}", answer.body);
    assert!(!broker.holds_calls());
}

/// The first block of `kind` in `text` after `heading`, in one line.
fn block(text: &str, heading: &str, kind: &str) -> String {
    let (_, after) = text.split_once(heading).unwrap();
    let (_, after) = after.split_once(&format!("```{kind}\n")).unwrap();
    let (block, _) = after.split_once("```").unwrap();
    block.lines().map(str::trim).collect()
}

/// An app can test itself against the example.
#[tokio::test]
async fn the_documented_call_is_described_as_documented() {
    let launchers = include_str!("../../../../../../../../docs/launchers.md");
    let protocol = include_str!("../../../../../../../../docs/agent-protocol.md");
    let sent = block(launchers, "## Describing a call", "text");
    let expected = block(protocol, "## Describing a call", "json");
    let expected: Value = serde_json::from_str(&expected).unwrap();
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let answer = describe_raw(&broker, &launch, sent.into()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), expected);
}
