//! An approved call: which token it carries, and what comes back.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::tailscale::{TAILNET, TOKEN_PREFIX, issuer};

use super::calls::{Calls, DEVICES, SCOPES, auth_key, bearer, devices, request};
use crate::common::request_limits::lower_new_requests;

const KEYS: &str = "/api/v2/tailnet/-/keys";

/// The launcher sets its tool up with the name of the tailnet.
#[tokio::test]
async fn a_launch_to_a_tailnet_is_told_its_name() {
    let calls = Calls::new(SCOPES).await;
    let told = calls.register().await.json();
    assert_eq!(told["tailnet"], TAILNET, "{told}");
    // Known from now on, so an outage of the backend ends no launch.
    let backend = &calls.broker.backend;
    backend.set_tailscale_outage(Some("connect down"));
    assert_eq!(calls.register().await.json(), told);
}

#[tokio::test]
async fn a_launch_to_a_tailnet_that_cannot_be_read_is_refused() {
    let mut calls = Calls::new(SCOPES).await;
    for down in [true, false] {
        // Nothing is remembered after that.
        calls.broker = calls.broker.restart().await;
        let backend = &calls.broker.backend;
        backend.set_tailscale_outage(down.then_some("connect down"));
        let target = calls.fake.target(&calls.parent);
        backend.set_tailscale("tailnet-01", down.then_some(target));
        let refused = calls.register().await;
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!(refused.status, status, "{down}: {}", refused.body);
    }
}

#[tokio::test]
async fn an_approved_read_is_sent_with_a_child_that_has_only_its_scope() {
    let calls = Calls::new(SCOPES).await;
    let sent = calls.run(&devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(sent.json()["status"], 200);
    let created = calls.created();
    assert_eq!(created.len(), 1, "{created:?}");
    assert_eq!(created[0]["scopes"], json!(["devices:core:read"]));
    // A device is only reached with one of its own tags.
    assert_eq!(created[0]["tags"], json!(["tag:ci", "tag:web"]));
    let id = calls.request_id().await;
    assert_eq!(created[0]["subject"], format!("warden:tailscale:call:{id}"));
    assert_eq!(created[0]["description"], format!("warden-{id}"));
    calls.childless().await;
    // The audit log has both ends of it, and no token.
    let entries = calls.broker.wait_for_audit_kind("tailscale_child", 2).await;
    let outcomes: Vec<&Value> = entries.iter().map(|entry| &entry["outcome"]).collect();
    assert_eq!(outcomes, ["created", "deleted"]);
    let call = &calls.sent(DEVICES)[0];
    for entry in &entries {
        assert_eq!(entry["request_id"], *id);
        assert_eq!(entry["child"], *calls.fake.holder(&bearer(call)));
        assert!(!entry.to_string().contains(TOKEN_PREFIX));
    }
    let history = calls.history().await;
    assert!(history.contains("Completed"), "{history}");
    assert!(!history.contains("Its token may still work"), "{history}");
}

#[tokio::test]
async fn the_parent_token_is_never_used_for_the_call() {
    const USER: &str = "/api/v2/users/u1CNTRL";
    let calls = Calls::new(SCOPES).await;
    let mut holders = Vec::new();
    for path in [DEVICES, USER] {
        let sent = calls.run(&request("GET", path, "")).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
        let sent = calls.sent(path);
        assert_eq!(sent.len(), 1, "{path}");
        holders.push(calls.fake.holder(&bearer(&sent[0])));
    }
    assert!(!holders.contains(&calls.parent), "{holders:?}");
    // Each call has a child of its own.
    assert_ne!(holders[0], holders[1]);
}

#[tokio::test]
async fn the_answer_is_returned_whole_with_its_etag() {
    let calls = Calls::new(&["federated_keys", "policy_file:read"]).await;
    let body = json!({"grants":[{"src":["tag:ci"],"dst":["*"]}],"note":"<é>"});
    let headers = [("etag", "\"e0b2816b418\""), ("x-request-id", "r1")];
    calls.fake.answer_next_with_headers("/acl", &headers, &body);
    let acl = request("GET", "/api/v2/tailnet/-/acl", "");
    let sent = calls.run(&acl).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let reply = sent.json();
    let received = STANDARD.decode(reply["body_b64"].as_str().unwrap());
    assert_eq!(received.unwrap(), serde_json::to_vec(&body).unwrap());
    let encoded = |text: &str| STANDARD.encode(text);
    let expected = json!([
        ["content-type", encoded("application/json")],
        ["etag", encoded("\"e0b2816b418\"")]
    ]);
    assert_eq!(reply["headers"], expected);
}

/// The token of the call is a secret of warden's, whatever Tailscale does with it.
#[tokio::test]
async fn an_answer_that_repeats_the_token_is_withheld() {
    let calls = Calls::new(SCOPES).await;
    let body = json!({"said":"<token>"});
    calls.fake.answer_next("/devices", &body);
    let sent = calls.run(&devices()).await;
    assert_eq!(
        sent.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        sent.body
    );
    assert!(!sent.body.contains(TOKEN_PREFIX));
    calls.childless().await;
    let history = calls.history().await;
    assert!(history.contains("Call started, no answer yet"), "{history}");
    assert!(!history.contains(TOKEN_PREFIX));
}

/// Each of these could not be passed on whole, or would give the token away.
#[tokio::test]
async fn an_answer_that_cannot_be_passed_on_whole_is_withheld() {
    let short = json!({"devices":[]});
    let long = json!({"devices":"a".repeat(1024 * 1024)});
    let twice = [("etag", "\"a\""), ("etag", "\"b\"")];
    let calls = Calls::new(SCOPES).await;
    let told = async || {
        let history = calls.history().await;
        history.matches("Call started, no answer yet").count()
    };
    for (what, headers, body) in [
        ("too long", &[][..], &long),
        ("encoded", &[("content-encoding", "gzip")], &short),
        ("a header twice", &twice, &short),
        ("the token in a header", &[("etag", "\"<token>\"")], &short),
    ] {
        let (sent_before, told_before) = (calls.sent(DEVICES).len(), told().await);
        calls
            .fake
            .answer_next_with_headers("/devices", headers, body);
        let sent = calls.run(&devices()).await;
        assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
        assert!(!sent.body.contains(TOKEN_PREFIX), "{what}");
        assert_eq!(calls.sent(DEVICES).len(), sent_before + 1, "{what}");
        calls.childless().await;
        assert!(told().await > told_before, "{what}");
    }
}

/// The owner would approve a URL that warden cannot send.
#[tokio::test]
async fn a_url_that_would_be_changed_on_the_way_is_refused_with_the_reason() {
    let calls = Calls::new(SCOPES).await;
    for path in [
        "/api/v2/tailnet/-/devices?fields='all'",
        "/api/v2/tailnet/-/./devices",
        "/api/v2/device/n{1}CNTRL",
    ] {
        let refused = calls.create(&request("GET", path, "")).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        let said = "cannot send this URL exactly as it is written";
        assert!(refused.body.contains(said), "{path}: {}", refused.body);
    }
    assert_eq!(calls.requests().await, 0);
    let escaped = "/api/v2/tailnet/-/devices?fields=%27all%27";
    let sent = calls.run(&request("GET", escaped, "")).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(calls.sent(escaped).len(), 1);
}

/// The broker remembers the target, and the owner can correct its item at any time.
#[tokio::test]
async fn a_changed_tailnet_is_known_to_the_next_call_that_names_it() {
    const OLD: &str = "old.example.ts.net";
    let calls = Calls::new(SCOPES).await;
    let right = calls.fake.target(&calls.parent);
    let wrong = calls.fake.target_in(OLD, &calls.parent);
    let backend = &calls.broker.backend;
    backend.set_tailscale("tailnet-01", Some(wrong));
    let named = |tailnet: &str| request("GET", &format!("/api/v2/tailnet/{tailnet}/devices"), "");
    let (old, new) = (named(OLD), named(TAILNET));
    let _ = calls.propose(&old).await;
    assert_eq!(calls.create(&new).await.status, StatusCode::FORBIDDEN);

    backend.set_tailscale("tailnet-01", Some(right));
    let sent = calls.run(&new).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(calls.create(&old).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_call_beyond_the_ceiling_is_refused_before_a_request_exists() {
    let policy = request("POST", "/api/v2/tailnet/-/acl", "{}");
    let key = request("POST", KEYS, &auth_key("tag:prod", 3600));
    for (scopes, raw, missing) in [
        (&["federated_keys", "dns:read"][..], policy, "policy_file"),
        // Nor is a tag that the parent does not have.
        (SCOPES, key, "tag:prod"),
    ] {
        let calls = Calls::new(scopes).await;
        let refused = calls.create(&raw).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let kind = if missing == "tag:prod" {
            "tags"
        } else {
            "scopes"
        };
        let said = format!(
            "Tailscale target tailnet-01 may not be given {missing}: it is not in the parent \
             identity's {kind}."
        );
        assert!(refused.body.contains(&said), "{}", refused.body);
        assert_eq!(calls.requests().await, 0);
        assert_eq!(calls.created().len(), 0);
    }
}

/// Tailscale makes no such key, and the agent is told why.
#[tokio::test]
async fn a_key_without_a_tag_is_refused_with_the_reason() {
    let calls = Calls::new(SCOPES).await;
    let body = auth_key("tag:ci", 3600).replace("\"tag:ci\"", "");
    let refused = calls.create(&request("POST", KEYS, &body)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.body.contains("this names no tag"));
    assert_eq!(calls.requests().await, 0);
}

#[tokio::test]
async fn a_call_asked_for_before_the_ceiling_is_known_says_so() {
    let calls = Calls::unread(SCOPES).await;
    let (operation, page) = calls.approved_page(&devices()).await;
    let said = "Warden could not read what it may do in Tailscale. This call may be refused.";
    assert!(page.contains(said), "{page}");
    assert!(page.contains("the whole answer of Tailscale"), "{page}");
    // It is read when the call is sent, as the token gets every tag.
    let sent = calls.send(&operation, &devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(calls.created()[0]["tags"], json!(["tag:ci", "tag:web"]));
}

#[tokio::test]
async fn an_unknown_call_gets_the_ceiling_without_federated_keys() {
    let calls = Calls::new(SCOPES).await;
    let raw = request("GET", "/api/v2/no-such-thing", "");
    let (operation, page) = calls.approved_page(&raw).await;
    assert!(page.contains("Unknown to warden"), "{page}");
    assert!(page.contains("which can hold a new secret"), "{page}");
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    // The fake does not know the call either. Its refusal is an answer like any other.
    assert_eq!(sent.json()["status"], 403);
    let mut scopes = SCOPES.to_vec();
    scopes.retain(|scope| *scope != "federated_keys");
    let created = &calls.created()[0];
    assert_eq!(created["scopes"], json!(scopes));
    assert_eq!(created["tags"], json!(["tag:ci", "tag:web"]));
}

#[tokio::test]
async fn an_auth_key_call_gets_the_bodys_tags() {
    let calls = Calls::new(SCOPES).await;
    let raw = request("POST", KEYS, &auth_key("tag:ci", 3600));
    let (operation, page) = calls.approved_page(&raw).await;
    assert!(page.contains("with the new key"), "{page}");
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    // The session gets the key, as the owner was told.
    let body = STANDARD.decode(sent.json()["body_b64"].as_str().unwrap());
    let made: Value = serde_json::from_slice(&body.unwrap()).unwrap();
    assert!(made["key"].as_str().unwrap().starts_with("tskey-auth-"));
    let created = &calls.created()[0];
    assert_eq!(created["scopes"], json!(["auth_keys"]));
    assert_eq!(created["tags"], json!(["tag:ci"]));
}

#[tokio::test]
async fn a_change_of_wardens_own_login_has_its_own_words() {
    let calls = Calls::new(&["federated_keys", "all"]).await;
    let change = json!({"keyType":"federated","scopes":["dns"],"subject":"a","audience":"b",
        "issuer":"https://issuer.example.org"})
    .to_string();
    let own = format!("{KEYS}/{}", calls.parent);
    let other = format!("{KEYS}/kotherCNTRL");
    for (method, body, says) in [
        ("DELETE", "", "Delete warden’s own login to this tailnet"),
        (
            "PUT",
            change.as_str(),
            "Change warden’s own login to this tailnet",
        ),
    ] {
        let (_, page) = calls.approved_page(&request(method, &own, body)).await;
        assert!(page.contains(says), "{method}: {page}");
        let (_, page) = calls.approved_page(&request(method, &other, body)).await;
        assert!(!page.contains("warden’s own login"), "{method}: {page}");
    }
}

/// The tool logs in for itself: it gets the token of its own identity, and warden makes none.
#[tokio::test]
async fn a_login_of_the_tool_carries_nothing_of_wardens() {
    const LOGIN: &str = "/api/v2/oauth/token-exchange";
    // Not even what warden may give is known.
    let calls = Calls::unread(SCOPES).await;
    let own = calls.fake.add_parent(&["dns:read"], &[]);
    let now = calls.broker.clock.now();
    let audience = format!("api.tailscale.com/{own}");
    let subject = "warden:tailscale:parent";
    let pass = issuer().pass(subject, &audience, now).unwrap();
    let body = format!("client_id={own}&jwt={}", pass.as_str());
    let raw = request("POST", LOGIN, &body);
    let (operation, page) = calls.approved_page(&raw).await;
    assert!(page.contains("cannot end it"), "{page}");
    assert!(!page.contains("could not read"), "{page}");
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let answer = STANDARD.decode(sent.json()["body_b64"].as_str().unwrap());
    let answer: Value = serde_json::from_slice(&answer.unwrap()).unwrap();
    let token = answer["access_token"].as_str().unwrap();
    assert_eq!(calls.fake.holder(token), own);

    let logins = calls.sent(LOGIN);
    assert_eq!(logins.len(), 1, "warden logged in too");
    assert!(!logins[0].headers.contains_key("authorization"));
    assert_eq!(calls.created().len(), 0);
    calls.rows("TRUE", 0).await;
    let history = calls.history().await;
    assert!(history.contains("Completed"), "{history}");
    assert!(!history.contains("Its token may still work"), "{history}");
    assert!(!history.contains(token), "{history}");
}

/// A deployment and a stream are Nomad's.
#[tokio::test]
async fn neither_a_deployment_nor_a_stream_goes_to_a_tailnet() {
    let calls = Calls::new(SCOPES).await;
    let mut stream = devices();
    stream["transport"] = json!("web_socket");
    assert_eq!(calls.create(&stream).await.status, StatusCode::FORBIDDEN);
    let deploy = json!({"generation":calls.generation,"cleanup":false,"plan":devices(),
        "run":devices(),"logs":null});
    let refused = calls.post("deploy", &deploy).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    // Nor does a call of Nomad's.
    let nomad = request("GET", "/v1/jobs", "");
    assert_ne!(calls.create(&nomad).await.status, StatusCode::OK);
    assert_eq!(calls.requests().await, 0);
}

/// Nor does one that registers again and again.
#[tokio::test]
async fn the_limits_hold_before_a_registration_reads_an_unreadable_target() {
    let mut calls = Calls::new(SCOPES).await;
    // Nothing is remembered after that.
    calls.broker = calls.broker.restart().await;
    lower_new_requests(&calls.broker, 6).await;
    let backend = &calls.broker.backend;
    backend.set_tailscale_outage(Some("connect down"));
    let mut refused = 0;
    for _ in 0..8 {
        let answer = calls.register().await;
        refused += usize::from(answer.status == StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(refused, 2);
}

/// An agent past its limit makes the broker read nothing.
#[tokio::test]
async fn the_limits_hold_before_an_unknown_target_is_read() {
    let calls = Calls::unread(SCOPES).await;
    lower_new_requests(&calls.broker, 6).await;
    calls.broker.backend.set_tailscale("tailnet-01", None);
    let mut refused = 0;
    for _ in 0..8 {
        let answer = calls.create(&devices()).await;
        refused += usize::from(answer.status == StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(refused, 2);
}
