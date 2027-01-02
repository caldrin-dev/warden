//! Real controller routes, manual time and ephemeral signing and TLS fixtures.
//! No installation tokens or operator credentials are used.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::{
    delegate,
    requests::Clock,
    test_wait,
    testkit::{HttpsUpstream, TEST_OWNER, TestBroker, TestResponse},
};
use warden_broker_proto::DelegateName;

const CREATE: &str = "/v1/delegate/native";
mod aws;
mod catalogue;
pub(crate) mod git;
pub(crate) mod github;
mod lookups;
pub(crate) mod nomad;
mod permissions;
#[expect(
    clippy::async_yields_async,
    reason = "a change is prepared, then refused something, and only then made"
)]
mod recorded;
mod ssh;
const PENDING: &str = "/v1/delegate/requests";
const PROJECT: &str = "33333333-3333-4333-8333-333333333333";
const REPO: &str = "example/service";
const OTHER: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const COMMIT:&[u8]=b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Builder <builder@example.com> 1800000000 +0000\ncommitter Builder <builder@example.com> 1800000000 +0000\n\nChange\n";

fn intent(b: &TestBroker, number: u32, action: Value, data: &[u8]) -> Value {
    let now = b.clock.now();
    let mut envelope = json!({"version":1,"provider":"codex","session":"11111111-1111-4111-8111-111111111111",
        "generation":"22222222-2222-4222-8222-222222222222","project":PROJECT,
        "nonce":format!("{number:08x}-4444-4444-8444-444444444444"),
        "repository":REPO,"issued":now,"expires":now+300,
        "digest":hex::encode(Sha256::digest(data))});
    envelope["action"] = action;
    envelope
}

fn commit(b: &TestBroker, n: u32) -> Value {
    intent(b, n, json!({"kind":"commit"}), COMMIT)
}
fn route(i: &Value) -> String {
    format!("{CREATE}/{}", i["nonce"].as_str().unwrap())
}

async fn configure(b: &TestBroker, permissions: &[Value]) -> anyhow::Result<()> {
    let scopes: Vec<_> = permissions
        .iter()
        .map(|p| json!({"project":PROJECT,"repository":REPO,"permission":p}))
        .collect();
    delegate::configure(
        &b.state().pool,
        &b.state().audit,
        &DelegateName::try_from("controller".to_owned())?,
        &serde_json::to_vec(&scopes)?,
        b.clock.now(),
    )
    .await
}

async fn decision(b: &TestBroker, key: &str, e: &Value, choice: &str) -> TestResponse {
    b.api_post_json(
        key,
        &format!("{}/decision", route(&e["intent"])),
        &json!({"choice":choice,"fingerprint":e["fingerprint"]}),
    )
    .await
}

async fn request(b: &TestBroker, key: &str, i: &Value) -> Value {
    let created = b.api_post_json(key, CREATE, i).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let e = created.json();
    assert_eq!(e["intent"], *i);
    assert_eq!(e["state"], "pending");
    e
}

async fn approve(b: &TestBroker, key: &str, i: &Value) -> Value {
    let e = request(b, key, i).await;
    let resp = decision(b, key, &e, "approve").await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["state"], "approved");
    e
}

async fn use_once(b: &TestBroker, key: &str, e: &Value, payload: &[u8]) -> TestResponse {
    b.api_send(use_request(key, e, payload)).await
}

async fn assert_outcome(b: &TestBroker, entry: &Value, outcome: &str) {
    let events = b.audit_events("native_operation").await;
    assert!(
        events
            .iter()
            .any(|v| v["nonce"] == entry["intent"]["nonce"] && v["outcome"] == outcome),
        "{outcome}"
    );
}

async fn check_body_limit(b: &TestBroker, key: &str, entry: &Value, limit: usize) {
    // At the cap the bytes reach digest validation. Over it the reader refuses first.
    let data = vec![0; limit + 1];
    assert_eq!(use_once(b, key, entry, &data[..limit]).await.status, 403);
    assert_eq!(use_once(b, key, entry, &data).await.status, 400);
}

fn use_request(key: &str, e: &Value, payload: &[u8]) -> Request<Body> {
    let i = &e["intent"];
    Request::post(format!("{}/use", route(i)))
        .header("Tailscale-User-Login", TEST_OWNER)
        .header("Authorization", format!("Bearer {key}"))
        .header("X-Controller-Session", i["session"].as_str().unwrap())
        .header("X-Controller-Generation", i["generation"].as_str().unwrap())
        .header("X-Operation", e["fingerprint"].as_str().unwrap())
        .body(Body::from(payload.to_vec()))
        .unwrap()
}

#[tokio::test]
async fn one_shot_commit_never_appears_as_a_machine_grant() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    let another = b.add_delegate("second").await;
    let agent = b.add_agent("controller").await;
    let before = b.api_get(&agent, "/v1/grants").await.json();
    let i = commit(&b, 1);
    assert_eq!(b.api_post_json(&key, CREATE, &i).await.status, 403);
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    for (field, value) in [("project", OTHER), ("repository", "example/second")] {
        let mut different = i.clone();
        different[field] = json!(value);
        assert_eq!(b.api_post_json(&key, CREATE, &different).await.status, 403);
    }
    let e = request(&b, &key, &i).await;
    assert_eq!(request(&b, &key, &i).await, e);
    assert_eq!(
        b.api_get(&key, PENDING).await.json()["requests"],
        json!([e])
    );
    assert_eq!(
        b.api_get(&another, PENDING).await.json()["requests"],
        json!([])
    );
    assert_eq!(decision(&b, &another, &e, "approve").await.status, 404);
    assert_eq!(use_once(&b, &key, &e, COMMIT).await.status, 409);
    let mut changed = i.clone();
    changed["session"] = json!(OTHER);
    assert_eq!(b.api_post_json(&key, CREATE, &changed).await.status, 409);
    changed["nonce"] = commit(&b, 2)["nonce"].clone();
    assert_eq!(b.api_post_json(&key, CREATE, &changed).await.status, 409);
    let mut bad = e.clone();
    bad["fingerprint"] = json!("copied");
    assert_eq!(decision(&b, &key, &bad, "approve").await.status, 409);
    for _ in 0..2 {
        assert_eq!(
            decision(&b, &key, &e, "approve").await.json()["state"],
            "approved"
        );
    }
    assert_eq!(use_once(&b, &agent, &e, COMMIT).await.status, 401);
    assert_eq!(use_once(&b, &another, &e, COMMIT).await.status, 404);
    for field in ["session", "generation"] {
        let mut copied = e.clone();
        copied["intent"][field] = json!(OTHER);
        assert_eq!(use_once(&b, &key, &copied, COMMIT).await.status, 403);
    }
    assert_eq!(use_once(&b, &key, &e, b"changed").await.status, 403);
    check_body_limit(&b, &key, &e, 256 * 1024).await;
    let (first, second) = tokio::join!(
        use_once(&b, &key, &e, COMMIT),
        use_once(&b, &key, &e, COMMIT)
    );
    let (ok, refused) = if first.status == 200 {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(ok.status, 200);
    assert_outcome(&b, &e, "completed").await;
    assert_eq!(refused.status, 409);
    let sig = ssh_key::SshSig::from_pem(ok.json()["signature"].as_str().unwrap()).unwrap();
    b.backend
        .commit_signing_public_key()
        .verify("git", COMMIT, &sig)
        .unwrap();
    assert_eq!(b.api_get(&agent, "/v1/grants").await.json(), before);
    let b = b.restart().await;
    assert_eq!(
        b.api_get(&key, &route(&i)).await.json()["state"],
        "consumed"
    );
    assert_eq!(use_once(&b, &key, &e, COMMIT).await.status, 409);
    assert_eq!(
        b.api_post_json(&key, CREATE, &i).await.json()["state"],
        "consumed"
    );
    let log = serde_json::to_string(&b.audit_entries().await).unwrap();
    let signed = b.audit_events("native_commit_signed").await;
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0]["payload_sha256"], i["digest"]);
    assert_eq!(
        signed[0]["key_fingerprint"],
        b.backend
            .commit_signing_public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    );
    assert!(!log.contains("builder@example.com") && !log.contains(&key));
    assert!(log.contains("consumed"));
}

#[tokio::test]
async fn admission_budget_survives_withdrawal_and_never_blocks_cancellation() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let first = request(&b, &key, &commit(&b, 1)).await;
    let more: Vec<_> = (2..=128).map(|n| commit(&b, n)).collect();
    for some in more.chunks(16) {
        futures_util::future::join_all(some.iter().map(|i| request(&b, &key, i))).await;
    }
    assert_eq!(
        b.api_post_json(&key, CREATE, &commit(&b, 129)).await.status,
        429
    );
    assert_eq!(decision(&b, &key, &first, "cancel").await.status, 200);
    b.clock.advance(59);
    assert_eq!(
        b.api_post_json(&key, CREATE, &commit(&b, 129)).await.status,
        429
    );
    b.clock.advance(1);
    let last = request(&b, &key, &commit(&b, 129)).await;
    assert_eq!(decision(&b, &key, &last, "revoke").await.status, 200);
}

/// The controller has a fixed vocabulary, so one word of it says so. The state of the request
/// then shows what became of it.
#[tokio::test]
async fn a_controller_is_told_that_its_decision_was_not_confirmed() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let revoked = request(&b, &key, &commit(&b, 1)).await;
    let approved = request(&b, &key, &commit(&b, 2)).await;
    crate::unconfirmed::confirm_no_commit(&b).await;
    for (entry, choice) in [(revoked, "revoke"), (approved, "approve")] {
        let answer = decision(&b, &key, &entry, choice).await;
        assert_eq!(crate::unconfirmed::error(&answer), "unconfirmed");
    }
}

#[tokio::test]
async fn observed_expiry_cannot_be_undone_by_rewinding_the_clock() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let issued = b.clock.now();
    let e = approve(&b, &key, &commit(&b, 1)).await;
    b.clock.advance(300);
    let path = route(&e["intent"]);
    assert_eq!(b.api_get(&key, &path).await.json()["state"], "expired");
    let b = b.restart().await;
    b.clock.set(issued);
    assert_eq!(use_once(&b, &key, &e, COMMIT).await.status, 409);
    assert_eq!(b.api_get(&key, &path).await.json()["state"], "expired");
}

#[tokio::test]
async fn a_rotated_key_or_hash_matched_tag_cannot_obtain_a_commit_signature() {
    use getrandom::{SysRng, rand_core::UnwrapErr};
    use ssh_key::{Algorithm, PrivateKey};
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let tag=b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype tree\ntag v1\ntagger Builder <builder@example.com> 1800000000 +0000\n\nRelease\n";
    let attempt = approve(&b, &key, &intent(&b, 1, json!({"kind":"commit"}), tag)).await;
    assert_eq!(use_once(&b, &key, &attempt, tag).await.status, 400);
    assert_eq!(use_once(&b, &key, &attempt, tag).await.status, 409);
    let e = approve(&b, &key, &commit(&b, 2)).await;
    b.backend.set_commit_signing_key(Some(
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap(),
    ));
    assert_eq!(use_once(&b, &key, &e, COMMIT).await.status, 403);
}

#[tokio::test]
async fn a_spent_signature_counts_after_revocation_until_the_daily_boundary() {
    let b = TestBroker::with_commit_signing_per_day(1).await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let spent = approve(&b, &key, &commit(&b, 1)).await;
    assert_eq!(use_once(&b, &key, &spent, COMMIT).await.status, 200);
    assert_eq!(decision(&b, &key, &spent, "revoke").await.status, 200);
    b.clock.advance(86_399);
    let next = approve(&b, &key, &commit(&b, 2)).await;
    assert_eq!(use_once(&b, &key, &next, COMMIT).await.status, 429);
    b.clock.advance(1);
    assert_eq!(use_once(&b, &key, &next, COMMIT).await.status, 200);
}

#[tokio::test]
async fn withdrawal_beats_delayed_approval_and_survives_restart() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    let policy = json!({"kind":"commit"});
    configure(&b, std::slice::from_ref(&policy)).await.unwrap();
    for (n, choice, expected) in [
        (1, "deny", "denied"),
        (2, "cancel", "canceled"),
        (3, "revoke", "revoked"),
    ] {
        let e = request(&b, &key, &commit(&b, n)).await;
        for _ in 0..2 {
            assert_eq!(
                decision(&b, &key, &e, choice).await.json()["state"],
                expected
            );
        }
        assert_eq!(decision(&b, &key, &e, "approve").await.status, 409);
        assert_eq!(use_once(&b, &key, &e, COMMIT).await.status, 409);
    }
    let accepted = approve(&b, &key, &commit(&b, 4)).await;
    let pending = request(&b, &key, &commit(&b, 5)).await;
    configure(&b, &[]).await.unwrap();
    configure(&b, &[policy]).await.unwrap();
    assert_eq!(decision(&b, &key, &pending, "approve").await.status, 409);
    assert_eq!(use_once(&b, &key, &accepted, COMMIT).await.status, 409);
    let closed = approve(&b, &key, &commit(&b, 6)).await;
    let generation = closed["intent"]["generation"].as_str().unwrap();
    let close = format!("{CREATE}/close/{generation}");
    for _ in 0..2 {
        assert_eq!(b.api_post(&key, &close).await.status, 200);
    }
    let b = b.restart().await;
    assert_eq!(use_once(&b, &key, &closed, COMMIT).await.status, 409);
    assert_eq!(
        b.api_post_json(&key, CREATE, &commit(&b, 7)).await.status,
        403
    );
    let mut resumed = commit(&b, 8);
    resumed["generation"] = json!(OTHER);
    let renewed = approve(&b, &key, &resumed).await;
    b.clock.advance(300);
    assert_eq!(
        b.api_get(&key, &route(&resumed)).await.json()["state"],
        "expired"
    );
    assert_eq!(use_once(&b, &key, &renewed, COMMIT).await.status, 409);
    assert_eq!(b.api_post_json(&key, CREATE, &resumed).await.status, 410);
    let old = route(&closed["intent"]);
    b.clock.advance(86_399);
    b.state().requests.sweep_nonces().await.unwrap();
    assert_eq!(b.api_get(&key, &old).await.json()["state"], "revoked");
    b.clock.advance(1);
    b.state().requests.sweep_nonces().await.unwrap();
    assert_eq!(b.api_get(&key, &old).await.status, 404);
    assert_eq!(
        b.api_get(&key, &route(&resumed)).await.json()["state"],
        "expired"
    );
    assert_eq!(
        b.api_post_json(&key, CREATE, &commit(&b, 9)).await.status,
        403
    );
}

/// The spent operation still counts toward the daily limit afterwards.
#[tokio::test]
async fn an_unusable_clock_ends_nothing_for_good() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let spent = approve(&b, &key, &commit(&b, 1)).await;
    assert_eq!(use_once(&b, &key, &spent, COMMIT).await.status, 200);
    let generation = spent["intent"]["generation"].as_str().unwrap();
    let close = format!("{CREATE}/close/{generation}");
    assert_eq!(b.api_post(&key, &close).await.status, 200);
    let mut waiting = commit(&b, 2);
    waiting["generation"] = json!(OTHER);
    request(&b, &key, &waiting).await;
    let mut unread = commit(&b, 3);
    unread["generation"] = json!(OTHER);
    request(&b, &key, &unread).await;

    let now = b.clock.now();
    b.clock.set(warden_broker::requests::FAR_FUTURE);
    b.state().requests.sweep_expired().await.unwrap();
    b.state().requests.sweep_nonces().await.unwrap();
    // Everything has expired while the clock is unusable.
    assert_eq!(
        b.api_get(&key, &route(&waiting)).await.json()["state"],
        "expired"
    );
    let listed = b.api_get(&key, "/v1/delegate/requests").await;
    assert_eq!(listed.status, 200, "{}", listed.body);
    assert!(!listed.body.contains(OTHER), "{}", listed.body);

    b.clock.set(now);
    for intent in [&waiting, &unread] {
        assert_eq!(
            b.api_get(&key, &route(intent)).await.json()["state"],
            "pending"
        );
    }
    assert_eq!(
        b.api_get(&key, &route(&spent["intent"])).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_unusable_clock_lets_a_delegate_end_access_but_not_give_it() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    let denied = request(&b, &key, &commit(&b, 1)).await;
    let kept = request(&b, &key, &commit(&b, 2)).await;
    let revoked = approve(&b, &key, &commit(&b, 3)).await;
    let now = b.clock.now();
    let another = commit(&b, 4);
    b.clock.set(warden_broker::requests::FAR_FUTURE);
    for refused in [
        b.api_post_json(&key, CREATE, &another).await,
        decision(&b, &key, &kept, "approve").await,
        use_once(&b, &key, &revoked, COMMIT).await,
    ] {
        assert_eq!(refused.status, 503, "{}", refused.body);
        assert!(refused.body.contains("clock is wrong"), "{}", refused.body);
    }
    for (entry, choice) in [(&denied, "deny"), (&revoked, "revoke")] {
        let ended = decision(&b, &key, entry, choice).await;
        assert_eq!(ended.status, 200, "{}", ended.body);
    }
    b.clock.set(now);
    for (entry, state) in [
        (&denied, "denied"),
        (&kept, "pending"),
        (&revoked, "revoked"),
    ] {
        let found = b.api_get(&key, &route(&entry["intent"])).await;
        assert_eq!(found.json()["state"], state);
    }
}

#[tokio::test]
async fn api_grant_is_pinned_redacted_and_stops_while_waiting() {
    let _often = warden_broker::testkit::look_at_calls_every(50);
    let b = TestBroker::with_proxy_limits(warden_broker::proxy::ProxyLimits {
        max_calls: 1,
        ..Default::default()
    })
    .await;
    let key = b.add_delegate("controller").await;
    let upstream = HttpsUpstream::start().await;
    let canary = "canary-value-73";
    b.backend.set_api_secret(upstream.policy("monitor"), canary);
    let api = |p: &str| json!({"kind":"api","secret":"monitor","method":"GET","prefix":p});
    configure(&b, &[api("/echo"), api("/hang"), api("/redirect")])
        .await
        .unwrap();
    let data = br#"{"headers":[],"query":"page=2"}"#;
    let call = |n, path: &str| {
        intent(
            &b,
            n,
            json!({"kind":"api","secret":"monitor","method":"GET","path":path}),
            data,
        )
    };
    assert_eq!(
        b.api_post_json(&key, CREATE, &call(1, "/echoes"))
            .await
            .status,
        403
    );
    let echo = approve(&b, &key, &call(2, "/echo")).await;
    check_body_limit(&b, &key, &echo, 2 * 1024 * 1024).await;
    let result = use_once(&b, &key, &echo, data).await;
    assert_outcome(&b, &echo, "http_200").await;
    assert_eq!(result.status, 200, "{}", result.body);
    assert_eq!(result.json()["status"], 200);
    assert!(result.json()["redactions"].as_u64().unwrap() > 0);
    let text = String::from_utf8_lossy(
        &STANDARD
            .decode(result.json()["body_b64"].as_str().unwrap())
            .unwrap(),
    )
    .into_owned();
    assert!(!text.contains(canary));
    assert!(!result.body.contains(canary));
    let sent = upstream.received();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].headers["authorization"], "Bearer canary-value-73");
    assert_eq!(sent[0].path_and_query, "/echo?page=2");
    let redirect = approve(&b, &key, &call(3, "/redirect")).await;
    let response = use_once(&b, &key, &redirect, data).await;
    assert_eq!(response.json()["status"], 302);
    assert!(!response.body.contains(canary));
    let waiting = approve(&b, &key, &call(4, "/hang")).await;
    let extra = approve(&b, &key, &call(6, "/echo")).await;
    let request = use_once(&b, &key, &waiting, data);
    let revocation = async {
        test_wait::until("the pending API call", || upstream.received().len() == 3).await;
        assert_eq!(use_once(&b, &key, &extra, data).await.status, 429);
        assert_eq!(
            decision(&b, &key, &waiting, "revoke").await.json()["state"],
            "revoked"
        );
    };
    let (reply, ()) = tokio::join!(request, revocation);
    assert_eq!(reply.status, 410);
    tokio::time::timeout(test_wait::HANG, upstream.wait_for_abandoned(1))
        .await
        .unwrap();
    let moved = approve(&b, &key, &call(5, "/echo")).await;
    let other = HttpsUpstream::start().await;
    b.backend.set_api_secret(other.policy("monitor"), "changed");
    assert_eq!(use_once(&b, &key, &moved, data).await.status, 403);
    assert_eq!(upstream.received().len(), 3);
    assert!(other.received().is_empty());
    assert!(
        !serde_json::to_string(&b.audit_entries().await)
            .unwrap()
            .contains(canary)
    );
}
