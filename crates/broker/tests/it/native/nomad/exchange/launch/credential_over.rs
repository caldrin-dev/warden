//! What a credential can still do once its launch is over, and what ends a launch for good.

use futures_util::future::join_all;
use warden_broker::agents::{self, AgentPublicKey, set_key_audited};
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::test_keys::random_key;
use warden_broker::testkit::{break_audit_log, repair_audit_log};

use super::access::close;
use super::credential::{is_denied, recorded, register};
use super::key_change::set_key;
use super::rules::proposal;
use super::{Algorithm, Fixture, Id, StatusCode, TEST_START, Value, json, request};

const V3: Option<u8> = Some(3);

#[derive(Debug, Clone, Copy)]
enum Over {
    Closed,
    PolicyWithdrawn,
    Lapsed,
    Swept,
}

async fn withdraw_policy(f: &Fixture) {
    sqlx::query("DELETE FROM proxy_launcher_policy WHERE agent = $1")
        .bind(f.agent.as_str())
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
}

/// The launcher learns what became of its calls and withdraws them, with a credential as with a
/// signature.
#[tokio::test]
async fn a_launch_that_is_over_is_told_of_its_calls_and_ends_them() {
    // Each in a launch of protocol 2 and in one of protocol 3, with a call that waits and one
    // that is approved. So late that the approval has time left when the lease is over.
    let rows = [
        Over::Closed,
        Over::PolicyWithdrawn,
        Over::Lapsed,
        Over::Swept,
    ];
    let protocols = [Some(2), V3].repeat(rows.len());
    let launches = Fixture::all_speaking(&protocols).await;
    let clock = &launches[0].broker.clock;
    clock.advance(890);
    let calls = join_all(launches.iter().map(async |f| {
        let (waiting, _, _) = f.propose().await;
        let (approved, url, _) = f.propose().await;
        f.approve(&url).await;
        [waiting, approved]
    }))
    .await;
    let launches: Vec<_> = launches.iter().zip(&calls).collect();
    for (over, pair) in rows.iter().zip(launches.chunks(2)) {
        match over {
            Over::Closed => {
                join_all(pair.iter().map(|(f, _)| close(f))).await;
            }
            Over::PolicyWithdrawn => {
                join_all(pair.iter().map(|(f, _)| withdraw_policy(f))).await;
            }
            Over::Lapsed => clock.advance(10),
            // Their lease is over too by now.
            Over::Swept => {
                assert_eq!(closed(pair).await, 0);
                let requests = &pair[0].0.broker.state().requests;
                assert!(requests.sweep_launches().await.unwrap() >= 2);
                assert_eq!(closed(pair).await, 2);
            }
        }
        let told = join_all(pair.iter().map(|(f, calls)| told_of(f, calls, *over))).await;
        assert_eq!(told[0], told[1], "{over:?}");
    }
}

/// How many of `launches` have an entry that they were ended.
async fn closed(launches: &[(&Fixture, &[Value; 2])]) -> usize {
    let broker = &launches[0].0.broker;
    let entries = broker.audit_events("proxy_launch_closed").await;
    let has_entry = |f: &Fixture| {
        let generation = json!(f.generation);
        entries
            .iter()
            .any(|entry| entry["generation"] == generation)
    };
    launches.iter().filter(|(f, _)| has_entry(f)).count()
}

/// What `f`, whose launch is over, is told of its two calls while it ends them.
async fn told_of(
    f: &Fixture,
    [waiting, approved]: &[Value; 2],
    over: Over,
) -> Vec<(&'static str, StatusCode, Value)> {
    let mut answers = Vec::new();
    for (action, reference) in [
        ("status", waiting),
        ("status", approved),
        ("cancel", waiting),
        ("abandon", approved),
        ("status", waiting),
        ("status", approved),
    ] {
        let answer = f.post(action, reference).await;
        let mut said = answer.json();
        // It names the launch, which is another one each time.
        said.as_object_mut().unwrap().remove("operation_b64");
        answers.push((action, answer.status, said));
    }
    let of = format!("{over:?} {}", f.registration["protocol"]);
    for (action, status, said) in &answers {
        if *action != "cancel" {
            assert_eq!(*status, StatusCode::OK, "{of}: {said}");
        }
    }
    let (_, _, last) = &answers[4];
    assert_eq!(last["status"], "cancelled", "{of}");
    // Nothing new comes of it. Last, as this ends one whose lease is over.
    is_denied(&f.post("create", &proposal(f, &request())).await, &of);
    answers
}

/// Giving up a call only ends access, so nothing holds it up. What became of one is told by a time
/// that can be right.
#[tokio::test]
async fn a_call_is_given_up_without_a_usable_clock() {
    let f = Fixture::speaking(V3).await;
    let (waiting, _, _) = f.propose().await;
    let (approved, url, _) = f.propose().await;
    f.approve(&url).await;
    let now = f.broker.clock.now();
    f.broker.clock.set(FAR_FUTURE);
    for (action, reference) in [("cancel", &waiting), ("abandon", &approved)] {
        let status = f.post("status", reference).await;
        assert_eq!(status.status, StatusCode::SERVICE_UNAVAILABLE);
        let answer = f.post(action, reference).await;
        assert_eq!(answer.status, StatusCode::OK, "{action}: {}", answer.body);
    }
    f.broker.clock.set(now);
    assert_eq!(f.status(&waiting).await, "cancelled");
    assert_eq!(f.status(&approved).await, "revoked");
    // The launch itself goes on.
    f.propose().await;
}

/// It could not ask by its own authentication either.
#[tokio::test]
async fn a_revoked_agents_credential_only_gives_calls_up() {
    let f = Fixture::speaking(V3).await;
    let (waiting, _, _) = f.propose().await;
    let (left, _, _) = f.propose().await;
    let agent = "launcher".parse().unwrap();
    // In another process, so that nothing here is told.
    agents::revoke(&f.broker.state().pool, &agent, TEST_START)
        .await
        .unwrap();
    for (action, reference) in [("cancel", &waiting), ("abandon", &left)] {
        is_denied(&f.post("status", reference).await, "revoked");
        let answer = f.post(action, reference).await;
        assert_eq!(answer.status, StatusCode::OK, "{action}: {}", answer.body);
    }
    is_denied(&f.post("status", &waiting).await, "revoked");
}

/// Not even its own key makes the credential work again.
#[tokio::test]
async fn a_new_key_ends_the_launches_of_the_earlier_one() {
    let mut f = Fixture::speaking(V3).await;
    let (waiting, _, _) = f.propose().await;
    let (approved, url, _) = f.propose().await;
    f.approve(&url).await;
    let old = f.key.clone();
    // The key that it has ends nothing.
    set_key(&f, &old).await;
    assert_eq!(recorded(&f).await.1, 0);
    assert_eq!(f.status(&approved).await, "approved");

    set_key(&f, &random_key(Algorithm::Ed25519)).await;
    assert_eq!(recorded(&f).await.1, 1);
    let closed = f.broker.audit_events("proxy_launch_closed").await;
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0]["generation"], json!(f.generation));
    // The change was made by another process, and this one gives up the bytes with its next sweep.
    assert!(f.broker.holds_calls());
    f.broker.state().requests.sweep_launches().await.unwrap();
    assert!(!f.broker.holds_calls());
    is_denied(&f.post("status", &approved).await, "another key");

    set_key(&f, &old).await;
    for (reference, status) in [(&waiting, "cancelled"), (&approved, "revoked")] {
        let told = f.post("status", reference).await.json();
        assert_eq!(told["status"], status, "{told}");
        assert_eq!(told["ended"]["by"], "launch closed", "{told}");
    }
    is_denied(&f.post("create", &proposal(&f, &request())).await, "create");
    let send = json!({"operation_b64": approved["operation_b64"], "request": request()});
    is_denied(&f.post("use", &send).await, "use");
    f.broker.clock.advance(300);
    is_denied(&f.post("renew", &json!({})).await, "renew");
    assert!(f.upstream.received().is_empty());

    // The agent launches again as before.
    f.generation = Id::random();
    f.registration["generation"] = json!(f.generation);
    register(&mut f).await;
    f.propose().await;
}

/// The end of the launches is one change with the new key, so neither is made without the other.
#[tokio::test]
async fn a_key_that_cannot_be_recorded_ends_no_launch() {
    let f = Fixture::speaking(V3).await;
    let new = random_key(Algorithm::Ed25519);
    let public = AgentPublicKey::parse(&new.public_key().to_openssh().unwrap()).unwrap();
    let state = f.broker.state();
    let agent = "launcher".parse().unwrap();
    break_audit_log(&state.pool).await;
    let refused = set_key_audited(&state.pool, &state.audit, &agent, &public, TEST_START).await;
    assert!(refused.is_err());
    repair_audit_log(&state.pool).await;
    assert_eq!(recorded(&f).await.1, 0);
    f.propose().await;
}

/// Nobody called it in time, and nothing of it waits, so only the sweep finds it.
#[tokio::test]
async fn a_lapsed_launch_with_a_credential_is_swept() {
    let f = Fixture::speaking(V3).await;
    let requests = &f.broker.state().requests;
    f.broker.clock.advance(899);
    assert_eq!(requests.sweep_launches().await.unwrap(), 0);
    f.broker.clock.advance(1);
    assert_eq!(requests.sweep_launches().await.unwrap(), 1);
    assert_eq!(requests.sweep_launches().await.unwrap(), 0);
    f.broker.clock.set(TEST_START + 100);
    is_denied(&f.post("renew", &json!({})).await, "renew");
    is_denied(&f.post("create", &proposal(&f, &request())).await, "create");
    assert_eq!(recorded(&f).await, (0, 1, 0));

    // One that is signed stays as it is: the agent proves itself with each call.
    let signed = f.another("signed").await;
    signed.broker.clock.advance(900);
    assert_eq!(requests.sweep_launches().await.unwrap(), 0);
}

/// Each end takes the write lock, so a sweep leaves the others to the next ones.
#[tokio::test]
async fn a_sweep_ends_a_bounded_number_of_launches() {
    let f = Fixture::speaking(V3).await;
    sqlx::query(
        "INSERT INTO proxy_launches (agent, generation, session_id, project, repository, target,
             goal, revision, origin, started, end_before, confirmed_before, protocol,
             credential_hash, key_fingerprint)
         SELECT agent, lpad(to_hex(i), 32, '0'), session_id, project, repository, target, goal,
             revision, origin, started, end_before, confirmed_before, protocol,
             lpad(to_hex(i), 64, '0'), key_fingerprint
         FROM proxy_launches, generate_series(1, 69) i",
    )
    .execute(&f.broker.state().pool)
    .await
    .unwrap();
    f.broker.clock.advance(900);
    let requests = &f.broker.state().requests;
    for ended in [64, 6, 0] {
        assert_eq!(requests.sweep_launches().await.unwrap(), ended);
    }
    let closed: Value = f.post("status", &json!({})).await.json();
    assert_eq!(closed, json!({"error": "launch refused"}));
}
