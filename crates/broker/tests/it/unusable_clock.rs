//! A system clock that cannot be read as a date makes everything expired. While it
//! lasts, whatever ends access still works, and nothing that gives access does.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use ssh_key::Algorithm;
use warden_broker::approval::passkeys::PasskeyError;
use warden_broker::requests::{self, Clock as _, FAR_FUTURE};

use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{AgentName, CreateRequest, Id, RequestStatus, Window};

const WRONG: &str = "the server's clock is wrong";

fn bot() -> AgentName {
    "bot".parse().unwrap()
}

fn ssh() -> CreateRequest {
    TestBroker::pi_request("restart the job", Window::M15)
}

fn signing() -> CreateRequest {
    TestBroker::commit_signing_request("sign my commits", Window::D30)
}

async fn status(broker: &TestBroker, id: &Id) -> RequestStatus {
    let requests = &broker.state().requests;
    requests.status(&bot(), id, Duration::ZERO).await.unwrap()
}

async fn live_grants(broker: &TestBroker) -> usize {
    let requests = &broker.state().requests;
    requests.grants_for(&bot()).await.unwrap().len()
}

async fn count(broker: &TestBroker, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

fn assert_refused(response: &TestResponse) {
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        response.body
    );
    assert!(response.body.contains(WRONG), "{}", response.body);
}

/// The owner is told that the entry of a revocation has to wait.
async fn told_of_the_log(broker: &TestBroker) {
    let bell = broker.capture.next().await;
    assert!(bell.title.contains("the audit log failed"), "{bell:?}");
}

/// A broker whose agent `bot` holds a live grant, with the agent's key and the
/// request behind the grant.
async fn with_grant() -> (TestBroker, String, Id) {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let request = grant(&broker, "bot").await;
    (broker, key, request)
}

/// Give `agent` a grant; the request behind it.
async fn grant(broker: &TestBroker, agent: &str) -> Id {
    let (created, token) = broker.create_request(agent, ssh()).await;
    let approved = broker.approve(&token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    created.id
}

#[tokio::test]
async fn revoking_an_agent_ends_its_grants() {
    let broker = TestBroker::new().await;
    let state = broker.state();
    for (name, by_the_server_command) in [("bot", false), ("other", true)] {
        broker.add_agent(name).await;
        let request = grant(&broker, name).await;
        let agent: AgentName = name.parse().unwrap();
        let now = broker.clock.now();
        broker.clock.set(FAR_FUTURE);
        if by_the_server_command {
            let ended = requests::revoke_agent(&state.pool, &agent, FAR_FUTURE)
                .await
                .unwrap();
            assert_eq!(ended.affected, std::slice::from_ref(&request));
        } else {
            state.requests.revoke_agent(&agent).await.unwrap();
            told_of_the_log(&broker).await;
        }
        broker.clock.set(now);
        let live = state.requests.grants_for(&agent).await.unwrap();
        assert_eq!(live.len(), 0);
        let ended = state.requests.status(&agent, &request, Duration::ZERO);
        assert_eq!(ended.await.unwrap(), RequestStatus::Revoked);
    }
}

#[tokio::test]
async fn grants_can_be_revoked_and_requests_denied_or_cancelled() {
    let (broker, key, _) = with_grant().await;
    let grants = broker.state().requests.grants_for(&bot()).await.unwrap();
    let now = broker.clock.now();
    let owner = |path: String| {
        let broker = &broker;
        async move { broker.post_json(&path, &json!({})).await }
    };

    broker.clock.set(FAR_FUTURE);
    let path = format!("/v1/grants/{}/revoke", grants[0].grant.grant_id);
    let revoked = broker.api_post(&key, &path).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    told_of_the_log(&broker).await;
    broker.clock.set(now);
    assert_eq!(live_grants(&broker).await, 0);

    let (by_link, token) = broker.create_request("bot", signing()).await;
    broker.clock.set(FAR_FUTURE);
    let denied = owner(format!("/approve/{token}/deny")).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    broker.clock.set(now);
    assert_eq!(status(&broker, &by_link.id).await, RequestStatus::Denied);

    let (listed, _) = broker.create_request("bot", signing()).await;
    broker.clock.set(FAR_FUTURE);
    let denied = owner(format!("/pending/{}/deny", listed.id)).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    broker.clock.set(now);
    assert_eq!(status(&broker, &listed.id).await, RequestStatus::Denied);

    let (own, _) = broker.create_request("bot", signing()).await;
    broker.clock.set(FAR_FUTURE);
    let path = format!("/v1/requests/{}/cancel", own.id);
    let gone = broker.api_post(&key, &path).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    broker.clock.set(now);
    assert_eq!(status(&broker, &own.id).await, RequestStatus::Cancelled);
}

/// The audit log may be at fault as well: here it was cut at the end of an entry, so
/// that only the database can tell. Access ends all the same, and what ended it is
/// written once, in order, when nothing is wrong any more.
#[tokio::test]
async fn access_ends_on_a_refused_log_an_unusable_clock_and_both() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    for (n, (log_refused, clock_wrong)) in (1..).zip([(true, false), (false, true), (true, true)]) {
        let case = format!("log refused: {log_refused}, clock wrong: {clock_wrong}");
        let revoked = grant(&broker, "bot").await;
        let requests = &broker.state().requests;
        let grant = requests.grants_for(&bot()).await.unwrap()[0]
            .grant
            .grant_id
            .clone();
        let (denied, _) = broker.create_request("bot", signing()).await;
        let (cancelled, _) = broker.create_request("bot", ssh()).await;
        // The last entries the broker writes on its own.

        broker.wait_for_audit_kind("notified", 3 * n).await;
        let whole = warden_broker::testkit::audit_text(&broker.state().pool).await;

        let now = broker.clock.now();
        if log_refused {
            sqlx::query(
                "DELETE FROM audit_entries WHERE seq = (SELECT max(seq) FROM audit_entries)",
            )
            .execute(&broker.state().pool)
            .await
            .unwrap();
        }
        if clock_wrong {
            broker.clock.set(FAR_FUTURE);
        }

        let path = format!("/v1/grants/{grant}/revoke");
        let done = broker.api_post(&key, &path).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{case}: {}", done.body);
        told_of_the_log(&broker).await;
        let path = format!("/pending/{}/deny", denied.id);
        let done = broker.post_json(&path, &json!({})).await;
        assert_eq!(done.status, StatusCode::OK, "{case}: {}", done.body);
        let path = format!("/v1/requests/{}/cancel", cancelled.id);
        let done = broker.api_post(&key, &path).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{case}: {}", done.body);

        requests.flush_waiting_entries().await;
        assert_eq!(requests.unwritten_entry_count().await.unwrap(), 3, "{case}");
        let left = warden_broker::testkit::audit_text(&broker.state().pool).await;
        let last = whole.lines().last().unwrap();
        let expected = if log_refused {
            whole.strip_suffix(&format!("{last}\n")).unwrap()
        } else {
            &whole
        };
        assert_eq!(left, expected, "{case}");

        if log_refused {
            sqlx::query(
                "INSERT INTO audit_entries (seq, hash, line) \
                         SELECT ($1::json->>'seq')::bigint, $1::json->>'hash', $1",
            )
            .bind(last)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        }
        broker.clock.set(now);
        for (id, expected) in [
            (&revoked, RequestStatus::Revoked),
            (&denied.id, RequestStatus::Denied),
            (&cancelled.id, RequestStatus::Cancelled),
        ] {
            assert_eq!(status(&broker, id).await, expected, "{case}");
        }
        for _ in 0..2 {
            requests.flush_waiting_entries().await;
        }
        assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0, "{case}");

        let events: Vec<_> = broker
            .audit_entries()
            .await
            .iter()
            .skip(whole.lines().count())
            .map(|entry| entry["event"].clone())
            .collect();
        let types: Vec<_> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        let ended = ["grant_revoked", "denied", "request_cancelled"];
        if clock_wrong {
            let noted: Vec<_> = ended.iter().flat_map(|kind| [*kind, "error"]).collect();
            assert_eq!(types, noted, "{case}");
            for pair in events.chunks(2) {
                let note = pair[1]["message"].as_str().unwrap();
                let why = "written late, it took effect while the server's clock was wrong";
                assert!(note.contains(why), "{case}: {note}");
                assert!(note.contains(pair[0]["type"].as_str().unwrap()), "{note}");
            }
        } else {
            assert_eq!(types, ended, "{case}");
        }
        let known: i64 = count(&broker, "SELECT seq FROM audit_head").await;
        let entries = warden_broker::audit::verify(&broker.state().pool)
            .await
            .unwrap()
            .seq;
        assert_eq!(u64::try_from(known).unwrap(), entries, "{case}");
    }
}

/// A request or grant dated by it would outlive the repair.
#[tokio::test]
async fn an_agent_is_given_nothing() {
    let (broker, key, _) = with_grant().await;
    let before = count(&broker, "SELECT COUNT(*) FROM requests").await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let request = serde_json::to_value(signing()).unwrap();
    for path in [
        "/v1/requests",
        "/v1/commit-signing/sign",
        "/v1/github-token",
        "/v1/release/tag",
    ] {
        assert_refused(&broker.api_post_json(&key, path, &request).await);
    }
    let read = broker.api_get(&key, "/v1/requests").await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let after = count(&broker, "SELECT COUNT(*) FROM requests").await;
    assert_eq!(after, before);
    broker.clock.set(now);
    let created = broker.api_post_json(&key, "/v1/requests", &request).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
}

/// The status of an approved request holds what it gave, here a certificate.
#[tokio::test]
async fn an_approval_is_not_handed_over() {
    let (broker, key, request) = with_grant().await;
    let path = format!("/v1/requests/{request}");
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let refused = broker.api_get(&key, &path).await;
    assert_refused(&refused);
    assert!(!refused.body.contains("ssh-ed25519"), "{}", refused.body);
    broker.clock.set(now);
    let given = broker.api_get(&key, &path).await;
    assert_eq!(given.status, StatusCode::OK, "{}", given.body);
    assert!(given.body.contains("ssh-ed25519"), "{}", given.body);
}

/// Its timestamp cannot be judged, and its nonce would be kept for good.
#[tokio::test]
async fn a_signed_request_is_refused_and_leaves_no_nonce() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    broker.clock.set(FAR_FUTURE);
    let read = broker
        .api_signed(&key, "bot", "GET", "/v1/grants", &[])
        .await;
    assert_refused(&read);
    let nonces = count(&broker, "SELECT COUNT(*) FROM agent_nonces").await;
    assert_eq!(nonces, 0);
}

#[tokio::test]
async fn the_owner_can_give_nothing() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let mut passkey = broker.enroll_soft_passkey().await;
    let (created, token) = broker.create_request("bot", ssh()).await;
    let begun = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let finished = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_refused(&finished);
    for path in [
        format!("/approve/{token}/begin"),
        format!("/pending/{}/open", created.id),
        format!("/grants/{}/renew", created.id),
        "/automatic/begin".to_owned(),
        "/automatic/finish".to_owned(),
        "/enroll/begin".to_owned(),
        "/enroll/finish".to_owned(),
    ] {
        assert_refused(&broker.post_json(&path, &json!({})).await);
    }
    let page = broker.get("/grants").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    // The refusal came before the ceremony was used up.
    broker.clock.set(now);
    let approved = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
}

/// Revoking and denying work meanwhile, so the owner must be able to reach them.
#[tokio::test]
async fn the_owner_pages_say_so_and_list_what_can_be_ended() {
    let (broker, _, _) = with_grant().await;
    let grants = broker.state().requests.grants_for(&bot()).await.unwrap();
    let grant = &grants[0].grant.grant_id;
    let (waiting, token) = broker.create_request("bot", signing()).await;
    let page = |path: String| {
        let broker = &broker;
        async move { broker.get(&path).await }
    };
    let revoke = format!(r#"class="revoke" type="button" data-grant="{grant}""#);
    let request = format!(r#"data-request="{}""#, waiting.id);
    let now = broker.clock.now();

    broker.clock.set(FAR_FUTURE);
    let pending = page("/pending".to_owned()).await.body;
    assert!(pending.contains("The server's clock is wrong"), "{pending}");
    assert!(pending.contains(&request), "{pending}");
    assert!(pending.contains(">Deny</button>"), "{pending}");
    assert!(!pending.contains("Review</button>"), "{pending}");
    let live = page("/pending/live".to_owned()).await.json();
    assert_eq!(live["clock_wrong"], true, "{live}");
    assert_eq!(
        live["requests"],
        json!([{"id": waiting.id, "remaining": null}])
    );

    let access = page("/grants".to_owned()).await.body;
    assert!(access.contains("The server's clock is wrong"), "{access}");
    assert!(access.contains(&revoke), "{access}");
    assert!(!access.contains(r#"class="renew""#), "{access}");
    let live = page("/grants/live".to_owned()).await.json();
    assert_eq!(live["clock_wrong"], true, "{live}");
    assert_eq!(live["grants"][0]["grant_id"], json!(grant), "{live}");

    let link = page(format!("/approve/{token}")).await;
    assert_eq!(link.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        link.body.contains("The server's clock is wrong"),
        "{}",
        link.body
    );

    let ended = broker
        .post_json(&format!("/grants/{grant}/revoke"), &json!({}))
        .await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    let access = page("/grants".to_owned()).await.body;
    assert!(!access.contains(&revoke), "{access}");
    for time in [FAR_FUTURE, now] {
        broker.clock.set(time);
        let history = page("/history".to_owned()).await.body;
        assert_eq!(
            history.contains("The server's clock is wrong"),
            time == FAR_FUTURE,
            "{history}"
        );
        assert!(
            history.contains("Revoked while the server's clock was wrong"),
            "{history}"
        );
        // The whole date: four digits could be a group of a fingerprint on the page.
        assert!(!history.contains("9999-12-31"), "{history}");
    }

    let pending = page("/pending".to_owned()).await.body;
    assert!(!pending.contains("clock is wrong"), "{pending}");
    assert!(pending.contains("Review</button>"), "{pending}");
    for path in ["/pending/live", "/grants/live"] {
        let live = page(path.to_owned()).await.json();
        assert!(live.get("clock_wrong").is_none(), "{live}");
    }
}

/// Grants that ran out years ago are listed too, and one may be of a kind that this
/// version no longer knows. It must not hide the others, and can be ended like them.
#[tokio::test]
async fn an_unreadable_old_grant_hides_nothing_and_can_be_revoked() {
    let (broker, _, _) = with_grant().await;
    let state = broker.state();
    let old = "e".repeat(32);
    for sql in [
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                                       status, created_at, expires_at)
                 SELECT $1, agent, fingerprint, 'old', body, 'old', 'approved', created_at, expires_at
                 FROM requests",
        "INSERT INTO grants (id, request_id, agent, not_before, not_after, window_secs, view)
                 SELECT $1, $1, agent, not_before - 100000, not_after - 100000, window_secs,
                        json_set(view, '$.access.kind', 'withdrawn')
                 FROM grants",
    ] {
        sqlx::query(sql)
            .bind(&old)
            .execute(&state.pool)
            .await
            .unwrap();
    }
    let live = state.requests.grants_for(&bot()).await.unwrap();
    let live = live[0].grant.grant_id.clone();
    let revoke = |id: &str| format!(r#"class="revoke" type="button" data-grant="{id}""#);

    broker.clock.set(FAR_FUTURE);
    let access = broker.get("/grants").await;
    assert_eq!(access.status, StatusCode::OK, "{}", access.body);
    for id in [live.as_str(), &old] {
        assert!(access.body.contains(&revoke(id)), "{id}: {}", access.body);
    }
    assert!(access.body.contains("cannot be read"), "{}", access.body);
    let answer = broker.get("/grants/live").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = answer.json();
    assert_eq!(answer["grants"][0]["grant_id"], json!(live), "{answer}");
    assert_eq!(answer["grants"][1]["grant_id"], json!(old), "{answer}");

    let ended = broker
        .post_json(&format!("/grants/{old}/revoke"), &json!({}))
        .await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    let access = broker.get("/grants").await.body;
    assert!(!access.contains(&old), "{access}");
    assert!(access.contains(&revoke(live.as_str())), "{access}");
}

/// A review would end in a button that can only be refused.
#[tokio::test]
async fn no_rule_can_be_reviewed() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let (_, token) = broker.create_request("bot", signing()).await;
    let gone = "f".repeat(32);
    broker.clock.set(FAR_FUTURE);
    let link = broker.get(&format!("/approve/{token}/automatic")).await;
    assert_eq!(link.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        link.body.contains("Nothing can be approved right now"),
        "{}",
        link.body
    );
    for path in [
        format!("/automatic/review?agent=bot&repositories=&extras=&cap=10m&replace={gone}"),
        format!("/automatic?edit={gone}"),
        "/automatic?review=0".to_owned(),
    ] {
        let page = broker.get(&path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        assert!(page.body.contains("The server's clock is wrong"), "{path}");
        assert!(!page.body.contains("<form class=\"rule-form"), "{path}");
    }
}

/// Every grant that ever ran out by itself looks live by such a clock. Those that end
/// last come first, so that the ones really live are never the ones left out.
#[tokio::test]
async fn the_grants_that_end_last_are_listed_first_and_the_list_is_bounded() {
    let (broker, _, _) = with_grant().await;
    let state = broker.state();
    let live = state.requests.active_grants().await.unwrap();
    for sql in [
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 120)
         INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                               status, created_at, expires_at)
         SELECT lpad(to_hex(i), 32, '0'), agent, fingerprint, 'old' || i, body, 'old' || i,
                'approved', created_at, expires_at FROM requests, n",
        "INSERT INTO grants (id, request_id, agent, not_before, not_after, window_secs, view)
         SELECT r.id, r.id, g.agent, g.not_before - 100000, g.not_after - 100000 - r.rowid,
                g.window_secs, g.view
         FROM grants g JOIN requests r ON r.dedupe_key LIKE 'old%'",
    ] {
        sqlx::query(sql).execute(&state.pool).await.unwrap();
    }
    assert_eq!(live.ids().count(), 1);
    let still = state.requests.active_grants().await.unwrap();
    assert!(still.ids().eq(live.ids()));

    broker.clock.set(FAR_FUTURE);
    let listed = state.requests.active_grants().await.unwrap().readable;
    assert_eq!(listed.len(), 100);
    assert_eq!(listed[0].grant_id, live.readable[0].grant_id);
    assert!(listed.is_sorted_by(|a, b| a.not_after >= b.not_after));
    let page = broker.get("/grants").await.body;
    assert!(
        page.contains("Only the 100 that end last are listed"),
        "{page}"
    );
}

#[tokio::test]
async fn no_enrollment_code_is_made_and_others_are_kept() {
    let broker = TestBroker::new().await;
    let code = broker.enrollment_code().await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let passkeys = &broker.state().passkeys;
    let made = passkeys.create_enrollment_code().await;
    assert!(matches!(made, Err(PasskeyError::ClockWrong)), "{made:?}");
    broker.clock.set(now);
    let enrollment = json!({"code": code, "label": "phone"});
    let begun = broker.post_json("/enroll/begin", &enrollment).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
}
