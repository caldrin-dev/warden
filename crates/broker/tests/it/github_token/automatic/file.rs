use super::{AGENT, REPO, create, enable_review, granted, input, parsed, resolved, start, status};
use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;
use warden_broker::audit::AuditEvent;
use warden_broker::requests::{Clock as _, sweep_loop};
use warden_broker::testkit::{FakeBackend, TestBroker};
use warden_broker::testkit::{
    upstream::{Gate, HttpsUpstream},
    wait,
};
use warden_broker_proto::{AutomaticApproval, RequestStatus, Window};

const ALL: &str = "[[github]]\nagent='build-agent'\nowner='example-owner'\nmode='all'\n";
const SELECTED: &str = "[[github]]\nagent='build-agent'\nowner='example-owner'\nmode='selected'\npermissions='pull_requests:write'\n";

/// Wait until `query`, which counts rows, finds `count`.
async fn until_rows(broker: &TestBroker, what: &str, query: &'static str, count: i64) {
    wait::within_hang(what, async {
        while sqlx::query_scalar::<_, i64>(query)
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
            != count
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// An approval holds the lock on changes that give access while its audit entry waits
/// for the log. The sweep takes no such lock: an entry removed from the file still ends
/// its grants, and a request past its deadline still expires.
#[tokio::test]
async fn the_sweep_applies_the_file_and_expires_while_an_approval_waits_for_the_log() {
    let (broker, upstream, key) = start().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    std::fs::write(&path, ALL).unwrap();
    let requests = broker.state().requests.clone();
    requests
        .configure_github_file(Some(path.clone()))
        .await
        .unwrap();
    let review = broker.get("/automatic?review=0").await;
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    enable_review(&broker, None, form, &review).await;
    // It is still pending at its deadline.
    broker
        .create_request(
            AGENT,
            TestBroker::api_request("github", "list issues", Window::M15),
        )
        .await;
    broker.clock.advance(1500);
    let request = TestBroker::github_token_request("Write code", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 1001);
    let automatic = parsed(&create(&broker, &key, &request).await);
    granted(&broker, &automatic.id).await;
    let (_, token) = broker
        .create_request(AGENT, TestBroker::pi_request("restart", Window::M15))
        .await;

    let stall = broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::Approved { .. }));
    let (approved, ()) = tokio::join!(broker.approve(&token, Window::M15), async {
        stall.until_holding(1).await;
        std::fs::write(&path, ALL.replace("all", "off")).unwrap();
        broker.clock.advance(300);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let sweeper = tokio::spawn(sweep_loop(requests, Duration::from_millis(10), stopped));
        until_rows(
            &broker,
            "the grant of the removed entry ending",
            "SELECT COUNT(*) FROM grants WHERE revoked_at IS NOT NULL",
            1,
        )
        .await;
        until_rows(
            &broker,
            "the request expiring",
            "SELECT COUNT(*) FROM requests WHERE status = 'expired'",
            1,
        )
        .await;
        assert_eq!(stall.holding(), 1);
        stop.send(true).unwrap();
        wait::within_hang("the sweep stopping", sweeper)
            .await
            .unwrap();
        drop(stall);
    });
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(status(&broker, &automatic.id).await, RequestStatus::Revoked);
}

/// `entry`, and the same one for `other-agent`.
fn both(entry: &str) -> String {
    format!("{entry}{}", entry.replace(AGENT, "other-agent"))
}

/// A broker with a rule from the file for each of two agents, and the file. `AGENT`'s
/// rule is reconciled first. The upstream and the directory last as long as they are held.
async fn two_rules() -> (TestBroker, HttpsUpstream, tempfile::TempDir, PathBuf) {
    let (broker, upstream, _) = start().await;
    upstream
        .answer_github_installation(Some(super::super::installation(super::super::INSTALLATION)));
    broker
        .add_signing_agent("other-agent", ssh_key::Algorithm::Ed25519)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    std::fs::write(&path, both(ALL)).unwrap();
    broker
        .state()
        .requests
        .configure_github_file(Some(path.clone()))
        .await
        .unwrap();
    for (index, agent) in [AGENT, "other-agent"].into_iter().enumerate() {
        let review = broker.get(&format!("/automatic?review={index}")).await;
        let mut form = input();
        form["rule"]["agent"] = json!(agent);
        form["rule"]["repositories"] = json!([]);
        form["rule"]["installation"] = json!("example-owner");
        enable_review(&broker, None, form, &review).await;
    }
    (broker, upstream, dir, path)
}

/// Make the database refuse any change to the rule of `agent`.
async fn refuse_the_rule_of(broker: &TestBroker, agent: &str) {
    let refuse = format!(
        "CREATE TRIGGER refuse_the_rule BEFORE UPDATE ON automatic_rules
         FOR EACH ROW WHEN (NEW.agent = '{agent}') EXECUTE FUNCTION test_refuse()"
    );
    sqlx::query(sqlx::AssertSqlSafe(refuse))
        .execute(&broker.state().pool)
        .await
        .unwrap();
}

async fn refuse_the_second_rule(broker: &TestBroker) {
    refuse_the_rule_of(broker, "other-agent").await;
}

/// The id of the rule of `agent`.
async fn rule_of(broker: &TestBroker, agent: &str) -> String {
    sqlx::query_scalar("SELECT id FROM automatic_rules WHERE agent = $1")
        .bind(agent)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The first rule cannot be cut: the second is all the same, and the pass still fails.
#[tokio::test]
async fn a_rule_that_cannot_be_cut_does_not_keep_the_next_one() {
    for (file, entry) in [
        ("github = []".to_owned(), "automatic_rule_stopped"),
        (both(SELECTED), "github_rule_reduced"),
    ] {
        let (broker, _upstream, _dir, path) = quiet(two_rules()).await;
        refuse_the_rule_of(&broker, AGENT).await;
        std::fs::write(&path, file).unwrap();
        let page = broker.get("/automatic").await;
        assert_eq!(page.status, StatusCode::INTERNAL_SERVER_ERROR, "{entry}");
        let cut = broker.audit_events(entry).await;
        assert_eq!(cut.len(), 1, "{entry}");
        assert_eq!(
            cut[0]["rule_id"],
            quiet(rule_of(&broker, "other-agent")).await
        );
    }
}

/// Two rules are stopped, and only the entry of the first is recorded: the owner is told
/// of the second alone.
#[tokio::test]
async fn the_owner_is_not_told_of_a_stop_that_is_recorded() {
    let (broker, _upstream, _dir, path) = quiet(two_rules()).await;
    // Nothing waits for this long: the write of the second entry fails at once.
    broker
        .state()
        .requests
        .set_audit_write_wait(wait::HANG)
        .await;
    let refuse = format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW \
         WHEN (NEW.line LIKE '%\"automatic_rule_stopped\"%{}%') EXECUTE FUNCTION test_refuse()",
        quiet(rule_of(&broker, "other-agent")).await
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(refuse))
        .execute(&broker.state().pool)
        .await
        .unwrap();
    std::fs::write(&path, "github = []").unwrap();
    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let recorded = broker.audit_events("automatic_rule_stopped").await;
    assert_eq!(recorded.len(), 1);
    let bell = broker.capture.next().await;
    let (first, second) = (
        quiet(rule_of(&broker, AGENT)).await,
        quiet(rule_of(&broker, "other-agent")).await,
    );
    assert_eq!(recorded[0]["rule_id"], first);
    assert!(
        bell.message.contains(&second) && !bell.message.contains(&first),
        "{bell:?}"
    );
}

/// A rule that is only reduced ends its grants too, so the owner is told when that is not
/// on record.
#[tokio::test]
async fn the_owner_is_told_of_an_unaudited_reduction() {
    let (broker, _upstream, _dir, path) = two_rules().await;
    broker
        .state()
        .requests
        .set_audit_write_wait(Duration::from_millis(50))
        .await;
    let _stall = broker.state().audit.stall_appends(|_| true);
    std::fs::write(
        &path,
        format!("{SELECTED}{}", ALL.replace(AGENT, "other-agent")),
    )
    .unwrap();
    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let bell = wait::within_hang("the owner's notice", broker.capture.next()).await;
    let reduced = rule_of(&broker, AGENT).await;
    assert!(bell.title.contains("audit log failed"), "{bell:?}");
    assert!(
        bell.message
            .contains(&format!("Reducing automatic approval rule {reduced}")),
        "{bell:?}"
    );
}

/// The first rule is cut and the second cannot be: the entry of the first is written
/// at once all the same, and the pass still fails.
#[tokio::test]
async fn a_rule_cut_before_a_failure_is_recorded_at_once() {
    for (file, entry) in [
        ("github = []".to_owned(), "automatic_rule_stopped"),
        (both(SELECTED), "github_rule_reduced"),
    ] {
        let (broker, _upstream, _dir, path) = quiet(two_rules()).await;
        refuse_the_second_rule(&broker).await;
        std::fs::write(&path, file).unwrap();
        let page = broker.get("/automatic").await;
        assert_eq!(page.status, StatusCode::INTERNAL_SERVER_ERROR, "{entry}");
        assert_eq!(broker.audit_events(entry).await.len(), 1, "{entry}");
    }
}

/// As above, with a log that takes no entry: the owner is told of the stopped rule.
#[tokio::test]
async fn the_owner_is_told_of_an_unaudited_stop_before_a_failure() {
    let (broker, _upstream, _dir, path) = two_rules().await;
    refuse_the_second_rule(&broker).await;
    broker
        .state()
        .requests
        .set_audit_write_wait(Duration::from_millis(50))
        .await;
    let _stall = broker.state().audit.stall_appends(|_| true);
    std::fs::write(&path, "github = []").unwrap();
    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::INTERNAL_SERVER_ERROR);
    let bell = broker.capture.next().await;
    assert!(bell.title.contains("audit log failed"), "{bell:?}");
    assert!(
        bell.message.contains("Stopping automatic approval rule"),
        "{bell:?}"
    );
}

/// Every rule the file no longer allows is stopped before anything waits for the log.
#[tokio::test]
async fn a_stalled_log_does_not_delay_the_next_rule_the_file_stops() {
    let (broker, _upstream, _dir, path) = two_rules().await;
    // Far longer than the test waits, so that a stop that waited would show.
    broker
        .state()
        .requests
        .set_audit_write_wait(wait::HANG.saturating_mul(2))
        .await;
    let stall = broker.state().audit.stall_appends(|_| true);
    std::fs::write(&path, "github = []").unwrap();
    let (page, ()) = tokio::join!(broker.get("/automatic"), async {
        until_rows(
            &broker,
            "both rules stopping",
            "SELECT COUNT(*) FROM automatic_rules WHERE state = 'needs_review'",
            2,
        )
        .await;
        drop(stall);
    });
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(broker.audit_events("automatic_rule_stopped").await.len(), 2);
}

#[tokio::test]
async fn file_reduction_revokes_and_rollback_requires_a_new_passkey_after_restart() {
    let (broker, upstream, key) = start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    std::fs::write(&path, ALL).unwrap();
    broker
        .state()
        .requests
        .configure_github_file(Some(path.clone()))
        .await
        .unwrap();
    let review = broker.get("/automatic?review=0").await;
    assert_eq!(review.status, StatusCode::OK);
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    enable_review(&broker, None, form, &review).await;
    let request = TestBroker::github_token_request("Write code", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 1001);
    let first = parsed(&create(&broker, &key, &request).await);
    assert_eq!(first.automatic, Some(AutomaticApproval::Granted));
    granted(&broker, &first.id).await;
    std::fs::write(&path, SELECTED).unwrap();
    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(status(&broker, &first.id).await, RequestStatus::Revoked);
    assert_eq!(broker.audit_events("github_rule_reduced").await.len(), 1);
    std::fs::write(&path, ALL).unwrap();
    let broker = broker.restart().await;
    broker
        .state()
        .requests
        .configure_github_file(Some(path.clone()))
        .await
        .unwrap();
    let token = async |permission: &str| {
        broker
            .api_signed(
                &key,
                AGENT,
                "POST",
                "/v1/github-token",
                &serde_json::to_vec(&json!({"repository":REPO,"permissions":permission})).unwrap(),
            )
            .await
    };
    assert_eq!(token("contents:write").await.status, StatusCode::FORBIDDEN);
    resolved(&broker, &upstream, 1001);
    upstream.script_github_token(super::super::token_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        &[("metadata", "read"), ("pull_requests", "write")],
        "selected",
    ));
    assert_eq!(token("pull_requests:write").await.status, StatusCode::OK);
    std::fs::write(&path, "broken").unwrap();
    assert_eq!(
        token("pull_requests:write").await.status,
        StatusCode::FORBIDDEN
    );
    std::fs::write(&path, ALL).unwrap();
    assert_eq!(
        token("pull_requests:write").await.status,
        StatusCode::FORBIDDEN
    );
}

/// The owner pauses or deletes a rule between the reconciliation's read of the rules
/// and its reduction of that one. The trigger does it at exactly that moment: reducing
/// either rule stops the other.
#[tokio::test]
async fn a_rule_stopped_while_the_file_is_reconciled_needs_no_reduction() {
    for state in ["paused", "deleted"] {
        let (broker, _upstream, _dir, path) = quiet(two_rules()).await;
        let stop = format!(
            "CREATE TRIGGER stop_the_other BEFORE UPDATE OF file_limit ON automatic_rules
             FOR EACH ROW EXECUTE FUNCTION test_stop_other('{state}')"
        );
        sqlx::query(sqlx::AssertSqlSafe(stop))
            .execute(&broker.state().pool)
            .await
            .unwrap();
        std::fs::write(&path, both(SELECTED)).unwrap();
        let page = broker.get("/automatic").await;
        assert_eq!(page.status, StatusCode::OK, "{state}: {}", page.body);
        assert_eq!(broker.audit_events("github_rule_reduced").await.len(), 1);
    }
}

/// A rule in a damaged database cannot be cut to the file. The other one is, and the page
/// still comes up to remove either, but offers nothing that would add access.
#[tokio::test]
async fn a_damaged_rule_keeps_neither_the_file_from_the_others_nor_the_page_from_removing_it() {
    let (broker, _upstream, _dir, path) = two_rules().await;
    let pool = &broker.state().pool;
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules WHERE agent = $1")
        .bind(AGENT)
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE automatic_rule_versions SET scope = 'planted' WHERE rule_id = $1")
        .bind(&rule)
        .execute(pool)
        .await
        .unwrap();
    std::fs::write(&path, "github = []").unwrap();

    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(page.body.matches("Unreadable").count(), 1, "{}", page.body);
    assert!(page.body.contains("Needs review"), "{}", page.body);
    for absent in ["planted", "rule-form", "Edit rule", "Review and enable"] {
        assert!(!page.body.contains(absent), "{absent}: {}", page.body);
    }
    let stopped = broker.audit_events("automatic_rule_stopped").await;
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert_ne!(stopped[0]["rule_id"], json!(rule));

    let removed = broker
        .post_json(&format!("/automatic/{rule}/delete"), &json!({}))
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(!page.body.contains("Unreadable"), "{}", page.body);
    assert!(page.body.contains("rule-form"), "{}", page.body);
}

/// An answer about a rule's version or file entry names that, not a request.
#[tokio::test]
async fn a_missing_version_or_file_entry_is_not_answered_as_a_request() {
    let (broker, _, _) = start().await;
    for (path, error) in [
        (
            "/automatic?review=0".to_owned(),
            "this entry is not in a readable GitHub file; reload the page",
        ),
        (
            format!("/automatic/{}/versions/1", "3".repeat(32)),
            "this rule version does not exist",
        ),
    ] {
        let missing = broker.get(&path).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(missing.json()["error"], error, "{path}");
    }
}

#[tokio::test]
async fn file_cut_during_github_lookup_rejects_stale_review_and_issuance() {
    for reviewing in [true, false] {
        let (broker, upstream, key) = start().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.toml");
        std::fs::write(&path, ALL).unwrap();
        broker
            .state()
            .requests
            .configure_github_file(Some(path.clone()))
            .await
            .unwrap();
        let review = broker.get("/automatic?review=0").await;
        let mut form = input();
        form["rule"]["repositories"] = json!([]);
        form["rule"]["installation"] = json!("example-owner");
        let gate = Gate::new();
        let request = TestBroker::github_token_request("Update files", Window::M15, &[REPO]);
        let finish = if reviewing {
            let mut auth = broker.enroll_soft_passkey().await;
            let begin = broker
                .post_json(
                    "/automatic/begin",
                    &json!({"input":form,"digest":super::digest(&review)}),
                )
                .await;
            let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
            upstream.script_github_installation(
                super::super::installation(super::super::INSTALLATION).held_by(&gate),
            );
            Some(json!({"input":form,"ceremony":ceremony,"credential":credential}))
        } else {
            enable_review(&broker, None, form, &review).await;
            upstream.script_github_token(
                super::super::resolved(&broker, &[(1001, REPO)]).held_by(&gate),
            );
            None
        };
        let before = upstream.received().len();
        let (result, ()) = tokio::join!(
            async {
                if let Some(body) = finish {
                    broker.post_json("/automatic/finish", &body).await
                } else {
                    create(&broker, &key, &request).await
                }
            },
            async {
                wait::until("upstream request", || upstream.received().len() > before).await;
                std::fs::write(&path, SELECTED).unwrap();
                gate.open();
            }
        );
        if reviewing {
            assert!(result.status.is_client_error());
        } else {
            assert!(parsed(&result).automatic.is_none());
        }
    }
}

#[tokio::test]
async fn file_increase_only_takes_effect_after_review_and_off_revokes() {
    let (broker, upstream, key) = quiet(start()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.toml");
    std::fs::write(&path, SELECTED).unwrap();
    broker
        .state()
        .requests
        .configure_github_file(Some(path.clone()))
        .await
        .unwrap();
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    form["rule"]["extras"] = json!("pull_requests:write");
    let mut auth = broker.enroll_soft_passkey().await;
    for desired in [SELECTED, ALL] {
        std::fs::write(&path, desired).unwrap();
        if desired == ALL {
            form["rule"]["extras"] = serde_json::Value::Null;
            let request =
                serde_json::to_vec(&json!({"repository":REPO,"permissions":"contents:write"}))
                    .unwrap();
            assert_eq!(
                broker
                    .api_signed(&key, AGENT, "POST", "/v1/github-token", &request)
                    .await
                    .status,
                StatusCode::FORBIDDEN
            );
        }
        let page = broker.get("/automatic?review=0").await;
        let begin = broker
            .post_json(
                "/automatic/begin",
                &json!({"input":form,"digest":super::digest(&page)}),
            )
            .await;
        let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
        let reply = broker
            .post_json(
                "/automatic/finish",
                &json!({"input":form,"ceremony":ceremony,"credential":credential}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let request = TestBroker::github_token_request("Update files", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 1001);
    let decision = parsed(&create(&broker, &key, &request).await);
    assert_eq!(decision.automatic, Some(AutomaticApproval::Granted));
    std::fs::write(&path, ALL.replace("all", "off")).unwrap();
    assert!(
        parsed(&create(&broker, &key, &request).await)
            .automatic
            .is_none()
    );
    assert_eq!(status(&broker, &decision.id).await, RequestStatus::Revoked);
}

#[tokio::test]
async fn file_rejects_duplicate_entries_and_a_broader_web_form() {
    let (broker, _, _) = start().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("rules.toml");
    broker
        .state()
        .requests
        .configure_github_file(Some(file.clone()))
        .await
        .unwrap();
    for invalid in [
        format!("{ALL}{SELECTED}"),
        ALL.replace("all", "unknown"),
        format!("{ALL}permissions='checks:read'"),
    ] {
        std::fs::write(&file, invalid).unwrap();
        assert_eq!(
            broker.get("/automatic?review=0").await.status,
            StatusCode::NOT_FOUND
        );
    }
    std::fs::write(&file, SELECTED).unwrap();
    assert!(broker.get("/automatic/review?agent=build-agent&repositories=&installation=example-owner&extras=&cap=15m&scheduled=all").await.status.is_client_error());
}
