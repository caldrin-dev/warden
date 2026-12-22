use super::{AGENT, REPO, create, enable_review, granted, input, parsed, resolved, start, status};
use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::{upstream::Gate, wait};
use warden_broker_proto::{AutomaticApproval, RequestStatus, Window};

const ALL: &str = "[[github]]\nagent='build-agent'\nowner='example-owner'\nmode='all'\n";
const SELECTED: &str = "[[github]]\nagent='build-agent'\nowner='example-owner'\nmode='selected'\npermissions='pull_requests:write'\n";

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
    assert_eq!(broker.audit_events("github_rule_reduced").len(), 1);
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
        let (broker, upstream, _) = start().await;
        upstream.answer_github_installation(Some(super::super::installation(
            super::super::INSTALLATION,
        )));
        broker
            .add_signing_agent("other-agent", ssh_key::Algorithm::Ed25519)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.toml");
        let both = |entry: &str| {
            let other = entry.replace(AGENT, "other-agent");
            format!("{entry}{other}")
        };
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
        let stop = format!(
            "CREATE TRIGGER stop_the_other BEFORE UPDATE OF file_limit ON automatic_rules
             BEGIN UPDATE automatic_rules SET state = '{state}', generation = generation + 1
             WHERE id != NEW.id; END"
        );
        sqlx::query(sqlx::AssertSqlSafe(stop))
            .execute(&broker.state().pool)
            .await
            .unwrap();
        std::fs::write(&path, both(SELECTED)).unwrap();
        let page = broker.get("/automatic").await;
        assert_eq!(page.status, StatusCode::OK, "{state}: {}", page.body);
        assert_eq!(broker.audit_events("github_rule_reduced").len(), 1);
    }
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
    let (broker, upstream, key) = start().await;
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
