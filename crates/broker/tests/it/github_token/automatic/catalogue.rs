//! Live review is bound through both passkey steps, including changes that
//! still leave the particular selection available.
use super::{StatusCode, TestBroker, digest, input, json, start};
use crate::github_token::extras::installation_with;
use crate::github_token::{INSTALLATION, installation};

#[tokio::test]
async fn warden_47s_reference_outage_keeps_the_live_rule_and_recovers() {
    use warden_broker::testkit::upstream::Scripted;
    use warden_broker_proto::{AutomaticApproval, Window};
    let (broker, upstream, key) = start().await;
    crate::github_token::permissions::set_default(&broker, "contents:read");
    let rule = super::enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Read files", Window::M15, &[super::REPO]);
    super::resolved(&broker, &upstream, 1001);
    let first = super::parsed(&super::create(&broker, &key, &request).await);
    assert_eq!(first.automatic, Some(AutomaticApproval::Granted));
    // GitHub still returns write on both authenticated endpoints. The
    // narrower read level is temporarily absent from the public sources.
    broker.clock.advance(121);
    upstream.script_route("/repos/github/rest-api-description/contents/descriptions/api.github.com/api.github.com.json",Scripted::with_body(429,""));
    super::resolved(&broker, &upstream, 1001);
    let blocked = super::create(&broker, &key, &request).await;
    assert_eq!(blocked.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        broker.audit_events("automatic_rule_stopped").await,
        [] as [serde_json::Value; 0]
    );
    broker.clock.advance(121);
    super::resolved(&broker, &upstream, 1001);
    let retry = super::parsed(&super::create(&broker, &key, &request).await);
    assert_eq!(retry.automatic, Some(AutomaticApproval::Reused));
    assert_eq!(
        super::granted(&broker, &first.id).await,
        super::granted(&broker, &retry.id).await
    );
    let enabled = broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(enabled.len(), 1);
    assert_eq!(enabled[0]["rule_id"], rule.as_str());
}

#[tokio::test]
async fn warden_47s_changing_inventory_requires_review_at_each_passkey_step() {
    let (broker, upstream, _) = start().await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    for change_at in ["begin", "finish", "strip_revision", "unchanged"] {
        upstream.answer_github_installation(Some(installation(INSTALLATION)));
        let report = broker
            .get("/automatic/github-permissions?owner=example-owner")
            .await;
        assert_eq!(report.status, StatusCode::OK);
        let revision = report.json()["revision"].as_str().unwrap().to_owned();
        let mut form = input();
        form["catalogue_revision"] = json!(revision);
        form["rule"]["repositories"] = json!([]);
        form["rule"]["installation"] = json!("example-owner");
        form["rule"]["extras"] = json!("issues:read");
        let review=broker.get(&format!("/automatic/review?agent=build-agent&repositories=&installation=example-owner&extras=issues%3Aread&cap=15m&scheduled=selected&catalogue_revision={revision}")).await;
        let change = || {
            upstream
                .answer_github_installation(Some(installation_with(&[("newly_added", "read")])));
        };
        if change_at == "begin" {
            change();
        }
        let begun = broker
            .post_json(
                "/automatic/begin",
                &json!({"input":form,"digest":digest(&review)}),
            )
            .await;
        if change_at == "begin" {
            assert_eq!(begun.status, StatusCode::BAD_REQUEST);
        } else {
            let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
            if change_at == "finish" {
                change();
            }
            if change_at == "strip_revision" {
                form.as_object_mut().unwrap().remove("catalogue_revision");
            }
            let finished = broker
                .post_json(
                    "/automatic/finish",
                    &json!({"input":form,"ceremony":ceremony,"credential":credential}),
                )
                .await;
            if change_at == "unchanged" {
                assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);
            } else {
                assert!(finished.status.is_client_error(), "{change_at}");
            }
        }
        assert_eq!(
            broker.audit_events("automatic_rule_enabled").await.len(),
            usize::from(change_at == "unchanged")
        );
    }
}
