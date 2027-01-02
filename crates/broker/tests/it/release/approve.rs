//! Approving a release request: what is checked again, and what is stored.

use crate::common::quiet;
use axum::http::StatusCode;
use sqlx::Row as _;
use warden_broker::audit::AuditEvent;
use warden_broker::policy::{ReleaseAppKey, ReleaseSigningKey};
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker::testkit::github_release::signed_tag_object;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::HANG;
use warden_broker_proto::release::{ReleaseSteps, ReleaseTag};
use warden_broker_proto::{GrantAccess, GrantView, Window};

use super::{HEAD, Harness, MANIFEST, PARENT, REPO, SIDE, Shape, harness, repo};

const TAG: &str = "v1.2.3";
const DESTINATION_CHANGED: &str = "policy changed; reload and review";

fn release() -> warden_broker_proto::CreateRequest {
    warden_broker_proto::CreateRequest {
        goal: "Release 1.2.3".to_owned().try_into().unwrap(),
        access: warden_broker_proto::Access::Release {
            repository: repo(REPO),
            tag: ReleaseTag::try_from(TAG.to_owned()).unwrap(),
            commit: HEAD.to_owned().try_into().unwrap(),
        },
        window: Window::MAX,
        session: None,
        link: None,
    }
}

async fn count(h: &Harness, table: &str) -> i64 {
    let sql = match table {
        "grants" => "SELECT COUNT(*) AS n FROM grants",
        "release_steps" => "SELECT COUNT(*) AS n FROM release_steps",
        other => panic!("no count for {other}"),
    };
    sqlx::query(sql)
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("n")
}

async fn grant_view(h: &Harness) -> GrantView {
    let view: String = sqlx::query("SELECT view FROM grants")
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("view");
    serde_json::from_str(&view).unwrap()
}

#[tokio::test]
async fn a_release_is_not_approved_in_part() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    crate::proxy::trimmed::assert_not_in_part(&h.broker, &token).await;
    assert_eq!(count(&h, "grants").await, 0);
}

#[tokio::test]
async fn approve_creates_grant_and_steps_row() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let page = h.broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let done = h.broker.approve(&token, Window::MIN).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains("Approved for 1m"), "{}", done.body);

    let grant = grant_view(&h).await;
    assert_eq!(grant.not_after - grant.not_before, 60);
    let GrantAccess::Release(release) = grant.access else {
        panic!("expected a release grant");
    };
    assert_eq!(release.repository.as_str(), REPO);
    assert_eq!(release.tag.as_str(), TAG);
    assert_eq!(release.commit.as_str(), HEAD);
    assert_eq!(
        release.key_fingerprint,
        h.key
            .public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    );
    assert_eq!(
        release.steps,
        ReleaseSteps {
            tag: true,
            manifest: Some("warden-1.2.3-SHA256SUMS".to_owned()),
            publish: true,
        }
    );
    assert_eq!(release.digest.len(), 64);

    let row = sqlx::query("SELECT * FROM release_steps")
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("grant_id"), grant_id(&h).await);
    for column in [
        "tag_claimed_at",
        "manifest_claimed_at",
        "publish_claimed_at",
    ] {
        assert_eq!(row.get::<Option<i64>, _>(column), None, "{column}");
    }
    assert_eq!(count(&h, "release_steps").await, 1);
}

async fn grant_id(h: &Harness) -> String {
    sqlx::query("SELECT id FROM grants")
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("id")
}

#[tokio::test]
async fn approve_drops_the_tag_step_when_the_tag_is_in_place() {
    let h = harness(Shape::Everything).await;
    h.annotate(
        TAG,
        &signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000),
    );
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let done = h.broker.approve(&token, Window::D1).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let GrantAccess::Release(release) = grant_view(&h).await.access else {
        panic!("expected a release grant");
    };
    assert!(!release.steps.tag);
    assert!(release.steps.publish);
}

#[tokio::test]
async fn approve_refuses_when_key_changed() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let mut auth = h.broker.enroll_soft_passkey().await;
    let begin = h.broker.begin_approval(&token, Window::D1).await;
    let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut auth, &begin);

    // The owner rotates the repository's key while the passkey prompt is open.
    let other = ssh_key::PrivateKey::random(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        ssh_key::Algorithm::Ed25519,
    )
    .unwrap();
    h.broker
        .backend
        .replace_release_keys(ReleaseSigningKey::for_tests(
            REPO,
            other,
            Some(MANIFEST),
            true,
        ));
    let done = h
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    assert!(done.body.contains(DESTINATION_CHANGED), "{}", done.body);
    assert_eq!(count(&h, "grants").await, 0);
    assert_eq!(count(&h, "release_steps").await, 0);

    // The page shown before the change no longer begins an approval either.
    let stale = h
        .broker
        .begin_approval_for(&token, Window::D1, &"0".repeat(64))
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT, "{}", stale.body);
}

#[tokio::test]
async fn approve_refuses_when_the_app_changed() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let mut auth = h.broker.enroll_soft_passkey().await;
    let begin = h.broker.begin_approval(&token, Window::D1).await;
    let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut auth, &begin);
    h.broker.backend.set_release_app(Some(
        ReleaseAppKey::new(
            "111111".to_owned(),
            std::str::from_utf8(RSA2048_PKCS8).unwrap(),
        )
        .unwrap(),
    ));
    let done = h
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    assert!(done.body.contains(DESTINATION_CHANGED), "{}", done.body);
    assert_eq!(count(&h, "grants").await, 0);
}

#[tokio::test]
async fn approve_refuses_when_tag_appeared() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let mut auth = h.broker.enroll_soft_passkey().await;
    let begin = h.broker.begin_approval(&token, Window::D1).await;
    let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut auth, &begin);

    // Someone tags the commit while the passkey prompt is open: the grant would
    // describe steps that are no longer the ones left.
    h.annotate(
        TAG,
        &signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000),
    );
    let done = h
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    assert!(
        done.body.contains("the release changed on GitHub"),
        "{}",
        done.body
    );
    assert_eq!(count(&h, "grants").await, 0);
    assert_eq!(count(&h, "release_steps").await, 0);
    // Still pending: the owner can read the new page and decide again.
    let page = h.broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
}

/// The page said that the commit was merged, or warned that it was not, and the opposite
/// is true by the time the owner signs.
#[tokio::test]
async fn approve_refuses_when_the_commit_left_or_joined_the_default_branch() {
    let h = harness(Shape::Everything).await;
    let mut auth = h.broker.enroll_soft_passkey().await;
    let github = h.upstream.github_release();
    for (commit, head_then) in [(HEAD, PARENT), (SIDE, SIDE)] {
        github.set_default_branch(&repo(REPO), "main", HEAD);
        let mut request = release();
        if let warden_broker_proto::Access::Release { commit: asked, .. } = &mut request.access {
            *asked = commit.to_owned().try_into().unwrap();
        }
        let (_, token) = h.broker.create_request("build-agent", request).await;
        let begin = h.broker.begin_approval(&token, Window::D1).await;
        let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut auth, &begin);
        github.set_default_branch(&repo(REPO), "main", head_then);
        let done = h
            .broker
            .finish_approval(&token, &ceremony, &credential)
            .await;
        assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
        assert!(
            done.body.contains("the release changed on GitHub"),
            "{}",
            done.body
        );
        assert_eq!(count(&h, "grants").await, 0, "{commit}");
        assert_eq!(count(&h, "release_steps").await, 0, "{commit}");
        assert_eq!(h.broker.deny(&token).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn approve_refuses_when_github_cannot_be_asked() {
    let h = quiet(harness(Shape::Everything)).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let mut auth = h.broker.enroll_soft_passkey().await;
    let begin = h.broker.begin_approval(&token, Window::D1).await;
    let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut auth, &begin);
    h.upstream
        .github_release()
        .answer_everything_with(Scripted::with_body(
            500,
            r#"{"message":"marker-github-said-this"}"#,
        ));
    let done = h
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    assert!(
        done.body.contains("GitHub could not be asked"),
        "{}",
        done.body
    );
    assert!(!done.body.contains("marker"), "{}", done.body);
    assert_eq!(count(&h, "grants").await, 0);
    assert_eq!(count(&h, "release_steps").await, 0);
    // Still pending: nothing was decided.
    let page = h.broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
}

#[tokio::test]
async fn the_grant_is_not_kept_when_its_steps_cannot_be_stored() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let mut auth = h.broker.enroll_soft_passkey().await;
    let begin = h.broker.begin_approval(&token, Window::D1).await;
    let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut auth, &begin);
    // The database refuses the steps row, as a full disk or a lost file might.
    sqlx::query(
        "CREATE TRIGGER refuse_steps BEFORE INSERT ON release_steps \
         FOR EACH ROW EXECUTE FUNCTION test_refuse()",
    )
    .execute(&h.broker.state().pool)
    .await
    .unwrap();
    let done = h
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert!(!done.status.is_success(), "{}", done.body);
    assert_eq!(count(&h, "grants").await, 0);
    assert_eq!(count(&h, "release_steps").await, 0);
    // Still pending: the owner can try again.
    let page = h.broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
}

/// A request for `tag` at [`HEAD`] as `agent`, approved.
async fn approve_for(h: &Harness, agent: &str, tag: &str) {
    let mut request = release();
    if let warden_broker_proto::Access::Release { tag: wanted, .. } = &mut request.access {
        *wanted = ReleaseTag::try_from(tag.to_owned()).unwrap();
    }
    let (_, token) = h.broker.create_request(agent, request).await;
    let done = h.broker.approve(&token, Window::D1).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// Whether grant `id` is still active: not revoked, and its request still approved.
async fn is_active(h: &Harness, id: &str) -> bool {
    let row = sqlx::query(
        "SELECT g.revoked_at AS revoked_at, r.status AS status \
                 FROM grants g JOIN requests r ON r.id = g.request_id WHERE g.id = $1",
    )
    .bind(id)
    .fetch_one(&h.broker.state().pool)
    .await
    .unwrap();
    row.get::<Option<i64>, _>("revoked_at").is_none()
        && row.get::<String, _>("status") == "approved"
}

async fn revocations(h: &Harness) -> usize {
    h.broker
        .audit_types()
        .await
        .iter()
        .filter(|t| *t == "grant_revoked")
        .count()
}

#[tokio::test]
async fn approving_a_rerun_ends_the_earlier_grant() {
    let h = quiet(harness(Shape::Everything)).await;
    let first = super::approved(&h).await;
    let requests = &h.broker.state().requests;
    // The first grant did its tag and manifest steps; the publish step is unused.
    for step in [
        warden_broker::requests::ReleaseStep::Tag,
        warden_broker::requests::ReleaseStep::Manifest,
    ] {
        assert!(requests.claim_step(&first, step, super::NOW).await.unwrap());
    }
    h.annotate(
        TAG,
        &signed_tag_object(&h.key, "git", TAG, HEAD, 1_794_000_000),
    );
    assert_eq!(revocations(&h).await, 0);
    let first_request: String = sqlx::query("SELECT request_id FROM grants WHERE id = $1")
        .bind(first.grant_id().as_str())
        .fetch_one(&h.broker.state().pool)
        .await
        .unwrap()
        .get("request_id");
    let mut bus = requests.bus().subscribe();

    approve_for(&h, "build-agent", TAG).await;

    // The page showing the earlier grant is told it ended.
    tokio::time::timeout(HANG, async {
        while bus.recv().await.unwrap().as_str() != first_request {}
    })
    .await
    .expect("the ended grant's request was not published on the bus");
    assert!(!is_active(&h, first.grant_id().as_str()).await);
    assert_eq!(revocations(&h).await, 1, "the ended grant is audited");
    assert_eq!(count(&h, "grants").await, 2);
    let agent: warden_broker_proto::AgentName = "build-agent".parse().unwrap();
    let second = requests
        .active_release(
            &agent,
            &repo(REPO),
            &ReleaseTag::try_from(TAG.to_owned()).unwrap(),
        )
        .await
        .unwrap()
        .expect("the new grant is the one active");
    assert_ne!(second.grant_id(), first.grant_id());
    assert!(!second.grant().steps.tag);
    assert!(second.grant().steps.manifest.is_some());
    assert!(second.grant().steps.publish);
    assert!(
        requests
            .claim_step(
                &second,
                warden_broker::requests::ReleaseStep::Manifest,
                super::NOW
            )
            .await
            .unwrap(),
        "the manifest step under the new grant is not refused as corrupt"
    );
}

#[tokio::test]
async fn approving_does_not_end_a_grant_for_another_tag_or_agent() {
    let h = quiet(harness(Shape::Everything)).await;
    let _other_agent_key = h.broker.add_agent("other-agent").await;
    approve_for(&h, "build-agent", TAG).await;
    approve_for(&h, "other-agent", TAG).await;
    approve_for(&h, "build-agent", "v1.2.4").await;
    assert_eq!(count(&h, "grants").await, 3);
    let ids: Vec<String> = sqlx::query("SELECT id FROM grants")
        .fetch_all(&h.broker.state().pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("id"))
        .collect();
    for id in &ids {
        assert!(is_active(&h, id).await, "{id}");
    }
    assert_eq!(revocations(&h).await, 0);
}

/// Every grant an approval ends has its entry: one that appears once the entries are
/// written refuses the approval, and the next try records it.
#[tokio::test]
async fn an_approval_never_ends_a_release_grant_it_did_not_record() {
    let h = harness(Shape::Everything).await;
    let (_, token) = h.broker.create_request("build-agent", release()).await;
    let done = h.broker.approve(&token, Window::MIN).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let old = grant_view(&h).await.grant_id;
    let revoked = h
        .broker
        .post_json(&format!("/grants/{old}/revoke"), &serde_json::json!({}))
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    let (_, token) = h.broker.create_request("build-agent", release()).await;

    // Another writer gives the agent a grant that this approval would end, after the
    // approval wrote its entries.
    let stall = h
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::Approved { .. }));
    let (refused, ()) = tokio::join!(h.broker.approve(&token, Window::MIN), async {
        stall.until_holding(1).await;
        sqlx::query("UPDATE grants SET revoked_at = NULL, revoked_by = NULL WHERE id = $1")
            .bind(old.as_str())
            .execute(&h.broker.state().pool)
            .await
            .unwrap();
        drop(stall);
    });
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.json()["error"],
        "the grants this approval ends changed while it was being recorded, so nothing was \
         approved; try again"
    );

    assert_eq!(count(&h, "grants").await, 1, "rolled back whole");
    assert_eq!(count(&h, "release_steps").await, 1);

    let approved = h.broker.approve(&token, Window::MIN).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let ended = h.broker.audit_events("grant_revoked").await;
    let last = ended.last().unwrap();
    assert_eq!(last["grant_id"], old.as_str());
    assert_eq!(last["by"], "replaced by a new release grant");
}
