//! Decisions that approve, and what is on record of them.

use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};

use super::{
    Clock as _, Engine as _, Phone, RequestStatus, STANDARD, StatusCode, TestResponse, Window,
    assert_refused_with, begin, decide, entries, fields, given, json, line, ready, receipt, screen,
    status, text, waiting,
};
use crate::native::nomad::exchange::launch::Fixture;
use crate::native::nomad::exchange::launch::by_device::{ask_to_deploy, assert_deploys_for};
use crate::unconfirmed::{assert_unknown, confirm_no_commit, error};

#[tokio::test]
async fn a_device_approves_an_ordinary_request() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::H4).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let before = entries(&broker).await.len();
    broker.clock.advance(20);
    let now = broker.clock.now();
    let answer = decide(&broker, &app, &phone, &begun).await;

    let (receipt, told) = receipt(&phone, &begun, &answer);
    assert_eq!(told, "Approved for 15m.");
    let RequestStatus::Approved(grant) = status(&broker, &id).await else {
        panic!("not approved: {told}")
    };
    // The window that was signed, not the one that was asked for.
    assert_eq!(grant.not_after, now + 15 * 60);
    for (name, value) in [
        ("outcome", "approved"),
        ("rule", "none"),
        ("until", &grant.not_after.to_string()),
        ("at", &now.to_string()),
    ] {
        assert_eq!(line(&receipt, name), value, "{receipt}");
    }

    let types = entries(&broker).await;
    let own: Vec<_> = types[before..]
        .iter()
        .filter(|kind| *kind != "cert_issued")
        .collect();
    assert_eq!(own, ["device_decision", "approved"]);
    assert_eq!(types[before], "device_decision");
    let decision = &broker.audit_events("device_decision").await[0];
    let who = fields(decision, &["id", "device_id", "app"]);
    let expected = json!({"id": id, "device_id": phone.id, "app": "desk-app"});
    assert_eq!(who, expected);
    let approved = &broker.audit_events("approved").await;
    let approved = approved.last().unwrap();
    assert_eq!(approved["id"], json!(id));
    assert_eq!(approved["approver_device_id"], json!(phone.id));
    assert_eq!(approved.get("passkey_id"), None, "{approved}");

    // Whoever reads the log can check the signature with the key of the approver device alone.
    let signature = STANDARD.decode(text(decision, "signature")).unwrap();
    let signature = Signature::from_slice(&signature).unwrap();
    let public = phone.key.public();
    let public = VerifyingKey::from_sec1_bytes(public.sec1()).unwrap();
    let message = text(decision, "message");
    assert_eq!(message, begun.message(now));
    public.verify(message.as_bytes(), &signature).unwrap();

    // History names the phone and its app, also once the phone is removed, and the passkey of
    // the request that asked for the app.
    let remove = format!("/devices/{}/remove", phone.id);
    let removed = broker.post_json(&remove, &json!({})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let page = broker.get("/history").await.body;
    for said in [
        "Approved by the phone <bdi>Test phone</bdi>, through the app <bdi>desk-app</bdi>.",
        "Approved with your passkey.",
    ] {
        assert_eq!(page.matches(said).count(), 1, "{said}: {page}");
    }
}

/// Removing the phone does not stop the rule, so the owner is shown it until it is stopped.
#[tokio::test]
async fn the_devices_page_lists_a_rule_that_a_phone_saved_until_it_is_stopped() {
    let f = Box::pin(Fixture::new()).await;
    let broker = &f.broker;
    let app = screen(broker, "launcher").await;
    let phone = Phone::enrol(broker, &app).await;
    let other = Phone::enrol(broker, &app).await;
    let id = ask_to_deploy(&f).await;
    let begun = begin(broker, &app, &phone, (&id, "1h")).await;
    let answer = decide(broker, &app, &phone, &begun).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();

    let words = "launcher can deploy any version of job (named at the end) in namespace default \
                 on scheduler, until ";
    let page = broker.get("/devices").await.body;
    let named = "UTC. Name from the agent: &quot;demo&quot;</bdi>";
    assert_eq!(page.matches(named).count(), 1, "{page}");
    let listed = async || broker.get("/devices").await.body.matches(words).count();
    assert_eq!(listed().await, 1);
    for phone in [&other, &phone] {
        let remove = format!("/devices/{}/remove", phone.id);
        let removed = broker.post_json(&remove, &json!({})).await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    }
    assert_eq!(listed().await, 1);
    let page = broker.get("/history").await.body;
    let said = "Approved by the phone <bdi>Test phone</bdi>";
    assert_eq!(page.matches(said).count(), 1, "{page}");

    let stop = format!("/automatic/{rule}/delete");
    let stopped = broker.post_json(&stop, &json!({})).await;
    assert_eq!(stopped.status, StatusCode::OK, "{}", stopped.body);
    assert_eq!(listed().await, 0);
}

/// What cannot be read must not keep the owner from removing a phone.
#[tokio::test]
async fn a_phone_can_be_removed_while_its_rules_cannot_be_listed() {
    let (broker, _app, phone) = ready().await;
    let page = broker.get("/devices").await.body;
    assert!(!page.contains("cannot be listed"), "{page}");
    sqlx::query("ALTER TABLE automatic_rule_versions RENAME TO out_of_reach")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let page = broker.get("/devices").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let remove = format!("/devices/{}/remove", phone.id);
    for part in ["The rules that phones saved cannot be listed", &remove] {
        assert_eq!(page.body.matches(part).count(), 1, "{part}: {}", page.body);
    }
    let removed = broker.post_json(&remove, &json!({})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
}

/// A rule that ran out approves nothing, so nothing is left to stop.
#[tokio::test]
async fn the_devices_page_leaves_out_a_rule_that_ran_out() {
    let f = Box::pin(Fixture::new()).await;
    let broker = &f.broker;
    let app = screen(broker, "launcher").await;
    let phone = Phone::enrol(broker, &app).await;
    let id = ask_to_deploy(&f).await;
    let begun = begin(broker, &app, &phone, (&id, "1h")).await;
    let answer = decide(broker, &app, &phone, &begun).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let listed = async || {
        broker
            .get("/devices")
            .await
            .body
            .contains("launcher can deploy")
    };
    broker.clock.advance(3599);
    assert!(listed().await);
    broker.clock.advance(1);
    assert!(!listed().await);
}

/// The permission is to deploy a job. The deployment that follows is approved by the rule, and so
/// is the step that warden derives from it: both name the approver device.
#[tokio::test]
async fn a_device_approves_a_permission_and_the_rule_names_it() {
    let f = Box::pin(Fixture::new()).await;
    let broker = &f.broker;
    let app = screen(broker, "launcher").await;
    let phone = Phone::enrol(broker, &app).await;
    let id = ask_to_deploy(&f).await;
    let begun = begin(broker, &app, &phone, (&id, "1h")).await;
    let answer = decide(broker, &app, &phone, &begun).await;

    let (receipt, _) = receipt(&phone, &begun, &answer);
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let until = (broker.clock.now() + 3600).to_string();
    for (name, value) in [("outcome", "approved"), ("rule", &rule), ("until", &until)] {
        assert_eq!(line(&receipt, name), value, "{receipt}");
    }

    let rung = broker.capture.next().await;
    assert_eq!(rung.title, "warden: a phone saved a rule");
    assert_eq!(rung.url.path(), "/grants");
    // What the agent named comes last, so that it cannot read as what to do.
    let said = "If this was not you, pause the rule, remove the phone, then look at Access again. \
                launcher can deploy any version of job (named at the end) in namespace default on \
                scheduler, until ";
    assert!(rung.message.starts_with(said), "{}", rung.message);
    let named = r#" UTC. Name from the agent: "demo""#;
    assert!(rung.message.ends_with(named), "{}", rung.message);

    assert_deploys_for(&f, &phone.id).await;
}

/// The rule is saved, whatever becomes of the notice.
#[tokio::test]
async fn a_rule_stays_if_the_owner_cannot_be_told() {
    let f = Box::pin(Fixture::new()).await;
    let app = screen(&f.broker, "launcher").await;
    let phone = Phone::enrol(&f.broker, &app).await;
    let id = ask_to_deploy(&f).await;
    let begun = begin(&f.broker, &app, &phone, (&id, "1h")).await;
    f.broker.capture.set_outage(true);
    let answer = decide(&f.broker, &app, &phone, &begun).await;
    let (receipt, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");
    assert_deploys_for(&f, &phone.id).await;
}

#[tokio::test]
async fn a_new_link_does_not_stop_a_device_and_only_one_approval_wins() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    broker.state().requests.replace_link(&id).await.unwrap();
    let answer = decide(&broker, &app, &phone, &begun).await;
    let (receipt, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");

    let other = Phone::enrol(&broker, &app).await;
    let (id, token) = waiting(&broker, "Check disks again", Window::M15).await;
    let first = begin(&broker, &app, &phone, (&id, "15m")).await;
    let second = begin(&broker, &app, &other, (&id, "15m")).await;
    let shown = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = broker.sign_with_default(&shown).await;
    let before = given(&broker).await;
    let (one, two, passkey) = tokio::join!(
        decide(&broker, &app, &phone, &first),
        decide(&broker, &app, &other, &second),
        broker.finish_approval(&token, &ceremony, &credential),
    );
    assert_eq!(given(&broker).await, before + 1);
    let mut won = usize::from(passkey.status == StatusCode::OK);
    if won == 0 {
        assert_eq!(passkey.status, StatusCode::CONFLICT, "{}", passkey.body);
    }
    for (phone, begun, answer) in [(&phone, &first, &one), (&other, &second, &two)] {
        let (receipt, _) = super::receipt(phone, begun, answer);
        if line(&receipt, "outcome") == "approved" {
            won += 1;
        } else {
            assert_refused_with(phone, begun, answer, "already decided");
        }
    }
    assert_eq!(won, 1);
    let approved = status(&broker, &id).await;
    assert!(matches!(approved, RequestStatus::Approved(_)));
}

/// Neither that it was approved nor that it was not would be true for sure.
#[tokio::test]
async fn an_unconfirmed_commit_gets_no_receipt() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    broker.wait_for_audit_kind("notified", 2).await;
    confirm_no_commit(&broker).await;
    let answer: TestResponse = decide(&broker, &app, &phone, &begun).await;
    assert_unknown(&error(&answer));
    let answer = answer.json();
    for name in ["receipt", "signature", "message"] {
        assert_eq!(answer.get(name), None, "{answer}");
    }
}

/// The rule may be there, and lasts, so the owner is told to look.
#[tokio::test]
async fn the_owner_is_told_of_a_rule_whose_commit_was_not_confirmed() {
    let f = Box::pin(Fixture::new()).await;
    let app = screen(&f.broker, "launcher").await;
    let phone = Phone::enrol(&f.broker, &app).await;
    let id = ask_to_deploy(&f).await;
    let begun = begin(&f.broker, &app, &phone, (&id, "1h")).await;
    f.broker.wait_for_audit_kind("notified", 2).await;
    confirm_no_commit(&f.broker).await;
    let answer = decide(&f.broker, &app, &phone, &begun).await;
    assert_unknown(&error(&answer));

    let rung = f.broker.capture.next().await;
    assert_eq!(rung.title, "warden: a phone may have saved a rule");
    assert_eq!(rung.url.path(), "/grants");
    let said = "warden cannot tell whether the rule was saved: look under Saved rules on Access. \
                If this was not you, pause the rule if it is there, remove the phone, then look \
                at Access again. launcher can deploy";
    assert!(rung.message.starts_with(said), "{}", rung.message);
}

/// As after a commit that was not confirmed: where the broker failed, it does not say what became
/// of the approval, and signs nothing.
#[tokio::test]
async fn an_error_inside_the_broker_gets_no_receipt() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let pool = &broker.state().pool;
    sqlx::query("ALTER TABLE grants RENAME COLUMN view TO out_of_reach")
        .execute(pool)
        .await
        .unwrap();
    let answer = decide(&broker, &app, &phone, &begun).await;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(answer.status, status, "{}", answer.body);
    assert_eq!(answer.json(), json!({"error": "internal error"}));
}
