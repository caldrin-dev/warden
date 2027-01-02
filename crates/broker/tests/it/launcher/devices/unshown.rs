//! A device saves no rule with the approval of a call that it does not show whole, or has no room to
//! say a rule of.

use warden_broker_proto::operation::Digest;

use super::super::rules::but;
use super::super::ssh::running;
use super::*;
use crate::approver_display::show;

/// The most bytes that a device shows.
const MOST: usize = 16 * 1024;

/// Every scope that saves a rule is refused at the challenge of `request` with `code`, and in a
/// decision that the device signed for it all the same, for `why`.
async fn takes_no_rule(
    broker: &TestBroker,
    (app, phone): (&TrustedAppKey, &Phone),
    request: &Id,
    hash: [u8; 32],
    (status, code, why): (StatusCode, &str, &str),
) {
    let before = saved(broker).await;
    for (word, scope) in SAVING.into_iter().zip([
        DecisionScope::Session,
        DecisionScope::Repository,
        DecisionScope::Project,
    ]) {
        let asked = json!({"device": phone.id, "request": request, "window": "none",
                           "scope": word, "display": hex::encode(hash)});
        let answer = challenge(broker, app, &asked).await;
        refused(&answer, status, code);
        let forced = (request, (DecidedWindow::None, scope), hash);
        let (begun, answer) = forced_for(broker, app, phone, forced, || ()).await;
        assert_refused_with(phone, &begun, &answer, why);
    }
    assert_eq!(saved(broker).await, before);
}

/// A call with a part that only the passkey page accounts for has no statement at all.
#[tokio::test]
async fn a_call_with_a_hidden_part_takes_no_rule_from_a_device() {
    for field in ["object", "stdin"] {
        let broker = TestBroker::new().await;
        let (app, launch, asked) = if field == "object" {
            let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
            let launch = app.register(&Id::random()).await;
            let asked = a_commit(&launch).0;
            (app, launch, asked)
        } else {
            let (app, launch) = command_asker(&broker).await;
            let asked = a_command(&launch).0;
            (app, launch, asked)
        };
        let phone = Phone::enrol(&broker, &app.app).await;
        let hidden = json!({"bytes": 9, "sha256": Digest::of(b"nine byte")});
        let asked = but(&asked, &json!({ field: hidden }));
        let (request, _) = waiting(&broker, &launch, &asked).await;
        let answer = show(&broker, &app.app, &request).await;
        refused(&answer, StatusCode::CONFLICT, "needs_passkey");
        // There is no text whose hash the device could have signed, so any hash does.
        let hash = Digest::of(Id::random().as_str().as_bytes());
        let why = (
            StatusCode::CONFLICT,
            "needs_passkey",
            "only with your passkey",
        );
        let hash = hex::decode(hash.as_str()).unwrap().try_into().unwrap();
        takes_no_rule(&broker, (&app.app, &phone), &request, hash, why).await;
    }
}

/// A text that has room for the call and none for what each rule covers offers the call only.
#[tokio::test]
async fn a_call_without_room_for_the_lines_of_the_rules_is_offered_once_only() {
    let broker = TestBroker::new().await;
    let (app, launch) = command_asker(&broker).await;
    let phone = Phone::enrol(&broker, &app.app).await;

    let short = running(&launch, "deploy", "a", "").0;
    let (request, _) = waiting(&broker, &launch, &short).await;
    let (display, scopes) = on_offer(&broker, &app.app, &request).await;
    assert_eq!(scopes, "once,session,repository,project");
    let lines = display
        .lines()
        .filter(|line| line.starts_with("allow for "));
    let room: usize = lines.map(|line| line.len() + 1).sum();
    let alone = display.len() - room;

    // A backslash takes six bytes there. What is left is less than the lines of the rules.
    let backslashes = (MOST - alone - 100) / 6;
    let long = running(&launch, "deploy", &"\\".repeat(backslashes), "").0;
    let (request, _) = waiting(&broker, &launch, &long).await;
    let (display, scopes) = on_offer(&broker, &app.app, &request).await;
    assert_eq!(scopes, "once");
    assert!(!display.contains("allow for "), "{display}");
    assert!(display.len() > MOST - room, "{}", display.len());

    let hash = hash_of(&broker, &app.app, &request).await;
    let why = (
        StatusCode::BAD_REQUEST,
        "unsupported_scope",
        "does not offer",
    );
    takes_no_rule(&broker, (&app.app, &phone), &request, hash, why).await;
    choose(&broker, (&app.app, &phone), (&request, "once")).await;
    assert_eq!(saved(&broker).await, (0, 0, 1));
}
