//! The scopes of a decision: how a statement lists them, and the message of each.

use super::*;

const SCOPES: [(DecisionScope, &str); 4] = [
    (DecisionScope::Once, "once"),
    (DecisionScope::Session, "session"),
    (DecisionScope::Repository, "repository"),
    (DecisionScope::Project, "project"),
];

/// The statement about a call with the text `display`, which offers `scopes`.
fn statement(display: &str, windows: &[DecidedWindow], scopes: &[DecisionScope]) -> String {
    Statement {
        audience: &audience(),
        request: &id(REQUEST),
        fingerprint: &fingerprint(),
        destination: repeated("ab"),
        windows: &self::windows(windows),
        scopes: &Choices::try_from(scopes.to_vec()).unwrap(),
        display_sha256: Sha256::digest(display).into(),
        expires_at: at(1_800_000_600),
    }
    .message()
}

/// The decision about a call with the text `display`, for `scope`.
fn decision(display: &str, scope: DecisionScope) -> String {
    Decision {
        audience: &audience(),
        device: &id(DEVICE),
        request: &id(REQUEST),
        fingerprint: &fingerprint(),
        destination: repeated("ab"),
        window: DecidedWindow::None,
        scope,
        display_sha256: Sha256::digest(display).into(),
        challenge: repeated("ef"),
        signed_at: at(1_800_000_000),
    }
    .message()
}

#[test]
fn a_statement_lists_the_scopes_from_the_narrowest() {
    let mut given = SCOPES.map(|(scope, _)| scope);
    given.reverse();
    let message = statement(DISPLAY, &[DecidedWindow::None], &given);
    assert!(
        message.contains("\nwindows: none\nscopes: once,session,repository,project\n"),
        "{message}"
    );
}

#[test]
fn a_decision_and_its_outcome_name_the_scope() {
    for (scope, word) in SCOPES {
        let message = decision(DISPLAY, scope);
        assert!(
            message.contains(&format!("\nwindow: none\nscope: {word}\n")),
            "{message}"
        );
    }
    let digests: std::collections::BTreeSet<_> = SCOPES
        .iter()
        .map(|(scope, _)| sha256(decision(DISPLAY, *scope)))
        .collect();
    assert_eq!(digests.len(), SCOPES.len());
}

/// A command for which the owner can save a rule: each message about it. The broker has a test that
/// it shows this text.
#[test]
fn the_messages_about_a_call_with_four_scopes_are_these() {
    let display = include_str!("four-scopes.txt");
    let all = SCOPES.map(|(scope, _)| scope);
    for (message, digest) in [
        (
            display.to_owned(),
            "3e6173e9eae24a0ce24ab0280681451a8e0506b825160a1ffc9e7e933216723a",
        ),
        (
            statement(display, &[DecidedWindow::None], &all),
            "790f40eb2dd2d0f5acb6b90ffc2f547efb18ac656ffecbcf437ef50d95a2a829",
        ),
        (
            decision(display, DecisionScope::Once),
            "c54ad4263d52314220bc6f4234d61e9afc01797aca40e083b660a8eb3e1aa5ec",
        ),
        (
            decision(display, DecisionScope::Session),
            "df74686018e171029cbc25649bd2224b7f8ec2253aba14e007c251dbe73c6bfa",
        ),
        (
            decision(display, DecisionScope::Repository),
            "56315091b8b2fd0dd5eeed7b497a380a1f772dae18fbbe33c8ae7a8b00d531d4",
        ),
        (
            decision(display, DecisionScope::Project),
            "eb2fdc66dae3183c748544455fa757c1e6f7aa3750cb99144870f4a40b5d93f2",
        ),
    ] {
        assert_eq!(sha256(&message), digest, "{message}");
    }
}

#[test]
fn only_the_word_of_a_scope_is_read_as_it() {
    for (scope, word) in SCOPES {
        assert_eq!(word.parse::<DecisionScope>().unwrap(), scope);
    }
    for word in ["", "all_sessions", "Once", "once ", "always"] {
        assert!(word.parse::<DecisionScope>().is_err(), "{word}");
    }
}

/// The messages of the document from before there was more than one scope.
#[test]
fn step_one_vectors_are_unchanged() {
    let once = [DecisionScope::Once];
    shown(
        &statement(DISPLAY, &[M15, H1], &once),
        "7e47281e4fc786cf4117b8f80ea886da4b56531632fafb6273017b7373d8e00e",
    );
    shown(
        &statement(DISPLAY, &[DecidedWindow::None], &once),
        "00fed66655a24ee35be37af5d9647831912cd0b60260ab28d819f99a36b1540d",
    );
    shown(
        &decision(DISPLAY, DecisionScope::Once),
        "dcb1296e101413cc2ab4729ffac939c04092d1f3bfa01d4c698b575696c3f8e3",
    );
}
