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
        let outcome = Outcome {
            audience: &audience(),
            device: &id(DEVICE),
            request: &id(REQUEST),
            challenge: repeated("ef"),
            kind: OutcomeKind::Approved,
            scope,
            rule: None,
            until: None,
            at: at(1_800_000_001),
        }
        .message();
        assert!(
            outcome.contains(&format!("\noutcome: approved\nscope: {word}\nrule: none\n")),
            "{outcome}"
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
    shown(
        display,
        "750e4eefae24e885826df3ff7ed73c8d63140b2d55ea765e11ff87748eebe16e",
    );
    shown(
        &statement(display, &[DecidedWindow::None], &all),
        "01b8e45afd7d46e1232303a8183ad99427f6c3bd057c5587af2d013349521712",
    );
    let session = decision(display, DecisionScope::Session);
    shown(
        &session,
        "17b8f5912ee57056a1437650c03be39020b62404e7477a7f4ff2267d58655675",
    );
    // The document has the digest of each decision that differs from that one only in its scope.
    for (scope, word, digest) in [
        (
            DecisionScope::Once,
            "once",
            "e0ddb7641c65614250165607dfa4dde4993ffd25305ceb1f4c527c23c75a4213",
        ),
        (
            DecisionScope::Repository,
            "repository",
            "c7d60126c6f7c205972c4e0386b370ecdf6b9e102f456f9a8cfb685521507996",
        ),
        (
            DecisionScope::Project,
            "project",
            "10c46935566c6216a217b54dec2edd8b5d02bde6bbad33bd53bc8b6680b1a160",
        ),
    ] {
        let message = decision(display, scope);
        let differs = session.replace("\nscope: session\n", &format!("\nscope: {word}\n"));
        assert_eq!(message, differs);
        assert_eq!(sha256(&message), digest, "{message}");
        assert!(DOC.contains(digest), "{digest}");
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
