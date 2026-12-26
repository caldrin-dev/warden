//! The approval page.

use warden_broker_proto::{Fingerprint, Window};

use maud::Html;

use super::super::approve;
use super::super::approve::{TOKEN, for_identity};
use super::choose_page::{part, part_of_api};
use super::github_fixtures::{REPO, access, github_view, replaces_view_with, resolved, scoped};
use super::operation_fixtures::{self, READ};
use super::release_fixtures::{release_facts, release_view};
use super::signing_fixtures::{signing_destination, signing_request};
use super::{
    NOW, agent, api_destination, api_request, goal, pending, ssh_destination, ssh_request,
};
use crate::policy::SshMode;
use crate::requests::automatic::Eligibility;
use crate::requests::{LinkHosts, PendingView};

fn ssh_view() -> PendingView {
    pending(
        agent("build-agent"),
        ssh_request(goal("Deploy the nightly build"), Window::M30),
        ssh_destination(SshMode::Cert),
    )
}

/// The approval page of `view` on a broker with or without a passkey.
fn offered(view: &PendingView, has_passkey: bool) -> Html {
    let eligibility = Eligibility::of(view, has_passkey);
    for_identity(view, TOKEN, &LinkHosts::default(), NOW, eligibility)
}

/// The page that says that no passkey can sign a rule, for the screenshots.
pub(super) fn no_passkey_page() -> (&'static str, Html) {
    ("approve-no-passkey", offered(&ssh_view(), false))
}

#[test]
fn every_kind_offers_a_rule_or_says_why_not() {
    // A renewal that goes without a permission of the default.
    let mut renewal = replaces_view_with(1);
    let permissions = &mut renewal.github.as_mut().unwrap().permissions;
    permissions.left_out_before = vec!["issues:write".parse().unwrap()];
    let wholes = [
        ("ssh", ssh_view()),
        (
            "api",
            pending(
                agent("build-agent"),
                api_request(goal("Read device status"), &["GET"]),
                api_destination(),
            ),
        ),
        (
            "commit signing",
            pending(
                agent("build-agent"),
                signing_request(),
                signing_destination(),
            ),
        ),
        (
            "github",
            github_view(
                access(&[REPO], None),
                Some(resolved(vec![scoped(1001, REPO, None)])),
            ),
        ),
        ("release", release_view(release_facts(None))),
    ];
    let parts = [
        ("part of a github request", part()),
        ("part of an api request", part_of_api(&["GET"])),
        ("renewal without part of the default", renewal),
    ];
    // Whether there is a passkey, and a marker of the line that says why, when there is one.
    let whole = [
        (true, None),
        (
            false,
            Some("No passkey is enrolled. Run <code>warden-server enroll</code>"),
        ),
    ];
    let partial = [
        (true, Some("whole request")),
        (false, Some("whole request")),
    ];
    let single = [
        (true, Some("one at a time")),
        (false, Some("one at a time")),
    ];
    let call = operation_fixtures::view(&READ, goal("Look at the jobs"), true, None);
    let operation = ("operation", call);
    let kinds = wholes.iter().map(|kind| (kind, whole));
    let kinds = kinds.chain(parts.iter().map(|kind| (kind, partial)));
    for ((kind, view), cases) in kinds.chain([(&operation, single)]) {
        for (has_passkey, why) in cases {
            let html = offered(view, has_passkey).into_string();
            let line = html
                .split_once(r#"id="no-rule">"#)
                .map(|(_, rest)| rest.split_once("</p>").unwrap().0);
            assert_eq!(
                html.contains(r#"id="set-up-rule""#),
                why.is_none(),
                "{kind}: {html}"
            );
            assert_eq!(line.is_some(), why.is_some(), "{kind}: {html}");
            if let (Some(line), Some(why)) = (line, why) {
                assert!(line.contains(why), "{kind}: {line}");
            }
        }
    }
}

#[test]
fn window_picker_offers_presets_and_preserves_a_custom_request() {
    let mut request = api_request(goal("Read device status"), &["GET"]);
    request.window = "3d2h10m".parse().unwrap();
    let html = approve(
        &pending(agent("build-agent"), request, api_destination()),
        &LinkHosts::default(),
        NOW,
    )
    .into_string();
    for preset in ["15m", "1d", "30d"] {
        assert!(
            html.contains(&format!(r#"data-window="{preset}""#)),
            "{html}"
        );
    }
    assert!(
        html.contains(r#"id="grant-window" type="text" value="3d2h10m""#),
        "{html}"
    );
    assert!(html.contains("Asked for 3 days 2 h 10 min."), "{html}");
}

/// The vectors the proto and CLI tests share, computed outside the Rust.
#[test]
fn approve_page_shows_both_forms_of_the_shared_vectors() {
    let raw = include_str!("../../../../../proto/tests/fixtures/fingerprint-words-v1.json");
    let fixture: serde_json::Value = serde_json::from_str(raw).unwrap();
    for vector in fixture["vectors"].as_array().unwrap() {
        let hex = vector["hex"].as_str().unwrap();
        let mut view = pending(
            agent("build-agent"),
            ssh_request(goal("Deploy the nightly build"), Window::M30),
            ssh_destination(SshMode::Cert),
        );
        view.fingerprint = Fingerprint::try_from(hex.to_owned()).unwrap();
        let html = approve(&view, &LinkHosts::default(), NOW).into_string();
        let words = format!(
            r#"<code class="fingerprint">{}</code>"#,
            vector["words"].as_str().unwrap()
        );
        assert!(html.contains(&words), "{words}: {html}");
        let hex = format!("In hex <code>{hex}</code>");
        assert!(html.contains(&hex), "{hex}: {html}");
    }
}

#[test]
fn approve_page_keeps_the_script_hooks() {
    let html = approve(
        &pending(
            agent("build-agent"),
            ssh_request(goal("Deploy the nightly build"), Window::M30),
            ssh_destination(SshMode::Cert),
        ),
        &LinkHosts::default(),
        NOW,
    )
    .into_string();
    for hook in [
        r#"<main class="split" id="approval" data-target=""#,
        r#"<span class="expiry">Request <span id="countdown" data-remaining="240">expires in 4 min</span></span>"#,
        r#"<code class="fingerprint">exquisite-nautically-cakewalk-oscillator-angelfish</code>"#,
        r#"<span class="fp-hex">In hex <code>ab01-cd01-ef01</code></span>"#,
        r#"<button class="btn approve" id="approve" type="button" aria-label="Approve once with passkey">"#,
        r#"<button class="btn deny" id="deny" type="button">Deny</button>"#,
        r#"<p class="result" id="result" role="status"></p>"#,
    ] {
        assert!(html.contains(hook), "{hook}: {html}");
    }
}

#[test]
fn ssh_question_separates_the_request_from_technical_details_and_rule_setup() {
    let html = approve(
        &pending(
            agent("build-agent"),
            ssh_request(goal("Deploy the nightly build"), Window::M30),
            ssh_destination(SshMode::Relay),
        ),
        &LinkHosts::default(),
        NOW,
    )
    .into_string();
    let (shown, details) = html
        .split_once("<summary>Technical details</summary>")
        .unwrap();
    for item in [
        "to run commands on",
        "<bdi>switch-01</bdi>",
        "<bdi>deploy</bdi>",
        "Reason from <bdi>build-agent</bdi>",
        "Deploy the nightly build",
        r#"<strong id="window-value">30 min</strong>"#,
        "match with the agent",
    ] {
        assert!(shown.contains(item), "{item}");
    }
    assert!(!shown.contains("switch-01.lan"));
    assert!(details.contains("switch-01.lan:22"));
    assert!(details.contains("Approve once</button>"));
    assert!(details.contains(r#"id="set-up-rule" type="button">Always approve…</button>"#));
}
