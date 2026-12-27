//! The pages of a request to trust an app.

use maud::Html;
use warden_broker_proto::{
    Access, AgentName, AppRole, CreateRequest, Id, TrustedAppAccess, Window,
};

use super::super::super::SCRIPT;
use super::release_fixtures::KEY;
use super::{NOW, agent, approve, fingerprint, goal, history, id, pending};
use crate::requests::history::Details;
use crate::requests::{
    Destination, HistoryEntry, LinkHosts, PendingEntry, PendingView, TrustedAppTerms,
};

fn request(role: AppRole) -> CreateRequest {
    CreateRequest {
        goal: goal("Show waiting requests at my desk"),
        access: Access::TrustedApp(Box::new(TrustedAppAccess {
            app: "desk-app".parse().unwrap(),
            role,
            public_key: "ssh-ed25519 AAAA".to_owned(),
            proof: "AAAA".to_owned(),
        })),
        window: Window::D30,
        session: None,
        link: None,
    }
}

fn destination(role: AppRole, existing: Option<(Id, Option<i64>)>) -> Destination {
    Destination::TrustedApp(Box::new(TrustedAppTerms {
        app: "desk-app".parse().unwrap(),
        role,
        key_fingerprint: KEY.to_owned(),
        existing,
    }))
}

fn view(role: AppRole, existing: Option<(Id, Option<i64>)>) -> PendingView {
    pending(
        agent("build-agent"),
        request(role),
        destination(role, existing),
    )
}

/// A request that has the role already, with everything that its agent writes as long as it can be.
fn longest_view() -> PendingView {
    let app = "desk-app-with-the-longest-name-1";
    let agent_name = "build-agent-with-the-longest-nam";
    let mut request = request(AppRole::ApprovalScreen);
    request.goal = goal(&"Show waiting requests at my desk. ".repeat(15)[..500]);
    request.session = Some("s".repeat(64).parse().unwrap());
    let link = format!("https://example.com/{}", "a".repeat(236));
    request.link = Some(link.parse().unwrap());
    let held = Some((id(9), Some(NOW + 86_400)));
    let mut destination = destination(AppRole::ApprovalScreen, held);
    let (Access::TrustedApp(asked), Destination::TrustedApp(terms)) =
        (&mut request.access, &mut destination)
    else {
        panic!("not a trusted app");
    };
    asked.app = app.parse().unwrap();
    terms.app = app.parse().unwrap();
    assert!(format!("{app}x").parse::<AgentName>().is_err());
    assert!(format!("{agent_name}x").parse::<AgentName>().is_err());
    pending(agent(agent_name), request, destination)
}

fn waiting(n: u8, view: PendingView) -> PendingEntry {
    PendingEntry {
        id: id(n),
        agent: view.agent,
        fingerprint: fingerprint(n),
        request: view.request,
        destination: Some(view.destination),
        expires_at: view.expires_at,
    }
}

fn past(n: u8, view: PendingView) -> HistoryEntry {
    HistoryEntry {
        id: id(n),
        agent: view.agent,
        fingerprint: fingerprint(n),
        request: view.request,
        status: "approved".to_owned(),
        created_at: NOW - 600,
        granted_secs: Some(30 * 86_400),
        details: Details {
            grant_expires: Some(NOW - 540 + 30 * 86_400),
            ..Details::default()
        },
    }
}

/// The approval page of each role, for an app that is new, for one that has the role and for one
/// that had it, and the request on Pending and in History, also with the longest names and texts.
pub(super) fn trusted_app_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let new = || view(AppRole::ApprovalScreen, None);
    let launcher = view(AppRole::Launcher, Some((id(9), Some(NOW + 86_400))));
    let ended = view(AppRole::ApprovalScreen, Some((id(9), Some(NOW - 86_400))));
    let pending = |entry| super::super::pending(&[entry], &hosts, NOW);
    vec![
        ("approve-app-screen", approve(&new(), &hosts, NOW)),
        ("approve-app-launcher", approve(&launcher, &hosts, NOW)),
        ("approve-app-ended", approve(&ended, &hosts, NOW)),
        ("approve-app-long", approve(&longest_view(), &hosts, NOW)),
        ("pending-app", pending(waiting(12, new()))),
        ("pending-app-long", pending(waiting(14, longest_view()))),
        ("history-app", history(&[past(13, new())], &hosts)),
        (
            "history-app-long",
            history(&[past(15, longest_view())], &hosts),
        ),
    ]
}

/// The one thing that the page asks of the owner is whether the key is the app's.
#[test]
fn the_script_keeps_the_key_in_view_and_ends_what_is_settled() {
    let ended = Some((id(9), Some(NOW - 60)));
    let held = Some((id(9), Some(NOW + 60)));
    for existing in [None, Some((id(9), None)), ended, held] {
        let page = approve(
            &view(AppRole::Launcher, existing),
            &LinkHosts::default(),
            NOW,
        )
        .into_string();
        let key = format!(r#"<span class="detail app-key">Key <code>{KEY}</code></span>"#);
        let standing = r#"<span class="detail app-standing">"#;
        assert!(page.contains(&format!("{key}{standing}")), "{page}");
    }
    let (_, warnings) = SCRIPT.split_once("const WARNINGS = ").unwrap();
    let (warnings, _) = warnings.split_once(';').unwrap();
    for class in [".app-key", ".app-standing"] {
        assert!(warnings.contains(class), "{class}: {warnings}");
    }
    assert!(SCRIPT.contains("approval.querySelector('.app-standing')?.remove();"));
}

#[test]
fn trusted_app_page_is_red_and_says_what_the_role_allows() {
    let hosts = LinkHosts::default();
    for (role, words, means) in [
        (
            AppRole::ApprovalScreen,
            "an approval screen",
            "It can read every waiting request, with its commands and data, deny requests, and \
             carry the answers of your enrolled phones. It cannot approve.",
        ),
        (
            AppRole::Launcher,
            "a launcher",
            "It says which session and project a call comes from, and warden believes it. It \
             cannot approve or make a rule.",
        ),
    ] {
        let page = approve(&view(role, None), &hosts, NOW).into_string();
        let (before, note) = page.split_once("sensitive-note").unwrap();
        // Before anything that the agent wrote.
        assert!(!before.contains("Show waiting requests"), "{page}");
        for said in [
            words,
            means,
            KEY,
            "desk-app",
            "Reason from <bdi>build-agent</bdi>",
            "Trusted for ",
            "Trusting an app needs your passkey each time.",
            "warden does not know this app yet",
        ] {
            assert!(note.contains(said), "{said}: {page}");
        }
        for unsaid in ["<form", "Always approve", "Approve once"] {
            assert!(!page.contains(unsaid), "{unsaid}: {page}");
        }
        // Its receipt leads to History, as Access does not list it.
        assert!(page.contains("data-single=\"yes\""), "{page}");
    }
}

#[test]
fn a_known_app_is_told_apart_from_a_new_one() {
    let hosts = LinkHosts::default();
    let page = |existing| approve(&view(AppRole::Launcher, existing), &hosts, NOW).into_string();
    let other_role = page(Some((id(9), None)));
    assert!(other_role.contains("knows this app"), "{other_role}");
    let renewed = page(Some((id(9), Some(NOW + 60))));
    assert!(renewed.contains("replaces the one it has now"), "{renewed}");
    // A role whose end has passed has no end left to replace, also at that very second.
    for over in [NOW - 60, NOW] {
        let ended = page(Some((id(9), Some(over))));
        assert!(ended.contains("in this role ended: "), "{ended}");
        assert!(!ended.contains("replaces the one it has now"), "{ended}");
    }
    for known in [other_role, renewed] {
        assert!(!known.contains("does not know this app"), "{known}");
    }
}

/// The passkey signs the digest, so the owner approves what the page showed.
#[test]
fn each_part_of_the_terms_changes_the_digest() {
    let role = AppRole::Launcher;
    let mut digests = vec![
        destination(role, None).digest(),
        destination(AppRole::ApprovalScreen, None).digest(),
        destination(role, Some((id(9), None))).digest(),
        destination(role, Some((id(8), None))).digest(),
        destination(role, Some((id(9), Some(NOW)))).digest(),
        destination(role, Some((id(9), Some(NOW + 1)))).digest(),
    ];
    let changed = |change: fn(&mut TrustedAppTerms)| {
        let Destination::TrustedApp(mut terms) = destination(role, None) else {
            panic!("not a trusted app");
        };
        change(&mut terms);
        terms.digest()
    };
    digests.push(changed(|terms| terms.app = "other-app".parse().unwrap()));
    digests.push(changed(|terms| terms.key_fingerprint.push('A')));
    let distinct: std::collections::HashSet<_> = digests.iter().collect();
    assert_eq!(distinct.len(), digests.len());
}
