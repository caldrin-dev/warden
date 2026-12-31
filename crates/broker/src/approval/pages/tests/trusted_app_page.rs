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
        other_role_until: None,
    }))
}

fn view(role: AppRole, existing: Option<(Id, Option<i64>)>) -> PendingView {
    pending(
        agent("build-agent"),
        request(role),
        destination(role, existing),
    )
}

/// A request for `role` by an app that has the other one until `other`, and had `role` as `until` says.
fn with_other(role: AppRole, until: Option<i64>, other: i64) -> PendingView {
    let mut view = view(role, Some((id(9), until)));
    let Destination::TrustedApp(terms) = &mut view.destination else {
        panic!("not a trusted app");
    };
    terms.other_role_until = Some(other);
    view
}

/// The longest name of an app, with places to break its line and without one.
pub(super) const LONGEST: &str = "desk-app-with-the-longest-name-1";
pub(super) const UNBREAKABLE: &str = "deskappwithaveryverylongnameabcd";

/// A request for `app`, which has one of the longest names and the role already, with everything
/// that its agent writes as long as it can be.
fn longest_view(app: &str) -> PendingView {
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
        is_left: false,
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

/// The roles in History that ended: one by itself, one because it was replaced or its app removed.
fn over() -> [HistoryEntry; 2] {
    let mut expired = past(16, view(AppRole::ApprovalScreen, None));
    expired.details.grant_expires = Some(NOW - 60);
    expired.details.grant_expired = true;
    let mut revoked = past(17, view(AppRole::Launcher, None));
    revoked.details.revoked_at = Some(NOW - 120);
    [expired, revoked]
}

/// The approval page of each role, for an app that is new, for one that has the role and for one
/// that had it, and the request on Pending and in History, also with the longest names and texts
/// and, in History, once the role ended.
pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let longest = || longest_view(LONGEST);
    let unbreakable = longest_view(UNBREAKABLE);
    let new = || view(AppRole::ApprovalScreen, None);
    let launcher = view(AppRole::Launcher, Some((id(9), Some(NOW + 86_400))));
    let ended = view(AppRole::ApprovalScreen, Some((id(9), Some(NOW - 86_400))));
    let both = |role| with_other(role, None, NOW + 86_400);
    let pending = |entry| super::super::pending(&[entry], &hosts, NOW);
    vec![
        (
            "approve-app-both",
            approve(&both(AppRole::ApprovalScreen), &hosts, NOW),
        ),
        (
            "approve-app-both-launcher",
            approve(&both(AppRole::Launcher), &hosts, NOW),
        ),
        (
            "pending-app-both",
            pending(waiting(18, both(AppRole::ApprovalScreen))),
        ),
        (
            "pending-app-both-launcher",
            pending(waiting(19, both(AppRole::Launcher))),
        ),
        ("approve-app-screen", approve(&new(), &hosts, NOW)),
        ("approve-app-launcher", approve(&launcher, &hosts, NOW)),
        ("approve-app-ended", approve(&ended, &hosts, NOW)),
        ("approve-app-long", approve(&longest(), &hosts, NOW)),
        (
            "approve-app-unbreakable",
            approve(&unbreakable, &hosts, NOW),
        ),
        ("pending-app", pending(waiting(12, new()))),
        ("pending-app-long", pending(waiting(14, longest()))),
        ("history-app", history(&[past(13, new())], &hosts)),
        ("history-app-long", history(&[past(15, longest())], &hosts)),
        ("history-app-over", history(&over(), &hosts)),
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

/// The owner is told whichever role came first, also when one is only renewed, and never of a role that
/// the app does not have.
#[test]
fn an_app_that_gets_both_roles_can_keep_requests_from_the_owner() {
    const BOTH: &str = "With both roles it can stop warden notifying you of its own requests, \
                        even ones it never shows you.</p>";
    let hosts = LinkHosts::default();
    // Whether `view`, which asks for a role beside `held`, says both, naming `held` as the one it has.
    let says = |view: PendingView, held: &str, now| {
        let said = format!("<p>It is already {held}. {BOTH}");
        let page = approve(&view, &hosts, now).into_string();
        let list = super::super::pending(&[waiting(12, view)], &hosts, now).into_string();
        for shown in [&page, &list] {
            let (before, _) = shown.split_once("Show waiting requests").unwrap();
            assert_eq!(before.matches(&said).count(), shown.matches(BOTH).count());
        }
        let (on_page, in_list) = (page.contains(&said), list.contains(&said));
        assert_eq!(on_page, in_list, "{page} {list}");
        on_page
    };
    for (role, held) in [
        (AppRole::ApprovalScreen, "a launcher"),
        (AppRole::Launcher, "an approval screen"),
    ] {
        for until in [None, Some(NOW - 60), Some(NOW + 60)] {
            assert!(
                says(with_other(role, until, NOW + 1), held, NOW),
                "{role:?}"
            );
            assert!(!says(with_other(role, until, NOW), held, NOW), "{role:?}");
            assert!(
                !says(view(role, Some((id(9), until))), held, NOW),
                "{role:?}"
            );
            // By such a clock nobody can tell whether the other role is over.
            let unknown = with_other(role, until, NOW);
            assert!(says(unknown, held, crate::requests::FAR_FUTURE), "{role:?}");
        }
        assert!(!says(view(role, None), held, NOW), "{role:?}");
    }
}

/// The note stays on the page once the request is denied or over, so its heading says what was
/// asked and not what will happen.
#[test]
fn the_heading_of_the_warning_is_true_whatever_the_owner_decides() {
    for (role, heading) in [
        (
            AppRole::ApprovalScreen,
            "Makes this app an approval screen</strong>",
        ),
        (AppRole::Launcher, "Makes this app a launcher</strong>"),
    ] {
        let page = approve(&view(role, None), &LinkHosts::default(), NOW).into_string();
        assert!(page.contains(heading), "{heading}: {page}");
        assert!(!page.contains("will act"), "{page}");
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
    digests.push(changed(|terms| terms.other_role_until = Some(NOW)));
    digests.push(changed(|terms| terms.other_role_until = Some(NOW + 1)));
    let distinct: std::collections::HashSet<_> = digests.iter().collect();
    assert_eq!(distinct.len(), digests.len());
}
