//! The pages of a request to trust an app.

use maud::Html;
use warden_broker_proto::{Access, AppRole, CreateRequest, Id, TrustedAppAccess, Window};

use super::release_fixtures::KEY;
use super::{NOW, agent, approve, fingerprint, goal, history, id, pending};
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

/// The approval page of each role, for an app that is new and for one that has the role, and the
/// request on Pending and in History.
pub(super) fn trusted_app_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let waiting = PendingEntry {
        id: id(12),
        agent: agent("build-agent"),
        fingerprint: fingerprint(12),
        request: request(AppRole::ApprovalScreen),
        destination: Some(destination(AppRole::ApprovalScreen, None)),
        expires_at: NOW + 240,
    };
    let past = HistoryEntry {
        id: id(13),
        agent: agent("build-agent"),
        fingerprint: fingerprint(13),
        request: request(AppRole::ApprovalScreen),
        status: "approved".to_owned(),
        created_at: NOW - 600,
        granted_secs: Some(30 * 86_400),
        details: crate::requests::history::Details::default(),
    };
    let screen = view(AppRole::ApprovalScreen, None);
    let launcher = view(AppRole::Launcher, Some((id(9), Some(NOW + 86_400))));
    vec![
        ("approve-app-screen", approve(&screen, &hosts, NOW)),
        ("approve-app-launcher", approve(&launcher, &hosts, NOW)),
        (
            "pending-app",
            super::super::pending(&[waiting], &hosts, NOW),
        ),
        ("history-app", history(&[past], &hosts)),
    ]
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
