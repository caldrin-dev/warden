//! The list of trusted apps.

use maud::Html;
use warden_broker_proto::AppRole;

use super::super::apps::page;
use super::release_fixtures::KEY;
use super::trusted_app_page::{LONGEST, UNBREAKABLE};
use super::{NOW, id};
use crate::apps::{AppInfo, GivenRole};
use crate::requests::FAR_FUTURE;

fn given(role: AppRole, ends_at: i64) -> GivenRole {
    GivenRole {
        role,
        ends_at,
        revoked_at: None,
        is_current: true,
    }
}

fn app(n: u8, name: &str, roles: Vec<GivenRole>) -> AppInfo {
    AppInfo {
        id: id(n),
        name: name.parse().unwrap(),
        key_fingerprint: KEY.to_owned(),
        created_at: NOW - 86_400,
        removed_at: None,
        roles,
    }
}

/// An app that holds both roles.
fn both(n: u8, name: &str) -> AppInfo {
    let roles = vec![
        given(AppRole::ApprovalScreen, NOW + 30 * 86_400),
        given(AppRole::Launcher, NOW + 86_400),
    ];
    app(n, name, roles)
}

/// One role that ended by itself, and one that the owner removed.
fn over() -> AppInfo {
    let mut roles = vec![
        given(AppRole::ApprovalScreen, NOW - 3600),
        given(AppRole::Launcher, NOW + 86_400),
    ];
    roles[1].revoked_at = Some(NOW - 60);
    roles[1].is_current = false;
    app(3, "desk-app", roles)
}

fn removed() -> AppInfo {
    let mut app = both(4, "old-app");
    app.removed_at = Some(NOW - 60);
    app.roles[0].revoked_at = app.removed_at;
    app.roles[1].ends_at = NOW - 3600;
    for role in &mut app.roles {
        role.is_current = false;
    }
    app
}

/// The list in each state, for the screenshots.
pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let launcher = given(AppRole::Launcher, NOW + 86_400);
    let two = [both(1, "desk-app"), app(2, "side-app", vec![launcher])];
    vec![
        ("apps-empty", page(&[], NOW)),
        ("apps-two", page(&two, NOW)),
        ("apps-ended", page(&[over()], NOW)),
        ("apps-removed", page(&[removed()], NOW)),
        ("apps-long", page(&[both(5, LONGEST)], NOW)),
        ("apps-unbreakable", page(&[both(6, UNBREAKABLE)], NOW)),
        ("apps-clock-wrong", page(&[over(), removed()], FAR_FUTURE)),
    ]
}

#[test]
fn only_what_still_holds_can_be_removed() {
    let html = page(&[over()], NOW).into_string();
    assert!(!html.contains("/roles/"), "{html}");
    let path = format!(r#"data-stop-rule="/apps/{}/remove""#, id(3));
    assert_eq!(html.matches(&path).count(), 1, "{html}");
    assert!(html.contains("Ended "), "{html}");

    let html = page(&[removed()], NOW).into_string();
    assert!(!html.contains("data-stop-rule"), "{html}");
    assert!(html.contains("never trusts this key again"), "{html}");

    // Such a clock cannot tell that a role ended, so it can be removed.
    let html = page(&[over(), removed()], FAR_FUTURE).into_string();
    assert_eq!(html.matches("/roles/").count(), 1, "{html}");
    assert!(html.contains("Set to end "), "{html}");
    assert!(html.contains("The server's clock is wrong"), "{html}");
}

/// The script finds a dialog by the value of its button: a card has one for each role too.
#[test]
fn each_button_has_a_dialog_of_its_own_that_names_the_app() {
    let html = page(&[both(1, "desk-app"), both(2, "side-app")], NOW).into_string();
    let mut dialogs = 0;
    for part in html.split(r#"data-remove-rule=""#).skip(1) {
        let key = part.split_once('"').unwrap().0;
        let dialog = format!(r#"<dialog class="rule-confirm" data-rule="{key}""#);
        assert_eq!(html.matches(&dialog).count(), 1, "{key}: {html}");
        dialogs += 1;
    }
    assert_eq!(dialogs, 6);
    assert_eq!(html.matches("<dialog").count(), dialogs);
    for name in ["desk-app", "side-app"] {
        let asked = format!("Remove the launcher role of <bdi>{name}</bdi>?");
        assert!(html.contains(&asked), "{html}");
        assert!(
            html.contains(&format!("Remove <bdi>{name}</bdi>?")),
            "{html}"
        );
    }
}
