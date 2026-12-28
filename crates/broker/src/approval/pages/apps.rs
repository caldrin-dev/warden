//! The list of trusted apps, which leads from Access: each with its key and the state of its
//! roles, and what removes one role or the app.

use maud::{Html, html};
use warden_broker_proto::AppRole;

use super::server_clock::{self, timestamp};
use super::{Nav, layout};
use crate::apps::{AppInfo, GivenRole, RoleState};
use crate::requests::is_unusable;

const fn title(role: AppRole) -> &'static str {
    match role {
        AppRole::ApprovalScreen => "Approval screen",
        AppRole::Launcher => "Launcher",
    }
}

/// The page at `now`, which lists what may still hold while the clock is wrong.
pub(in crate::approval) fn page(apps: &[AppInfo], now: i64) -> Html {
    let content = html! {
        main.wide {
            h1 { "Trusted apps" }
            (server_clock::warning(now, "You can still remove apps and their roles."))
            a.text-link href="/grants" { "Back to Access" }
            @if apps.is_empty() {
                p.detail { "No trusted apps. An agent asks for one, and your passkey approves it." }
            }
            @for app in apps { (card(app, now)) }
            p.result #result role="status" {}
        }
    };
    layout("Trusted apps", Some(Nav::Grants), true, &content)
}

fn card(app: &AppInfo, now: i64) -> Html {
    let role_dialog = |role: AppRole| format!("{}-{}", app.id, role.as_str());
    let held: Vec<AppRole> = app
        .roles
        .iter()
        .filter(|role| matches!(app.state_of(role, now), RoleState::Held(_)))
        .map(|role| role.role)
        .collect();
    html! {
        section.card.rule-card {
            @if app.removed_at.is_some() { span.chip { "Removed" } }
            h2 { bdi { (app.name) } }
            p.detail { "Key " code { (app.key_fingerprint) } }
            @for role in &app.roles { (state(app, role, now)) }
            @if let Some(removed_at) = app.removed_at {
                p.detail {
                    "Removed " (timestamp(removed_at)) ". warden never trusts this key again."
                }
            } @else {
                div.btns {
                    @for role in &held {
                        button.btn.deny type="button" data-remove-rule=(role_dialog(*role)) {
                            "Remove " (role.noun())
                        }
                    }
                    button.btn.deny type="button" data-remove-rule=(app.id) { "Remove app" }
                }
                @for role in &held {
                    (confirmation(
                        &role_dialog(*role),
                        &html! { "Remove " (role.noun()) " of " bdi { (app.name) } "?" },
                        "It ends now. The app stays trusted with its key. To get this role again, \
                         it needs a new request and your passkey.",
                        &format!("/apps/{}/roles/{}/remove", app.id, role.as_str()),
                        &format!("Remove {}", role.noun()),
                    ))
                }
                (confirmation(
                    app.id.as_str(),
                    &html! { "Remove " bdi { (app.name) } "?" },
                    "It loses every role now, and warden refuses its next call. warden never \
                     trusts this key again: to come back, the app needs a new key and your passkey.",
                    &format!("/apps/{}/remove", app.id),
                    "Remove app",
                ))
            }
        }
    }
}

/// What the app may do, and until when or since when not.
fn state(app: &AppInfo, role: &GivenRole, now: i64) -> Html {
    html! {
        p {
            strong { (title(role.role)) }
            br;
            @match app.state_of(role, now) {
                RoleState::Held(end) if is_unusable(now) => { "Set to end " (timestamp(end)) }
                RoleState::Held(end) => { "Ends " (timestamp(end)) }
                RoleState::Ended(end) => { "Ended " (timestamp(end)) }
                RoleState::Removed(at) => { "Removed " (timestamp(at)) }
            }
        }
    }
}

/// The dialog that the button with this `id` opens: what `path` ends, and the button that does it.
fn confirmation(id: &str, question: &Html, ends: &str, path: &str, button: &str) -> Html {
    let title = format!("remove-{id}");
    html! {
        dialog.rule-confirm data-rule=(id) aria-labelledby=(title) {
            h2 id=(title) { (question) }
            p { (ends) }
            button.btn.deny type="button" data-stop-rule=(path) { (button) }
            form method="dialog" { button.btn.ghost { "Cancel" } }
            p.result role="status" {}
        }
    }
}
