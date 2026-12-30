//! HTML pages of the approval UI, rendered with maud (all text escaped).
//!
//! Text that agents control (goals, agent names) is wrapped in `<bdi>` so
//! bidirectional overrides inside it cannot reorder the surrounding page.
//! Pages carry no inline script; behaviour lives in `/static/warden.js`.
//!
//! This module holds the layout and the helpers the pages share; each page or
//! group of pages has its own submodule.

use maud::{DOCTYPE, Html, html};
use warden_broker_proto::{Access, AgentName, ApiGrant, CreateRequest, Fingerprint, GrantAccess};

use super::words;
use crate::approver::display::modify;
use crate::operation::permission::summary;
use crate::policy::{ApiScope, ApiSecretPolicy, SshMode, methods_label};
use crate::requests::{ActiveGrant, Destination, GithubPending};

mod app_call;
mod approve;
pub(super) mod apps;
mod call;
pub(super) mod call_rule;
pub(super) mod choose;
mod commit_signing;
pub(super) mod devices;
mod end_states;
mod enroll;
mod format;
mod github_also_live;
mod github_token;
mod grants;
mod history;
pub(super) mod operation_access;
mod operation_details;
mod operation_rule;
pub(super) mod pass_access;
mod pending;
mod release;
mod release_rule;
mod rule_changes;
pub(super) mod rule_ending;
mod server_clock;
pub(super) mod sets;
mod stated;
#[cfg(test)]
mod stated_tests;
#[cfg(test)]
mod tests;
mod trusted_app;
mod unreadable;

#[cfg(test)]
use self::approve::approve;
pub(super) use self::approve::for_identity;
use self::end_states::{Chip, empty_icon, end_state_parts};
pub(super) use self::end_states::{ended, not_held};
pub use self::end_states::{internal_error, not_found, not_pending, unavailable, unreadable_grant};
pub use self::enroll::enroll;
use self::format::end_date;
use self::format::{clock, ends};
pub(crate) use self::format::{utc_parts, window_words};
pub(super) use self::grants::access_page;
#[cfg(test)]
use self::grants::{access, grants};
pub(super) use self::history::filtered as history_filtered;
pub use self::history::history;
#[cfg(test)]
use self::pending::pending;
pub use self::pending::pending_page;
pub use self::server_clock::clock_wrong;
use self::stated::stated_fields;

/// Whether a trusted app asks for `access`, and no agent.
const fn is_of_app(access: &Access) -> bool {
    matches!(access, Access::Call(_))
}

/// The page of the header navigation a page is, marked `aria-current`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Nav {
    Pending,
    Grants,
    History,
    Automatic,
    Enroll,
}

pub(super) mod automatic;

/// The header navigation links, `current` marked as the current page.
fn nav_links(current: Option<Nav>) -> Html {
    let current = current.map(|page| {
        if page == Nav::Automatic {
            Nav::Grants
        } else {
            page
        }
    });
    html! {
        @for (page, href, text) in [
            (Nav::Pending, "/pending", "Pending"),
            (Nav::Grants, "/grants", "Access"),
            (Nav::History, "/history", "History"),
            (Nav::Enroll, "/enroll", "Enroll a passkey"),
        ] {
            a href=(href) aria-current=[(current == Some(page)).then_some("page")] { (text) }
        }
    }
}

/// The warden mascot (master: `docs/design/mascot.svg`), inlined so the page
/// makes no image request. Decoration: hidden from assistive technology.
fn mascot() -> Html {
    html! {
        svg.mascot xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" aria-hidden="true" {
            ellipse cx="60" cy="114" rx="30" ry="4" fill="#0F1E3D" opacity="0.12" {}
            path d="M62 22 C62 8 78 2 90 8 C80 10 72 14 68 22 Z" fill="#F5B800" {}
            path d="M66 20 C70 12 80 10 86 14" fill="none" stroke="#0F1E3D" stroke-width="2"
                stroke-linecap="round" opacity="0.25" {}
            rect x="34" y="70" width="52" height="38" rx="16" fill="#2557D6" {}
            rect x="34" y="70" width="52" height="38" rx="16" fill="#0F1E3D" opacity="0.15" {}
            path d="M22 72 C22 38 38 20 60 20 C82 20 98 38 98 72 Z" fill="#2557D6" {}
            path d="M60 20 L60 72" stroke="#0F1E3D" stroke-width="3" opacity="0.18" {}
            rect x="28" y="46" width="64" height="22" rx="11" fill="#0F1E3D" {}
            circle cx="47" cy="57" r="5.5" fill="#FFFFFF" {}
            circle cx="73" cy="57" r="5.5" fill="#FFFFFF" {}
            circle cx="48.5" cy="55.5" r="1.8" fill="#0F1E3D" {}
            circle cx="74.5" cy="55.5" r="1.8" fill="#0F1E3D" {}
            rect x="18" y="68" width="84" height="8" rx="4" fill="#DCE6FB" {}
            circle cx="60" cy="90" r="9" fill="#F5B800" {}
            circle cx="60" cy="88" r="2.6" fill="#0F1E3D" {}
            path d="M60 89 L60 94" stroke="#0F1E3D" stroke-width="2.6" stroke-linecap="round" {}
            rect x="40" y="104" width="14" height="8" rx="4" fill="#0F1E3D" {}
            rect x="66" y="104" width="14" height="8" rx="4" fill="#0F1E3D" {}
        }
    }
}

/// A 24-unit line icon drawn in the current text colour, `size` px square.
/// Decoration: the text next to it says the same.
fn icon(size: u8, stroke_width: &str, shapes: &Html) -> Html {
    html! {
        svg width=(size) height=(size) viewBox="0 0 24 24" fill="none" stroke="currentColor"
            stroke-width=(stroke_width) stroke-linecap="round" stroke-linejoin="round"
            aria-hidden="true" { (shapes) }
    }
}

fn layout(title: &str, current: Option<Nav>, with_script: bool, content: &Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover";
                title { (title) " · warden" }
                link rel="stylesheet" href="/static/warden.css";
                @if with_script {
                    script src="/static/warden.js" defer {}
                }
            }
            body {
                header {
                    (mascot())
                    span.brand { "warden" }
                    nav aria-label="Main" { (nav_links(current)) }
                    // Under 720 px the links hide behind this disclosure, which
                    // needs no script.
                    details.nav-menu {
                        summary.menu aria-label="Menu" {
                            (icon(20, "2", &html! { path d="M4 7h16M4 12h16M4 17h16" {} }))
                        }
                        nav aria-label="Main menu" { (nav_links(current)) }
                    }
                }
                @if with_script {
                    // Where this shows, the stylesheet hides what only the script makes work.
                    noscript { p { "Deciding or changing anything here needs JavaScript, which is off." } }
                }
                (content)
            }
        }
    }
}

/// `ssh user@target (host:port)` for a request and the address it reaches.
fn access_line(request: &CreateRequest, host: &str, port: u16) -> String {
    match &request.access {
        Access::Ssh { target, user, .. } => words::ssh_line(user, target.as_str(), host, port),
        Access::Api { secret, .. } => format!("api {secret}"),
        Access::CommitSigning {} => "commit signing".to_owned(),
        Access::GithubToken(github) => github.summary(),
        Access::Release {
            repository, tag, ..
        } => format!("release {tag} of {repository}"),
        Access::Operation(call) => summary(call),
        Access::Call(call) => crate::launcher::words::summary(call),
        Access::ReleasePermission { repository, count } => count.next_of(repository),
        Access::Permission(permission) => permission.kind(),
        Access::TrustedApp(asked) => asked.summary(),
    }
}

/// `use secret <name> for <METHODS> on <origin><prefix> (header <header>)`:
/// what an API grant lets the broker do with the secret.
fn api_access(grant: &ApiGrant) -> Html {
    html! {
        "use secret " code { bdi { (grant.secret) } }
        " for " code { bdi { (methods_label(&grant.methods)) } }
        " on " code { bdi { (grant.origin) (grant.path_prefix) } }
        " (header " code { bdi { (grant.header) } } ")"
    }
}

/// Whether `scope` can change anything upstream: a **Read-only** badge, or a
/// warning naming every method that can modify.
fn modify_line(scope: &ApiScope) -> Html {
    match scope.modify_warning() {
        None => read_only_badge(),
        Some(warning) => can_modify_badge(&warning),
    }
}

/// What a grant of `scope` under `policy` gives, and whether that can change anything.
fn scope_access(policy: &ApiSecretPolicy, scope: &ApiScope) -> Html {
    html! {
        span { (api_access(&policy.grant_for(scope))) }
        (modify_line(scope))
    }
}

/// The badge for access that cannot change anything upstream.
fn read_only_badge() -> Html {
    let lock = html! {
        rect x="5" y="11" width="14" height="10" rx="2" {}
        path d="M8 11V8a4 4 0 0 1 8 0v3" {}
    };
    html! { strong.badge.readonly { (icon(14, "2.4", &lock)) " Read-only" } }
}

/// The badge for access that can change things upstream through `what`.
fn can_modify_badge(what: &str) -> Html {
    modify_badge(&modify(what))
}

/// The badge that says in the words of `said` that access can change something.
fn modify_badge(said: &str) -> Html {
    html! { strong.badge.modify { (icon(14, "2.4", &warning_icon())) " " (said) } }
}

/// A warning triangle.
fn warning_icon() -> Html {
    html! {
        path d="M12 3 2 20h20L12 3z" {}
        path d="M12 10v4M12 17h.01" {}
    }
}

/// A fingerprint where it is not the page's main fact: the words people compare,
/// then the hex that the API, the audit log and older CLIs show.
fn fingerprint_forms(fingerprint: &Fingerprint) -> Html {
    html! {
        code.fp-words { (fingerprint.words()) } " " code.fp-other { (fingerprint) }
    }
}

/// A key: approving or creating with a passkey.
fn key_icon() -> Html {
    html! {
        circle cx="8" cy="15" r="4" {}
        path d="m10.8 12.2 8.2-8.2M16 7l3 3M14 9l2 2" {}
    }
}

/// Connection details for the disclosure. Show the format, never the credential.
fn connection_details(request: &CreateRequest, destination: &Destination) -> Html {
    html! {
        @match destination {
            Destination::Ssh(target) => div { code { (access_line(request, &target.host, target.port)) } },
            Destination::Api(policy) => div {
                "value " code { bdi { (policy.format.prefix()) "…" (policy.format.suffix()) } }
                ", pinned CA: " (if policy.ca_pem.is_some() { "yes" } else { "no" })
            },
            Destination::GithubToken(policy) => div {
                "Mints tokens for " (github_token::app(&policy.app_id, policy.installation_id))
            },
            Destination::Permission(terms) => (operation_rule::identity(&terms.scope)),
            Destination::ReleasePermission(terms) => (release_rule::identity(&terms.scope, &terms.settings)),
            // The access itself shows the key of an app.
            Destination::CommitSigning(_)
            | Destination::Release(_)
            | Destination::Operation(_)
            | Destination::Call(_)
            | Destination::TrustedApp(_) => {},
        }
    }
}

/// The account, target, permission set and consequences of approving the request.
fn destination_access(
    agent: &AgentName,
    request: &CreateRequest,
    destination: &Destination,
    github: Option<&GithubPending>,
    now: i64,
) -> Html {
    match destination {
        Destination::Ssh(target) => html! {
            @if let Access::Ssh { user, .. } = &request.access {
                span.ssh-account { "SSH as " strong { bdi { (user) } }
                    @if target.mode == SshMode::Relay { (words::VIA_RELAY) }
                }
                (can_modify_badge(words::SSH_MODIFIES))
                @if target.mode == SshMode::Cert {
                    span.detail { (words::CERTIFICATES_LAST) }
                }
            }
        },
        Destination::Api(policy) => html! {
            @match super::api_scope(request, policy) {
                Ok(scope) => (scope_access(policy, &scope)),
                Err(message) => span { bdi { (message) } },
            }
        },
        Destination::CommitSigning(policy) => commit_signing::access(&policy.key_fingerprint),
        Destination::GithubToken(policy) => {
            if let Access::GithubToken(access) = &request.access {
                github_token::access(policy, access, agent, github)
            } else {
                // Not reachable: a destination is chosen from the request's own access.
                html! { span { "This request does not match its GitHub destination" } }
            }
        }
        Destination::Release(policy) => release::access(request, policy, None),
        // The same words and warnings as for the rule that approving saves.
        Destination::Permission(terms) => html! {
            (operation_rule::permission(agent, &terms.scope))
            (operation_rule::replaced(terms.replaces.as_ref()))
        },
        Destination::ReleasePermission(terms) => html! {
            (release_rule::request(agent, terms))
            (release_rule::replaced(terms.replaces.as_ref(), now))
        },
        Destination::TrustedApp(terms) => trusted_app::access(terms, now),
        Destination::Operation(_) => html! {
            @if let Access::Operation(call) = &request.access {
                (operation_details::stored_warning(call))
                (operation_details::access(call))
            }
        },
        Destination::Call(held) => html! {
            @if let Access::Call(call) = &request.access {
                (app_call::warning(call, Some(held.call())))
                (app_call::access(call))
            }
        },
    }
}

/// What an active grant gives access to: the access line and, for an API
/// secret, its badge, each a child of the card's field.
fn grant_access(grant: &ActiveGrant) -> Html {
    match &grant.access {
        GrantAccess::Ssh(ssh) => {
            html! { span { "Run commands via SSH as " strong { bdi { (ssh.user) } } } }
        }
        GrantAccess::Api(api) => html! {
            span { (api_access(api)) }
            @match ApiScope::try_from(api) {
                Ok(scope) => (modify_line(&scope)),
                // A damaged record: the label must not claim read-only.
                Err(_) => (can_modify_badge("unverified scope")),
            }
        },
        GrantAccess::Relay(relay) => html! {
            span {
                "Run commands as " strong { bdi { (relay.user) } } " via the warden relay"
            }
        },
        GrantAccess::CommitSigning(signing) => {
            commit_signing::grant_access(&signing.key_fingerprint)
        }
        GrantAccess::GithubToken(token) => github_token::grant_access(
            &token.app_id,
            token.installation_id,
            &token.repositories,
            &token.permissions,
            token.extra_permissions.as_ref(),
        ),
        GrantAccess::Release(release) => release::grant_access(release, grant.release),
    }
}
