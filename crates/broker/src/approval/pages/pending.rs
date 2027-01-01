//! The pending screen: every request waiting for the owner, each with a way to
//! approve it (on the same approval page a notification links to) or deny it.

use std::collections::HashMap;

use maud::{Html, html};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{Access, Id};

use super::{
    Chip, Nav, app_call, call, can_modify_badge, clock, commit_signing, destination_access,
    empty_icon, end_state_parts, fingerprint_forms, github_token, icon, is_of_app, key_icon,
    layout, modify_line, operation_details, release, release_rule, server_clock, stated_fields,
    trusted_app, unreadable, window_words,
};
use crate::approval::api_scope;
use crate::launcher::words::{
    extent, left_asks_again, session_heading, summary as call_summary, waiting,
};
use crate::operation::permission::{Permission, summary, summary_ahead};
use crate::requests::{Destination, LinkHosts, PendingEntry, PendingList, PendingSet, is_unusable};

/// What `entry` is for, in one line.
fn subject(entry: &PendingEntry) -> Html {
    let text = match &entry.request.access {
        Access::Ssh { target, user, .. } => format!("ssh {user}@{target}"),
        Access::Api { secret, .. } => format!("api {secret}"),
        Access::CommitSigning {} => "commit signing".to_owned(),
        Access::GithubToken(github) => github.summary(),
        Access::Release {
            repository, tag, ..
        } => format!("release {tag} of {repository}"),
        Access::Operation(call) => summary(call),
        Access::Call(call) => call_summary(call),
        Access::ReleasePermission { repository, count } => {
            return html! {
                span data-ended-words={ "the next releases of " (repository) } {
                    (count.next_of(repository))
                }
            };
        }
        Access::Permission(permission) => {
            let found = match &entry.destination {
                Some(Destination::Permission(terms)) => {
                    Some((&terms.scope.permission, &terms.scope.place))
                }
                _ => None,
            };
            summary_ahead(permission, found)
        }
        Access::TrustedApp(asked) => asked.summary(),
    };
    html! { (text) }
}

/// What `entry` asks for when its current policy could not be read. It claims
/// nothing about whether the access can modify anything: the approval page does
/// that once it can read the policy, and refuses until then.
fn stored_access(entry: &PendingEntry) -> Html {
    html! {
        code { bdi { (subject(entry)) } }
        span.detail { "Its current policy could not be read right now." }
    }
}

/// What `entry` asks for.
fn access(entry: &PendingEntry, now: i64) -> Html {
    html! {
        div.field.tight {
            @match &entry.destination {
                Some(destination) => (destination_access(&entry.agent, &entry.request, destination, None, now)),
                None => @if let Access::Call(call) = &entry.request.access {
                    // It names no policy, and its request says what it can do.
                    (app_call::warning(call, None))
                    (app_call::access(call))
                } @else {
                    (stored_access(entry))
                },
            }
        }
    }
}

/// What the page says about itself. The script fills these in. In the list they
/// are overlaid, so that a message appearing moves no card under the owner's finger.
fn notices() -> Html {
    html! {
        div.notices {
            p.result #result role="status" {}
            p.live-state #live-state role="status" {}
        }
    }
}

/// When the request expires, and in how long unless the clock cannot tell. The
/// script keeps the last part current, and writes there how a card ended.
fn expiry(entry: &PendingEntry, now: i64) -> Html {
    html! {
        @if is_unusable(now) {
            span {
                "Set to expire " (server_clock::timestamp(entry.expires_at)) " "
                span.remaining {}
            }
        } @else {
            @let remaining = (entry.expires_at - now).max(0);
            span {
                "Expires " (clock(entry.expires_at)) " "
                span.remaining data-remaining=(remaining) {
                    "(in " ((remaining + 59) / 60) " min)"
                }
            }
        }
    }
}

/// Where the script says how a card's request ended: over its buttons, which are of no use
/// any more, so that no card moves.
pub(super) fn why_ended() -> Html {
    html! { p.why role="status" {} }
}

/// The card of one pending request. Both buttons are described by whose request
/// it is and its fingerprint, since every card has the same two labels. The agent
/// is a heading so that a screen reader can move from card to card. While the clock
/// is wrong nothing can be approved, so there is only Deny.
fn card(entry: &PendingEntry, hosts: &LinkHosts, now: i64) -> Html {
    let who = format!("agent-{}", entry.id);
    let fingerprint = format!("fingerprint-{}", entry.id);
    let described_by = format!("{who} {fingerprint}");
    let held = match &entry.destination {
        Some(Destination::Call(held)) => Some(held.call()),
        _ => None,
    };
    html! {
        section.card.pending data-request=(entry.id) {
            h2.who #(who) {
                bdi { (entry.agent) }
                @if let Access::Ssh { target, .. } = &entry.request.access {
                    " → " bdi { (target) }
                } @else if let Access::Operation(call) = &entry.request.access {
                    " → " bdi { (call.target) }
                } @else if let Access::Call(call) = &entry.request.access {
                    " → " bdi { (call.repository) }
                }
            }
            @if let Access::Call(asked) = &entry.request.access && entry.is_left {
                (call::left(asked, held))
            }
            (access(entry, now))
            (reason(entry))
            details.disclosure {
                summary { "Request details" }
                @if let Access::Operation(call) = &entry.request.access {
                    (operation_details::whole_path(call))
                } @else if let Access::Call(call) = &entry.request.access {
                    @if let Some(held) = held.filter(|_| entry.is_left) {
                        p.detail { (left_asks_again(held)) }
                    }
                    (waiting(call, held))
                }
                (stated_fields(&entry.request, hosts))
                @if let Some(destination) = &entry.destination {
                    (super::connection_details(&entry.request, destination))
                }
                span #(fingerprint) { "Fingerprint " (fingerprint_forms(&entry.fingerprint)) }
            }
            div.meta {
                @if let Access::Operation(call) = &entry.request.access {
                    span { (operation_details::extent(call)) }
                } @else if let Access::Call(call) = &entry.request.access {
                    span { (extent(call)) }
                } @else {
                    span { "Asks for " (window_words(entry.request.window)) }
                }
                (expiry(entry, now))
            }
            (buttons("Deny", &described_by, now))
        }
    }
}

/// The reason for `entry`, in the words of whoever asks.
fn reason(entry: &PendingEntry) -> Html {
    html! {
        div.field.reason {
            span {
                @if is_of_app(&entry.request.access) {
                    (session_heading())
                } @else {
                    "Agent’s reason"
                }
            }
            bdi.said { (entry.request.goal) }
        }
    }
}

/// The buttons of a card, which the elements `described_by` tell apart from those of others.
fn buttons(deny: &str, described_by: &str, now: i64) -> Html {
    html! {
        div.btns {
            button.btn.deny type="button" aria-describedby=(described_by) { (deny) }
            @if !is_unusable(now) {
                button.btn.approve type="button" aria-describedby=(described_by) {
                    (icon(20, "2.2", &key_icon())) " Review"
                }
            }
            (why_ended())
        }
    }
}

/// Opens the request `id` of a set on its own page, with all that can be decided there. The
/// element `described_by` says which one it is. Only the script can follow it, so it is hidden
/// until the script shows it.
pub(super) fn open_alone(id: &Id, described_by: &str) -> Html {
    html! {
        button.btn.ghost.open-alone type="button" data-open=(id) aria-describedby=(described_by)
            hidden {
            "Open alone"
        }
    }
}

/// What warns of `entry` in its line on the card of a set, as the card of a request made alone
/// does without its details open.
fn marks(entry: &PendingEntry, permissions: Option<&PermissionSet>, now: i64) -> Html {
    let Some(destination) = &entry.destination else {
        return html! { span.detail { "Its current policy could not be read right now." } };
    };
    match (destination, permissions) {
        (Destination::Ssh(_), _) => can_modify_badge("files and services"),
        (Destination::Api(policy), _) => match api_scope(&entry.request, policy) {
            Ok(scope) => modify_line(&scope),
            Err(message) => html! { span.detail { bdi { (message) } } },
        },
        (Destination::CommitSigning(_), _) => commit_signing::badge(),
        (Destination::Release(_), _) => release::badge(),
        (Destination::GithubToken(_), Some(permissions)) => html! {
            (github_token::sensitive_line(permissions))
            (github_token::writes_badge(permissions))
        },
        (Destination::GithubToken(_), None) => html! {
            span.detail { "Review the request to see its GitHub permissions." }
        },
        (Destination::Operation(_), _) => {
            if let Access::Operation(call) = &entry.request.access {
                operation_details::stored_warning(call)
            } else {
                html! {}
            }
        }
        (Destination::Call(held), _) => {
            if let Access::Call(call) = &entry.request.access {
                app_call::warning(call, Some(held.call()))
            } else {
                html! {}
            }
        }
        (Destination::Permission(terms), _) => {
            let Permission { action, resource } = &terms.scope.permission;
            operation_details::whole_warning(
                action,
                &terms.scope.place,
                resource.as_deref(),
                terms.scope.logs,
            )
        }
        (Destination::ReleasePermission(terms), _) => {
            release_rule::request_warnings(&entry.agent, terms)
        }
        (Destination::TrustedApp(terms), _) => trusted_app::warning(terms, now),
    }
}

/// The card of a set, which its page decides together: a line for each permission with its
/// warnings, and what each gives under the details. The script strikes through the line of one
/// that ended.
fn set_card(
    set: &PendingSet,
    first: &PendingEntry,
    permissions: &HashMap<Id, PermissionSet>,
    hosts: &LinkHosts,
    now: i64,
) -> Html {
    let who = format!("agent-{}", set.id);
    let list = format!("asked-{}", set.id);
    html! {
        section.card.pending data-request=(set.id) {
            h2.who #(who) {
                bdi { (first.agent) } " → "
                @if set.entries.len() == 1 { "1 permission" } @else { (set.entries.len()) " permissions" }
            }
            ul.asked-together.field #(list) {
                @for entry in &set.entries {
                    li data-member=(entry.id) {
                        code #{ "member-" (entry.id) } { bdi { (subject(entry)) } }
                        span.gone { " no longer waits" }
                        // A screen reader reads the line as one text: the space keeps words apart.
                        " "
                        div.marks { (marks(entry, permissions.get(&entry.id), now)) }
                    }
                }
            }
            (reason(first))
            details.disclosure {
                summary { "Request details" }
                // The agent stated them once for all.
                (stated_fields(&first.request, hosts))
                @for entry in &set.entries {
                    div.one-asked role="group" aria-labelledby={ "member-" (entry.id) }
                        data-details-for=(entry.id) {
                        (access(entry, now))
                        div.field {
                            span.detail { "Asks for " (window_words(entry.request.window)) }
                            span { "Fingerprint " (fingerprint_forms(&entry.fingerprint)) }
                        }
                        @if !is_unusable(now) {
                            (open_alone(&entry.id, &format!("{who} member-{}", entry.id)))
                        }
                    }
                }
            }
            div.meta { (expiry(first, now)) }
            (buttons("Deny all", &format!("{who} {list}"), now))
        }
    }
}

/// The cards of what can be read, soonest expiry first.
fn cards(list: &PendingList, hosts: &LinkHosts, now: i64) -> Vec<Html> {
    let alone = list
        .readable
        .iter()
        .map(|entry| (entry.expires_at, card(entry, hosts, now)));
    let together = list.sets.iter().filter_map(|set| {
        let first = set.entries.first()?;
        Some((
            first.expires_at,
            set_card(set, first, &list.permissions, hosts, now),
        ))
    });
    let mut cards: Vec<(i64, Html)> = alone.chain(together).collect();
    cards.sort_by_key(|(expires_at, _)| *expires_at);
    cards.into_iter().map(|(_, card)| card).collect()
}

/// [`pending_page`] of requests that can all be read, for page fixtures.
#[cfg(test)]
pub(in crate::approval) fn pending(entries: &[PendingEntry], hosts: &LinkHosts, now: i64) -> Html {
    let list = PendingList {
        readable: entries.to_vec(),
        ..PendingList::default()
    };
    pending_page(&list, hosts, now)
}

/// Every request waiting for a decision, soonest expiry first, and then those that
/// cannot be read. `data-pending` is what the script refreshes, from the empty state as
/// well, so both forms have the notices, which it keeps when it replaces this `main`. It
/// is a `list` only with a card the script can follow, which takes an id: the script
/// asks again for a list that has none.
#[must_use]
pub fn pending_page(list: &PendingList, hosts: &LinkHosts, now: i64) -> Html {
    let cards = cards(list, hosts, now);
    if cards.is_empty() && list.unreadable.is_empty() {
        let parts = end_state_parts(
            &Chip {
                icon: empty_icon(),
                text: "Nothing waiting",
            },
            "Pending requests",
            &html! { "No request is waiting for you. A request shows here until it is decided or expires, or its agent stops waiting." },
            None,
        );
        let content = html! {
            main.done data-pending="empty" data-clock=[server_clock::mark(now)] {
                // First, so that what a denial said is on screen on a small phone.
                (notices())
                (server_clock::warning(now, "You can still revoke grants under Access."))
                (parts)
            }
        };
        return layout("Pending requests", Some(Nav::Pending), true, &content);
    }
    let followed = !cards.is_empty() || list.unreadable.iter().any(|entry| entry.id.is_some());
    let content = html! {
        main.wide data-pending=(if followed { "list" } else { "empty" })
            data-clock=[server_clock::mark(now)] {
            h1 { "Pending requests" }
            (server_clock::warning(now, "You can still deny these requests."))
            @if !is_unusable(now) && !cards.is_empty() {
                p.lead {
                    "Review replaces the link in the notification."
                }
            }
            (notices())
            @for card in &cards { (card) }
            @for entry in &list.unreadable { (unreadable::request(entry)) }
        }
    };
    layout("Pending requests", Some(Nav::Pending), true, &content)
}
