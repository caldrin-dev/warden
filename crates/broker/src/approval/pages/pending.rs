//! The pending screen: every request waiting for the owner, each with a way to
//! approve it (on the same approval page a notification links to) or deny it.

use maud::{Html, html};
use warden_broker_proto::Access;

use super::{
    Chip, Nav, clock, destination_access, empty_icon, end_state_parts, fingerprint_forms, icon,
    key_icon, layout, operation_details, server_clock, stated_fields, unreadable, window_words,
};
use crate::operation::permission::summary;
use crate::requests::{LinkHosts, PendingEntry, PendingList, is_unusable};

/// What `entry` asks for when its current policy could not be read. It claims
/// nothing about whether the access can modify anything: the approval page does
/// that once it can read the policy, and refuses until then.
fn stored_access(entry: &PendingEntry) -> Html {
    let subject = match &entry.request.access {
        Access::Ssh { target, user, .. } => format!("ssh {user}@{target}"),
        Access::Api { secret, .. } => format!("api {secret}"),
        Access::CommitSigning {} => "commit signing".to_owned(),
        Access::GithubToken(github) => github.summary(),
        Access::Release {
            repository, tag, ..
        } => format!("release {tag} of {repository}"),
        Access::Operation(call) => summary(call),
        Access::Permission(permission) => permission.kind(),
    };
    html! {
        code { bdi { (subject) } }
        span.detail { "Its current policy could not be read right now." }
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
    html! {
        section.card.pending data-request=(entry.id) {
            h2.who #(who) {
                bdi { (entry.agent) }
                @if let Access::Ssh { target, .. } = &entry.request.access {
                    " → " bdi { (target) }
                } @else if let Access::Operation(call) = &entry.request.access {
                    " → " bdi { (call.target) }
                }
            }
            div.field.tight {
                @match &entry.destination {
                    Some(destination) => (destination_access(&entry.agent, &entry.request, destination, None)),
                    None => (stored_access(entry)),
                }
            }
            div.field.reason {
                span { "Agent’s reason" }
                bdi.said { (entry.request.goal) }
            }
            details.disclosure {
                summary { "Request details" }
                @if let Access::Operation(call) = &entry.request.access {
                    (operation_details::whole_path(call))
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
                } @else {
                    span { "Asks for " (window_words(entry.request.window)) }
                }
                (expiry(entry, now))
            }
            div.btns {
                button.btn.deny type="button" aria-describedby=(described_by) { "Deny" }
                @if !is_unusable(now) {
                    button.btn.approve type="button" aria-describedby=(described_by) {
                        (icon(20, "2.2", &key_icon())) " Review"
                    }
                }
                (why_ended())
            }
        }
    }
}

/// [`pending_page`] of requests that can all be read, for page fixtures.
#[cfg(test)]
pub(in crate::approval) fn pending(entries: &[PendingEntry], hosts: &LinkHosts, now: i64) -> Html {
    let list = PendingList {
        readable: entries.to_vec(),
        unreadable: Vec::new(),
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
    if list.readable.is_empty() && list.unreadable.is_empty() {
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
    let followed =
        !list.readable.is_empty() || list.unreadable.iter().any(|entry| entry.id.is_some());
    let content = html! {
        main.wide data-pending=(if followed { "list" } else { "empty" })
            data-clock=[server_clock::mark(now)] {
            h1 { "Pending requests" }
            (server_clock::warning(now, "You can still deny these requests."))
            @if !is_unusable(now) && !list.readable.is_empty() {
                p.lead {
                    "Review replaces the link in the notification."
                }
            }
            (notices())
            @for entry in &list.readable { (card(entry, hosts, now)) }
            @for entry in &list.unreadable { (unreadable::request(entry)) }
        }
    };
    layout("Pending requests", Some(Nav::Pending), true, &content)
}
