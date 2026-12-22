//! The pending screen: every request waiting for the owner, each with a way to
//! approve it (on the same approval page a notification links to) or deny it.

use maud::{Html, html};
use warden_broker_proto::Access;

use super::{
    Chip, Nav, clock, destination_access, empty_icon, end_state_parts, fingerprint_forms, icon,
    key_icon, layout, server_clock, stated_fields, window_words,
};
use crate::requests::{LinkHosts, PendingEntry, is_unusable};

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
                (stated_fields(&entry.request, hosts))
                @if let Some(destination) = &entry.destination {
                    (super::connection_details(&entry.request, destination))
                }
                span #(fingerprint) { "Fingerprint " (fingerprint_forms(&entry.fingerprint)) }
            }
            div.meta {
                span { "Asks for " (window_words(entry.request.window)) }
                (expiry(entry, now))
            }
            div.btns {
                button.btn.deny type="button" aria-describedby=(described_by) { "Deny" }
                @if !is_unusable(now) {
                    button.btn.approve type="button" aria-describedby=(described_by) {
                        (icon(20, "2.2", &key_icon())) " Review"
                    }
                }
            }
        }
    }
}

/// Every request waiting for a decision, soonest expiry first. `data-pending` is
/// what the script refreshes, from the empty state as well, so both forms have
/// the notices, which it keeps when it replaces this `main`.
#[must_use]
pub fn pending(entries: &[PendingEntry], hosts: &LinkHosts, now: i64) -> Html {
    if entries.is_empty() {
        let parts = end_state_parts(
            &Chip {
                icon: empty_icon(),
                text: "Nothing waiting",
            },
            "Pending requests",
            &html! { "No request is waiting for you. A request shows here until it is decided or expires." },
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
    let content = html! {
        main.wide data-pending="list" data-clock=[server_clock::mark(now)] {
            h1 { "Pending requests" }
            (server_clock::warning(now, "You can still deny these requests."))
            @if !is_unusable(now) {
                p.lead {
                    "Review replaces the link in the notification."
                }
            }
            (notices())
            @for entry in entries { (card(entry, hosts, now)) }
        }
    };
    layout("Pending requests", Some(Nav::Pending), true, &content)
}
