//! The page of a set: each permission with its own warnings, duration and choice, and one
//! passkey for all of them. Its parts are those of the page of one request and of the review
//! of a rule.

use maud::{Html, html};
use warden_broker_proto::github_permissions::PermissionSet;

use super::approve::{access_asked, asks, context, reason, technical_details, window_picker};
use super::{automatic, github_token, layout};
use crate::approval::sets::{Offer, offered_window};
use crate::requests::{Destination, LinkHosts, PendingView, SetEntry, SetReview};

/// Every GitHub permission that a request of `set` names.
fn named_permissions(set: &SetReview) -> PermissionSet {
    set.entries
        .iter()
        .filter_map(|entry| entry.view.as_ref().ok()?.github.as_ref())
        .fold(PermissionSet::metadata_only(), |all, github| {
            all.union(&github.permissions.full)
        })
}

/// One of the choices for a permission. None is made beforehand, also not by a browser that
/// remembers what a form held.
fn choice(at: usize, value: &str, label: &str, means: &str) -> Html {
    html! {
        label.choice {
            input type="radio" name=(format!("choice-{at}")) value=(value) autocomplete="off";
            span { strong { (label) } span.detail { (means) } }
        }
    }
}

/// What Approve does for `view`.
const fn approve_means(view: &PendingView) -> &'static str {
    match view.destination {
        Destination::ReleasePermission(_) => {
            "Saves the rule, which ends this long after you approve."
        }
        Destination::Ssh(_)
        | Destination::Api(_)
        | Destination::CommitSigning(_)
        | Destination::GithubToken(_)
        | Destination::Release(_)
        | Destination::Operation(_)
        | Destination::Call(_)
        | Destination::Permission(_)
        | Destination::TrustedApp(_) => "For the duration above.",
    }
}

/// What Always approve does for `view`. A permission is asked for ahead of its calls: there is
/// none now.
const fn always_means(view: &PendingView) -> &'static str {
    match view.destination {
        Destination::Permission(_) => {
            "These calls never ask you, until you pause or remove the rule."
        }
        _ => "Now, and later without asking you.",
    }
}

/// The permission `at` of `count`, counted from 1, which can be approved unless there is a
/// `refusal`.
fn entry(
    at: usize,
    count: usize,
    entry: &SetEntry,
    refusal: Option<&str>,
    offer: &Offer,
    now: i64,
) -> Html {
    let title = format!("entry-{at}");
    let shown = entry.view.as_ref().ok();
    let approvable = shown.filter(|_| refusal.is_none());
    let rule = offer.as_ref().ok().filter(|_| approvable.is_some());
    // The script sends data-target and data-rule back, which binds the decision to the
    // destination and the rule shown here.
    html! {
        section.card.set-entry aria-labelledby=(title) data-request=(entry.id)
            data-target=[shown.map(PendingView::destination_digest)]
            data-rule=[rule.map(|(_, digest)| digest)] {
            h2 #(title) {
                @if count > 1 { span.place { (at) " of " (count) } " " }
                span.asked {
                    @match &entry.request {
                        Some(request) => (asks(request, shown)),
                        None => " a request that cannot be read",
                    }
                }
            }
            @if let Some(view) = shown {
                (access_asked(view, now))
                @if let (Destination::Release(policy), Some(facts)) = (&view.destination, &view.release) {
                    (super::release::facts(&view.request, policy, facts))
                }
            }
            @if let Some(view) = approvable {
                (window_picker(view, offered_window(view), &format!("-{at}")))
                fieldset.choices aria-labelledby=(title) {
                    (choice(at, "approve", "Approve", approve_means(view)))
                    @if rule.is_some() {
                        (choice(at, "always", "Always approve", always_means(view)))
                    }
                    (choice(at, "leave_out", "Leave out", "It is denied."))
                    (super::pending::why_ended())
                }
                @match offer {
                    Ok((plan, _)) => div.set-rule hidden { (automatic::in_set(plan, offered_window(view))) },
                    Err(why) => p.detail { "Always approve is not possible: " (why) },
                }
            } @else {
                @match shown.and_then(github_token::not_approvable) {
                    Some(message) => (message),
                    None => p.cannot { "This cannot be approved: " (refusal.unwrap_or_default()) },
                }
                // The script says here how it ended.
                p.left-over role="status" { "It is left out and denied, whatever you choose for the others." }
            }
            @if let Some(fingerprint) = &entry.fingerprint {
                p.detail { "Fingerprint " code.fp-words { (fingerprint.words()) } }
            }
            @if let Some(view) = shown { (technical_details(view)) }
            // There it can also be approved in part, or with another rule.
            (super::pending::open_alone(&entry.id, &title))
        }
    }
}

/// The page of `set`. `refusals` says for each request why it can only be left out, if so, and
/// `offers` which rule Always approve would save.
pub(in crate::approval) fn page(
    set: &SetReview,
    refusals: &[Option<String>],
    offers: &[Offer],
    hosts: &LinkHosts,
    now: i64,
) -> Html {
    let remaining = (set.expires_at - now).max(0);
    let count = set.entries.len();
    let content = html! {
        main.set #set-approval {
            span.expiry { "Request " span #set-expiry { "expires in " (remaining / 60) " min" } }
            h1 {
                "Allow " em { bdi { (set.agent) } } " "
                @if count == 1 { "this permission" } @else { "these " (count) " permissions" }
                "?"
            }
            (github_token::sensitive_line(&named_permissions(set)))
            // The agent gave one reason and one context for all of them.
            @if let Some(request) = set.entries.iter().find_map(|entry| entry.request.as_ref()) {
                (reason(&set.agent, request))
                (context(request, hosts))
            }
            @if count > 1 {
                div.set-all role="group" aria-label="Choose for all permissions" {
                    button.btn.ghost type="button" data-choose="approve" { "Approve all" }
                    button.btn.ghost type="button" data-choose="leave_out" { "Leave out all" }
                }
            }
            @for (at, ((one, refusal), offer)) in set.entries.iter().zip(refusals).zip(offers).enumerate() {
                (entry(at + 1, count, one, refusal.as_deref(), offer, now))
            }
            div.actions {
                p.result #result role="status" {}
                div.btns {
                    button.btn.deny #deny-set type="button" { @if count == 1 { "Deny" } @else { "Deny all" } }
                    // The script says here how many still need a choice.
                    button.btn.approve #approve-set type="button" disabled { "Approve" }
                }
            }
        }
    };
    layout("Approve permissions", None, true, &content)
}
