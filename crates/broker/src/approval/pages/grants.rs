//! The active grants page, with what each grant is doing now.

use maud::{Html, html};
use warden_broker_proto::GrantAccess;

use super::super::LiveGrant;
use super::format::{bytes, idle_label};
use super::stated::stated_lines;
use super::{
    Nav, automatic, clock, commit_signing, ends, fingerprint_forms, github_token, grant_access,
    layout, operation_access, pass_access, release, server_clock, unreadable,
};
use crate::requests::{
    ActiveGrant, ActiveGrants, ActiveOperations, LISTED_BY_WRONG_CLOCK, LinkHosts, is_unusable,
    renewable,
};

/// What warden can see of a grant's use, by its kind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LiveKind {
    /// SSH certificate: the logins go straight to the target.
    Cert,
    /// SSH through the relay: sessions.
    Relay,
    /// API secret through the proxy: calls.
    Api,
    /// Commit signing: each signature is one quick call, recorded in the log.
    CommitSigning,
    /// GitHub token: each mint is one quick call, recorded in the log.
    GithubToken,
    /// Release: each step is one quick call, recorded in the log.
    Release,
}

impl LiveKind {
    const fn of(access: &GrantAccess) -> Self {
        match access {
            GrantAccess::Ssh(_) => Self::Cert,
            GrantAccess::Relay(_) => Self::Relay,
            GrantAccess::Api(_) => Self::Api,
            GrantAccess::CommitSigning(_) => Self::CommitSigning,
            GrantAccess::GithubToken(_) => Self::GithubToken,
            GrantAccess::Release(_) => Self::Release,
        }
    }

    /// The `data-kind` of the live area, read by `warden.js`.
    const fn name(self) -> &'static str {
        match self {
            Self::Cert => "cert",
            Self::Relay => "relay",
            Self::Api => "api",
            Self::CommitSigning => "commit-signing",
            Self::GithubToken => "github-token",
            Self::Release => "release",
        }
    }
}

/// `n` and `one`, or `n` and `many` unless `n` is 1 (`1 session`, `2 sessions`).
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The live area of a grant card: what the grant is doing right now
/// (`live`), refreshed by `warden.js` from `GET /grants/live`, which builds
/// the same markup.
fn live_area(grant: &ActiveGrant, live: Option<&LiveGrant<'_>>) -> Html {
    let kind = LiveKind::of(&grant.access);
    let (sessions, calls) = live.map_or((&[][..], &[][..]), |l| {
        (&l.relay_sessions[..], &l.proxy_calls[..])
    });
    let summary = [
        (!sessions.is_empty()).then(|| count(sessions.len(), "session", "sessions") + " open"),
        (!calls.is_empty()).then(|| count(calls.len(), "call", "calls") + " in flight"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");
    html! {
        div.live-area data-grant=(grant.grant_id) data-kind=(kind.name()) {
            @if kind == LiveKind::Cert {
                // Issued, never "used": warden cannot know.
                p.detail {
                    "Certificate issued " (clock(grant.not_before))
                    ", expires " (clock(grant.not_after)) "."
                }
                p.detail { "Certificate logins are not visible to warden, so this does not show whether it was used." }
            } @else if kind == LiveKind::CommitSigning {
                (commit_signing::live_note())
            } @else if kind == LiveKind::GithubToken {
                @if let Some(unused) = grant.unused {
                    p.detail { (unused.said()) }
                }
                (github_token::live_note())
            } @else if kind == LiveKind::Release {
                (release::live_note())
            } @else if summary.is_empty() {
                p.detail { (if kind == LiveKind::Relay { "No sessions open" } else { "No calls in flight" }) }
            } @else {
                p.live { (summary) }
                ul.live-list role="list" {
                    @for session in sessions {
                        li {
                            span { "Session since " (clock(session.started_at)) }
                            // The two counts break apart only between them.
                            span {
                                span.nowrap { (bytes(session.bytes_to_target)) " to target" }
                                " · "
                                span.nowrap { (bytes(session.bytes_from_target)) " from target" }
                            }
                            span.nowrap.idle { (idle_label(session.idle_secs)) }
                        }
                    }
                    @for call in calls {
                        li {
                            code { bdi.said { (call.method) " " (call.path) } }
                            span { "since " (clock(call.started_at)) }
                        }
                    }
                }
            }
        }
    }
}

/// The warning that entries are not in the audit log yet, although what they record has
/// happened: access that ended, or how a release step ended.
/// It comes from the server's state, so it lasts until they are, whatever the
/// page reloads for.
fn unwritten_warning(unwritten: i64, now: i64) -> Html {
    html! {
        @if unwritten > 0 {
            p.warning role="alert" {
                strong { "Not in the audit log. " }
                (unwritten)
                @if is_unusable(now) {
                    " audit log entries are waiting. What they record has happened. They cannot \
                     be dated while the server's clock is wrong: warden writes them once it is \
                     right."
                } @else {
                    " audit log entries could not be written yet. What they record has happened. \
                     warden keeps trying. Check the server's log and the disk that holds the \
                     audit log."
                }
            }
        }
    }
}

/// The heading above the calls and grants listed, how many of each. An unusable clock
/// cannot tell which have run out.
fn heading(calls: usize, grants: usize, now: i64) -> Html {
    let most = usize::try_from(LISTED_BY_WRONG_CLOCK).unwrap_or(usize::MAX);
    let none = calls + grants == 0;
    html! {
        @if !is_unusable(now) || none {
            h2 { "Active now" }
            @if none {
                p.lead { "No active grants." }
            }
        } @else {
            h2 { "May still be active" }
            p.lead {
                "warden cannot tell which of these have already ended: compare the end of each \
                 with the real time."
                @if calls.max(grants) >= most {
                    " Only the " (most) " that end last are listed; revoking some shows others."
                }
            }
        }
    }
}

/// When the grant ends, and how far off that is unless the clock cannot tell.
fn end(not_after: i64, now: i64) -> Html {
    html! {
        @if is_unusable(now) {
            span { "Set to end " (server_clock::timestamp(not_after)) }
        } @else if not_after.saturating_sub(now) >= 86_400 {
            (ends(not_after, now))
        } @else {
            span {
                "Ends " (clock(not_after))
                " (in " (((not_after - now).max(0) + 59) / 60) " min)"
            }
        }
    }
}

/// Render the list without saved approvals for standalone page fixtures.
#[cfg(test)]
pub(in crate::approval) fn grants(
    grants: &[ActiveGrant],
    live: &[LiveGrant<'_>],
    hosts: &LinkHosts,
    now: i64,
    unwritten: i64,
) -> Html {
    let rules = automatic::saved(&[], now);
    access(grants, live, hosts, now, unwritten, &rules)
}

/// [`access_page`] of grants that can all be read, for page fixtures.
#[cfg(test)]
pub(in crate::approval) fn access(
    grants: &[ActiveGrant],
    live: &[LiveGrant<'_>],
    hosts: &LinkHosts,
    now: i64,
    unwritten: i64,
    rules: &Html,
) -> Html {
    let grants = ActiveGrants {
        readable: grants.to_vec(),
        unreadable: Vec::new(),
    };
    let calls = ActiveOperations::default();
    access_page(&calls, &grants, live, hosts, now, unwritten, rules)
}

/// The approved calls come first, as they end within minutes. A saved rule can grant access
/// again even when its last grant has ended.
pub(in crate::approval) fn access_page(
    calls: &ActiveOperations,
    grants: &ActiveGrants,
    live: &[LiveGrant<'_>],
    hosts: &LinkHosts,
    now: i64,
    unwritten: i64,
    rules: &Html,
) -> Html {
    let content = html! {
        main.access data-clock=[server_clock::mark(now)] {
            h1 { "Access" }
            (server_clock::warning(now, "You can still revoke grants, and pause or remove rules. \
                SSH certificates and GitHub tokens already issued work until they end."))
            (unwritten_warning(unwritten, now))
            (heading(calls.count(), grants.count(), now))
            @for pass in &calls.passes { (pass_access::card(pass, now)) }
            @for call in &calls.readable { (operation_access::card(call, now)) }
            @for call in &calls.unreadable { (unreadable::operation(call, now)) }
            @for grant in &grants.readable {
                (grant_card(grant, live.iter().find(|l| l.grant_id == grant.grant_id), hosts, now))
            }
            @for grant in &grants.unreadable { (unreadable::grant(grant)) }
            h2 #saved { "Saved rules" }
            (rules)
            h2 { "Apps and approver devices" }
            a.btn.ghost href="/apps" { "Manage apps" }
            a.btn.ghost href="/devices" { "Manage approver devices" }
            p.result #result role="status" {}
        }
    };
    layout("Access", Some(Nav::Grants), true, &content)
}

fn grant_card(
    grant: &ActiveGrant,
    live: Option<&LiveGrant<'_>>,
    hosts: &LinkHosts,
    now: i64,
) -> Html {
    let description = format!("agent-{0} grant-{0}", grant.grant_id);
    html! {
        section.card.grant {
            div.meta {
                @if let Some(linked) = &grant.automatic_rule {
                    (automatic::mark(linked, grant.auto_approved))
                } @else if grant.auto_approved {
                    span.chip { "Operator-approved GET" }
                } @else if grant.withheld.is_some() {
                    span.chip { "Approved in part" }
                }
                (end(grant.not_after, now))
            }
            div.field.tight {
                span.who #(format!("agent-{}", grant.grant_id)) {
                    bdi { (grant.agent) }
                    @if let warden_broker_proto::Access::Ssh { target, .. } = &grant.request.access {
                        " → " bdi { (target) }
                    }
                }
                (grant_access(grant))
                @if let Some(withheld) = &grant.withheld {
                    (super::choose::not_granted(withheld))
                }
                span.detail { bdi.said { (grant.request.goal) } }
            }
            (live_area(grant, live))
            div.grant-actions {
                details.disclosure {
                    summary { "Details" }
                    (stated_lines(&grant.request, hosts))
                    @if let GrantAccess::Ssh(ssh) = &grant.access {
                        div { code { (super::access_line(&grant.request, &ssh.host, ssh.port)) } }
                    }
                    div { "Fingerprint " (fingerprint_forms(&grant.fingerprint)) }
                    span #(format!("grant-{}", grant.grant_id)) {
                        "Grant " code { (grant.grant_id) }
                    }
                }
                @if !is_unusable(now) && !grant.auto_approved && grant.automatic_rule.is_none() && renewable(&grant.access) {
                    button.renew type="button" data-grant=(grant.grant_id)
                        aria-describedby=(description) { "Renew" }
                }
                button.revoke type="button" data-grant=(grant.grant_id)
                    aria-describedby=(description) { "Revoke grant" }
            }
        }
    }
}
