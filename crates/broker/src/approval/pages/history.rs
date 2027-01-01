//! The history page: recent requests, newest first.

use maud::{Html, html};
use warden_broker_proto::release::{ReleaseCount, RepoName};
use warden_broker_proto::{Access, Id};

use super::automatic::version_link;
use super::end_states::end_state_parts;
use super::format::secs_label;
use super::server_clock::{timestamp, warning};
use super::stated::stated_lines;
use super::{Chip, Nav, empty_icon, fingerprint_forms, is_of_app, layout, utc_parts};
use crate::launcher::words::{PASS_UNUSED, PASS_USED, STOPPED, kept, pass_covers_until, subject};
use crate::operation::EndedBy;
use crate::operation::permission::summary_ahead;
use crate::policy::methods_label;
use crate::requests::history::{ApprovedBy, Details, Filter, ListedLimited, OUTCOMES};
use crate::requests::passes::PassUse;
use crate::requests::{HistoryEntry, LinkHosts, UNUSED, is_unusable};

/// What still works while the clock is wrong. Nothing can be ended from this page.
const STILL: &str = "You can still revoke grants under Access and deny requests under Pending.";

/// What says that a name is not that of an agent, in the column of the agents.
const APP: &str = "Trusted app";

/// Read-only list of recent requests, newest first: a card per request on a
/// phone, a table from 720 px. Without filters, and as a usable clock shows it.
#[must_use]
pub fn history(entries: &[HistoryEntry], hosts: &LinkHosts) -> Html {
    let entries: Vec<_> = entries.iter().map(Ok).collect();
    filtered(&entries, &[], hosts, &Filter::default(), u32::MAX, 0)
}

/// [`history`] with `filter` applied, at most `limit` entries, as the clock `now`
/// shows it. An `Err` is an entry that cannot be read, with its id if that can be told.
pub(in crate::approval) fn filtered(
    entries: &[Result<&HistoryEntry, Option<&Id>>],
    limited: &[ListedLimited],
    hosts: &LinkHosts,
    filter: &Filter,
    limit: u32,
    now: i64,
) -> Html {
    if entries.is_empty() && limited.is_empty() && filter == &Filter::default() {
        let parts = end_state_parts(
            &Chip {
                icon: empty_icon(),
                text: "Nothing yet",
            },
            "History",
            &html! { "No requests yet." },
            None,
        );
        let empty = html! { main.done { (warning(now, STILL)) (parts) } };
        return layout("History", Some(Nav::History), false, &empty);
    }
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let content = html! {
        main.wide {
            h1 { "History" }
            (warning(now, STILL))
            details.history-controls open[
                !filter.agent.is_empty() || !filter.repository.is_empty() || !filter.outcome.is_empty() || filter.rule.is_some()
            ] {
                summary { "Filter requests" }
                (filter_form(filter))
            }
            @if is_unusable(now) && filter.outcome == "expired" {
                p.detail {
                    "Grants that ran out by themselves may be missing: the server's clock \
                     cannot tell."
                }
            }
            @if entries.is_empty() && limited.is_empty() {
                p { "No requests match." }
            }
            @if !entries.is_empty() {
            table.history {
                thead {
                    tr {
                        th.label { "Agent" } th.label { "Access" } th.label { "Goal" }
                        th.label { "Status" } th.label { "Details" }
                    }
                }
                tbody {
                    @for entry in entries.iter().take(limit) {
                        @match entry {
                        Err(id) => { (unreadable(*id)) }
                        Ok(entry) => {
                        // On a phone each row is a card; `data-label` names
                        // the cell there, where the header row is hidden.
                        @let (date, time) = utc_parts(entry.created_at);
                        @let by_app = is_of_app(&entry.request.access);
                        tr {
                            td.who data-label=(if by_app { APP } else { "Agent" }) {
                                bdi { (entry.agent) }
                                span.detail {
                                    @if by_app { (APP) br; }
                                    span.nowrap { (date) } " " span.nowrap { (time) }
                                }
                            }
                            td data-label="Access" { (access(&entry.request.access, &entry.details)) }
                            @if by_app {
                                // The header says "Goal", so the cell says itself what it has.
                                td { (super::app_call::session(&entry.request.goal)) }
                            } @else {
                                td data-label="Goal" { bdi.said { (entry.request.goal) } }
                            }
                            td data-label="Status" { (decision(entry, is_unusable(now))) }
                            td data-label="Details" {
                                details.disclosure {
                                    summary { "Request details" }
                                    (stated_lines(&entry.request, hosts))
                                    div { "Fingerprint " (fingerprint_forms(&entry.fingerprint)) }
                                    @if let Access::Operation(call) = &entry.request.access {
                                        (super::operation_details::whole_path(call))
                                        div { (super::operation_details::extent(call)) }
                                    } @else if let Access::Call(call) = &entry.request.access {
                                        (kept(call))
                                    } @else {
                                        div { "Asked " (entry.request.window) }
                                    }
                                    @if let Some(secs) = entry.granted_secs {
                                        div { "Granted " (secs_label(secs)) }
                                    }
                                }
                            }
                        }
                        }
                        }
                    }
                }
            }
            @if entries.len() > limit {
                @if let Some(last) = last_named(&entries[..limit]) {
                    a.btn.ghost href=(filter.older(Some(last), filter.before_limit)) { "Older requests" }
                }
            }
            }
            @if !limited.is_empty() {
                (over_the_limit(limited, filter, limit))
            }
        }
    };
    layout("History", Some(Nav::History), false, &content)
}

/// At most `limit` of the refused requests, with a link to the older ones.
fn over_the_limit(limited: &[ListedLimited], filter: &Filter, limit: usize) -> Html {
    html! {
        section.card {
            h2 { "Requests over the limit" }
            ul {
                @for entry in limited.iter().take(limit) {
                    @match entry {
                        Err(number) => li { span.chip { "Unreadable" } " Entry " (number) },
                        Ok(entry) => li {
                            (timestamp(entry.created_at)) " · " bdi { (entry.agent) }
                            " · " (entry.rate) " over rate limit, " (entry.pending) " over pending limit"
                        },
                    }
                }
            }
            @if limited.len() > limit {
                @if let Some(last) = limited.iter().take(limit).next_back() {
                    @let number = last.as_ref().map_or_else(|number| *number, |entry| entry.id);
                    a.btn.ghost href=(filter.older(filter.before.as_ref(), Some(number))) { "Older rate limits" }
                }
            }
        }
    }
}

/// The id of the last of `entries` that has one, to go on from.
fn last_named<'a>(entries: &[Result<&'a HistoryEntry, Option<&'a Id>>]) -> Option<&'a Id> {
    entries.iter().rev().find_map(|entry| match entry {
        Ok(entry) => Some(&entry.id),
        Err(id) => *id,
    })
}

/// A stored request that cannot be read back. It says nothing else about it, as any of
/// it may be wrong.
fn unreadable(id: Option<&Id>) -> Html {
    html! {
        tr {
            td colspan="3" {
                "This entry cannot be read from the database, which is damaged."
                @if let Some(id) = id { div { code { (id) } } }
            }
            td data-label="Status" colspan="2" { div { span.chip { "Unreadable" } } }
        }
    }
}

/// The next releases of `repository`: the number that the owner approved, or the `asked` one of a
/// request that they did not approve. An approved number that cannot be read is left out.
fn releases(repository: &RepoName, asked: ReleaseCount, details: &Details) -> Html {
    let count = match details.saved_rule {
        Some(_) => details.saved_releases,
        None => Some(asked),
    };
    html! {
        code {
            @match count {
                Some(count) => (count.next_of(repository)),
                None => { "releases of " (repository) }
            }
        }
    }
}

/// What was asked for, with what the owner made of it where `details` say so.
fn access(access: &Access, details: &Details) -> Html {
    html! {
        @match access {
            Access::Ssh { target, user, .. } => { code { (user) "@" (target) } }
            Access::Api { secret, methods, path_prefix } => {
                code { "api:" (secret) }
                @if let Some(methods) = methods {
                    span.detail { bdi { (methods_label(methods)) } }
                } @else {
                    span.detail { "Default read-only methods" }
                }
                @if let Some(path) = path_prefix {
                    code { bdi { (path) } }
                }
            }
            Access::CommitSigning {} => { code { "commit signing" } }
            Access::GithubToken(github) => { code { (github.summary()) } }
            Access::Release { repository, tag, commit } => {
                code { "release " (tag) " of " (repository) }
                code { (commit) }
            }
            Access::ReleasePermission { repository, count } => (releases(repository, *count, details)),
            Access::Permission(permission) => {
                @let saved = details.saved_calls.as_deref();
                @let saved = saved.map(|saved| (&saved.permission, &saved.place));
                code { bdi { (summary_ahead(permission, saved)) } }
            }
            Access::TrustedApp(asked) => { span { bdi { (asked.summary()) } } }
            Access::Call(call) => {
                span { bdi { (subject(call)) } }
                (super::app_call::access(call))
                (super::app_call::past_warning(call))
            }
            Access::Operation(call) => {
                span {
                    (call.provider.name())
                    @if call.deployment { " deployment on " } @else { " call on " }
                    bdi { (call.target) }
                }
                (super::operation_details::access(call))
                (super::operation_details::past_warning(call))
            }
        }
    }
}

fn filter_form(filter: &Filter) -> Html {
    html! {
        form.history-filter action="/history" method="get" {
            @if let Some(rule) = &filter.rule {
                input type="hidden" name="rule" value=(rule);
            }
            div {
                label.label for="history-agent" { "Agent" }
                input #history-agent type="text" name="agent" value=(filter.agent) maxlength="64";
            }
            div {
                label.label for="history-repo" { "Repository" }
                input #history-repo type="text" name="repository" value=(filter.repository)
                    placeholder="owner/repo" maxlength="140";
            }
            div {
                label.label for="history-outcome" { "Outcome" }
                select #history-outcome name="outcome" {
                    @for (value, label) in OUTCOMES {
                        option value=(value) selected[filter.outcome == value] { (label) }
                    }
                }
            }
            button.btn.ghost type="submit" { "Apply filters" }
            a.btn.ghost href="/history" { "Clear filters" }
        }
    }
}

/// Why a grant that nobody used ended, with the whole days it was unused if known.
fn unused_for(secs: Option<i64>) -> String {
    match secs.map(|secs| secs / 86_400) {
        Some(1) => "unused for 1 day".to_owned(),
        Some(days) if days > 1 => format!("unused for {days} days"),
        _ => "unused".to_owned(),
    }
}

/// What the owner approved a request with, or the app in which it was denied. An app needs no
/// passkey for that, so this does not say that the owner did it.
fn decided_with(details: &Details) -> Html {
    html! {
        @match &details.approved_by {
            // It has the passkey or the device of that answer, which was to another command.
            Some(_) if let Some(answered) = &details.carried.answered => {
                span.detail {
                    a.text-link href=(format!("/history?request={answered}")) { "Approved by your earlier answer" }
                }
            }
            Some(ApprovedBy::Passkey) => { span.detail { "Approved with your passkey." } }
            Some(ApprovedBy::Device { label, app }) => {
                span.detail {
                    "Approved by the phone " bdi { (label) } ", through the app " bdi { (app) } "."
                }
            }
            None => {}
        }
        @if let Some(app) = &details.denied_in {
            span.detail { "The app " bdi { (app) } " sent the denial." }
        }
    }
}

/// That the command behind the call `access` stopped waiting, and what became of the answer to it.
fn carried(details: &Details, access: &Access) -> Html {
    let (Access::Call(access), true) = (access, details.carried.is_left) else {
        return html! {};
    };
    html! {
        span.detail {
            (STOPPED)
            @match &details.carried.pass {
                Some(PassUse::Open { until }) => { " " (pass_covers_until(access)) (timestamp(*until)) "." }
                Some(PassUse::By(request)) => {
                    " " a href=(format!("/history?request={request}")) { (PASS_USED) } "."
                }
                Some(PassUse::Unused) => { " " (PASS_UNUSED) }
                None => {}
            }
        }
    }
}

/// How `entry` was decided and how its access ended or will. While the clock is
/// wrong, whether the end of a grant has passed cannot be told.
fn decision(entry: &HistoryEntry, clock_wrong: bool) -> Html {
    let details = &entry.details;
    let end = if clock_wrong {
        "Set to end "
    } else if details.grant_expired {
        "Expired "
    } else {
        "Expires "
    };
    html! {
        @if details.device_read { span.chip { "Automatic device GET" } } @else if let Some(automatic) = &details.automatic {
            span.chip { @if automatic.reused { "Reused grant" } @else { "Automatically approved" } }
            (version_link(&automatic.linked))
        } @else {
            span.chip {
                @match entry.status.as_str() {
                    "refused" => "Refused by policy",
                    "denied" if details.denied_in.is_some() => "Denied in an app",
                    "denied" => "Denied by owner",
                    "error" => "Failed",
                    // Only a request that was approved has something withheld.
                    _ if details.withheld.is_some() => "Approved in part",
                    "revoked" if details.grant.is_some() || details.call.is_some() => "Approved",
                    "approved" => "Approved",
                    "pending" => "Pending",
                    "cancelled" => "Cancelled",
                    "caller_timeout" => "Caller timeout",
                    "expired" => "Expired",
                    "revoked" => "Revoked",
                    other => (other),
                }
            }
            (decided_with(details))
            @if let Some(saved) = &details.saved_rule { (version_link(saved)) }
        }
        @if let Some(withheld) = &details.withheld {
            (super::choose::not_granted(withheld))
        }
        @if let Some(reason) = &details.refused {
            span.detail { (reason) }
        } @else if let Some(ended) = details.ended && ended.by != EndedBy::Owner {
            span.detail { (ended.told_owner()) }
        }
        @if let Some(became) = details.call.as_ref().and_then(|call| call.words_of(&entry.request.access)) {
            span { (became) }
        }
        (carried(details, &entry.request.access))
        @if details.carried.pass.is_some() {
            // Its approval went on as a pass, so when the call itself ended says nothing.
        } @else if let Some(ended) = details.revoked_at
            && details.revoked_by.as_deref() == Some(UNUSED) {
            span { "Ended " (timestamp(ended)) " · " (unused_for(details.unused_secs)) }
        } @else if let Some(revoked) = details.revoked_at {
            span { "Revoked " (timestamp(revoked))
                @if let Some(by) = &details.revoked_by { " · " (by) }
            }
        } @else if let Some(by) = &details.revoked_by {
            span { "Revoked · " (by) }
        } @else if let Some(expires) = details.grant_expires {
            span { (end) (timestamp(expires)) }
        }
        @if let Some(grant) = &details.grant {
            details {
                summary { "Grant details" }
                @if let Some(time) = details.decided_at {
                    p { "Decided " (timestamp(time)) }
                }
                @if let Some(permissions) = &details.permissions {
                    p { code { (permissions) } }
                }
                @if let Some(original) = details.grant_request.as_ref().filter(|id| *id != &entry.id) {
                    a href=(format!("/history?request={original}")) { "Original grant request" }
                } @else {
                    code { (grant) }
                }
            }
        }
    }
}
