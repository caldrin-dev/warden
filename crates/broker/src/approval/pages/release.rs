//! What the pages say about a release. The owner approves a signed tag and a published
//! release from a phone, so the page shows what the broker read from GitHub, never
//! what the agent said, and shows all of it as text: nothing a commit or a changelog
//! contains can become markup, and nothing invisible can hide in it.

use maud::{Html, html};
use warden_broker_proto::release::{ReleaseGrant, ReleaseSteps, ReleaseTag};
use warden_broker_proto::{Access, CreateRequest, is_hidden_char};

use super::{icon, warning_icon};
use crate::requests::{ReleaseFacts, ReleasePolicy, ReleaseProgress};

/// No step claimed yet.
const NOTHING_DONE: ReleaseProgress = ReleaseProgress {
    tag: false,
    manifest: false,
    publish: false,
};

/// `text` with every character that does not show as itself written out as
/// `\u{..}`: control characters other than the line feed and the tab, and the
/// characters that reorder, hide or blank out text. What is left is safe to read as it is
/// once escaped as HTML.
pub(super) fn visible(text: &str) -> String {
    text.chars()
        .map(|c| {
            if hides(c) {
                format!("\\u{{{:x}}}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Whether `c` does not show as itself: decided by [`is_hidden_char`], the check
/// that goals are held to, so the two cannot drift apart. The line feed and the
/// tab stay, as the changelog is shown as it is written.
fn hides(c: char) -> bool {
    c != '\n' && c != '\t' && is_hidden_char(c)
}

/// The repository, tag and commit a release request names.
fn target(request: &CreateRequest) -> Option<(&str, &ReleaseTag, &str)> {
    match &request.access {
        Access::Release {
            repository,
            tag,
            commit,
        } => Some((repository.as_str(), tag, commit.as_str())),
        _ => None,
    }
}

/// The red warning that the commit of a release is not on the default branch.
pub(super) fn unmerged_note() -> Html {
    html! {
        div.sensitive-note role="note" {
            strong {
                (icon(14, "2.4", &warning_icon()))
                "This code was not merged into the default branch"
            }
            p {
                "Whatever protects that branch, such as reviews and checks, may never have seen \
                 it. In a public repository, it can even come from someone else's fork."
            }
        }
    }
}

/// The note that the name of `tag` may not be what it looks like, when that can be.
pub(super) fn look_alike_note(tag: &ReleaseTag) -> Html {
    html! {
        @if !tag.as_str().is_ascii() {
            span.detail {
                "The tag has characters other than plain letters, digits and signs. Some look \
                 like others."
            }
        }
    }
}

/// `text` as part of the path of a link: every byte but ASCII letters, digits, `-`, `.`,
/// `_`, `~` and the slash percent-encoded, so that a tag cannot start a query or a
/// fragment.
fn in_path(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'-' | b'.' | b'_' | b'~' | b'/' => char::from(b).to_string(),
            _ if b.is_ascii_alphanumeric() => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The steps of a release in the owner's words, each with whether `progress`
/// says it is used: a claimed step stays used even when it then failed.
fn step_words(
    steps: &ReleaseSteps,
    tag: &ReleaseTag,
    progress: ReleaseProgress,
) -> Vec<(String, bool)> {
    let mut words = Vec::new();
    if steps.tag {
        words.push((format!("sign and create tag {tag}"), progress.tag));
    }
    if let Some(manifest) = &steps.manifest {
        words.push((format!("sign {manifest}"), progress.manifest));
    }
    if steps.publish {
        words.push(("publish the draft".to_owned(), progress.publish));
    }
    words
}

/// What approving a release gives, for the approval and pending pages. The warning about
/// the commit comes before the line with the tag, whose length the agent chooses, so that no
/// tag can push it off a phone's screen. `facts` is `None` in the list of requests, which does not read them.
pub(super) fn access(
    request: &CreateRequest,
    policy: &ReleasePolicy,
    facts: Option<&ReleaseFacts>,
) -> Html {
    let Some((repository, tag, commit)) = target(request) else {
        return html! {};
    };
    html! {
        @if facts.is_some_and(|facts| !facts.on_default_branch) { (unmerged_note()) }
        span {
            "Release " code { bdi { (tag) } } " of " code { bdi { (repository) } }
            " at " code { (commit) }
        }
        (badge())
        (look_alike_note(tag))
        span.detail {
            "Key " code { (policy.key_fingerprint) }
            ". warden does each step when this agent asks, once, and records it."
        }
    }
}

pub(super) fn badge() -> Html {
    html! {
        strong.badge.modify {
            (icon(14, "2.4", &warning_icon())) " Signs with your release key, and publishes"
        }
    }
}

/// What warden read from GitHub about the release, for the approval page: the commit,
/// the changelog, a link to compare it with the last release, and the steps.
pub(super) fn facts(request: &CreateRequest, policy: &ReleasePolicy, facts: &ReleaseFacts) -> Html {
    let Some((repository, tag, commit)) = target(request) else {
        return html! {};
    };
    let steps = policy.steps(facts.tag_in_place);
    let link = match &facts.previous_tag {
        Some(previous) => (
            format!(
                "https://github.com/{repository}/compare/{}...{commit}",
                in_path(previous.as_str())
            ),
            format!("Compare {previous} with this commit"),
        ),
        None => (
            format!("https://github.com/{repository}/commit/{commit}"),
            "See this commit".to_owned(),
        ),
    };
    html! {
        div.field {
            span.label { "Commit · read from GitHub" }
            code { (commit) }
            // warden's own words are never in the style of the commit's.
            @if facts.commit_title.trim().is_empty() {
                span.detail { "(no title)" }
            } @else {
                span { bdi.said { (visible(&facts.commit_title)) } }
            }
            span.detail {
                (facts.commit_date)
                @if facts.on_default_branch { " · on the default branch" }
                @else { " · not on the default branch" }
            }
            a.stated-link href=(link.0) target="_blank" rel="noopener noreferrer" { (link.1) " on GitHub" }
        }
        div.field {
            span.label { "Changelog for " bdi { (tag.version()) } " · read from GitHub" }
            @match &facts.changelog {
                Some(text) => {
                    pre.changelog tabindex="0" aria-label="Changelog" { (visible(text)) }
                    @if facts.changelog_cut {
                        span.detail { "Cut at 16 KiB: the rest is in the repository." }
                    }
                }
                None => span.detail { "No changelog section for this version." }
            }
        }
        div.field {
            span.label { "Steps this approval allows" }
            ul.steps role="list" {
                @for (words, _) in step_words(&steps, tag, NOTHING_DONE) { li { (words) } }
            }
            @if facts.tag_in_place {
                span.detail { "The tag is already in place on this commit." }
            }
            span.detail { "Ends early when the last release step is done." }
        }
    }
}

/// What an active release grant gives and which steps it has used, for the grants page.
pub(super) fn grant_access(grant: &ReleaseGrant, progress: Option<ReleaseProgress>) -> Html {
    let progress = progress.unwrap_or(NOTHING_DONE);
    html! {
        @if grant.off_default_branch { (unmerged_note()) }
        span {
            "Release " code { bdi { (grant.tag) } } " of " code { bdi { (grant.repository) } }
            " at " code { (grant.commit) }
        }
        (look_alike_note(&grant.tag))
        span.detail { "Key " code { (grant.key_fingerprint) } }
        ul.steps role="list" {
            @for (words, done) in step_words(&grant.steps, &grant.tag, progress) {
                li {
                    (words) ": "
                    @if done { strong.step-state.complete { "used" } }
                    @else { span.step-state { "not yet" } }
                }
            }
        }
        span.detail { "The result of each step is in the audit log." }
    }
}

/// The grants page's note where other grants show what they are doing.
pub(super) fn live_note() -> Html {
    html! {
        p.detail {
            "Every step is in the audit log. Revoking stops the steps that are left at once, \
             and does not undo those already used."
        }
    }
}
