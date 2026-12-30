//! One call of a trusted app on its approval page. Every sentence and every value comes from
//! [`told`], as an approver device shows them, and this only sets them: the call right under what
//! it can do, and each value that the launcher wrote beside a bar, under a label that says so. Of a
//! commit it shows what a person reads, and has everything else in its details.

use std::iter;

use maud::{Html, html};
use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction};

use super::{app_call, icon, warning_icon};
use crate::api::launch::AppCall;
use crate::approver::display::Line;
use crate::launcher::words::{
    Block, Body, Claim, Commit, Message, Permissions, STOPPED, Told, Warning, extent, left_answer,
    told,
};

/// Says that the command behind the call stopped waiting, and what an approval does then, if the
/// broker still has the call as `held`.
pub(super) fn left(access: &CallAccess, held: Option<&Call>) -> Html {
    html! {
        div.caller-left {
            strong { (STOPPED) }
            @if let Some(held) = held { span { (left_answer(access, held)) } }
        }
    }
}

/// A name that the launcher gave.
fn named(line: &Line) -> Html {
    html! { div.field.reason { span { (line.heading()) } bdi.said { (line.value) } } }
}

/// A part of the call. What is sent has its characters from left to right in their order, also
/// those of a script that is read from right to left: they could reorder the ones beside them.
fn sent(line: &Line) -> Html {
    html! {
        div.field.reason {
            span { (line.heading()) }
            code.request-bytes { bdo.said dir="ltr" { (line.value) } }
        }
    }
}

/// Which permissions the call needs or whose credential it gets, the `address` that it goes to, and
/// how warden knows them.
fn permissions(permissions: &Permissions, address: Option<&Line>, details: &[&str]) -> Html {
    let read = match permissions {
        Permissions::Read(line) => Some(line),
        Permissions::Claimed(_) => None,
    };
    html! {
        @if let Permissions::Claimed(line) = permissions { (sent(line)) }
        @if read.is_some() || !details.is_empty() {
            div.field.tight {
                @for line in read.into_iter().chain(address) {
                    strong { (line.heading()) }
                    code { bdi { (line.value) } }
                }
                @for detail in details { span.detail { (detail) } }
            }
        }
    }
}

/// Says that a part of the call is out of sight beside the buttons. Only the script can tell, so
/// it is on every page until the script finds all of the call in view. The script also shows where
/// the buttons are once it has them follow the call.
fn more_below(access: &CallAccess, can_approve: bool) -> Html {
    let of = match access.action {
        CallAction::Commit {} => "commit",
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. }
        | CallAction::Ssh { .. } => "call",
    };
    html! {
        div.field.target.call-length {
            strong { "There is more of this " (of) " below. Scroll to read it." }
            span.at-end hidden {
                @if can_approve { "Deny and Approve once are at the end." } @else { "Deny is at the end." }
            }
        }
    }
}

/// What only the launcher says of the call, in red.
fn danger(warning: &Warning) -> Html {
    html! {
        p.danger-note {
            strong {
                (icon(14, "2.4", &warning_icon()))
                span {
                    @match &warning.claim {
                        Claim::Body(said) => (said),
                        Claim::Permissions([before, after], claimed) => {
                            (before) code { bdi { (claimed) } } (after)
                        }
                    }
                    @if let Some(checked) = warning.checked { " " (checked) }
                }
            }
        }
    }
}

/// Text that the launcher wrote for people to read, from left to right as in [`sent`].
fn read(line: &Line) -> Html {
    html! { bdo.said dir="ltr" { (line.value) } }
}

/// The message of a commit: its first line, and its paragraphs and lists under it. The form is
/// warden's, and all of the text is the launcher's.
fn message(message: &Message) -> Html {
    html! {
        div.field.reason {
            span { (message.subject.heading()) }
            div.message {
                p.subject { (read(&message.subject)) }
                @for block in &message.body {
                    @match block {
                        Block::Paragraph(lines) => p { @for line in lines { (read(line)) } },
                        Block::List(items) => ul {
                            @for item in items { li { @for line in item { (read(line)) } } }
                        },
                    }
                }
            }
        }
    }
}

/// What the owner reads of a commit before anything else.
fn commit_to_read(commit: &Commit) -> Html {
    let blank = Commit::no_message();
    html! {
        @if let Some(said) = &commit.message {
            (message(said))
        } @else {
            div.field.reason { span { (blank.heading()) } span.no-message { (blank.value) } }
        }
        @for line in iter::once(&commit.author).chain(&commit.committer) {
            div.field.reason { span { (line.heading()) } (read(line)) }
        }
        @for note in &commit.notes { div.field { span { (note) } } }
    }
}

/// The rest of a commit, for whoever looks for it.
fn commit_in_parts(commit: &Commit) -> Html {
    html! {
        div.field {
            @for line in &commit.parts { span { (line.heading()) } code { (read(line)) } }
        }
        (sent(&commit.whole))
    }
}

/// Whether the page has how warden knows what the call needs in its details, with everything else
/// that no person decides by. The other pages have it in view.
const fn is_brief(access: &CallAccess) -> bool {
    match access.action {
        CallAction::Commit {} => true,
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. }
        | CallAction::Ssh { .. } => false,
    }
}

/// What the details of the page are called.
pub(super) const fn details_heading(access: &CallAccess) -> &'static str {
    if is_brief(access) {
        "Details"
    } else {
        "Technical details"
    }
}

fn told_of(access: &CallAccess, held: &AppCall, goal: &Goal, can_approve: bool) -> Told {
    let told = told(held.call(), held.address(), held.signer(), access, goal);
    if can_approve {
        told
    } else {
        told.never_sent(held.call())
    }
}

/// All that is asked for with the call `held`, which its request stores as `access`. `goal` is that
/// of the request. `can_approve` says whether the page has a button for that: without one, nothing on
/// it says what an approval does.
pub(super) fn request(access: &CallAccess, held: &AppCall, goal: &Goal, can_approve: bool) -> Html {
    let told = told_of(access, held, goal, can_approve);
    parts(
        access,
        held,
        told,
        &more_below(access, can_approve),
        can_approve,
    )
}

/// As [`request`], in the details of the review of a rule: without a word on what is out of sight. The
/// call is approved with the rule, unless its command `is_left`. All of it is shown, as there is no rule
/// for any other.
pub(super) fn in_review(access: &CallAccess, held: &AppCall, goal: &Goal, is_left: bool) -> Html {
    let told = told_for_rule(access, held, goal, is_left);
    parts(access, held, told, &html! {}, !is_left)
}

/// What is told of the call in the review of a rule, whose command may be `is_left`.
fn told_for_rule(access: &CallAccess, held: &AppCall, goal: &Goal, is_left: bool) -> Told {
    let told = told_of(access, held, goal, true);
    if is_left { told.of_later_calls() } else { told }
}

/// What is `told` of the call. `is_approved` says whether what the owner does on the page can approve
/// this one call.
fn parts(
    access: &CallAccess,
    held: &AppCall,
    told: Told,
    more_below: &Html,
    is_approved: bool,
) -> Html {
    let Told {
        // The badge says it.
        can: _,
        warning,
        unseen,
        permissions: needed,
        address,
        details,
        project,
        session,
        call,
        commit,
        commits,
        headers,
        body,
    } = told;
    html! {
        (app_call::warning(access, Some(held.call())))
        @if let Some(unseen) = unseen { div.field.target.unseen { span { (unseen) } } }
        @if let Some(said) = commit.as_ref().and_then(|commit| commit.not_signer.as_ref()) {
            p.warning.not-signer { (said) }
        }
        (more_below)
        @if let Some(call) = &call { (sent(call)) }
        @if let Some(commit) = &commit { (commit_to_read(commit)) }
        @if let Some(warning) = &warning { (danger(warning)) }
        (named(&session))
        (named(&project))
        @for line in commits.iter().chain(&headers) { (sent(line)) }
        @match &body {
            Some(Body::Shown(line)) => (sent(line)),
            Some(Body::Hidden(unshown)) => {
                @let (heading, value) = unshown.parts();
                div.field.reason { span { (heading) } div.detail { (value) } }
            }
            None => {}
        }
        @if !is_brief(access) { (permissions(&needed, address.as_ref(), &details)) }
        @if is_approved { p.receipt-row { "Approves" strong { (extent(access)) } } }
    }
}

/// What approving the call would be bound to, and what the launcher calls the parts of it. Before
/// that, what [`request`] leaves to the details. `goal` is that of the request, and `can_approve` as
/// there. `of_left_rule` says that these are the details of the review of a rule for a call whose
/// command left.
pub(super) fn details(
    access: &CallAccess,
    held: &AppCall,
    goal: &Goal,
    can_approve: bool,
    of_left_rule: bool,
) -> Html {
    let left = is_brief(access).then(|| {
        if of_left_rule {
            told_for_rule(access, held, goal, true)
        } else {
            told_of(access, held, goal, can_approve)
        }
    });
    html! {
        @if let Some(told) = &left {
            (permissions(&told.permissions, told.address.as_ref(), &told.details))
            @if let Some(commit) = &told.commit { (commit_in_parts(commit)) }
        }
        div.field {
            span { "Digest" } code { (held.op.digest()) }
            span { "Project ID" } code { (access.project) }
            span { "SHA-256 of its bytes (from the launcher)" } code { (access.digest) }
            span { "Session ID (from the launcher)" } code { (access.session) }
            span { "Launch ID (from the launcher)" } code { (access.generation) }
        }
    }
}
