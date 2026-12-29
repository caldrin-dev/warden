//! One call of a trusted app on its approval page. Every sentence and every value comes from
//! [`told`], as an approver device shows them, and this only sets them: the call right under what
//! it can do, and each value that the launcher wrote beside a bar, under a label that says so.

use maud::{Html, html};
use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::CallAccess;

use super::{app_call, icon, warning_icon};
use crate::api::launch::AppCall;
use crate::approver::display::Line;
use crate::launcher::words::{Body, Permissions, Told, Warning, extent, told};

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
fn more_below() -> Html {
    html! {
        div.field.target.call-length {
            strong { "There is more of this call below. Scroll to read it." }
            span.at-end hidden { "Deny and Approve once are at the end." }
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
                    @match warning {
                        Warning::Body(said) => (said),
                        Warning::Permissions([before, after], claimed) => {
                            (before) code { bdi { (claimed) } } (after)
                        }
                    }
                }
            }
        }
    }
}

/// All that is asked for with the call `held`, which its request stores as `access`. `goal` is that
/// of the request.
pub(super) fn request(access: &CallAccess, held: &AppCall, goal: &Goal) -> Html {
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
        commits,
        headers,
        body,
    } = told(held.call(), held.address(), access, goal);
    html! {
        (app_call::warning(access, Some(held.call())))
        @if let Some(unseen) = unseen { div.field.target.unseen { span { (unseen) } } }
        (more_below())
        @if let Some(call) = &call { (sent(call)) }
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
        (permissions(&needed, address.as_ref(), &details))
        p.receipt-row { "Approves" strong { (extent(access)) } }
    }
}

/// What approving the call would be bound to, and what the launcher calls the parts of it.
pub(super) fn details(access: &CallAccess, held: &AppCall) -> Html {
    html! {
        div.field {
            span { "Digest" } code { (held.op.digest()) }
            span { "Project ID" } code { (access.project) }
            span { "SHA-256 of its bytes (from the launcher)" } code { (access.digest) }
            span { "Session ID (from the launcher)" } code { (access.session) }
            span { "Launch ID (from the launcher)" } code { (access.generation) }
        }
    }
}
