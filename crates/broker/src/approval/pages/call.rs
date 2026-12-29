//! One call of a trusted app on its approval page. Every sentence and every value comes from
//! [`told`], as an approver device shows them, and this only sets them: the call right under what
//! it can do, and each value that the launcher wrote beside a bar, under a label that says so.

use maud::{Html, html};
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::{AgentName, Goal};

use super::operation_details::{SEEN_WHOLE, asked};
use super::words::ONE_CALL;
use super::{app_call, icon, warning_icon};
use crate::api::launch::AppCall;
use crate::approver::display::Line;
use crate::launcher::words::{Body, Permissions, Told, told};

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

/// Which permissions the call needs, and how warden knows them.
fn permissions(permissions: &Permissions, details: &[&str]) -> Html {
    html! {
        @if let Permissions::Claimed(line) = permissions { (sent(line)) }
        div.field.tight {
            @if let Permissions::Read(line) = permissions {
                strong { (line.heading()) }
                code { bdi { (line.value) } }
            }
            @for detail in details { span.detail { (detail) } }
        }
    }
}

/// How long the call is, if a part of it can be out of sight under the names in the question.
fn length(app: &AgentName, access: &CallAccess, call: &Line, body: Option<&Body>) -> Html {
    let body = match body {
        Some(Body::Shown(line)) => line.value.chars().count(),
        Some(Body::Hidden(_)) | None => 0,
    };
    let length = call.value.chars().count() + body;
    let names = asked(app.as_str()) + asked(access.repository.as_str());
    html! {
        @if names + length > SEEN_WHOLE {
            div.field.target.call-length {
                strong { "This call has " (length) " characters. Scroll to read all of it." }
            }
        }
    }
}

/// All that `app` asks for with the call `held`, which its request stores as `access`. `goal` is
/// that of the request.
pub(super) fn request(app: &AgentName, access: &CallAccess, held: &AppCall, goal: &Goal) -> Html {
    let Told {
        // The badge says it.
        can: _,
        warning,
        permissions: needed,
        details,
        project,
        session,
        call,
        body,
    } = told(held.call(), access, goal);
    html! {
        (app_call::warning(access, Some(held.call())))
        (length(app, access, &call, body.as_ref()))
        (sent(&call))
        @if let Some(warning) = warning {
            p.danger-note { strong { (icon(14, "2.4", &warning_icon())) span { (warning) } } }
        }
        (named(&session))
        (named(&project))
        @if let Some(Body::Shown(line) | Body::Hidden(line)) = &body { (sent(line)) }
        (permissions(&needed, &details))
        p.receipt-row { "Approves" strong { (ONE_CALL) } }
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
