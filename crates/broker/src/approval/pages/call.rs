//! One call of a trusted app on its approval page. Every sentence and every value comes from
//! [`page_lines`], as an approver device shows them, and this only sets them: warden's words first,
//! and then those of the launcher, each under a label that says so.

use maud::{Html, html};
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::{AgentName, Goal};

use super::operation_details::{SEEN_WHOLE, asked};
use super::words::ONE_CALL;
use super::{app_call, icon, warning_icon};
use crate::api::launch::AppCall;
use crate::launcher::words::{NOT_YET_APPROVABLE, page_lines};

/// A label of a line, as the pages write one.
fn heading(label: &str) -> Html {
    let (first, rest) = label.split_at(1);
    html! { span { (first.to_ascii_uppercase()) (rest) } }
}

/// A line of warden's. The badge above them says what the call can do.
fn said(label: &str, value: &str) -> Html {
    match label {
        "can" => html! {},
        "access" => html! { div.field.target { bdi { (value) } } },
        "detail" => html! { p.detail { (value) } },
        "warning" => html! {
            p.danger-note { strong { (icon(14, "2.4", &warning_icon())) span { (value) } } }
        },
        _ => html! { div.field.tight { (heading(label)) code { bdi { (value) } } } },
    }
}

/// A line of the launcher's. What is sent has its characters from left to right in their order,
/// also those of a script that is read from right to left: they could reorder the ones beside them.
fn quoted(label: &str, value: &str) -> Html {
    let (what, _) = label.split_once(' ').unwrap_or((label, ""));
    match what {
        "reason" => html! { div.field.reason { (heading(label)) bdi.said { (value) } } },
        "project" => html! { div.field.tight { (heading(label)) bdi.said { (value) } } },
        _ => html! {
            div.field.tight {
                (heading(label))
                code.request-bytes { bdo.said dir="ltr" { (value) } }
            }
        },
    }
}

/// All that `app` asks for with the call `held`, which its request stores as `access`, for the
/// `reason` that it gives.
pub(super) fn request(app: &AgentName, access: &CallAccess, held: &AppCall, reason: &Goal) -> Html {
    let lines = page_lines(held.call(), access, reason);
    let sent = lines
        .quoted()
        .filter(|(label, _)| label.starts_with("call ") || label.starts_with("body "));
    let length: usize = sent.map(|(_, value)| value.chars().count()).sum();
    let names = asked(app.as_str()) + asked(access.repository.as_str());
    html! {
        (app_call::warning(access, Some(held.call())))
        @for (label, value) in lines.said() { (said(label, value)) }
        @if names + length > SEEN_WHOLE {
            strong { "This call has " (length) " characters. Scroll to read all of it." }
        }
        @for (label, value) in lines.quoted() { (quoted(label, value)) }
        p.receipt-row { "Asks for" strong { (ONE_CALL) } }
    }
}

/// What approving the call would be bound to, and what the launcher calls the parts of it.
pub(super) fn details(access: &CallAccess, held: &AppCall) -> Html {
    html! {
        div.field {
            span { "Digest" } code { (held.op.digest()) }
            span { "SHA-256 of its bytes (from the launcher)" } code { (access.digest) }
            span { "Session ID (from the launcher)" } code { (access.session) }
            span { "Launch ID (from the launcher)" } code { (access.generation) }
        }
    }
}

/// In the place of the button to approve.
pub(super) fn not_approvable() -> Html {
    html! { p.cannot #cannot-approve role="alert" { (NOT_YET_APPROVABLE) } }
}
