//! A call that a trusted app asked for, on the pages that list requests.

use maud::{Html, html};
use warden_broker_proto::is_read_only;
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::method_line;

use super::{can_modify_badge, read_only_badge};

/// What the call can change: what its permissions let it write. One that has none to write and is
/// still no read can change something that they do not name.
fn modifies(call: &CallAccess) -> Option<String> {
    let CallAction::Github { method, right, .. } = &call.action;
    let written: Vec<_> = right
        .split(',')
        .filter_map(|right| right.split_once(':'))
        .filter(|(_, level)| *level != "read")
        .map(|(name, _)| name.replace('_', " "))
        .collect();
    if !written.is_empty() {
        Some(written.join(", "))
    } else if is_read_only(std::slice::from_ref(method)) {
        None
    } else {
        Some("unverified scope".to_owned())
    }
}

/// The badge that says whether the call can change something.
pub(super) fn warning(call: &CallAccess) -> Html {
    modifies(call).map_or_else(read_only_badge, |what| can_modify_badge(&what))
}

/// [`warning`] in plain text, for History, where nothing can be decided.
pub(super) fn past_warning(call: &CallAccess) -> Html {
    html! {
        span.detail {
            @if let Some(what) = modifies(call) { "Can modify: " (what) } @else { "Read-only" }
        }
    }
}

/// The method and the path, or the start of a long one. The details have all of it.
pub(super) fn access(call: &CallAccess) -> Html {
    let CallAction::Github { method, path, .. } = &call.action;
    html! { code { bdi { (method_line(method, path)) } } }
}
