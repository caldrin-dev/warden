//! A call that a trusted app asked for, on the pages that list requests.

use maud::{Html, html};
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction};
use warden_broker_proto::operation::method_line;

use super::{can_modify_badge, read_only_badge};
use crate::launcher::words::modifies;

/// The badge that says whether the call can change something. `held` is the call, if the broker
/// holds it.
pub(super) fn warning(call: &CallAccess, held: Option<&Call>) -> Html {
    modifies(call, held).map_or_else(read_only_badge, |what| can_modify_badge(&what))
}

/// [`warning`] in plain text, for History, where nothing can be decided.
pub(super) fn past_warning(call: &CallAccess) -> Html {
    html! {
        span.detail {
            @if let Some(what) = modifies(call, None) { "Can modify: " (what) } @else { "Read-only" }
        }
    }
}

/// The method and the path, or the start of a long one. The details have all of it.
pub(super) fn access(call: &CallAccess) -> Html {
    let CallAction::Github { method, path, .. } = &call.action;
    html! { code { bdi { (method_line(method, path)) } } }
}
