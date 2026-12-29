//! A call that a trusted app asked for, on the pages that list requests.

use maud::{Html, html};
use warden_broker_proto::launch::call::{Call, CallAccess};

use super::{can_modify_badge, read_only_badge};
use crate::approver::display::{READ_ONLY, modify};
use crate::launcher::words::{modifies, short_line};

/// The badge that says whether the call can change something. `held` is the call, if the broker
/// holds it.
pub(super) fn warning(call: &CallAccess, held: Option<&Call>) -> Html {
    modifies(call, held).map_or_else(read_only_badge, |what| can_modify_badge(&what))
}

/// [`warning`] in plain text, for History, where nothing can be decided.
pub(super) fn past_warning(call: &CallAccess) -> Html {
    html! {
        span.detail {
            @if let Some(what) = modifies(call, None) { (modify(&what)) } @else { (READ_ONLY) }
        }
    }
}

/// The method and the path, or the start of a long one. The details have all of it.
pub(super) fn access(call: &CallAccess) -> Html {
    html! { code { bdi { (short_line(call)) } } }
}
