//! A call that a trusted app asked for, on the pages that list requests.

use maud::{Html, html};
use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{Call, CallAccess};

use super::{modify_badge, read_only_badge};
use crate::approver::display::READ_ONLY;
use crate::launcher::words::{modifies, session_heading, short_line};

/// The badge that says whether the call can change something. `held` is the call, if the broker
/// holds it.
pub(super) fn warning(call: &CallAccess, held: Option<&Call>) -> Html {
    modifies(call, held).map_or_else(read_only_badge, |said| modify_badge(&said))
}

/// [`warning`] in plain text, for History, where nothing can be decided.
pub(super) fn past_warning(call: &CallAccess) -> Html {
    html! { span.detail { (modifies(call, None).as_deref().unwrap_or(READ_ONLY)) } }
}

/// What the launcher calls its session, which is the `goal` of its request.
pub(super) fn session(goal: &Goal) -> Html {
    html! { div.field.reason { span { (session_heading()) } bdi.said { (goal) } } }
}

/// The method and the path, or the start of a long one. The details have all of it.
pub(super) fn access(call: &CallAccess) -> Html {
    html! { code { bdi { (short_line(call)) } } }
}
