//! What the owner is told of a call that a trusted app asked for, from what its request keeps: never
//! a query or a body, which are not stored.

use maud::{Html, html};
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::method_line;

/// The call in one line, for lists and notifications. A long path is shortened, and it says so.
pub(crate) fn summary(access: &CallAccess) -> String {
    let CallAction::Github { method, path, .. } = &access.action;
    let (provider, line) = (access.action.provider_name(), method_line(method, path));
    format!("{provider} call on {}: {line}", access.repository)
}

/// All that is known of the call once the broker does not hold it any more, for the details of a
/// card that names its app.
pub(crate) fn kept(access: &CallAccess) -> Html {
    details(access, "Its query and its body are not kept.")
}

/// As [`kept`], for a call that waits. The broker holds its query and what it knows of its body.
pub(crate) fn waiting(access: &CallAccess) -> Html {
    details(access, "Its query and its body are not shown here.")
}

/// What the request of the call keeps, and what became of the `rest` of it.
fn details(access: &CallAccess, rest: &str) -> Html {
    let CallAction::Github {
        method,
        path,
        right,
    } = &access.action;
    html! {
        div { "Repository " bdi { (access.repository) } }
        div { "Call " code { bdi { (method) " " (path) } } }
        div { "Permission " code { bdi { (right.replace(',', ", ")) } } }
        div { "Project (from the launcher) " bdi.said { (access.project_label) } }
        div { (rest) }
    }
}
