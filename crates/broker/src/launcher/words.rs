//! What the owner is told of a call that a trusted app asked for, from what its request keeps: never
//! a query or a body, which are not stored.

use maud::{Html, html};
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::method_line;

/// The call in one line, for lists and notifications. A long path is shortened, and it says so.
pub(crate) fn summary(access: &CallAccess) -> String {
    let CallAction::Github { method, path, .. } = &access.action;
    let line = method_line(method, path);
    format!("GitHub call on {}: {line}", access.repository)
}

/// All that is known of the call once the broker does not hold it any more, for its details.
pub(crate) fn kept(access: &CallAccess) -> Html {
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
        div { "Trusted app " code { (access.app) } }
        div { "Its query and its body are not kept." }
    }
}
