//! What the owner is told of a call that a trusted app asked for. While the broker holds it,
//! [`lines`] says all of it, for its approval page and an approver device alike. What its request
//! keeps, for lists and once it is over, never has a query or a body.

use maud::{Html, html};
use warden_broker_proto::Goal;
use warden_broker_proto::is_read_only;
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction, Shown};
use warden_broker_proto::operation::method_line;

use crate::approver::display::{Lines, READ_ONLY, modify};
use crate::requests::NOT_HELD;

#[cfg(test)]
mod tests;

/// What names the goal of a request that a launcher made: by it the owner tells the session that the
/// call is for. A line of a text has it before the mark of the launcher.
pub(crate) const GOAL: &str = "session";

/// As [`GOAL`], for the lists.
pub(crate) const GOAL_LABEL: &str = "Session (from the launcher)";

/// The call in one line, for lists and notifications. A long path is shortened, and it says so.
pub(crate) fn summary(access: &CallAccess) -> String {
    let CallAction::Github { method, path, .. } = &access.action;
    let (provider, line) = (access.action.provider_name(), method_line(method, path));
    format!("{provider} call on {}: {line}", access.repository)
}

/// All that is known of the call once the broker does not hold it any more, for the details of a
/// card that names its app.
pub(crate) fn kept(access: &CallAccess) -> Html {
    details(access, false, "Its query and its body are not kept.")
}

/// As [`kept`], for a call that waits. `held` is the call, unless the broker lost it.
pub(crate) fn waiting(access: &CallAccess, held: Option<&Call>) -> Html {
    let rest = if held.is_some() {
        ON_ITS_PAGE
    } else {
        NOT_HELD
    };
    details(access, held.is_some_and(claims_right), rest)
}

/// Where the owner sees the parts of a waiting call that a list leaves out.
const ON_ITS_PAGE: &str = "Review opens its page, with its query and what the launcher gave of \
                           its body.";

/// What the request of the call keeps, and what became of the `rest` of it. The permissions can be
/// `claimed` by the launcher only.
fn details(access: &CallAccess, claimed: bool, rest: &str) -> Html {
    let CallAction::Github {
        method,
        path,
        right,
    } = &access.action;
    html! {
        div { "Repository " bdi { (access.repository) } }
        div { "Call " code { bdi { (method) " " (path) } } }
        div { "Permission " @if claimed { "(from the launcher) " } code { bdi { (listed(right)) } } }
        div { "Project (from the launcher) " bdi.said { (access.project_label) } }
        div { (rest) }
    }
}

/// The permissions in `right`, as a person reads them.
fn listed(right: &str) -> String {
    right.replace(',', ", ")
}

/// Whether the launcher gave only the size and the hash of the body of `call`.
pub(crate) fn hides_body(call: &Call) -> bool {
    let Call::Github { body, .. } = call;
    body.bytes != 0 && body.text.is_none()
}

/// Whether the permissions of `call` are only what the launcher says. Those of a GraphQL call are
/// in its body, and those of any other call in its method and its path.
fn claims_right(call: &Call) -> bool {
    let Call::Github { path, .. } = call;
    path == GRAPHQL && hides_body(call)
}

/// The path of every GraphQL call of GitHub's API.
const GRAPHQL: &str = "/graphql";

/// What the call can change: what its permissions let it write. One that has none to write and is
/// still no read can change something that they do not name, and so can one whose permissions are
/// only claimed. `held` is the call, if the broker holds it.
pub(crate) fn modifies(access: &CallAccess, held: Option<&Call>) -> Option<String> {
    let CallAction::Github { method, right, .. } = &access.action;
    let written: Vec<_> = right
        .split(',')
        .filter_map(|right| right.split_once(':'))
        .filter(|(_, level)| *level != "read")
        .map(|(name, _)| name.replace('_', " "))
        .collect();
    if held.is_some_and(claims_right) {
        Some(UNVERIFIED.to_owned())
    } else if !written.is_empty() {
        Some(written.join(", "))
    } else if is_read_only(std::slice::from_ref(method)) {
        None
    } else {
        Some(UNVERIFIED.to_owned())
    }
}

/// What a call can change when warden cannot tell.
const UNVERIFIED: &str = "unverified scope";

/// How warden knows the permissions of a call that is shown whole.
const READ_IN_CALL: &str = "Warden read the permissions from the whole call, which is shown here.";

/// How it knows those of a call whose body it does not have.
const READ_IN_ROUTE: &str = "Warden read the permissions from the method and the path.";

const NO_BODY: &str = "The call has no body.";

/// Of a call whose body does not decide its permissions.
const BODY_CLAIMED: &str = "The launcher did not give the body, only its size and its hash. What \
                            the body does is the launcher’s claim. Warden checks it when the \
                            call is sent.";

/// Of a GraphQL call.
const RIGHT_CLAIMED: &str = "The launcher did not give the body, only its size and its hash. What \
                             the call does and the permissions it needs are in the body, so both \
                             are the launcher’s claim. Warden checks them when the call is sent.";

/// Of a GraphQL call that changes something.
const NODE_UNCHECKED: &str = "The body names what the call changes by an ID. Warden checks only \
                              when the call is sent that this is in the repository above.";

/// Of a GraphQL call that may change something.
const NODE_UNKNOWN: &str = "If the call changes something, its body names that by an ID. Warden \
                            checks only when the call is sent that this is in the repository \
                            above.";

/// The size and the hash that the launcher gave in place of a `body`.
fn not_shown(body: &Shown) -> String {
    let unit = if body.bytes == 1 { "byte" } else { "bytes" };
    format!(
        "{} {unit} that this page cannot show, with the SHA-256 {}",
        body.bytes, body.sha256
    )
}

/// All that a person is shown of `call`, which its request stores as `access`. Warden's lines say
/// only what it read or checked itself. What the launcher wrote is under a label that says so.
///
/// A body with a text is the JSON that warden wrote when it read the call, so its escapes stay as
/// they are.
pub(crate) fn lines(call: &Call, access: &CallAccess, out: &mut Lines) {
    let Call::Github {
        method,
        path,
        query,
        right,
        body,
    } = call;
    let provider = access.action.provider_name();
    out.say(
        "access",
        format!("{provider} call · repo {}", access.repository),
    );
    let changed = modifies(access, Some(call));
    let can = changed
        .as_deref()
        .map_or_else(|| READ_ONLY.to_owned(), modify);
    out.say("can", can);
    if claims_right(call) {
        out.say("warning", RIGHT_CLAIMED);
        out.quote("permissions", listed(right));
        out.say("detail", NODE_UNKNOWN);
    } else {
        out.say("permissions", listed(right));
        if hides_body(call) {
            out.say("warning", BODY_CLAIMED);
            out.say("detail", READ_IN_ROUTE);
        } else {
            out.say("detail", READ_IN_CALL);
        }
        let reads = right.split(',').all(|right| right.ends_with(":read"));
        if path == GRAPHQL && !reads {
            out.say("detail", NODE_UNCHECKED);
        }
    }
    if body.bytes == 0 {
        out.say("detail", NO_BODY);
    }
    out.say("detail", format!("Project {}", access.project));
    project(access, out);
    let mark = if query.is_empty() { "" } else { "?" };
    out.quote("call", format!("{method} {path}{mark}{query}"));
    match &body.text {
        Some(text) if !text.is_empty() => out.quote_escaped("body", text),
        None if hides_body(call) => out.quote("body", not_shown(body)),
        _ => {}
    }
}

fn project(access: &CallAccess, out: &mut Lines) {
    out.quote("project", access.project_label.as_str());
}

/// What the launcher says of itself, for the notification of a call: `goal` is the start of the goal
/// that its request has. A notification leaves warden, so the query and the body are not in
/// it.
pub(crate) fn notice(access: &CallAccess, goal: &str) -> String {
    let mut lines = Lines::of_launcher();
    project(access, &mut lines);
    lines.quote(GOAL, goal);
    let said: Vec<_> = lines
        .quoted()
        .map(|(label, value)| format!("{label}: {value}"))
        .collect();
    said.join("\n")
}

/// The lines of `call` and of the goal that its request has, as the approval page shows them.
pub(crate) fn page_lines(call: &Call, access: &CallAccess, goal: &Goal) -> Lines {
    let mut out = Lines::of_launcher();
    lines(call, access, &mut out);
    out.quote(GOAL, goal.as_str());
    out
}
