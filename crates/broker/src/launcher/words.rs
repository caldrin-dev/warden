//! What the owner is told of a call that a trusted app asked for. While the broker holds it,
//! [`told`] has all of it, for its approval page and an approver device alike. What its request
//! keeps, for lists and once it is over, never has a query or a body.

use maud::{Html, html};
use warden_broker_proto::Goal;
use warden_broker_proto::is_read_only;
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction, Shown};
use warden_broker_proto::operation::{Digest, method_line};

use crate::approver::display::{Line, Lines, READ_ONLY, launchers_heading, modify, plain};
use crate::requests::NOT_HELD;

#[cfg(test)]
mod tests;

/// What the parts of a call are called, wherever one is shown.
const PERMISSIONS: &str = "permissions";
const PROJECT: &str = "project";
const CALL: &str = "call";
const BODY: &str = "body";

/// What names the goal of a request that a launcher made: by it the owner tells the session that the
/// call is for.
const SESSION: &str = "session";

/// What a request of git that only reads is called.
const FETCH: &str = "git fetch";

/// The heading of the goal of a launcher's request, on every page.
pub(crate) fn session_heading() -> String {
    launchers_heading(SESSION)
}

/// What the call goes to.
pub(crate) fn subject(access: &CallAccess) -> String {
    let what = match &access.action {
        action @ CallAction::Github { .. } => format!("{} call on", action.provider_name()),
        CallAction::Fetch {} => format!("{FETCH} of"),
    };
    format!("{what} {}", access.repository)
}

/// The method and the path, for lists. A long path is shortened, and it says so.
pub(crate) fn short_line(access: &CallAccess) -> String {
    match &access.action {
        CallAction::Github { method, path, .. } => plain(&method_line(method, path)),
        CallAction::Fetch {} => FETCH.to_owned(),
    }
}

/// The call in one line, for lists and notifications.
pub(crate) fn summary(access: &CallAccess) -> String {
    match access.action {
        CallAction::Github { .. } => format!("{}: {}", subject(access), short_line(access)),
        CallAction::Fetch {} => subject(access),
    }
}

/// All that is known of the call once the broker does not hold it any more, for the details of a
/// card that names its app and its repository.
pub(crate) fn kept(access: &CallAccess) -> Html {
    let rest = match access.action {
        CallAction::Github { .. } => "Its query and its body are not kept.",
        CallAction::Fetch {} => "What it asked git for is not kept.",
    };
    details(access, None, rest)
}

/// What revoking the approved call does, if that is not what it does to a call that can change
/// something.
pub(crate) fn revoking(access: &CallAccess) -> Option<&'static str> {
    match access.action {
        CallAction::Github { .. } => None,
        CallAction::Fetch {} => Some(
            "Revoke ends the fetch, also while git answers. The launcher keeps what it already got \
             of the answer.",
        ),
    }
}

/// What the owner is told once the approved call is revoked, if that is not what is said of a call
/// that can change something.
pub(crate) fn revoked(access: &CallAccess) -> Option<&'static str> {
    match access.action {
        CallAction::Github { .. } => None,
        CallAction::Fetch {} => Some(
            "Revoked. The fetch is ended. The launcher keeps what it already got of the answer.",
        ),
    }
}

/// As [`kept`], for a call that waits. `held` is the call, unless the broker lost it.
pub(crate) fn waiting(access: &CallAccess, held: Option<&Call>) -> Html {
    let rest = match held {
        Some(Call::Github { .. }) => ON_ITS_PAGE,
        Some(Call::Fetch {}) => FETCH_ON_ITS_PAGE,
        None => NOT_HELD,
    };
    details(access, held, rest)
}

/// Where the owner sees the parts of a waiting call that a list leaves out.
const ON_ITS_PAGE: &str = "Review opens its page, with its query and what the launcher gave of \
                           its body.";

/// As [`ON_ITS_PAGE`], for a fetch.
const FETCH_ON_ITS_PAGE: &str = "Review opens its page, which says what Warden knows of it.";

/// What the request of the call keeps, and what became of the `rest` of it.
fn details(access: &CallAccess, held: Option<&Call>, rest: &str) -> Html {
    let call = match &access.action {
        CallAction::Github { method, path, .. } => format!("{method} {path}"),
        CallAction::Fetch {} => FETCH.to_owned(),
    };
    let call = Line::from_launcher(CALL, &call);
    let project = project(access);
    let permissions = if lost_body(access, held) {
        Line::said(UNCONFIRMED, &listed(access))
    } else {
        let (Permissions::Read(line) | Permissions::Claimed(line)) = permissions(access, held);
        line
    };
    html! {
        div.field {
            div { (call.heading()) " " code { bdi { (call.value) } } }
            div { (project.heading()) " " bdi.said { (project.value) } }
            div { (permissions.heading()) " " code { bdi { (permissions.value) } } }
            div { (rest) }
        }
    }
}

/// The permissions that a call needs, by who says so.
pub(crate) enum Permissions {
    /// Warden read them.
    Read(Line),
    /// Only the launcher says them.
    Claimed(Line),
}

fn permissions(access: &CallAccess, held: Option<&Call>) -> Permissions {
    let listed = listed(access);
    if claims_right(access, held) {
        Permissions::Claimed(Line::from_launcher(PERMISSIONS, &listed))
    } else {
        Permissions::Read(Line::said(PERMISSIONS, &listed))
    }
}

fn listed(access: &CallAccess) -> String {
    access.action.rights().replace(',', ", ")
}

fn project(access: &CallAccess) -> Line {
    Line::from_launcher(PROJECT, access.project_label.as_str())
}

/// Whether the launcher gave only the size and the hash of the body of `call`.
pub(crate) fn hides_body(call: &Call) -> bool {
    match call {
        Call::Github { body, .. } => body.bytes != 0 && body.text.is_none(),
        Call::Fetch {} => false,
    }
}

/// The path of every GraphQL call of GitHub's API. Its permissions are in its body, and those of any
/// other call in its method and its path.
const GRAPHQL: &str = "/graphql";

fn is_graphql(access: &CallAccess) -> bool {
    matches!(&access.action, CallAction::Github { path, .. } if path == GRAPHQL)
}

/// Whether only the launcher says which permissions the call `held` needs.
fn claims_right(access: &CallAccess, held: Option<&Call>) -> bool {
    is_graphql(access) && held.is_some_and(hides_body)
}

/// Whether the permissions cannot be read again, as the broker does not hold the call. Nothing says
/// then whether warden or only the launcher read them in its body.
fn lost_body(access: &CallAccess, held: Option<&Call>) -> bool {
    is_graphql(access) && held.is_none()
}

/// What the permissions of such a call are called.
const UNCONFIRMED: &str = "permissions (not confirmed here, as Warden does not keep the body)";

/// What such a call can do.
const UNKNOWN: &str = "May modify: not known without the body";

/// That the call can change something, and what: what its permissions let it write. One that has none
/// to write and is still no read can change something that they do not name, and so can one whose
/// permissions are only claimed. `held` is the call, if the broker holds it.
pub(crate) fn modifies(access: &CallAccess, held: Option<&Call>) -> Option<String> {
    if lost_body(access, held) {
        Some(UNKNOWN.to_owned())
    } else {
        modified(access, held).as_deref().map(modify)
    }
}

fn modified(access: &CallAccess, held: Option<&Call>) -> Option<String> {
    let (method, right) = match &access.action {
        CallAction::Github { method, right, .. } => (method, right),
        // No byte of a fetch that could do more is sent.
        CallAction::Fetch {} => return None,
    };
    let written: Vec<_> = right
        .split(',')
        .filter_map(|right| right.split_once(':'))
        .filter(|(_, level)| *level != "read")
        .map(|(name, _)| name.replace('_', " "))
        .collect();
    if claims_right(access, held) {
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
                            the body does is the launcher’s claim. Warden checks it before the \
                            call is sent.";

/// Of a GraphQL call, before the permissions that the launcher says it needs and after them.
const RIGHT_CLAIMED: [&str; 2] = [
    "The launcher did not give the body. What the call does, and that it needs ",
    ", is the launcher’s claim. Warden has not checked yet that this is in the repository above. \
     It checks both before the call is sent.",
];

/// Of a GraphQL call that changes something.
const NODE_UNCHECKED: &str = "The body names what the call changes by an ID. Warden has not \
                              checked yet that this is in the repository above. It does so before \
                              the call is sent.";

/// The body of a call that is not empty.
pub(crate) enum Body {
    /// The JSON that warden wrote when it read the call.
    Shown(Line),
    /// All that the launcher gave of it.
    Hidden(Unshown),
}

/// The size and the hash of a body, with warden's words between them.
pub(crate) struct Unshown {
    size: String,
    sha256: Digest,
}

impl Unshown {
    const BETWEEN: &str = "that this page cannot show, with the";
    const HASH: &str = "SHA-256";

    fn line(&self) -> Line {
        let Self { size, sha256 } = self;
        let said = format!("{size} {} {} {sha256}", Self::BETWEEN, Self::HASH);
        Line::from_launcher(BODY, &said)
    }

    /// The heading of [`Self::line`], and its value with only the size and the hash as code.
    pub(crate) fn parts(&self) -> (String, Html) {
        let value = html! {
            code { (self.size) } " " (Self::BETWEEN) " "
            span.nowrap { (Self::HASH) } " " code { (self.sha256) }
        };
        (self.line().heading(), value)
    }
}

fn body_of(body: &Shown) -> Option<Body> {
    match &body.text {
        Some(text) if !text.is_empty() => Some(Body::Shown(Line::json_from_launcher(BODY, text))),
        None if body.bytes != 0 => {
            let unit = if body.bytes == 1 { "byte" } else { "bytes" };
            Some(Body::Hidden(Unshown {
                size: format!("{} {unit}", body.bytes),
                sha256: body.sha256.clone(),
            }))
        }
        _ => None,
    }
}

/// What only the launcher says of a call whose body it did not give.
pub(crate) enum Warning {
    /// What the body does.
    Body(&'static str),
    /// What the call does and the permissions that it needs, which stand between the two.
    Permissions([&'static str; 2], String),
}

impl Warning {
    fn text(&self) -> String {
        match self {
            Self::Body(said) => (*said).to_owned(),
            Self::Permissions([before, after], claimed) => format!("{before}{claimed}{after}"),
        }
    }
}

/// All that a person is shown of a call. Warden's lines say only what it read or checked itself.
/// What the launcher wrote is under a label that says so.
pub(crate) struct Told {
    /// What the call can do.
    pub(crate) can: String,
    /// What only the launcher says of it.
    pub(crate) warning: Option<Warning>,
    /// What the owner has to know before anything else of a call whose content is on no page. An
    /// approval page has it in view beside its buttons.
    pub(crate) unseen: Option<&'static str>,
    pub(crate) permissions: Permissions,
    /// How warden knows the permissions, and what it does not know.
    pub(crate) details: Vec<&'static str>,
    pub(crate) project: Line,
    pub(crate) session: Line,
    /// The method, the path and the query.
    pub(crate) call: Line,
    pub(crate) body: Option<Body>,
}

impl Told {
    /// The lines of it for an approver device.
    pub(crate) fn write(&self, out: &mut Lines) {
        let Self {
            can,
            warning,
            unseen,
            permissions,
            details,
            project,
            session,
            call,
            body,
        } = self;
        out.say("can", can);
        if let Some(unseen) = unseen {
            out.say("detail", unseen);
        }
        if let Some(warning) = warning {
            out.say("warning", warning.text());
        }
        if let Permissions::Read(line) = permissions {
            out.push_said(line);
        }
        for detail in details {
            out.say("detail", detail);
        }
        // In the order of the approval page: the device signs over its text.
        for line in [call, session, project] {
            out.push_quoted(line);
        }
        match body {
            Some(Body::Shown(line)) => out.push_quoted(line),
            Some(Body::Hidden(unshown)) => out.push_quoted(&unshown.line()),
            None => {}
        }
        if let Permissions::Claimed(line) = permissions {
            out.push_quoted(line);
        }
    }
}

/// What is told of `call`, which its request stores as `access`. `goal` is that of its request, by
/// which the launcher names its session.
pub(crate) fn told(call: &Call, access: &CallAccess, goal: &Goal) -> Told {
    let (method, path, query, right, body) = match call {
        Call::Github {
            method,
            path,
            query,
            right,
            body,
        } => (method, path, query, right, body),
        Call::Fetch {} => return told_fetch(access, goal),
    };
    let can = modifies(access, Some(call)).unwrap_or_else(|| READ_ONLY.to_owned());
    let mut details = Vec::new();
    let permissions = permissions(access, Some(call));
    let warning = if let Permissions::Claimed(claimed) = &permissions {
        Some(Warning::Permissions(RIGHT_CLAIMED, claimed.value.clone()))
    } else {
        let hidden = hides_body(call);
        details.push(if hidden { READ_IN_ROUTE } else { READ_IN_CALL });
        let reads = right.split(',').all(|right| right.ends_with(":read"));
        if path == GRAPHQL && !reads {
            details.push(NODE_UNCHECKED);
        }
        hidden.then_some(Warning::Body(BODY_CLAIMED))
    };
    if body.bytes == 0 {
        details.push(NO_BODY);
    }
    let mark = if query.is_empty() { "" } else { "?" };
    Told {
        can,
        warning,
        unseen: None,
        permissions,
        details,
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Line::from_launcher(CALL, &format!("{method} {path}{mark}{query}")),
        body: body_of(body),
    }
}

/// Of a fetch, in short. It is two lines on the smallest phone, where no more fits above the call.
const FETCH_UNSEEN: &str = "What it asks git for is not shown. Warden checks that it only reads.";

/// Of a fetch. What it asks git for is no part of what the owner approves, and this says so.
const FETCH_DETAILS: [&str; 2] = [
    "This is one request of a git fetch: for the list of branches and tags, or for commits and \
     files. A whole fetch takes several.",
    "What this request asks git for is not shown here. It can be anything in this repository. \
     Warden checks that the request only reads before it is sent.",
];

fn told_fetch(access: &CallAccess, goal: &Goal) -> Told {
    Told {
        can: READ_ONLY.to_owned(),
        warning: None,
        unseen: Some(FETCH_UNSEEN),
        permissions: Permissions::Read(Line::said(PERMISSIONS, &listed(access))),
        details: FETCH_DETAILS.to_vec(),
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Line::from_launcher(CALL, FETCH),
        body: None,
    }
}

/// What the launcher says of itself, for the notification of a call: `goal` is the start of the goal
/// that its request has. A notification leaves warden, so the query and the body are not in
/// it.
pub(crate) fn notice(access: &CallAccess, goal: &str) -> String {
    let [project, session] = [project(access), Line::from_launcher(SESSION, goal)]
        .map(|line| format!("{}: {}", line.label, line.value));
    format!("{project}\n{session}")
}
