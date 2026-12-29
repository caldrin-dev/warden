//! What the owner is told of a call that a trusted app asked for. While the broker holds it,
//! [`told`] has all of it, for its approval page and an approver device alike. What its request
//! keeps, for lists and once it is over, never has a query or a body.

use maud::{Html, html};
use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction, Shown};
use warden_broker_proto::operation::{Digest, method_line};
use warden_broker_proto::{is_read_only, modifying_methods};

use crate::approval::words::{ONE_CALL, SSH_MODIFIES};
use crate::approver::display::{Line, Lines, READ_ONLY, launchers_heading, modify, plain};
use crate::requests::NOT_HELD;
use crate::requests::call_outcome::COMPLETED;
use crate::upstream::git::is_no_commit;

mod commit;
mod outcome;
mod rule;
mod service;
mod ssh;

pub(crate) use commit::{Block, Commit, Message};
pub(crate) use outcome::{
    CALL_NOT_PREPARED, READY_UNREAD, UNANSWERED_CALL, Unanswered, and_ask_again, has_status,
    not_prepared, not_sent, nothing, unanswered, uncertain,
};
pub(crate) use rule::{
    APP_REMOVED, NEW_KEY_GETS_NOTHING, NO_RULE_UNSHOWN, REMOVED_APP_GETS_NOTHING, RULE_OR_ASKED,
    RuleNote, SAVED_WITH_A_CALL, approves_now, reach_name, rule_does, rule_lets, rule_limits,
    rule_note,
};

#[cfg(test)]
mod tests;

/// What the parts of a call are called, wherever one is shown.
const PERMISSIONS: &str = "permissions";
const PROJECT: &str = "project";
const CALL: &str = "call";
const BODY: &str = "body";

/// Where a call goes that is not one to GitHub. No launcher says it.
const ADDRESS: &str = "address";

/// What names the goal of a request that a launcher made: by it the owner tells the session that the
/// call is for.
const SESSION: &str = "session";

/// What a request of git that only reads is called.
const FETCH: &str = "git fetch";

/// What the request for the branches is called with which a push begins.
const PUSH_REFS: &str = "list of branches for a git push";

/// What a push is called, before the name of its branch.
const PUSH: &str = "git push";

/// What History says of a call that was answered with success. Git says only inside its answer to a
/// push whether it took it.
pub(crate) const fn answered(access: &CallAccess) -> &'static str {
    match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Api { .. }
        | CallAction::Ssh { .. } => COMPLETED,
        CallAction::Commit {} => commit::SIGNED,
        CallAction::Push { .. } => {
            "Git answered. Warden does not read whether it took the push: look at the branch."
        }
    }
}

/// How much approving the call allows.
pub(crate) const fn extent(access: &CallAccess) -> &'static str {
    match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => ONE_CALL,
        CallAction::Ssh { .. } => ssh::ONE_COMMAND,
        CallAction::Commit {} => commit::ONE_SIGNATURE,
    }
}

/// The heading of the goal of a launcher's request, on every page.
pub(crate) fn session_heading() -> String {
    launchers_heading(SESSION)
}

/// What the call goes to.
pub(crate) fn subject(access: &CallAccess) -> String {
    let what = match &access.action {
        action @ CallAction::Github { .. } => format!("{} call on", action.provider_name()),
        CallAction::Fetch {} => format!("{FETCH} of"),
        CallAction::PushRefs {} => format!("{PUSH_REFS} to"),
        CallAction::Push { .. } => format!("{PUSH} to"),
        CallAction::Api { service, .. } => format!("{service} call for"),
        CallAction::Ssh { target, user } => format!("SSH command on {target} as {user} for"),
        CallAction::Commit {} => format!("{} for", commit::SIGNATURE),
    };
    format!("{what} {}", access.repository)
}

/// The method and the path, for lists, after the name of a service. A long path is shortened, and
/// it says so.
pub(crate) fn short_line(access: &CallAccess) -> String {
    match &access.action {
        CallAction::Github { method, path, .. } => plain(&method_line(method, path)),
        CallAction::Fetch {} => FETCH.to_owned(),
        CallAction::PushRefs {} => PUSH_REFS.to_owned(),
        CallAction::Push { branch } => plain(&method_line(PUSH, branch)),
        CallAction::Api {
            service,
            method,
            path,
        } => plain(&format!("{service}: {}", method_line(method, path))),
        CallAction::Ssh { .. } | CallAction::Commit {} => whole_line(access),
    }
}

/// The call in one line, for lists and notifications.
pub(crate) fn summary(access: &CallAccess) -> String {
    match &access.action {
        CallAction::Github { .. } => format!("{}: {}", subject(access), short_line(access)),
        CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Ssh { .. }
        | CallAction::Commit {} => subject(access),
        CallAction::Push { branch } => {
            format!(
                "{}, {}",
                subject(access),
                plain(&method_line("branch", branch))
            )
        }
        CallAction::Api { method, path, .. } => {
            format!("{}: {}", subject(access), plain(&method_line(method, path)))
        }
    }
}

/// All that is known of the call once the broker does not hold it any more, for the details of a
/// card that names its app and its repository.
pub(crate) fn kept(access: &CallAccess) -> Html {
    let rest = match access.action {
        CallAction::Github { .. } => "Its query and its body are not kept.",
        CallAction::Fetch {} => "What it asked git for is not kept.",
        CallAction::PushRefs {} => "The list is not kept.",
        CallAction::Push { .. } => "Its commits and the size of its pack are not kept.",
        CallAction::Api { .. } => "Its query, its headers and its body are not kept.",
        CallAction::Ssh { .. } => "Its command and its input are not kept.",
        CallAction::Commit {} => "The commit and its signature are not kept.",
    };
    details(access, None, rest)
}

/// What revoking the approved call does, if that is not what it does to a call of GitHub's API.
pub(crate) fn revoking(access: &CallAccess) -> Option<&'static str> {
    match access.action {
        CallAction::Github { .. } => None,
        CallAction::Api { .. } => Some(
            "Revoke stops the call if it is not sent yet. One that was sent may still be carried \
             out by the service.",
        ),
        CallAction::Ssh { .. } => Some(ssh::REVOKING),
        CallAction::Commit {} => Some(commit::REVOKING),
        CallAction::Fetch {} => Some(
            "Revoke ends the fetch, also while git answers. The launcher keeps what it already got \
             of the answer.",
        ),
        CallAction::PushRefs {} => Some(
            "Revoke ends this request, which changes nothing. The launcher keeps what it already \
             got of the list.",
        ),
        CallAction::Push { .. } => Some(
            "Revoke stops the push if it is not sent yet. One that was sent may still update the \
             branch.",
        ),
    }
}

/// What the owner is told once the approved call is revoked, if that is not what is said of a call
/// of GitHub's API.
pub(crate) fn revoked(access: &CallAccess) -> Option<&'static str> {
    match access.action {
        CallAction::Github { .. } => None,
        CallAction::Api { .. } => {
            Some("Revoked. If the call was already sent, the service may have carried it out.")
        }
        CallAction::Ssh { .. } => Some(ssh::REVOKED),
        CallAction::Commit {} => Some(commit::REVOKED),
        CallAction::Fetch {} => Some(
            "Revoked. The fetch is ended. The launcher keeps what it already got of the answer.",
        ),
        CallAction::PushRefs {} => Some(
            "Revoked. The request is ended. The launcher keeps what it already got of the list.",
        ),
        CallAction::Push { .. } => {
            Some("Revoked. If the push was already sent, the branch may have been updated.")
        }
    }
}

/// As [`kept`], for a call that waits. `held` is the call, unless the broker lost it.
pub(crate) fn waiting(access: &CallAccess, held: Option<&Call>) -> Html {
    let rest = match held {
        Some(Call::Github { .. }) => ON_ITS_PAGE,
        Some(Call::Fetch {} | Call::PushRefs {}) => FETCH_ON_ITS_PAGE,
        Some(Call::Push { .. }) => PUSH_ON_ITS_PAGE,
        Some(Call::Api { .. }) => SERVICE_ON_ITS_PAGE,
        Some(Call::Ssh { .. }) => COMMAND_ON_ITS_PAGE,
        Some(Call::Commit { .. }) => COMMIT_ON_ITS_PAGE,
        None => NOT_HELD,
    };
    details(access, held, rest)
}

/// As [`ON_ITS_PAGE`], for a command over SSH.
const COMMAND_ON_ITS_PAGE: &str = "Review opens its page, with all of the command and what the \
                                   launcher gave of its input.";

/// As [`ON_ITS_PAGE`], for a signature.
const COMMIT_ON_ITS_PAGE: &str =
    "Review opens its page, with what the launcher gave of the commit.";

/// As [`ON_ITS_PAGE`], for a call to a service.
const SERVICE_ON_ITS_PAGE: &str = "Review opens its page, with its query, its headers and what the \
                                   launcher gave of its body.";

/// Where the owner sees the parts of a waiting call that a list leaves out.
const ON_ITS_PAGE: &str = "Review opens its page, with its query and what the launcher gave of \
                           its body.";

/// As [`ON_ITS_PAGE`], for a fetch.
const FETCH_ON_ITS_PAGE: &str = "Review opens its page, which says what Warden knows of it.";

/// As [`ON_ITS_PAGE`], for a push.
const PUSH_ON_ITS_PAGE: &str = "Review opens its page, with its commits and the size of its pack.";

/// What the request of the call keeps, and what became of the `rest` of it.
fn details(access: &CallAccess, held: Option<&Call>, rest: &str) -> Html {
    let call = match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => Some(Line::from_launcher(CALL, &whole_line(access))),
        // All that is kept of a command or a signature is its access, which has a line of its own
        // below.
        CallAction::Ssh { .. } | CallAction::Commit {} => None,
    };
    let project = project(access);
    let permissions = if lost_body(access, held) {
        Line::said(UNCONFIRMED, &listed(access))
    } else {
        let (Permissions::Read(line) | Permissions::Claimed(line)) = permissions(access, held);
        line
    };
    html! {
        div.field {
            @if let Some(call) = call {
                div { (call.heading()) " " code { bdi { (call.value) } } }
            }
            div { (project.heading()) " " bdi.said { (project.value) } }
            div { (permissions.heading()) " " code { bdi { (permissions.value) } } }
            div { (rest) }
        }
    }
}

/// [`short_line`] with all of a long path or branch.
fn whole_line(access: &CallAccess) -> String {
    match &access.action {
        CallAction::Github { method, path, .. } => format!("{method} {path}"),
        CallAction::Fetch {} => FETCH.to_owned(),
        CallAction::PushRefs {} => PUSH_REFS.to_owned(),
        CallAction::Push { branch } => format!("{PUSH} {branch}"),
        CallAction::Api {
            service,
            method,
            path,
        } => format!("{service}: {method} {path}"),
        CallAction::Ssh { target, user } => format!("ssh {user}@{target}"),
        CallAction::Commit {} => commit::SIGNATURE.to_owned(),
    }
}

/// The permissions that a call needs, by who says so. For a service it is whose credential the call
/// gets.
pub(crate) enum Permissions {
    /// Warden read them.
    Read(Line),
    /// Only the launcher says them.
    Claimed(Line),
}

fn permissions(access: &CallAccess, held: Option<&Call>) -> Permissions {
    match &access.action {
        CallAction::Github { .. } if claims_right(access, held) => {
            Permissions::Claimed(Line::from_launcher(PERMISSIONS, &listed(access)))
        }
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => Permissions::Read(Line::said(PERMISSIONS, &listed(access))),
        CallAction::Api { service, .. } => {
            Permissions::Read(Line::said(service::CREDENTIAL, service.as_str()))
        }
        CallAction::Ssh { .. } | CallAction::Commit {} => {
            Permissions::Read(Line::said(ssh::ACCESS, &whole_line(access)))
        }
    }
}

/// The GitHub permissions that the call needs.
fn listed(access: &CallAccess) -> String {
    let rights = access.action.rights().unwrap_or_default();
    rights.replace(',', ", ")
}

pub(crate) fn project(access: &CallAccess) -> Line {
    Line::from_launcher(PROJECT, access.project_label.as_str())
}

/// Whether the launcher gave only the size and the hash of `body`, which is not empty.
fn is_hidden(body: &Shown) -> bool {
    body.bytes != 0 && body.text.is_none()
}

/// Whether the launcher gave only the size and the hash of the body of `call`, of the input of a
/// command or of a commit.
pub(crate) fn hides_body(call: &Call) -> bool {
    match call {
        Call::Github { body, .. }
        | Call::Api { body, .. }
        | Call::Ssh { stdin: body, .. }
        | Call::Commit { object: body } => is_hidden(body),
        // Warden checks all that the owner approves of a push, and says that the commits are not
        // shown.
        Call::Fetch {} | Call::PushRefs {} | Call::Push { .. } => false,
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

/// That the call can do more than read, and what: have a commit signed, or change what its
/// permissions let it write. One that has none
/// to write and is still no read can change something that they do not name, and so can one whose
/// permissions are only claimed. `held` is the call, if the broker holds it.
pub(crate) fn modifies(access: &CallAccess, held: Option<&Call>) -> Option<String> {
    if lost_body(access, held) {
        Some(UNKNOWN.to_owned())
    } else {
        modified(access, held)
    }
}

fn modified(access: &CallAccess, held: Option<&Call>) -> Option<String> {
    let (method, right) = match &access.action {
        CallAction::Github { method, right, .. } => (method, right),
        // No byte of these that could do more is sent.
        CallAction::Fetch {} | CallAction::PushRefs {} => return None,
        CallAction::Push { branch } => return Some(modify(&format!("branch {branch}"))),
        // By the rule for the API calls of an agent.
        CallAction::Api { method, .. } => {
            let changing = modifying_methods(std::slice::from_ref(method));
            return (!changing.is_empty()).then(|| modify(&changing.join(", ")));
        }
        // As for the SSH access of an agent: a command can do anything.
        CallAction::Ssh { .. } => return Some(modify(SSH_MODIFIES)),
        CallAction::Commit {} => return Some(commit::CAN_SIGN.to_owned()),
    };
    let written: Vec<_> = right
        .split(',')
        .filter_map(|right| right.split_once(':'))
        .filter(|(_, level)| *level != "read")
        .map(|(name, _)| name.replace('_', " "))
        .collect();
    if claims_right(access, held) {
        Some(modify(UNVERIFIED))
    } else if !written.is_empty() {
        Some(modify(&written.join(", ")))
    } else if is_read_only(std::slice::from_ref(method)) {
        None
    } else {
        Some(modify(UNVERIFIED))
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
    /// The JSON that warden wrote when it read a call of GitHub, or the text for a service.
    Shown(Line),
    /// All that the launcher gave of it.
    Hidden(Unshown),
}

/// A size that a person can read, with the exact one beside it. Its decimal is cut, not rounded, so
/// that it never names the next unit.
fn size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    let (unit, name) = match bytes {
        1 => return "1 byte".to_owned(),
        ..KIB => return format!("{bytes} bytes"),
        KIB..MIB => (KIB, "KiB"),
        MIB.. => (MIB, "MiB"),
    };
    let (whole, tenths) = (bytes / unit, bytes % unit * 10 / unit);
    if tenths == 0 {
        format!("{whole} {name} ({bytes} bytes)")
    } else {
        format!("{whole}.{tenths} {name} ({bytes} bytes)")
    }
}

/// The size and the hash of a body, with warden's words between them.
pub(crate) struct Unshown {
    /// What the launcher calls it.
    what: &'static str,
    size: String,
    sha256: Digest,
}

impl Unshown {
    /// It may be that the page cannot show it, or that the launcher left out what it could show.
    const BETWEEN: &str = "not shown here, with the";
    const HASH: &str = "SHA-256";

    fn of(what: &'static str, shown: &Shown) -> Self {
        Self {
            what,
            size: size(shown.bytes),
            sha256: shown.sha256.clone(),
        }
    }

    fn line(&self) -> Line {
        let Self { size, sha256, .. } = self;
        let said = format!("{size}, {} {} {sha256}", Self::BETWEEN, Self::HASH);
        Line::from_launcher(self.what, &said)
    }

    /// The heading of [`Self::line`], and its value with only the size and the hash as code.
    pub(crate) fn parts(&self) -> (String, Html) {
        let value = html! {
            code { (self.size) } ", " (Self::BETWEEN) " "
            span.nowrap { (Self::HASH) } " " code { (self.sha256) }
        };
        (self.line().heading(), value)
    }
}

/// What is told of `body`, which the launcher calls `what`, and a text of which `line` makes a line.
fn body_of(what: &'static str, body: &Shown, line: fn(&str, &str) -> Line) -> Option<Body> {
    match &body.text {
        Some(text) if !text.is_empty() => Some(Body::Shown(line(what, text))),
        None if body.bytes != 0 => Some(Body::Hidden(Unshown::of(what, body))),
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
    /// What the owner has to know before anything else. Of a request of git: that its content is on no
    /// page, or that it is not the push itself. Of a command: where and as whom it runs. Of a commit:
    /// that nobody checks what it changes. An approval page has it in view beside its buttons.
    pub(crate) unseen: Option<String>,
    pub(crate) permissions: Permissions,
    /// The scheme and the host of a service, the host and the port of an SSH target, or the
    /// fingerprint of the key that signs, which warden read in its own configuration.
    pub(crate) address: Option<Line>,
    /// How warden knows the permissions, and what it does not know.
    pub(crate) details: Vec<&'static str>,
    pub(crate) project: Line,
    pub(crate) session: Line,
    /// The method, the path and the query, or what is asked of git, or all of a command. `None` for a
    /// commit, which `commit` has. Of one that was not given, `body` has all that the launcher said.
    pub(crate) call: Option<Line>,
    pub(crate) commit: Option<Commit>,
    /// Between which commits a push moves its branch.
    pub(crate) commits: Vec<Line>,
    /// Each header that a service gets from the launcher.
    pub(crate) headers: Vec<Line>,
    /// The body, the pack of a push, the input of a command or a commit that was not given.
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
            address,
            details,
            project,
            session,
            call,
            commit,
            commits,
            headers,
            body,
        } = self;
        out.say("can", can);
        if let Some(unseen) = unseen {
            out.say("detail", unseen);
        }
        if let Some(warning) = warning {
            out.say("warning", warning.text());
        }
        if let Some(commit) = commit {
            commit.say(out);
        }
        if let Permissions::Read(line) = permissions {
            out.push_said(line);
        }
        if let Some(line) = address {
            out.push_said(line);
        }
        for detail in details {
            out.say("detail", detail);
        }
        // In the order of the approval page: the device signs over its text.
        if let Some(commit) = commit {
            commit.quote(out);
        }
        let named = call.iter().chain([session, project]);
        for line in named.chain(commits).chain(headers) {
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
        if let Some(commit) = commit {
            commit.quote_details(out);
        }
    }
}

/// What is told of `call`, which its request stores as `access` and which goes to `address`, if it
/// has one, or is signed for `signer` with the key that `address` is the fingerprint of. `goal` is
/// that of its request, by which the launcher names its session.
pub(crate) fn told(
    call: &Call,
    address: Option<&str>,
    signer: Option<&str>,
    access: &CallAccess,
    goal: &Goal,
) -> Told {
    let (method, path, query, right, body) = match call {
        Call::Github {
            method,
            path,
            query,
            right,
            body,
        } => (method, path, query, right, body),
        Call::Fetch {} => return told_git(access, goal, FETCH_UNSEEN, &FETCH_DETAILS),
        Call::PushRefs {} => return told_git(access, goal, PUSH_REFS_ONLY, &PUSH_REFS_DETAILS),
        Call::Api {
            query,
            headers,
            body,
            ..
        } => return service::told(call, address, access, goal, (query, headers, body)),
        Call::Ssh {
            target,
            user,
            command,
            stdin,
        } => return ssh::told((target, user), address, access, goal, (command, stdin)),
        Call::Commit { object } => return commit::told(object, (address, signer), access, goal),
        Call::Push { old, new, pack, .. } => {
            let (old, details): (_, &[_]) = if is_no_commit(old) {
                (NO_COMMIT, &[PUSH_CREATES, PUSH_CHECKED])
            } else {
                (old, &[PUSH_MOVES, PUSH_REMOVES, PUSH_CHECKED])
            };
            return Told {
                commits: vec![
                    Line::from_launcher(OLD_COMMIT, old),
                    Line::from_launcher(NEW_COMMIT, new),
                ],
                body: Some(Body::Hidden(Unshown::of(PACK, pack))),
                ..told_git(access, goal, PUSH_UNSEEN, details)
            };
        }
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
        address: None,
        details,
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Some(Line::from_launcher(
            CALL,
            &format!("{method} {path}{mark}{query}"),
        )),
        commit: None,
        commits: Vec::new(),
        headers: Vec::new(),
        body: body_of(BODY, body, Line::json_from_launcher),
    }
}

/// What the parts of a push are called.
const OLD_COMMIT: &str = "old commit";
const NEW_COMMIT: &str = "new commit";
const PACK: &str = "pack";

/// The old commit of a branch that a push creates.
const NO_COMMIT: &str = "none, as the push creates the branch";

/// Of a push, in short. Like that of a fetch it is in view beside the buttons.
const PUSH_UNSEEN: &str = "This is a git push. What its commits contain is not shown.";

const PUSH_CHECKED: &str = "Before it is sent, Warden checks that the push changes only this \
                            branch, between these two commits, and that its pack has this size and \
                            SHA-256. Warden does not read the commits.";

/// When a push that moves a branch is sent.
const PUSH_MOVES: &str = "Warden sends the push once, and only if the branch is still at the old \
                          commit, GitHub has no protection or rule for it, and it is not the \
                          default branch.";

/// What a push that moves a branch can do beside adding to it. Whether git was told to force it is
/// not in its bytes.
const PUSH_REMOVES: &str = "It can also remove commits from the branch: Warden does not check that \
                            the new commit follows the old one.";

/// When one that creates a branch is sent.
const PUSH_CREATES: &str = "Warden sends the push once, and only if the branch does not exist yet, \
                            GitHub has no rule for it, and it is not the default branch.";

/// Of the request for the branches, in short.
const PUSH_REFS_ONLY: &str = "It only lists the branches and tags. The push itself needs its own \
                              approval.";

const PUSH_REFS_DETAILS: [&str; 2] = [
    "This is the first request of a git push: for the list of branches and tags. It changes \
     nothing.",
    "GitHub gives this list only to a token that may write. Warden uses the token for this request \
     alone, and the launcher never gets it.",
];

/// Of a fetch, in short. It is two lines on the smallest phone, where no more fits above the call.
const FETCH_UNSEEN: &str = "What it asks git for is not shown. Warden checks that it only reads.";

/// Of a fetch. What it asks git for is no part of what the owner approves, and this says so.
const FETCH_DETAILS: [&str; 2] = [
    "This is one request of a git fetch: for the list of branches and tags, or for commits and \
     files. A whole fetch takes several.",
    "What this request asks git for is not shown here. It can be anything in this repository. \
     Warden checks that the request only reads before it is sent.",
];

/// What is told of a request of git, of which `unseen` comes first and `details` last.
fn told_git(
    access: &CallAccess,
    goal: &Goal,
    unseen: &'static str,
    details: &[&'static str],
) -> Told {
    Told {
        commit: None,
        can: modifies(access, None).unwrap_or_else(|| READ_ONLY.to_owned()),
        warning: None,
        unseen: Some(unseen.to_owned()),
        permissions: Permissions::Read(Line::said(PERMISSIONS, &listed(access))),
        address: None,
        details: details.to_vec(),
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Some(Line::from_launcher(CALL, &whole_line(access))),
        commits: Vec::new(),
        headers: Vec::new(),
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
