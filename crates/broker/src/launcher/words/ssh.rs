//! What the owner is told of a command over SSH, before it runs: all of it, and all that it gets as
//! its input, or the size and the hash of an input that the launcher did not give.

use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{CallAccess, Shown};
use warden_broker_proto::{TargetName, UnixUser};

use super::{
    ADDRESS, Line, SESSION, SSH_MODIFIES, Told, Warning, body_of, is_hidden, modify, permissions,
    project,
};

/// The account in which the command runs.
pub(super) const ACCESS: &str = "access";

/// How much approving it allows.
pub(super) const ONE_COMMAND: &str = "One command";

/// What runs.
const COMMAND: &str = "command";

/// What the command reads.
const INPUT: &str = "input";

const SENT: &str = "Warden connects once, only to this address, and only if the host has a key that \
                    Warden’s own configuration has for it. Warden logs in for this command alone. \
                    The launcher never gets the login.";

const RUNS: &str = "The command can do all that this user may do there. What it starts can go on \
                    after it ends.";

const NO_INPUT: &str = "The command gets no input.";

/// Of a command whose input only the launcher knows.
const INPUT_CLAIMED: &str = "The launcher did not give the input of the command, only its size and \
                             its hash. The input can decide what the command does. Before the \
                             command runs, Warden checks that the input has this size and hash, and \
                             nothing else of it.";

/// What revoking the approved command does.
pub(super) const REVOKING: &str = "Revoke stops the command if it has not started yet, and otherwise \
                                   closes its connection. What it did stays done, and what it \
                                   started can go on.";

/// What the owner is told once it is revoked.
pub(super) const REVOKED: &str = "Revoked. If the command had already started, it may have changed \
                                  something, and what it started can go on.";

/// What is told of `command` with the input `stdin`, which runs on `target` as `user`, at `address`.
pub(super) fn told(
    (target, user): (&TargetName, &UnixUser),
    address: Option<&str>,
    access: &CallAccess,
    goal: &Goal,
    (command, stdin): (&str, &Shown),
) -> Told {
    let mut details = vec![SENT, RUNS];
    if stdin.bytes == 0 {
        details.push(NO_INPUT);
    }
    Told {
        can: modify(SSH_MODIFIES),
        warning: is_hidden(stdin).then_some(Warning::Body(INPUT_CLAIMED)),
        unseen: Some(format!(
            "This runs a command on {target} as the user {user}."
        )),
        permissions: permissions(access, None),
        address: address.map(|address| Line::said(ADDRESS, address)),
        details,
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Line::from_launcher(COMMAND, command),
        commits: Vec::new(),
        headers: Vec::new(),
        body: body_of(INPUT, stdin, Line::from_launcher),
    }
}
