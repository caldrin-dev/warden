//! What the owner is told of a command over SSH, before it runs: all of it, and all that it gets as
//! its input, or the size and the hash of an input that the launcher did not give.

use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{CallAccess, Shown};
use warden_broker_proto::{TargetName, UnixUser};

use super::{
    ADDRESS, Line, SESSION, SSH_MODIFIES, Told, Unanswered, Warning, body_of, is_hidden, modify,
    permissions, project,
};

/// The account in which the command runs.
pub(super) const ACCESS: &str = "access";

/// How much approving it allows.
pub(super) const ONE_COMMAND: &str = "One command";

/// What runs.
const COMMAND: &str = "command";

/// What the command reads.
const INPUT: &str = "input";

/// What warden does once the command is approved.
pub(super) const SENT: &str = "Warden connects once, only to this address, and only if the host has a key that \
                    Warden’s own configuration has for it. Warden logs in for this command alone. \
                    The launcher never gets the login.";

/// As [`SENT`], of the commands that a rule covers.
pub(super) const SENT_EACH: &str = "Warden connects only to this address, and only if the host has a \
                                    key that Warden’s own configuration has for it. Warden logs in \
                                    for one command at a time. The launcher never gets the login.";

/// The start of what is said, in short, of what a command does, before where it runs.
pub(super) const RUNS_ON: &str = "This runs a command on ";

/// As [`RUNS_ON`], of a command that only was asked for.
pub(super) const ASKED_ON: &str = "This asked to run a command on ";

const RUNS: &str = "The command can do all that this user may do there. It can go on running on the \
                    target after its connection is closed, and what it starts can go on after it \
                    ends.";

const NO_INPUT: &str = "The command gets no input.";

/// Of a command whose input only the launcher knows.
const INPUT_CLAIMED: &str = "The launcher did not give the input of the command, only its size and \
                             its hash. The input can decide what the command does.";
const INPUT_CHECKED: &str = "Before the command runs, Warden checks that the input has this size \
                             and hash, and nothing else of it.";

/// What revoking the approved command does. Nothing signals a command that runs: closing its
/// connection takes away its input and output, and many programs do not end by that.
pub(super) const REVOKING: &str = "Revoke stops the command if it has not started yet. Otherwise it \
                                   only closes its connection: the command can go on running on the \
                                   target, and what it did stays done.";

/// What the owner is told once it is revoked.
pub(super) const REVOKED: &str = "Revoked. If the command had already started, it may have changed \
                                  something, and it can go on running on the target.";

/// What Access and History say of one that has no exit status.
pub(super) const UNANSWERED: Unanswered = Unanswered {
    ready: "Approved, not started yet",
    lapsed: "it was approved, and not started in time",
    what: "Command",
    // Warden logs in first.
    under_way: "under way, no answer yet",
    doubt: "it may have run, and can still be running on the target",
    never: "Never started",
    not_yet: "Not started yet",
};

/// What the app is told of one that has no exit status.
pub(super) const UNCERTAIN: &str = "warden does not know what became of this command, or it gave \
                                    more than 4 MiB of output: it may have run, and can still be \
                                    running on the target. Never send it again: look at the target \
                                    first";

/// Of one that one of warden's checks refused, or that warden could not prepare.
pub(super) const NOT_PREPARED: &str = "The command never started: one of warden's checks refused \
                                       it, or warden could not prepare it. Nothing was changed.";

/// Of one for which warden could not log in to `target`.
pub(super) fn no_login(target: &TargetName) -> String {
    format!("The command never started: warden could not log in to {target}. Nothing was changed.")
}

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
        commit: None,
        can: modify(SSH_MODIFIES),
        warning: is_hidden(stdin).then_some(Warning::of_body(INPUT_CLAIMED, INPUT_CHECKED)),
        unseen: Some(format!("{RUNS_ON}{target} as the user {user}.")),
        permissions: permissions(access, None),
        address: address.map(|address| Line::said(ADDRESS, address)),
        details,
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Some(Line::from_launcher(COMMAND, command)),
        commits: Vec::new(),
        headers: Vec::new(),
        body: body_of(INPUT, stdin, Line::from_launcher),
    }
}
