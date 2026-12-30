//! What the owner is told of one request of git: a fetch, a push, or the list of branches before one.

use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{CallAccess, Shown};

use super::{
    Body, CALL, Line, PERMISSIONS, Permissions, READ_ONLY, SESSION, Told, Unshown, listed,
    modifies, project, whole_line,
};
use crate::upstream::git::is_no_commit;

/// What the parts of a push are called.
const OLD_COMMIT: &str = "old commit";
const NEW_COMMIT: &str = "new commit";
const PACK: &str = "pack";

/// The old commit of a branch that a push creates.
const NO_COMMIT: &str = "none, as the push creates the branch";

/// Of a push, in short. Like that of a fetch it is in view beside the buttons.
const PUSH_UNSEEN: &str = "This is a git push. What its commits contain is not shown.";

pub(super) const PUSH_CHECKED: &str = "Before it is sent, Warden checks that the push changes only \
                                       this branch, between these two commits, and that its pack \
                                       has this size and SHA-256. Warden does not read the commits.";

/// As [`PUSH_CHECKED`], of the pushes that a rule covers.
pub(super) const PUSH_CHECKED_EACH: &str = "Before Warden sends a push, it checks that the push \
                                            changes only its branch, between its two commits, and \
                                            that its pack has the stated size and SHA-256. Warden \
                                            does not read the commits.";

/// When a push that moves a branch is sent.
pub(super) const PUSH_MOVES: &str = "Warden sends the push once, and only if the branch is still \
                                     at the old commit, GitHub has no protection or rule for it, \
                                     and it is not the default branch.";

/// As [`PUSH_MOVES`], of the pushes that a rule covers.
pub(super) const PUSH_MOVES_EACH: &str = "Warden sends a push only if its branch is still at the old \
                                          commit that the push names, GitHub has no protection or \
                                          rule for the branch, and it is not the default branch.";

/// What a push that moves a branch can do beside adding to it. Whether git was told to force it is
/// not in its bytes.
const PUSH_REMOVES: &str = "It can also remove commits from the branch: Warden does not check that \
                            the new commit follows the old one.";

/// When one that creates a branch is sent.
pub(super) const PUSH_CREATES: &str = "Warden sends the push once, and only if the branch does not \
                                       exist yet, GitHub has no rule for it, and it is not the \
                                       default branch.";

/// As [`PUSH_CREATES`], of the pushes that a rule covers.
pub(super) const PUSH_CREATES_EACH: &str = "Warden sends a push that creates a branch only if the \
                                            branch does not exist yet, GitHub has no rule for it, \
                                            and it is not the default branch.";

/// Of the request for the branches, in short.
const PUSH_REFS_ONLY: &str = "It only lists the branches and tags. The push itself \
                                         needs its own approval.";

/// What the list of branches before a push takes, and who has the token for it.
pub(super) const PUSH_REFS_TOKEN: &str = "GitHub gives this list only to a token that may write. \
                                          Warden uses the token for this request alone, and the \
                                          launcher never gets it.";

/// As [`PUSH_REFS_TOKEN`], of the lists that a rule covers.
pub(super) const PUSH_REFS_TOKEN_EACH: &str = "GitHub gives this list only to a token that may \
                                               write. Warden uses such a token for one request \
                                               alone, and the launcher never gets it.";

const PUSH_REFS_DETAILS: [&str; 2] = [
    "This is the first request of a git push: for the list of branches and tags. It changes \
     nothing.",
    PUSH_REFS_TOKEN,
];

/// Of a fetch, in short. It is two lines on the smallest phone, where no more fits above the call.
pub(super) const FETCH_UNSEEN: &str =
    "What it asks git for is not shown. Warden checks that it only reads.";

/// As [`FETCH_UNSEEN`], of the fetches that a rule covers.
pub(super) const FETCH_UNSEEN_EACH: &str =
    "What a fetch asks git for is not shown. Warden checks that each only reads.";

/// What a fetch asks for, which the owner does not see, and what warden checks of it.
pub(super) const FETCH_ASKS: &str = "What this request asks git for is not shown here. It can be \
                                     anything in this repository. Warden checks that the request \
                                     only reads before it is sent.";

/// As [`FETCH_ASKS`], of the fetches that a rule covers.
pub(super) const FETCH_ASKS_EACH: &str = "What such a request asks git for is not shown here. It \
                                          can be anything in this repository. Before Warden sends \
                                          such a request, it checks that it only reads.";

/// Of a fetch. What it asks git for is no part of what the owner approves, and this says so.
const FETCH_DETAILS: [&str; 2] = [
    "This is one request of a git fetch: for the list of branches and tags, or for commits and \
     files. A whole fetch takes several.",
    FETCH_ASKS,
];

/// What is told of a fetch.
pub(super) fn fetch(access: &CallAccess, goal: &Goal) -> Told {
    told(access, goal, FETCH_UNSEEN, &FETCH_DETAILS)
}

/// What is told of the request for the branches before a push.
pub(super) fn push_refs(access: &CallAccess, goal: &Goal) -> Told {
    told(access, goal, PUSH_REFS_ONLY, &PUSH_REFS_DETAILS)
}

/// What is told of a push of `pack` that moves its branch from the commit `old` to `new`.
pub(super) fn push(
    access: &CallAccess,
    goal: &Goal,
    (old, new): (&str, &str),
    pack: &Shown,
) -> Told {
    let (old, details): (_, &[_]) = if is_no_commit(old) {
        (NO_COMMIT, &[PUSH_CREATES, PUSH_CHECKED])
    } else {
        (old, &[PUSH_MOVES, PUSH_REMOVES, PUSH_CHECKED])
    };
    Told {
        commits: vec![
            Line::from_launcher(OLD_COMMIT, old),
            Line::from_launcher(NEW_COMMIT, new),
        ],
        body: Some(Body::Hidden(Unshown::of(PACK, pack))),
        ..told(access, goal, PUSH_UNSEEN, details)
    }
}

/// What is told of a request of git, of which `unseen` comes first and `details` last.
fn told(access: &CallAccess, goal: &Goal, unseen: &'static str, details: &[&'static str]) -> Told {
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
