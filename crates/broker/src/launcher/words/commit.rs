//! What the owner is told of a signature on a commit: the whole commit object, or its size and its
//! hash, and what a signature says and does not say.

use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{CallAccess, Shown};

use super::{Body, Line, SESSION, Told, Unanswered, Unshown, Warning, permissions, project};

/// What it is called in lists and notifications.
pub(super) const SIGNATURE: &str = "commit signature";

/// How much approving it allows.
pub(super) const ONE_SIGNATURE: &str = "One signature";

/// What it can do. Nothing outside of warden changes, but whoever has the signature can use it.
pub(super) const CAN_SIGN: &str = "Can sign one commit";

/// What is signed.
const COMMIT: &str = "commit";

/// By which key. No launcher says it.
const KEY: &str = "signing key";

/// In short: what is not checked, and that the repository in the title limits nothing.
const SIGNS: &str = "Warden signs this commit. It does not check what the commit changes, and the \
                     signature is valid in any repository.";

const MEANING: &str = "The signature says that this commit was signed with Warden’s key, not that \
                       anybody reviewed it. The commit names its files only by a hash, so they are \
                       not shown.";

const CLAIMS: &str = "The author, the committer and the message are what the launcher wrote. The \
                      commit does not say which repository it is for, so nothing ties the signature \
                      to the one that this request names.";

const ONCE: &str = "Warden checks that this is one commit and nothing else, and signs it once. The \
                    launcher gets the signature, never the key.";

/// Of a commit that has only its size and its hash here.
const OBJECT_CLAIMED: &str = "The launcher gave only the size and the hash of this commit, so its \
                              author and its message are not shown. Before Warden signs it, Warden \
                              checks that it is a commit with this size and hash, and nothing \
                              else of it.";

/// What revoking the approval does.
pub(super) const REVOKING: &str = "Revoke stops the signature if the launcher does not have it \
                                   yet. One that the launcher has stays valid.";

/// What the owner is told once it is revoked.
pub(super) const REVOKED: &str =
    "Revoked. If the launcher already has the signature, it stays valid.";

/// What History says of one that was given.
pub(super) const SIGNED: &str = "Warden signed the commit";

/// What Access and History say of one that was not. The launcher gets a signature only once the
/// ledger has it as completed.
pub(super) const UNANSWERED: Unanswered = Unanswered {
    ready: "Approved, not signed yet",
    lapsed: "it was approved, and not signed in time",
    what: "Signature",
    under_way: "under way",
    doubt: "warden may have signed the commit, but it did not give the signature to the launcher",
    never: "Never signed",
    not_yet: "Not signed yet",
};

/// What the app is told of one that it does not get, though the commit may have been signed.
pub(super) const UNCERTAIN: &str = "warden may have signed this commit, but it gives no signature: \
                                    the call was ended before that, or warden could not put the \
                                    signature on record. To ask again, use a new nonce";

/// Of one that one of warden's checks refused, or for which warden could not use its key.
pub(super) const NOT_SIGNED: &str = "The commit was not signed: one of warden's checks refused it, \
                                     or warden could not use its signing key.";

/// What is told of `object`, which is signed with the key that has this `fingerprint`.
pub(super) fn told(
    object: &Shown,
    fingerprint: Option<&str>,
    access: &CallAccess,
    goal: &Goal,
) -> Told {
    // An object always has bytes, so one without a text is hidden.
    let (call, warning, body) = match &object.text {
        Some(text) => (Some(Line::from_launcher(COMMIT, text)), None, None),
        // Warden's line of the access says that it is a signature, and the launcher said no more.
        None => (
            None,
            Some(Warning::Body(OBJECT_CLAIMED)),
            Some(Body::Hidden(Unshown::of(COMMIT, object))),
        ),
    };
    Told {
        can: CAN_SIGN.to_owned(),
        warning,
        unseen: Some(SIGNS.to_owned()),
        permissions: permissions(access, None),
        address: fingerprint.map(|fingerprint| Line::said(KEY, fingerprint)),
        details: vec![MEANING, CLAIMS, ONCE],
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call,
        commits: Vec::new(),
        headers: Vec::new(),
        body,
    }
}
