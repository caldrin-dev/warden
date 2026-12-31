//! What the owner is told of a signature on a commit: its message and who made it, to read, and all of
//! the commit object in the details, or its size and its hash, and what a signature says and does not
//! say.

use std::iter;

use jiff::Timestamp;
use jiff::tz::Offset;
use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{CallAccess, Shown};

use self::message::MESSAGE;
use super::{Body, Line, Lines, SESSION, Told, Unanswered, Unshown, Warning, permissions, project};
use crate::commit_signing::payload;

mod message;

pub(crate) use self::message::{Block, Message};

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
pub(super) const SIGNS: &str = "Warden signs this commit. It does not check what the commit changes, and the \
                     signature is valid in any repository.";

/// As [`SIGNS`], of a commit that no answer has signed.
pub(super) const UNSIGNED: &str = "Warden does not check what a commit changes, and a signature is \
                                   valid in any repository.";

pub(super) const MEANING: &str = "The signature says that this commit was signed with Warden’s key, not that \
                       anybody reviewed it. The commit names its files only by a hash, so they are \
                       not shown.";

/// As [`MEANING`], of the commits that a rule covers.
pub(super) const MEANING_EACH: &str = "A signature says that its commit was signed with Warden’s \
                                       key, not that anybody reviewed it. The commit names its \
                                       files only by a hash, so they are not shown.";

const CLAIMS: &str = "The author, the committer and the message are what the launcher wrote. The \
                      commit does not say which repository it is for, so nothing ties the signature \
                      to the one that this request names.";

/// What warden does once the signature is approved.
pub(super) const ONCE: &str = "Warden checks that this is one commit and nothing else, and signs it once. The \
                    launcher gets the signature, never the key.";

/// As [`ONCE`], of the commits that a rule covers.
pub(super) const EACH: &str = "Warden checks that each is one commit and nothing else before it \
                               signs it. The launcher gets the signature, never the key.";

/// Of a commit that has only its size and its hash here.
const OBJECT_CLAIMED: &str = "The launcher gave only the size and the hash of this commit, so its \
                              author and its message are not shown.";
const OBJECT_CHECKED: &str = "Before Warden signs it, Warden checks that it is a commit with this \
                              size and hash, and nothing else of it.";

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

/// Of a commit whose message is blank.
const NO_MESSAGE: &str = "No message";

/// Of one that follows no other.
const FIRST: &str = "The first commit of a history";

/// The header with which git writes a tag that a commit merged, and what is said of one with it.
const MERGED_TAG: &str = "mergetag";
const CARRIES_TAG: &str = "This commit carries the tag that it merged. It is in Details.";

/// Who wrote it, and who made the commit of it.
const AUTHOR: &str = "author";
const COMMITTER: &str = "committer";

/// The lines of a commit that no decision needs.
const TREE: &str = "tree";
const PARENT: &str = "parent";
const AUTHOR_DATE: &str = "author date";
const COMMITTER_DATE: &str = "committer date";

/// A commit that is shown, read by the parser of what is signed from the text of exactly the bytes
/// that are signed.
pub(crate) struct Commit {
    /// `None` if it is blank.
    pub(crate) message: Option<Message>,
    pub(crate) author: Line,
    /// The committer, if that is not the author.
    pub(crate) committer: Option<Line>,
    /// That its committer is not the one for whom warden signs, which comes before all of it.
    pub(crate) not_signer: Option<String>,
    /// What warden says of it after who made it: of its parents, and of a tag that it carries.
    pub(crate) notes: Vec<String>,
    /// Its other parts, which a page has only in its details.
    pub(crate) parts: Vec<Line>,
    /// All of it, with each line feed written out.
    pub(crate) whole: Line,
}

/// The name and the email address in the header `value`, and when that was.
fn who_and_when(value: &str) -> (&str, &str) {
    value
        .rfind('>')
        .and_then(|end| value.split_at_checked(end + 1))
        .map_or((value, ""), |(who, when)| (who, when.trim_start()))
}

/// The date that git wrote as `when`, seconds and an offset, as it was on the clock there. Without a
/// date for it, it stays as it is.
fn date(when: &str) -> String {
    let read = || {
        let (seconds, zone) = when.split_once(' ')?;
        let at = Timestamp::from_second(seconds.parse().ok()?).ok()?;
        let (sign, digits) = zone.split_at_checked(1)?;
        let (hours, minutes) = digits.split_at_checked(2)?;
        let ahead = hours.parse::<i32>().ok()? * 3600 + minutes.parse::<i32>().ok()? * 60;
        let offset = Offset::from_seconds(if sign == "-" { -ahead } else { ahead }).ok()?;
        let clock = offset.to_datetime(at).strftime("%Y-%m-%d %H:%M:%S");
        Some(format!("{clock} {zone}"))
    };
    read().unwrap_or_else(|| when.to_owned())
}

/// Each of the `headers`: its name, and its value without the space that git starts a further line of
/// it with.
fn each_header(headers: &str) -> Vec<(&str, String)> {
    let mut found: Vec<(&str, String)> = Vec::new();
    for line in headers.lines() {
        if let (Some(more), Some((_, value))) = (line.strip_prefix(' '), found.last_mut()) {
            value.push('\n');
            value.push_str(more);
        } else if let Some((name, value)) = line.split_once(' ') {
            found.push((name, value.to_owned()));
        }
    }
    found
}

impl Commit {
    /// The commit that `text` is, which warden signs for `signer`, if it knows who that is.
    fn of(text: &str, signer: Option<&str>) -> Option<Self> {
        let parsed = payload::parse(text.as_bytes()).ok()?;
        let (author, written) = who_and_when(&parsed.author);
        let (committer, made) = who_and_when(&parsed.committer);
        let mut notes = Vec::new();
        match parsed.parents.len() {
            0 => notes.push(FIRST.to_owned()),
            1 => {}
            merged => notes.push(format!("Merges {merged} commits")),
        }
        let headers = each_header(parsed.other_headers(text));
        if headers.iter().any(|(name, _)| *name == MERGED_TAG) {
            notes.push(CARRIES_TAG.to_owned());
        }
        let not_signer = signer
            .filter(|signer| *signer != committer)
            .map(|signer| format!("The committer is not {signer}, for whom Warden’s key signs."));
        let parents = parsed.parents.iter().map(|id| (PARENT, id.clone()));
        let parts = iter::once((TREE, parsed.tree.clone()))
            .chain(parents)
            .chain([(AUTHOR_DATE, date(written)), (COMMITTER_DATE, date(made))])
            .chain(headers);
        Some(Self {
            message: Message::of(parsed.message(text)),
            author: Line::from_launcher(AUTHOR, author),
            committer: (committer != author).then(|| Line::from_launcher(COMMITTER, committer)),
            not_signer,
            notes,
            parts: parts
                .map(|(what, value)| Line::from_launcher(what, &value))
                .collect(),
            whole: Line::from_launcher(COMMIT, text),
        })
    }

    /// What stands for a message that is blank, in warden's words.
    pub(crate) fn no_message() -> Line {
        Line::said(MESSAGE, NO_MESSAGE)
    }

    /// Warden's lines of it that an approver device has before the launcher's.
    pub(super) fn say(&self, out: &mut Lines) {
        if let Some(said) = &self.not_signer {
            out.say("detail", said);
        }
        if self.message.is_none() {
            out.push_said(&Self::no_message());
        }
    }

    /// The lines that a person needs to decide, after those: what the launcher wrote of it, and
    /// what warden says of it after who made it.
    pub(super) fn quote(&self, out: &mut Lines) {
        if let Some(message) = &self.message {
            message.quote(out);
        }
        for line in iter::once(&self.author).chain(&self.committer) {
            out.push_quoted(line);
        }
        for note in &self.notes {
            out.say_among_quoted("detail", note);
        }
    }

    /// The rest of them, as a page has them in its details.
    pub(super) fn quote_details(&self, out: &mut Lines) {
        for line in self.parts.iter().chain([&self.whole]) {
            out.push_quoted(line);
        }
    }
}

/// What is told of `object`, which is signed with the key that has this `fingerprint`, for `signer`.
pub(super) fn told(
    object: &Shown,
    (fingerprint, signer): (Option<&str>, Option<&str>),
    access: &CallAccess,
    goal: &Goal,
) -> Told {
    let text = object.text.as_deref();
    let commit = text.and_then(|text| Commit::of(text, signer));
    let (call, warning, body) = match text {
        // Nobody is asked about a text that is no commit. It would be shown as it is.
        Some(text) if commit.is_none() => (Some(Line::from_launcher(COMMIT, text)), None, None),
        Some(_) => (None, None, None),
        // An object always has bytes, so one without a text is hidden. Warden's line of the access
        // says that it is a signature, and the launcher said no more.
        None => (
            None,
            Some(Warning::of_body(OBJECT_CLAIMED, OBJECT_CHECKED)),
            Some(Body::Hidden(Unshown::of(COMMIT, object))),
        ),
    };
    Told {
        commit,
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
