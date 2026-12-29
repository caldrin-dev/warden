//! Every line of a signature on a commit, and what is said of one once it is over.

use super::super::{
    and_ask_again, answered, extent, has_status, not_prepared, not_sent, revoked, revoking,
    unanswered, uncertain,
};
use super::*;
use warden_broker_proto::launch::call::CallAction;

mod lines;

const FINGERPRINT: &str = "SHA256:example/of+a+fingerprint";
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

fn object(message: &str) -> String {
    let (tree, parent) = ("1a".repeat(20), "2b".repeat(20));
    let who = "Builder <builder@example.com> 1800000000 +0000";
    format!("tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n{message}\n")
}

fn commit(object: Shown) -> Call {
    Call::Commit { object }
}

#[track_caller]
fn assert_lines(call: &Call, said: &[(&str, &str)], quoted: &[(&str, &str)]) {
    let mut out = Lines::default();
    let goal = "fix the build".parse().unwrap();
    told(call, Some(FINGERPRINT), None, &stored(call), &goal).write(&mut out);
    let owned = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        let owned = |(label, value): &(&str, &str)| ((*label).to_owned(), (*value).to_owned());
        lines.iter().map(owned).collect()
    };
    assert_eq!(out.parts(), [owned(said), owned(quoted)]);
}

/// Its message and its author come first, to read, and all of it last, on one line with each line
/// feed written out. The key is warden's own word.
#[test]
fn a_commit_is_read_first_and_whole_last() {
    let call = commit(Shown::of(object("Fix the build\n\nIt was red.").as_bytes()));
    let who = "Builder <builder@example.com> 1800000000 +0000";
    let whole = format!(
        r"tree {}\u{{a}}parent {}\u{{a}}author {who}\u{{a}}committer {who}\u{{a}}\u{{a}}Fix the build\u{{a}}\u{{a}}It was red.\u{{a}}",
        "1a".repeat(20),
        "2b".repeat(20),
    );
    assert_lines(
        &call,
        &[
            ("can", "Can sign one commit"),
            ("detail", SIGNS),
            ("access", "commit signature"),
            ("signing key", FINGERPRINT),
            ("detail", MEANING),
            ("detail", CLAIMS),
            ("detail", ONCE),
        ],
        &[
            ("message (from the launcher)", "Fix the build"),
            ("message (from the launcher)", "It was red."),
            (
                "author (from the launcher)",
                "Builder <builder@example.com>",
            ),
            ("session (from the launcher)", "fix the build"),
            ("project (from the launcher)", "service"),
            ("tree (from the launcher)", &"1a".repeat(20)),
            ("parent (from the launcher)", &"2b".repeat(20)),
            (
                "author date (from the launcher)",
                "2027-01-15 08:00:00 +0000",
            ),
            (
                "committer date (from the launcher)",
                "2027-01-15 08:00:00 +0000",
            ),
            ("commit (from the launcher)", &whole),
        ],
    );
}

#[test]
fn a_commit_that_was_not_given_is_a_claim() {
    let object = Shown::unshown(&[b'x'; 9_000]);
    let claimed = format!(
        "8.7 KiB (9000 bytes) that is not shown here, with the SHA-256 {}",
        object.sha256
    );
    assert_lines(
        &commit(object),
        &[
            ("can", "Can sign one commit"),
            ("detail", SIGNS),
            (
                "warning",
                "The launcher gave only the size and the hash of this commit, so its author and \
                 its message are not shown. Before Warden signs it, Warden checks that it is a \
                 commit with this size and hash, and nothing else of it.",
            ),
            ("access", "commit signature"),
            ("signing key", FINGERPRINT),
            ("detail", MEANING),
            ("detail", CLAIMS),
            ("detail", ONCE),
        ],
        // Nothing of the commit is the launcher's word but its size and its hash.
        &[
            ("session (from the launcher)", "fix the build"),
            ("project (from the launcher)", "service"),
            ("commit (from the launcher)", &claimed),
        ],
    );
}

/// Neither a notification nor a list has the commit.
#[test]
fn what_leaves_warden_of_a_signature_names_its_repository_only() {
    let held = commit(Shown::of(object("canary").as_bytes()));
    let access = stored(&held);
    assert_eq!(summary(&access), "commit signature for example/service");
    let text = "project (from the launcher): service\nsession (from the launcher): fix";
    assert_eq!(notice(&access, "fix"), text);
    assert_eq!(extent(&access), "One signature");
    let can = Some("Can sign one commit".to_owned());
    assert_eq!(modifies(&access, None), can);
    assert_eq!(modifies(&access, Some(&held)), can);

    let over = kept(&access).into_string();
    assert!(over.contains("The commit and its signature are not kept."));
    let waits = waiting(&access, Some(&held)).into_string();
    assert!(waits.contains("Review opens its page, with what the launcher gave of the commit."));
    for page in [over, waits] {
        assert!(page.contains("commit signature"), "{page}");
        assert!(
            !page.contains("canary") && !page.contains("Builder"),
            "{page}"
        );
    }
}

#[test]
fn what_is_said_of_a_signature_that_is_over_promises_nothing() {
    let access = stored(&commit(Shown::of(object("Fix the build").as_bytes())));
    let action = &access.action;
    assert_eq!(answered(&access), "Warden signed the commit");
    assert!(!has_status(action));
    let what = "Revoke stops the signature if the launcher does not have it yet. One that the \
                launcher has stays valid.";
    assert_eq!(revoking(&access), Some(what));
    let done = "Revoked. If the launcher already has the signature, it stays valid.";
    assert_eq!(revoked(&access), Some(done));
    let unknown = "warden may have signed this commit, but it gives no signature: the call was \
                   ended before that, or warden could not put the signature on record. To ask \
                   again, use a new nonce";
    assert_eq!(uncertain(action), unknown);
    let failed = "The commit was not signed: one of warden's checks refused it, or warden could \
                  not use its signing key.";
    assert_eq!(not_prepared(action), failed);
    assert_eq!(not_sent(action, None), failed);
    let to_app = format!("{failed} You can ask again.");
    assert_eq!(and_ask_again(action, failed), to_app);
}

/// The owner cannot ask again. Whoever asked can, and reads the same of what happened.
#[test]
fn only_the_app_is_told_that_it_can_ask_again() {
    let api = CallAction::Api {
        service: "status-api".parse().unwrap(),
        method: "GET".to_owned(),
        path: "/status".to_owned(),
    };
    let ssh = CallAction::Ssh {
        target: "build-host".parse().unwrap(),
        user: "deploy".parse().unwrap(),
    };
    for (action, login, check) in [
        (
            CallAction::Fetch {},
            "Not sent: GitHub refused warden's own login (422).",
            "Not sent: one of warden's checks refused the call, or warden could not prepare it.",
        ),
        (
            api,
            "Not sent: warden could not connect to status-api.",
            "Not sent: one of warden's checks refused the call, or warden could not prepare it.",
        ),
        (
            ssh,
            "The command never started: warden could not log in to build-host.",
            "The command never started: one of warden's checks refused it, or warden could not \
             prepare it.",
        ),
    ] {
        for (said, why) in [
            (not_sent(&action, Some(422)), login),
            (not_prepared(&action).to_owned(), check),
        ] {
            assert_eq!(said, format!("{why} Nothing was changed."));
            let to_app = format!("{why} Nothing was changed, and you can ask again.");
            assert_eq!(and_ask_again(&action, &said), to_app);
        }
    }
}

/// Nothing is sent of a signature, and a command starts. Every other kind is sent.
#[test]
fn an_approval_that_was_not_used_says_what_did_not_happen() {
    let ssh = Call::Ssh {
        target: "build-host".parse().unwrap(),
        user: "deploy".parse().unwrap(),
        command: "uptime".to_owned(),
        stdin: Shown::of(b""),
    };
    let signature = commit(Shown::of(object("Fix the build").as_bytes()));
    for (call, ready, lapsed) in [
        (
            signature,
            "Approved, not signed yet",
            "it was approved, and not signed in time",
        ),
        (
            ssh,
            "Approved, not started yet",
            "it was approved, and not started in time",
        ),
        (
            Call::PushRefs {},
            "Approved, not sent yet",
            "it was approved, and not sent in time",
        ),
    ] {
        let words = unanswered(&call.action());
        assert_eq!((words.ready, words.lapsed), (ready, lapsed));
    }
}
