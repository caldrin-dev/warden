//! What is read of the bytes of a push, whoever it is for.

use super::{Failure, ZERO, change_of};

const OLD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NEW: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The bytes that move `reference` from the commit `old` to `new`.
fn moving(old: &str, new: &str, reference: &str) -> Vec<u8> {
    let command = format!("{old} {new} {reference}\0 report-status-v2\n");
    let pack = "PACK0000000000000000000000000000";
    format!("rpc\n{:04x}{command}0000{pack}", command.len() + 4).into_bytes()
}

/// An app cannot describe most of these, so nobody is asked about them. Its bytes are refused all the
/// same, also if a description of them were taken one day.
#[test]
fn a_push_changes_no_main_branch_deletes_nothing_and_names_a_branch() {
    for old in [OLD, ZERO] {
        let bytes = moving(old, NEW, "refs/heads/topic/a");
        let change = change_of(&bytes).ok().unwrap();
        assert_eq!((change.old, change.new), (old, NEW));
        assert_eq!(change.branch, "topic/a");
    }
    for (what, new, reference) in [
        ("main", NEW, "refs/heads/main"),
        ("main in capitals", NEW, "refs/heads/MAIN"),
        ("below a release", NEW, "refs/heads/release/1"),
        ("a delete", ZERO, "refs/heads/topic/a"),
        ("no change", OLD, "refs/heads/topic/a"),
        ("a tag", NEW, "refs/tags/topic/a"),
        ("a plain name", NEW, "topic/a"),
    ] {
        let bytes = moving(OLD, new, reference);
        let refused = change_of(&bytes);
        assert!(matches!(refused, Err(Failure::Denied)), "{what}");
    }
}
