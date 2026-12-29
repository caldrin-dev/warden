//! A signature. Its bytes are the commit itself: those of anything else are refused, also if the
//! owner approved them, and so are those of another commit.

use warden_broker_proto::launch::call::MAX_COMMIT_BYTES;

use super::*;
use crate::launcher::call::commit::is_possible;

fn object(message: &str) -> Vec<u8> {
    let (tree, parent) = ("1a".repeat(20), "2b".repeat(20));
    let who = "Builder <builder@example.com> 1800000000 +0000";
    format!("tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n{message}\n")
        .into_bytes()
}

fn shown(bytes: &[u8]) -> Call {
    let object = Shown::of(bytes);
    Call::Commit { object }
}

fn unshown(bytes: &[u8]) -> Call {
    let object = Shown::unshown(bytes);
    Call::Commit { object }
}

/// Hand over `bytes` for the commit that the owner approved as `claimed`, with their true hash.
fn verify(claimed: &Call, bytes: &[u8]) -> Result<Digest, Failure> {
    let access = CallAccess {
        app: Id::random(),
        project: Id::random(),
        project_label: "service".parse().unwrap(),
        repository: service(),
        repository_id: None,
        session: Id::random(),
        generation: Id::random(),
        action: claimed.action(),
        digest: Digest::of(bytes),
    };
    let approved = access.commitment(claimed).unwrap();
    assert!(verify_commit(&access, None, bytes).is_err());
    let commitment = verify_commit(&access, Some(&approved), bytes)?;
    assert_eq!(commitment, approved);
    Ok(commitment)
}

#[track_caller]
fn refused(what: &str, claimed: &Call, sent: &[u8]) {
    let verified = verify(claimed, sent);
    assert!(matches!(verified, Err(Failure::Invalid)), "{what}");
}

#[test]
fn the_bytes_of_an_honest_description_are_its_commit() {
    let short = object("Fix the build");
    let long = object(&"Explain why. ".repeat(2_000));
    let mut not_text = short.clone();
    not_text.extend_from_slice(b"caf\xe9\n");
    for bytes in [short, long, not_text] {
        for claimed in [shown(&bytes), unshown(&bytes)] {
            assert!(verify(&claimed, &bytes).is_ok(), "{}", bytes.len());
        }
    }
}

/// `headers` after the committer, each with its line feed.
fn with_headers(headers: &str) -> Vec<u8> {
    let commit = String::from_utf8(object("Fix ~{<:Ky2;~} it")).unwrap();
    commit
        .replacen("\n\n", &format!("\n{headers}\n"), 1)
        .into_bytes()
}

/// Git shows a commit in the encoding that its header names, and the owner is shown its bytes as
/// UTF-8. So the two can differ, also where every byte is ASCII.
#[test]
fn a_commit_that_git_shows_as_another_text_is_refused() {
    for name in ["HZ-GB-2312", "IBM037", "ISO-8859-1", "UTF-16", "UTF-8-x"] {
        let bytes = with_headers(&format!("encoding {name}\n"));
        assert!(crate::commit_signing::payload::parse(&bytes).is_ok());
        refused(name, &shown(&bytes), &bytes);
        refused(name, &unshown(&bytes), &bytes);
        assert!(!is_possible(&Shown::of(&bytes)), "{name}");
        // Nothing says it of one that has only its size and its hash.
        assert!(is_possible(&Shown::unshown(&bytes)), "{name}");
    }
    for name in ["UTF-8", "utf-8", "UTF8", "utf8"] {
        let bytes = with_headers(&format!("encoding {name}\n"));
        assert!(is_possible(&Shown::of(&bytes)), "{name}");
        assert!(verify(&shown(&bytes), &bytes).is_ok(), "{name}");
        assert!(verify(&unshown(&bytes), &bytes).is_ok(), "{name}");
    }
}

/// Git puts the tag that was merged into the commit. All of it is signed, so all of it is shown.
#[test]
fn a_commit_with_the_tag_that_it_merged_shows_that_tag() {
    let tag = format!(
        "mergetag object {}\n type commit\n tag v1.0.0\n tagger Other <other@example.com> \
         1800000000 +0000\n \n A release\n",
        "2b".repeat(20)
    );
    let bytes = with_headers(&tag);
    assert!(is_possible(&Shown::of(&bytes)));
    let Call::Commit { object } = crate::launcher::call::commit::read(&bytes).unwrap() else {
        panic!("another kind");
    };
    assert!(object.text.unwrap().contains(&tag));
    assert!(verify(&shown(&bytes), &bytes).is_ok());
}

/// The app hid what it is, and the owner approved exactly these bytes.
#[test]
fn what_is_no_commit_is_refused_though_it_was_approved() {
    let commit = object("Fix the build");
    let tag = "object 1111111111111111111111111111111111111111\ntype commit\ntag v1.0.0\n\
               tagger Builder <builder@example.com> 1800000000 +0000\n\nRelease\n";
    let manifest = "{\"repository\":\"example/service\",\"tag\":\"v1.0.0\"}\n";
    let headers = commit.split(|byte| *byte == b'\n').take(4);
    let headers = headers.collect::<Vec<_>>().join(&b'\n');
    let second = [&b"tree "[..], &commit].concat();
    for (what, bytes) in [
        ("a tag", tag.as_bytes()),
        ("a release manifest", manifest.as_bytes()),
        ("headers without a message", &headers),
        ("something before the commit", &second),
    ] {
        refused(what, &unshown(bytes), bytes);
        refused(what, &shown(bytes), bytes);
    }
}

#[test]
fn a_commit_that_differs_by_a_byte_is_not_the_approved_one() {
    let is = object("Fix the build");
    let trailing = [&is[..], b"\n"].concat();
    let mut flipped = is.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for (what, other) in [
        ("trailing bytes", trailing),
        ("one byte changed", flipped),
        ("one byte less", is[..is.len() - 1].to_vec()),
        ("another message", object("Fix the bill")),
    ] {
        for (approved, sent) in [(&is, &other), (&other, &is)] {
            refused(what, &shown(approved), sent);
            refused(what, &unshown(approved), sent);
        }
    }
}

/// Only its size refuses the longer one, and no approval of it or of nothing can be made.
#[test]
fn a_commit_has_a_longest_size_and_is_not_empty() {
    let of_size = |bytes: usize| object(&"a".repeat(bytes - object("").len()));
    let long = of_size(MAX_COMMIT_BYTES);
    assert_eq!(long.len(), MAX_COMMIT_BYTES);
    assert!(verify(&unshown(&long), &long).is_ok());
    for other in [of_size(MAX_COMMIT_BYTES + 1), Vec::new()] {
        assert!(crate::launcher::call::commit::read(&other).is_err());
        assert!(unshown(&other).check().is_err());
        refused("another size", &unshown(&long), &other);
    }
}

#[test]
fn a_commit_is_not_the_bytes_of_another_kind() {
    let is = object("Fix the build");
    let access = |call: &Call| CallAccess {
        app: Id::random(),
        project: Id::random(),
        project_label: "service".parse().unwrap(),
        repository: service(),
        repository_id: None,
        session: Id::random(),
        generation: Id::random(),
        action: call.action(),
        digest: Digest::of(&is),
    };
    // Its approval is of another kind, with a commitment that the call itself has.
    let fetch = access(&Call::Fetch {});
    let approved = fetch.commitment(&Call::Fetch {}).unwrap();
    assert!(verify_commit(&fetch, Some(&approved), &is).is_err());
    // And the other readers take none.
    let commit = access(&shown(&is));
    let approved = commit.commitment(&shown(&is)).unwrap();
    assert!(super::super::verify(&commit, Some(&approved), &is).is_err());
    assert!(verify_git(&commit, Some(&approved), &is).is_err());
    assert!(verify_service(&commit, Some(&approved), &is).is_err());
    assert!(verify_command(&commit, Some(&approved), &is).is_err());
}
