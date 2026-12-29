//! What an approval of one signature commits to.

use serde_json::{Value, json};

use super::super::{Call, CallAccess, CreateCall, MAX_COMMIT_BYTES, Shown};
use super::{CREATE_COMMIT, access, parsed};

/// An eighth vector, computed without this code.
#[test]
fn a_commit_is_committed_to_by_all_its_bytes_and_not_stored() {
    let asked: CreateCall = parsed(CREATE_COMMIT);
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        CREATE_COMMIT.trim_end()
    );
    let stored = CallAccess {
        action: asked.call.action(),
        digest: asked.digest.clone(),
        repository_id: None,
        ..access()
    };
    assert_eq!(
        serde_json::to_value(&stored.action).unwrap(),
        json!({"kind": "commit"})
    );
    assert_eq!(stored.action.rights(), None);
    let whole = stored.commitment(&asked.call).unwrap();
    assert_eq!(
        whole.as_str(),
        "4a588eeeb8bccfdf50acf9ac6728186516ea2f1e6b0eeace6a89a6233960102d"
    );
    let Call::Commit { object } = &asked.call else {
        panic!("not a commit");
    };
    let text = object.text.as_deref().unwrap();
    // The bytes that are signed are those of the text, and of the digest.
    assert_eq!(object.sha256, asked.digest);
    for other in [
        Shown::unshown(text.as_bytes()),
        Shown::of(format!("{text}\n").as_bytes()),
        Shown::of(text.replace("Fix", "Fox").as_bytes()),
    ] {
        let changed = Call::Commit { object: other };
        assert_ne!(stored.commitment(&changed).unwrap(), whole);
    }
    assert!(stored.commitment(&Call::Fetch {}).is_err());
}

#[test]
fn a_commit_has_at_least_one_byte_and_at_most_256_kib() {
    let reads = |object: &Value| {
        let mut asked: Value = parsed(CREATE_COMMIT);
        asked
            .pointer_mut("/call/object")
            .unwrap()
            .clone_from(object);
        serde_json::from_value::<CreateCall>(asked).is_ok()
    };
    assert_eq!(MAX_COMMIT_BYTES, 256 * 1024);
    let most = vec![b'a'; MAX_COMMIT_BYTES];
    let over = vec![b'a'; MAX_COMMIT_BYTES + 1];
    for (object, taken) in [
        (Shown::of(b"a"), true),
        (Shown::of(&most), true),
        (Shown::of(&over), false),
        (Shown::of(b""), false),
    ] {
        assert_eq!(reads(&json!(object)), taken, "{}", object.bytes);
        let call = Call::Commit { object };
        assert_eq!(call.check().is_ok(), taken);
    }
    let false_text = json!({"bytes": 1, "sha256": "a".repeat(64), "text": "a"});
    assert!(!reads(&false_text));
}
