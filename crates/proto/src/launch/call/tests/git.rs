//! What an approval of a git fetch or push commits to.

use serde_json::{Value, json};

use super::super::{Call, CallAccess, CreateCall, Shown};
use super::{CREATE, CREATE_FETCH, CREATE_PUSH, CREATE_PUSH_REFS, access, parsed};

/// A third vector, computed without this code. Nothing in it is about what the fetch asks for but
/// the digest of its bytes.
#[test]
fn a_fetch_is_committed_to_by_its_repository_and_the_digest_of_its_bytes() {
    let asked: CreateCall = parsed(CREATE_FETCH);
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        CREATE_FETCH.trim_end()
    );
    let stored = CallAccess {
        action: asked.call.action(),
        digest: asked.digest.clone(),
        ..access()
    };
    assert_eq!(stored.action.rights(), Some("contents:read"));
    let approved = stored.commitment(&asked.call).unwrap();
    assert_eq!(
        approved.as_str(),
        "9e600818a101ec87b69c40856a098c7a9dc5f0b321e6f8089fe7fa3ff7e4dd0f"
    );
    let live = |bytes| stored.live_commitment(&Call::Fetch {}, bytes);
    assert_eq!(live(b"advertise"), Ok(approved));
    assert!(live(b"rpc\n").is_err());
    // It is no call of GitHub's API, nor the other way round.
    let github = parsed::<CreateCall>(CREATE).call;
    assert!(stored.commitment(&github).is_err());
    assert!(access().commitment(&Call::Fetch {}).is_err());
    for more in [
        json!({"kind": "fetch", "path": "/"}),
        json!({"kind": "push"}),
    ] {
        assert!(serde_json::from_value::<Call>(more).is_err());
    }
}

/// A fourth and a fifth vector, computed without this code. The same bytes ask for the branches of a
/// fetch and of a push, so only the kind says which was approved.
#[test]
fn a_push_is_committed_to_by_its_branch_its_commits_and_its_pack() {
    let refs = "3588d20a6f689899736a7b14899842b4535255bd639c61e72b191b171a9025f5";
    let push = "989e4139e6dc1b53594a8d37b9ce2d215d24b5b53fc79bd07ab32c65f0120edf";
    for (text, commitment) in [(CREATE_PUSH_REFS, refs), (CREATE_PUSH, push)] {
        let asked: CreateCall = parsed(text);
        assert_eq!(serde_json::to_string(&asked).unwrap(), text.trim_end());
        let stored = CallAccess {
            action: asked.call.action(),
            digest: asked.digest.clone(),
            ..access()
        };
        assert_eq!(stored.action.rights(), Some("contents:write"));
        let approved = stored.commitment(&asked.call).unwrap();
        assert_eq!(approved.as_str(), commitment);
        assert!(stored.commitment(&Call::Fetch {}).is_err());
    }
    let asked: CreateCall = parsed(CREATE_PUSH);
    let action = json!({"kind": "push", "branch": "topic/a"});
    assert_eq!(serde_json::to_value(asked.call.action()).unwrap(), action);
}

/// `call` has a push with `value` in the place of what is at `at` in it.
fn push_with(at: &str, value: &Value) -> Result<Call, serde_json::Error> {
    let mut asked: Value = parsed(CREATE_PUSH);
    let mut call = asked.pointer_mut("/call").unwrap().take();
    call.pointer_mut(at).unwrap().clone_from(value);
    serde_json::from_value(call)
}

#[test]
fn a_push_has_the_form_of_one_branch_update() {
    let id = |digit: &str| digit.repeat(40);
    for (at, value, reads) in [
        ("/branch", "topic/A_b-1.2".to_owned(), true),
        ("/branch", "a".repeat(120), true),
        ("/branch", "a".repeat(121), false),
        ("/branch", String::new(), false),
        ("/branch", "HEAD".to_owned(), false),
        ("/branch", "-a".to_owned(), false),
        ("/branch", "/a".to_owned(), false),
        ("/branch", "topic/".to_owned(), false),
        ("/branch", "topic//a".to_owned(), false),
        ("/branch", "topic/../main".to_owned(), false),
        ("/branch", "topic/.a".to_owned(), false),
        ("/branch", "topic/a.lock".to_owned(), false),
        ("/branch", "topic/a b".to_owned(), false),
        ("/branch", "topic/\u{e9}".to_owned(), false),
        ("/old", id("0"), true),
        ("/old", id("A"), false),
        ("/new", id("c"), true),
        ("/new", "a".repeat(39), false),
        ("/new", "a".repeat(64), false),
    ] {
        let read = push_with(at, &json!(value));
        assert_eq!(read.is_ok(), reads, "{at} {value:?}");
    }
    // Text of a pack is never shown, also if it is that of its bytes.
    let shown = Shown::of(b"PACK");
    assert!(shown.text.is_some());
    assert!(push_with("/pack", &json!(shown)).is_err());
    let mut made = push_with("/new", &json!(id("c"))).unwrap();
    assert!(made.check().is_ok());
    let Call::Push { pack, .. } = &mut made else {
        panic!("not a push")
    };
    *pack = shown;
    assert!(made.check().is_err());
}
