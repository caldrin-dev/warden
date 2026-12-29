//! What an approval of a command commits to.

use serde_json::{Value, json};

use super::super::{Call, CallAccess, CreateCall, Shown};
use super::{CREATE_SSH, access, parsed};

/// A seventh vector, computed without this code.
#[test]
fn a_command_is_committed_to_by_all_that_runs_and_not_stored() {
    let asked: CreateCall = parsed(CREATE_SSH);
    assert_eq!(
        serde_json::to_string(&asked).unwrap(),
        CREATE_SSH.trim_end()
    );
    let stored = CallAccess {
        action: asked.call.action(),
        digest: asked.digest.clone(),
        repository_id: None,
        ..access()
    };
    let action = json!({"kind": "ssh", "target": "build-host", "user": "deploy"});
    assert_eq!(serde_json::to_value(&stored.action).unwrap(), action);
    assert_eq!(stored.action.rights(), None);
    assert_eq!(stored.action.provider_name(), "build-host");
    let whole = stored.commitment(&asked.call).unwrap();
    assert_eq!(
        whole.as_str(),
        "624337e24e9d3758a6d7b658003cdeb7d8a4a9d2fc2ccc8357813dbf8941e417"
    );
    for (at, value) in [
        ("/command", json!("systemctl restart app")),
        ("/stdin", json!(Shown::of(b""))),
        ("/stdin", json!(Shown::of(b"n\n"))),
        ("/stdin", json!(Shown::unshown(b"y\n"))),
    ] {
        let changed = ssh_with(at, &value).unwrap();
        assert_ne!(stored.commitment(&changed).unwrap(), whole, "{at}");
    }
    for (at, value) in [("/target", "other-host"), ("/user", "admin")] {
        let changed = ssh_with(at, &json!(value)).unwrap();
        assert!(stored.commitment(&changed).is_err(), "{at}");
    }
}

/// The call of [`CREATE_SSH`] with `value` in the place of what is at `at` in it.
fn ssh_with(at: &str, value: &Value) -> Result<Call, serde_json::Error> {
    let mut asked: Value = parsed(CREATE_SSH);
    let mut call = asked.pointer_mut("/call").unwrap().take();
    call.pointer_mut(at).unwrap().clone_from(value);
    serde_json::from_value(call)
}

/// All of a command is shown, so one that has something which does not show is none.
#[test]
fn a_command_is_one_that_can_be_shown_whole() {
    for (at, value, reads) in [
        ("/command", json!("a"), true),
        ("/command", json!("if true; then\n\techo a\nfi\n"), true),
        ("/command", json!("printf '\u{e9}'"), true),
        ("/command", json!("a".repeat(32 * 1024)), true),
        ("/command", json!("a".repeat(32 * 1024 + 1)), false),
        ("/command", json!(""), false),
        ("/command", json!(" \n\t"), false),
        ("/command", json!("a\u{0}b"), false),
        ("/command", json!("a\rb"), false),
        ("/command", json!("a\u{202e}b"), false),
        ("/command", json!("a\u{200b}b"), false),
        ("/command", json!("e\u{301}"), false),
        ("/target", json!("Build Host"), false),
        ("/user", json!("deploy; id"), false),
        (
            "/stdin",
            json!({"bytes": 1, "sha256": "a".repeat(64), "text": "y\n"}),
            false,
        ),
    ] {
        assert_eq!(ssh_with(at, &value).is_ok(), reads, "{at}: {value:.60}");
    }
}
