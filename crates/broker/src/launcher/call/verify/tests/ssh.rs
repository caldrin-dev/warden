//! A command. Its bytes say the command and its input, and what is stored the target and the user: a
//! lie about any of them is found, whichever side has it.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::*;

const COMMAND: &str = "systemctl restart app";

fn call(command: &str, stdin: &[u8]) -> Call {
    Call::Ssh {
        target: "build-host".parse().unwrap(),
        user: "deploy".parse().unwrap(),
        command: command.to_owned(),
        stdin: Shown::of(stdin),
    }
}

/// `is` without the text of its input.
fn unshown(is: &Call, stdin: &[u8]) -> Call {
    with(is, "/stdin", json!(Shown::unshown(stdin)))
}

fn payload(command: &str, stdin: &[u8]) -> Value {
    json!({"command": command, "stdin_b64": STANDARD.encode(stdin)})
}

/// Hand over `bytes` for the command that the owner approved as `claimed`, and that is stored as one
/// for the target and the user of `stored`.
fn verify(claimed: &Call, stored: &Call, bytes: &[u8]) -> Result<Verified<Command>, Failure> {
    let mut access = CallAccess {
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
    access.action = stored.action();
    assert!(verify_command(&access, None, bytes).is_err());
    let verified = verify_command(&access, Some(&approved), bytes)?;
    assert_eq!(verified.commitment, approved);
    Ok(verified)
}

#[track_caller]
fn refused(what: &str, claimed: &Call, stored: &Call, sent: &Value) {
    let verified = verify(claimed, stored, &bytes(sent));
    assert!(matches!(verified, Err(Failure::Invalid)), "{what}");
}

#[test]
fn the_bytes_of_an_honest_description_make_its_command() {
    let (is, none) = (call(COMMAND, b"y\n"), call(COMMAND, b""));
    let binary = call(COMMAND, &[0, 255]);
    for (claimed, stdin) in [
        (is.clone(), &b"y\n"[..]),
        (unshown(&is, b"y\n"), b"y\n"),
        (none.clone(), b""),
        (binary, &[0, 255]),
    ] {
        let verified = verify(&claimed, &claimed, &bytes(&payload(COMMAND, stdin)));
        let verified = verified.map_err(|_| "refused").unwrap();
        // What was left out stays left out.
        assert!(verified.shown == claimed);
        assert_eq!(verified.call.text(), COMMAND);
        assert_eq!(verified.call.stdin(), stdin);
    }
    let without = json!({"command": COMMAND});
    assert!(verify(&none, &none, &bytes(&without)).is_ok());
}

#[test]
fn a_command_that_differs_in_one_part_is_not_the_approved_one() {
    let is = call(COMMAND, b"y\n");
    let sent = payload(COMMAND, b"y\n");
    for (what, command, stdin) in [
        ("command", "systemctl stop app", &b"y\n"[..]),
        ("a space more", "systemctl restart app ", b"y\n"),
        ("input", COMMAND, b"n\n"),
        ("no input", COMMAND, b""),
    ] {
        let differs = call(command, stdin);
        let other = payload(command, stdin);
        for (is, differs) in [
            (is.clone(), differs.clone()),
            (unshown(&is, b"y\n"), unshown(&differs, stdin)),
        ] {
            refused(what, &differs, &differs, &sent);
            refused(what, &is, &is, &other);
        }
        assert!(verify(&differs, &differs, &bytes(&other)).is_ok(), "{what}");
    }
    // The bytes are the same for these.
    for (pointer, other) in [("/target", "other-host"), ("/user", "admin")] {
        let differs = with(&is, pointer, json!(other));
        refused(pointer, &differs, &is, &sent);
        refused(pointer, &is, &differs, &sent);
    }
}

#[test]
fn bytes_that_make_no_command_are_refused() {
    let is = call(COMMAND, b"y\n");
    let sent = payload(COMMAND, b"y\n");
    let list = json!([sent["command"], sent["stdin_b64"]]);
    refused("a list of the fields", &is, &is, &list);
    for (what, field, value) in [
        ("not base64", "stdin_b64", json!("y\n")),
        ("an unknown field", "user", json!("deploy")),
        ("no command", "command", json!(null)),
    ] {
        let mut changed = sent.clone();
        changed[field] = value;
        refused(what, &is, &is, &changed);
    }
    let github = honest(&issue(r#"{"title":"t"}"#));
    refused("a call of GitHub", &is, &github, &sent);

    // Blanks change nothing that runs, so only the limit refuses these.
    let mut long = bytes(&sent);
    long.resize(PROXY_BODY_LIMIT, b' ');
    assert!(verify(&is, &is, &long).is_ok());
    long.push(b' ');
    assert!(verify(&is, &is, &long).is_err());
}

/// The owner is not asked about a command that could never be handed over.
#[test]
fn a_command_whose_bytes_are_too_many_is_refused_when_it_is_asked_for() {
    let check = |call: &Call| crate::launcher::call::check(&service(), call).is_ok();
    // Three bytes of the input are four of its base64.
    let most = (PROXY_BODY_LIMIT - payload("sh -s", b"").to_string().len()) / 4 * 3;
    for (bytes, fits) in [(most, true), (most + 1, false)] {
        let stdin = vec![b'x'; bytes];
        let is = unshown(&call("sh -s", b""), &stdin);
        assert_eq!(check(&is), fits, "{bytes}");
        let sent = payload("sh -s", &stdin).to_string();
        assert_eq!(sent.len() <= PROXY_BODY_LIMIT, fits, "{bytes}");
    }
    let empty = json!({"bytes": 0, "sha256": Digest::of(b"a")});
    assert!(!check(&with(&call("sh -s", b""), "/stdin", empty)));
}
