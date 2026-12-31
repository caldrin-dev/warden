//! How a trusted app registers a launch.

use serde_json::{Value, json};

use super::{LaunchRegistered, RegisterLaunch, Registered, Request, ToolName};
use crate::{Id, ParseError};

const PROJECT: &str = "33333333333333333333333333333333";

fn registration() -> Value {
    json!({
        "protocol": 3,
        "session": Id::random(),
        "generation": Id::random(),
        "project": PROJECT,
        "provider": "claude",
        "labels": {"project": "service", "session": "fix the build"},
    })
}

/// A registration with `value` in the place of what is at `at`.
fn with(at: &str, value: Value) -> Value {
    let mut body = registration();
    *body.pointer_mut(at).unwrap() = value;
    body
}

fn check(body: &Value) -> Result<(), ParseError> {
    let parsed: RegisterLaunch = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), *body);
    parsed.check_new()
}

#[test]
fn a_registration_has_one_protocol_and_three_ids() {
    assert_eq!(check(&registration()), Ok(()));
    for protocol in [0, 1, 2, 4] {
        assert!(check(&with("/protocol", json!(protocol))).is_err());
    }
    for field in ["/session", "/generation"] {
        assert!(check(&with(field, json!(PROJECT))).is_err(), "{field}");
    }
    let mut same = with("/session", json!("4".repeat(32)));
    *same.pointer_mut("/generation").unwrap() = json!("4".repeat(32));
    assert!(check(&same).is_err());
}

/// The launchers of protocols 1 and 2 refuse an answer with a field that they do not know.
#[test]
fn a_registration_without_a_credential_does_not_name_one() {
    let origin = "https://cluster.example:4646";
    for answer in [
        json!({"origin": origin, "end_before": 900}),
        json!({"origin": origin, "end_before": 900, "credential": "wdl_example"}),
    ] {
        let parsed: Registered = serde_json::from_value(answer.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), answer);
    }
}

/// Deserializing alone lets through what an earlier version stored.
#[test]
fn a_label_is_held_to_the_rules_of_now() {
    for label in ["/labels/project", "/labels/session"] {
        let body = with(label, json!("fix\u{a0}it"));
        assert!(check(&body).is_err(), "{label}");
    }
}

#[test]
fn a_field_that_is_missing_or_unknown_is_refused() {
    let whole = registration();
    for field in whole.as_object().unwrap().keys() {
        let mut body = whole.clone();
        body.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<RegisterLaunch>(body).is_err());
    }
    for at in ["", "/labels"] {
        let mut body = whole.clone();
        let object = body.pointer_mut(at).and_then(Value::as_object_mut);
        object.unwrap().insert("goal".to_owned(), json!("deploy"));
        assert!(serde_json::from_value::<RegisterLaunch>(body).is_err());
    }
}

#[test]
fn an_answer_names_the_places_that_there_are() {
    let plain = json!({"credential": "c", "end_before": 900, "renew_after_secs": 300});
    let read: LaunchRegistered = serde_json::from_value(plain.clone()).unwrap();
    assert_eq!((read.services.len(), read.ssh.len()), (0, 0));
    assert!(read.commit.is_none());
    assert_eq!(serde_json::to_value(&read).unwrap(), plain);

    let whole = json!({
        "credential": "c", "end_before": 900, "renew_after_secs": 300,
        "services": [{"service": "monitor", "origin": "https://monitor.example.com"}],
        "ssh": [{"target": "build", "user": "backup", "host": "192.0.2.30", "port": 22}],
        "commit": {"name": "Example Builder", "email": "builder@example.com",
                   "public_key": "ssh-ed25519 AAAA"},
    });
    let read: LaunchRegistered = serde_json::from_value(whole.clone()).unwrap();
    assert_eq!(serde_json::to_value(&read).unwrap(), whole);
    for at in ["", "/services/0", "/ssh/0", "/commit"] {
        let mut body = whole.clone();
        let object = body.pointer_mut(at).and_then(Value::as_object_mut);
        object.unwrap().insert("note".to_owned(), json!("more"));
        let read = serde_json::from_value::<LaunchRegistered>(body);
        assert!(read.is_err(), "{at}");
    }
}

/// A broker of the version before calls had a host refuses a field that it does not know, and an
/// earlier launcher leaves the host out.
#[test]
fn a_call_without_a_host_is_written_as_before() {
    let before = r#"{"transport":"http","method":"PUT","path_and_query":"/v1/jobs?region=global","headers":[["accept","Ki8q"]],"body_b64":"e30="}"#;
    let mut call: Request = serde_json::from_str(before).unwrap();
    assert_eq!(call.host, None);
    assert_eq!(serde_json::to_string(&call).unwrap(), before);
    call.host = Some("iam.amazonaws.com".to_owned());
    let with = before.replacen(r#""path_and"#, r#""host":"iam.amazonaws.com","path_and"#, 1);
    assert_eq!(serde_json::to_string(&call).unwrap(), with);
    assert!(serde_json::from_str::<Request>(&with).unwrap() == call);
}

#[test]
fn a_tool_has_a_plain_name() {
    for name in ["claude", "a", "0-tool", &"a".repeat(32)] {
        assert_eq!(name.parse::<ToolName>().unwrap().as_str(), name);
    }
    for name in ["", "-tool", "Claude", "a b", "a_b", "a\n", &"a".repeat(33)] {
        assert!(name.parse::<ToolName>().is_err(), "{name:?}");
    }
}
