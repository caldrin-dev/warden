//! What is described of a call.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use warden_broker_proto::launch::call::{Call, Shown};

use super::{NotDescribed, check, check_action, describe};
use crate::upstream::failure::Failure;
use crate::upstream::git;
use warden_broker_proto::release::RepoName;

const ISSUES: &str = "/repos/example/service/issues";

/// The payload that creates an issue with the JSON `body`.
fn creating(body: &str) -> Value {
    json!({"repository": "example/service", "method": "POST", "path": ISSUES,
           "body_b64": STANDARD.encode(body)})
}

fn described(payload: &Value) -> Result<Call, NotDescribed> {
    let (repository, call) = describe(payload.to_string().as_bytes())?;
    assert_eq!(repository.as_str(), "example/service");
    assert!(call.check().is_ok(), "it could not be read again");
    Ok(call)
}

#[test]
fn the_query_is_apart_from_the_path() {
    let payload = json!({"repository": "example/service", "method": "GET", "path": ISSUES,
                         "query": "state=open&per_page=5"});
    let Call::Github {
        method,
        path,
        query,
        right,
        body,
    } = described(&payload).unwrap()
    else {
        panic!("not a call of GitHub")
    };
    assert_eq!((method.as_str(), path.as_str()), ("GET", ISSUES));
    assert_eq!(query, "state=open&per_page=5");
    assert_eq!(right, "issues:read");
    assert!(body == Shown::of(b""), "it sends no body");
}

/// GitHub gets the JSON that the classifier read, not the text it was read from. So a field that is
/// there twice cannot show one value and send another.
#[test]
fn the_body_is_what_would_be_sent() {
    let body = r#"{ "title": "shown first", "body": "b", "title": "sent" }"#;
    let Call::Github { body, right, .. } = described(&creating(body)).unwrap() else {
        panic!("not a call of GitHub")
    };
    assert_eq!(right, "issues:write");
    assert!(
        body == Shown::of(br#"{"body":"b","title":"sent"}"#),
        "{:?}",
        body.text
    );
}

#[test]
fn a_body_that_hides_something_is_described_by_size_and_hash() {
    let sent = "{\"title\":\"one\u{200b}two\"}";
    let Call::Github { body, .. } = described(&creating(sent)).unwrap() else {
        panic!("not a call of GitHub")
    };
    assert_eq!(body.text, None);
    assert!(body == Shown::of(sent.as_bytes()));
}

/// The owner is not shown in which form GitHub answers, so there is only one.
#[test]
fn a_call_that_asks_for_another_answer_has_no_description() {
    let mut payload = json!({"repository": "example/service", "method": "GET",
                             "path": "/repos/example/service/pulls/1"});
    let plain = described(&payload).unwrap();
    for json in ["", "*/*", "application/json", "application/vnd.github+json"] {
        payload["accept"] = json!(json);
        assert!(described(&payload).unwrap() == plain, "{json}");
    }
    for other in [
        "application/vnd.github.diff",
        "application/vnd.github.v3.patch",
        "application/vnd.github.raw",
        "text/html",
    ] {
        payload["accept"] = json!(other);
        let refused = described(&payload);
        assert!(matches!(refused, Err(NotDescribed::MediaType)), "{other}");
    }
}

/// The fields can be read by their place too, but the app has to name them.
#[test]
fn a_list_of_the_fields_has_no_description() {
    let path = "/repos/example/service/pulls/1";
    for accept in ["application/vnd.github.diff", "application/json", ""] {
        let list = json!(["example/service", "GET", path, "", accept, ""]);
        assert!(described(&list).is_err(), "{accept}");
    }
    for no_object in ["", " ", "{", "null", "\"{}\"", "7"] {
        assert!(describe(no_object.as_bytes()).is_err(), "{no_object}");
    }
    let spaced = format!(" \n{}", creating(r#"{"title":"t"}"#));
    assert!(describe(spaced.as_bytes()).is_ok());
}

fn service() -> RepoName {
    "example/service".parse().unwrap()
}

/// What `describe` says can be asked for, whether the body is shown or not.
#[test]
fn what_is_described_can_be_asked_for() {
    let comment = |body: &str| {
        json!({
            "query": "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
            "variables": {"input": {"subjectId": "I_one", "body": body}},
        })
        .to_string()
    };
    let read = json!({
        "query": "query{repository(owner:\"example\",name:\"service\"){issues(first:5){nodes{title}}}}",
    })
    .to_string();
    let long = "long ".repeat(2_000);
    let mut calls = vec![
        json!({"repository": "example/service", "method": "GET", "path": ISSUES,
               "query": "state=open"}),
        creating(r#"{ "title": "t", "body": "b" }"#),
        creating(&json!({"title": "t", "body": long}).to_string()),
        creating("{\"title\":\"one\u{200b}two\"}"),
    ];
    for body in [read, comment("done"), comment(&long)] {
        let mut call = creating(&body);
        call["path"] = json!("/graphql");
        calls.push(call);
    }
    for payload in calls {
        let call = described(&payload).unwrap();
        assert!(check(&service(), &call).is_ok(), "{payload:.200}");
    }
}

/// The app cannot have the owner asked about something else than what the bytes could do.
#[test]
fn what_could_not_be_described_cannot_be_asked_for() {
    let shown = described(&creating(r#"{"title":"t"}"#)).unwrap();
    let hidden = described(&creating("{\"title\":\"one\u{200b}two\"}")).unwrap();
    for call in [shown, hidden] {
        assert!(check(&service(), &call).is_ok());
        let other = "example/other".parse().unwrap();
        assert!(check(&other, &call).is_err(), "another repository");
        let cases: [(&str, &str, &str); 6] = [
            ("right", "right", "issues:read"),
            ("more rights", "right", "issues:write,metadata:read"),
            ("another route", "path", "/repos/example/service/hooks"),
            ("an empty segment", "path", "/repos/example/service//issues"),
            ("a dot segment", "path", "/repos/example/service/./issues"),
            ("a query", "query", "state=open"),
        ];
        for (what, field, value) in cases {
            let mut changed = serde_json::to_value(&call).unwrap();
            changed[field] = json!(value);
            let changed: Call = serde_json::from_value(changed).unwrap();
            assert!(check(&service(), &changed).is_err(), "{what}");
        }
    }
    // The hash is that of no body, but the size is not.
    let mut read = serde_json::to_value(
        described(&json!({"repository": "example/service", "method": "GET", "path": ISSUES}))
            .unwrap(),
    )
    .unwrap();
    read["body"] = json!({"bytes": 9_000, "sha256": Shown::of(b"").sha256});
    let read: Call = serde_json::from_value(read).unwrap();
    assert!(check(&service(), &read).is_err(), "a read with a body");
}

/// `call` as an app writes it that says `field` is `value`, with a body it does not show.
fn claimed(call: &Call, field: &str, value: Value) -> Call {
    let mut claimed = serde_json::to_value(call).unwrap();
    claimed["body"].as_object_mut().unwrap().remove("text");
    match field {
        "bytes" => claimed["body"][field] = value,
        _ => claimed[field] = value,
    }
    serde_json::from_value(claimed).unwrap()
}

/// What a call does says less than all of it, so it is refused only if no call that does it is taken.
#[test]
fn an_action_alone_is_taken_if_some_call_does_it() {
    let github = |method: &str, path: &str, right: &str| -> Value {
        json!({"kind": "github", "method": method, "path": path, "right": right})
    };
    let api = |path: &str| -> Value {
        json!({"kind": "api", "service": "status-api", "method": "GET", "path": path})
    };
    let ssh = json!({"kind": "ssh", "target": "build-host", "user": "deploy"});
    let (issue, other) = (
        "/repos/example/service/issues/7",
        "/repos/example/other/issues",
    );
    for (action, is_taken) in [
        (github("GET", ISSUES, "issues:read"), true),
        (github("GET", ISSUES, "issues:write"), false),
        (github("POST", ISSUES, "issues:write"), true),
        (github("POST", ISSUES, "issues:read"), false),
        (github("PATCH", issue, "issues:write"), true),
        (github("DELETE", issue, "issues:write"), false),
        (github("POST", other, "issues:write"), false),
        (github("POST", "/graphql", "issues:write"), true),
        (github("GET", "/graphql", "issues:read"), false),
        (json!({"kind": "fetch"}), true),
        (json!({"kind": "push_refs"}), true),
        (json!({"kind": "push", "branch": "topic/a"}), true),
        (json!({"kind": "push", "branch": "main"}), false),
        (json!({"kind": "push", "branch": "release/1"}), false),
        (api("/v1/status"), true),
        (api("/v1/../status"), false),
        (ssh, true),
        (json!({"kind": "commit"}), true),
    ] {
        let read = serde_json::from_value(action.clone()).unwrap();
        let checked = check_action(&service(), &read);
        assert_eq!(checked.is_ok(), is_taken, "{action}");
    }
}

/// Nobody is asked about a body that could never be handed over.
#[test]
fn a_body_that_is_not_shown_has_a_size_that_can_be_sent() {
    let rest = described(&creating(r#"{"title":"t"}"#)).unwrap();
    let graph = claimed(&rest, "path", json!("/graphql"));
    for (call, most) in [(rest, 256 * 1024), (graph, 1536 * 1024)] {
        let sized = |bytes: u64| check(&service(), &claimed(&call, "bytes", json!(bytes)));
        assert!(sized(most).is_ok(), "{most}");
        for more in [most + 1, u64::MAX] {
            let refused = sized(more);
            assert!(
                matches!(refused, Err(NotDescribed::Failed(Failure::Denied))),
                "{more}"
            );
        }
    }
}

/// A pack is handed over behind the command that names its branch, and both have one limit.
#[test]
fn a_push_is_asked_for_only_if_its_command_and_its_pack_have_room() {
    let (old, new) = ("b".repeat(40), "a".repeat(40));
    for branch in ["a".to_owned(), "topic/".repeat(20)[..119].to_owned()] {
        // The shortest command that git takes: it names no capability.
        let command = format!("{old} {new} refs/heads/{branch}\0");
        let mut bytes = format!("rpc\n{:04x}{command}0000", command.len() + 4).into_bytes();
        let most = git::MAX_REQUEST - bytes.len();
        bytes.extend_from_slice(b"PACK");
        bytes.resize(git::MAX_REQUEST, 0);
        assert_eq!(git::change_of(&bytes).ok().unwrap().pack.len(), most);
        let asked = |bytes: usize| {
            let push = json!({
                "kind": "push", "branch": branch, "old": old, "new": new,
                "pack": {"bytes": bytes, "sha256": Shown::of(b"").sha256},
            });
            check(&service(), &serde_json::from_value(push).unwrap())
        };
        assert!(asked(most).is_ok(), "{branch}");
        for more in [most + 1, git::MAX_REQUEST] {
            assert!(
                matches!(asked(more), Err(NotDescribed::Push)),
                "{branch}: {more}"
            );
        }
    }
}

/// The right of a GraphQL call is in its body. While that is not known, a false one is the word of
/// the app: only the bytes show it, before the call is sent. A route has one right, so there a false
/// one is refused at once.
#[test]
fn a_false_right_shows_once_the_body_is_known() {
    let read = json!({
        "query": "query{repository(owner:\"example\",name:\"service\"){issues(first:5){nodes{title}}}}",
    });
    let mut payload = creating(&read.to_string());
    payload["path"] = json!("/graphql");
    let honest = described(&payload).unwrap();
    let hidden = claimed(&honest, "right", json!("contents:write"));
    assert!(check(&service(), &hidden).is_ok());
    // What the bytes say is not what was asked for.
    assert!(described(&payload).unwrap() != hidden);
    let mut shown = serde_json::to_value(&honest).unwrap();
    shown["right"] = json!("contents:write");
    let shown: Call = serde_json::from_value(shown).unwrap();
    assert!(check(&service(), &shown).is_err());
    let rest = described(&creating(r#"{"title":"t"}"#)).unwrap();
    let rest = claimed(&rest, "right", json!("contents:write"));
    assert!(check(&service(), &rest).is_err());
}

#[test]
fn what_is_not_classified_has_no_description() {
    let mut payload = creating(r#"{"title":"t"}"#);
    payload["path"] = json!("/repos/example/service/hooks");
    let denied = described(&payload);
    assert!(matches!(denied, Err(NotDescribed::Failed(Failure::Denied))));
    payload["right"] = json!("issues:write");
    let invalid = described(&payload);
    assert!(matches!(
        invalid,
        Err(NotDescribed::Failed(Failure::Invalid))
    ));
}
