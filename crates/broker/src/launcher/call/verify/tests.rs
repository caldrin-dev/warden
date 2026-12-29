//! Bytes that make another call than the one that was described.

use serde_json::{Value, json};
use warden_broker_proto::Id;
use warden_broker_proto::release::RepoName;

use super::super::describe;
use super::*;
use crate::testkit::github_payload;

mod commit;
mod service;
mod ssh;

const ISSUES: &str = "/repos/example/service/issues";

/// Hand over `bytes` for the call that an app described as `claimed` on `repository`, with their
/// true hash, and that the owner approved like that.
fn verify(claimed: &Call, repository: &RepoName, bytes: &[u8]) -> Result<Verified, Failure> {
    let access = CallAccess {
        app: Id::random(),
        project: Id::random(),
        project_label: "service".parse().unwrap(),
        repository: repository.clone(),
        repository_id: Some(1001),
        session: Id::random(),
        generation: Id::random(),
        action: claimed.action(),
        digest: Digest::of(bytes),
    };
    let approved = access.commitment(claimed).unwrap();
    assert!(super::verify(&access, None, bytes).is_err());
    let verified = super::verify(&access, Some(&approved), bytes)?;
    assert_eq!(verified.commitment, approved);
    Ok(verified)
}

fn service() -> RepoName {
    "example/service".parse().unwrap()
}

fn issue(body: &str) -> Value {
    github_payload("POST", ISSUES, "", body)
}

/// The payload of a GraphQL call with the JSON `body`.
fn graph(body: &Value) -> Value {
    github_payload("POST", "/graphql", "", &body.to_string())
}

fn reads_issues() -> Value {
    graph(&json!({
        "query": "query{repository(owner:\"example\",name:\"service\"){issues(first:5){nodes{title}}}}",
    }))
}

fn comments() -> Value {
    graph(&json!({
        "query": "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
        "variables": {"input": {"subjectId": "I_one", "body": "done"}},
    }))
}

fn bytes(payload: &Value) -> Vec<u8> {
    payload.to_string().into_bytes()
}

/// What an honest app says of `payload`.
fn honest(payload: &Value) -> Call {
    let described = describe(&bytes(payload));
    described.map_err(|_| "not described").unwrap().1
}

/// `call` with `value` at `pointer`.
fn with(call: &Call, pointer: &str, value: Value) -> Call {
    let mut changed = serde_json::to_value(call).unwrap();
    *changed.pointer_mut(pointer).unwrap() = value;
    serde_json::from_value(changed).unwrap()
}

/// `call` with only the size and the hash of its body.
fn hidden(call: &Call) -> Call {
    let mut changed = serde_json::to_value(call).unwrap();
    changed["body"].as_object_mut().unwrap().remove("text");
    serde_json::from_value(changed).unwrap()
}

#[track_caller]
fn refused(what: &str, claimed: &Call, sent: &[u8]) {
    let verified = verify(claimed, &service(), sent);
    assert!(matches!(verified, Err(Failure::Invalid)), "{what}");
}

#[test]
fn the_bytes_of_an_honest_description_make_its_call() {
    let long = json!({"title": "t", "body": "long ".repeat(2_000)}).to_string();
    for payload in [
        github_payload("GET", ISSUES, "state=open", ""),
        issue(r#"{"title":"t"}"#),
        issue(&long),
        issue("{\"title\":\"one\u{200b}two\"}"),
        reads_issues(),
        comments(),
    ] {
        let shown = honest(&payload);
        let said = hidden(&shown);
        // The commitment is to what was shown, so what was left out stays left out.
        for claimed in [shown, said] {
            let verified = verify(&claimed, &service(), &bytes(&payload));
            let verified = verified.map_err(|_| "refused").unwrap();
            assert!(verified.shown == claimed, "{payload:.200}");
            let Call::Github { query, body, .. } = &claimed else {
                panic!("not a call of GitHub")
            };
            assert_eq!(verified.call.repository(), &service());
            assert_eq!(verified.call.query(), query);
            assert_eq!(Digest::of(verified.call.body()), body.sha256);
        }
    }
}

/// Every description here is one that an app can ask for, so nothing before this finds the lie.
#[test]
fn a_description_that_differs_in_one_part_is_not_that_of_the_bytes() {
    let payload = github_payload("GET", ISSUES, "state=open", "");
    let read = honest(&payload);
    let created = issue(r#"{"title":"t"}"#);
    let write = honest(&created);
    let other_body = honest(&issue(r#"{"title":"u"}"#));
    let Call::Github { body: other, .. } = &other_body else {
        panic!("not a call of GitHub")
    };
    let other = serde_json::to_value(other).unwrap();
    let size = json!(other["bytes"].as_u64().unwrap() + 1);
    let (sent, posted) = (bytes(&payload), bytes(&created));
    for (what, claimed, sent) in [
        ("method", with(&read, "/method", json!("HEAD")), &sent),
        (
            "path",
            with(&read, "/path", json!("/repos/example/service/pulls")),
            &sent,
        ),
        ("query", with(&read, "/query", json!("state=closed")), &sent),
        ("right", with(&read, "/right", json!("issues:write")), &sent),
        ("body", with(&write, "/body", other.clone()), &posted),
        (
            "hash of a hidden body",
            with(&hidden(&write), "/body/sha256", other["sha256"].clone()),
            &posted,
        ),
        (
            "size of a hidden body",
            with(&hidden(&write), "/body/bytes", size),
            &posted,
        ),
    ] {
        refused(what, &claimed, sent);
    }
    // The repository is no part of the description, and is told apart from the path.
    let elsewhere = "example/other".parse().unwrap();
    for (claimed, payload) in [(&read, &payload), (&honest(&comments()), &comments())] {
        let verified = verify(claimed, &elsewhere, &bytes(payload));
        assert!(matches!(verified, Err(Failure::Invalid)));
    }
}

/// The app's word for what a body needs is held to the body.
#[test]
fn a_false_right_of_a_hidden_body_shows_in_the_bytes() {
    let created = issue(r#"{"title":"t"}"#);
    for (what, payload, right) in [
        ("another right of a route", created, "contents:write"),
        ("another right of a mutation", comments(), "contents:write"),
        ("a mutation as a read", comments(), "issues:read"),
        ("a read as a write", reads_issues(), "issues:write"),
    ] {
        let claimed = with(&hidden(&honest(&payload)), "/right", json!(right));
        refused(what, &claimed, &bytes(&payload));
    }
    // It said a read and hands over a mutation.
    let claimed = honest(&reads_issues());
    for claimed in [hidden(&claimed), claimed] {
        refused("a mutation in the bytes", &claimed, &bytes(&comments()));
    }
}

#[test]
fn bytes_that_make_no_such_call_are_refused() {
    let payload = issue(r#"{"title":"t"}"#);
    let (claimed, sent) = (honest(&payload), bytes(&payload));
    let changed = bytes(&issue(r#"{"title":"u"}"#));
    let differing = sent.iter().zip(&changed).filter(|(a, b)| a != b).count();
    assert_eq!((sent.len(), differing), (changed.len(), 1));
    refused("one byte", &claimed, &changed);

    let mut trailing = sent.clone();
    trailing.extend(b"{}");
    refused("trailing bytes", &claimed, &trailing);
    refused("no bytes", &claimed, b"");
    refused("a part", &claimed, &sent[..sent.len() - 1]);

    // Blanks change nothing that is sent, so only the limit refuses these.
    let mut long = sent.clone();
    long.resize(PROXY_BODY_LIMIT, b' ');
    assert!(verify(&claimed, &service(), &long).is_ok());
    long.push(b' ');
    refused("too long", &claimed, &long);

    // The owner is not told of another form of the answer.
    let mut raw = github_payload("GET", "/repos/example/service/pulls/1", "", "");
    let claimed = honest(&raw);
    raw["accept"] = json!("application/vnd.github.diff");
    refused("a diff", &claimed, &bytes(&raw));
}
