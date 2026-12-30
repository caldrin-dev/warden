//! Asking for a call without asking the owner, and a check of what would be approved.

use serde_json::{Value, json};

use super::super::{
    CallAction, CheckCalls, CheckedCall, CreateCall, Decided, RefusedCall, WithoutRule,
};
use super::{CREATE, asked, parsed, set};

const CREATE_REFUSE: &str =
    include_str!("../../../../../../fuzz/seeds/proxy_operation/create_call_refuse");
const CHECK: &str = include_str!("../../../../../../fuzz/seeds/proxy_operation/check_calls");
const CHECKED: &str = include_str!("../../../../../../fuzz/seeds/proxy_operation/checked_call");

#[test]
fn the_vectors_read_as_they_are_written() {
    let asked: CreateCall = parsed(CREATE_REFUSE);
    assert_eq!(asked.without_rule, WithoutRule::Refuse);
    let check: CheckCalls = parsed(CHECK);
    let checked: CheckedCall = parsed(CHECKED);
    assert_eq!(checked.reason, Some(RefusedCall::NoRule));
    for (written, vector) in [
        (serde_json::to_string(&asked), CREATE_REFUSE),
        (serde_json::to_string(&check), CHECK),
        (serde_json::to_string(&checked), CHECKED),
    ] {
        assert_eq!(written.unwrap(), vector.trim_end());
    }
}

#[test]
fn a_caller_says_that_nobody_is_asked() {
    assert_eq!(asked().without_rule, WithoutRule::Ask);
    let with = |value: Value| {
        let mut body: Value = parsed(CREATE);
        set(&mut body, "without_rule", value);
        body
    };
    let refuse = with(json!("refuse"));
    let read: CreateCall = serde_json::from_value(refuse.clone()).unwrap();
    assert_eq!(read.without_rule, WithoutRule::Refuse);
    assert_eq!(serde_json::to_value(&read).unwrap(), refuse);
    // What a broker that does not know the field takes, and by which it knows the call again.
    let ask: CreateCall = serde_json::from_value(with(json!("ask"))).unwrap();
    assert_eq!(serde_json::to_string(&ask).unwrap(), CREATE.trim_end());
    for other in [json!("never"), json!("Refuse"), json!(""), json!(null)] {
        let read = serde_json::from_value::<CreateCall>(with(other.clone()));
        assert!(read.is_err(), "{other}");
    }
}

#[test]
fn a_call_without_a_rule_is_refused_by_a_reason_of_its_own() {
    let body = json!({"status": "refused", "reason": "no_rule"});
    let read: Decided = serde_json::from_value(body.clone()).unwrap();
    let reason = RefusedCall::NoRule;
    assert_eq!(read, Decided::Refused { reason });
    assert_eq!(serde_json::to_value(&read).unwrap(), body);
}

/// What checks `count` signatures.
fn checking(count: usize) -> Value {
    json!({
        "project": "3".repeat(32), "session": "1".repeat(32), "repository": "example/service",
        "calls": vec![json!({"kind": "commit"}); count],
    })
}

#[test]
fn a_check_is_of_1_to_20_calls() {
    for (count, reads) in [(0, false), (1, true), (20, true), (21, false)] {
        let read = serde_json::from_value::<CheckCalls>(checking(count));
        assert_eq!(read.is_ok(), reads, "{count}");
    }
}

#[test]
fn a_check_reads_only_as_it_is_written() {
    let body = checking(1);
    let read: CheckCalls = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(read.calls, [CallAction::Commit {}]);
    assert_eq!(serde_json::to_value(&read).unwrap(), body);
    let mut of_no_session = body.clone();
    of_no_session.as_object_mut().unwrap().remove("session");
    let read: CheckCalls = serde_json::from_value(of_no_session.clone()).unwrap();
    assert_eq!(read.session, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), of_no_session);
    for at in ["", "/calls/0"] {
        let mut more = body.clone();
        set(more.pointer_mut(at).unwrap(), "note", json!("more"));
        assert!(serde_json::from_value::<CheckCalls>(more).is_err(), "{at}");
    }
}

#[test]
fn a_checked_call_says_only_what_there_is_to_say() {
    for body in [
        json!({"covered": true, "rule": "7".repeat(32)}),
        json!({"covered": false, "reason": "no_rule"}),
        json!({"covered": false, "reason": "not_enrolled"}),
        json!({"covered": false}),
    ] {
        let read: CheckedCall = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), body);
    }
}
