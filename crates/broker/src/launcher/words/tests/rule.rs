//! What a rule for the calls of a launcher says that it covers.

use serde_json::{Value, json};
use warden_broker_proto::operation::Digest;

use super::super::rule_lets;
use crate::requests::automatic::CallScope;

/// The words of a rule for `permission` that reaches as far as `reach`.
fn said(permission: &Value, reach: &Value) -> String {
    let scope = json!({
        "app": format!("{:032x}", 30), "reach": reach, "permission": permission,
        "destination": Digest::of(b"where it goes"),
    });
    let scope: CallScope = serde_json::from_value(scope).unwrap();
    rule_lets(&"desk-app".parse().unwrap(), &scope)
}

#[test]
fn a_wide_rule_says_that_it_is_for_what_is_enrolled_later_too() {
    let project = format!("{:032x}", 31);
    let (commit, fetch) = (json!({"kind": "commit"}), json!({"kind": "fetch"}));
    for (permission, reach, expected) in [
        (
            &commit,
            json!({"scope": "project", "project": project}),
            "desk-app can have commits signed in one project, for every repository where this is \
             enrolled, also later ones",
        ),
        (
            &fetch,
            json!({"scope": "project", "project": project, "account": "example"}),
            "desk-app can fetch with git in one project, for the repositories of example on GitHub \
             where this is enrolled, also later ones",
        ),
        (
            &commit,
            json!({"scope": "all_sessions"}),
            "desk-app can have commits signed in all its sessions, for every project where this is \
             enrolled, also later ones",
        ),
        (
            &fetch,
            json!({"scope": "all_sessions", "account": "example"}),
            "desk-app can fetch with git in all its sessions, for the repositories of example on \
             GitHub in every project where this is enrolled, also later ones",
        ),
    ] {
        assert_eq!(said(permission, &reach), expected);
    }
}
