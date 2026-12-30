//! What the owner reads about the end of a rule, for every kind of rule.

use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{Access, ApiGrant, CommitSigningGrant, Window};

use super::super::rule_changes;
use super::super::rule_ending::{after, before};
use super::operation_fixtures::{DEPLOY, view};
use super::{api_request, goal, ssh_request};
use crate::requests::automatic::{
    ExactDetails, ExactScope, InstallationPermissions, RuleTarget, page_fixture, releases_example,
};

fn exact(access: Access, details: ExactDetails) -> RuleTarget {
    RuleTarget::Exact(ExactScope {
        access,
        destination_digest: "1".repeat(64),
        details,
        provider_limit: None,
    })
}

fn ssh(relay: bool) -> RuleTarget {
    let host = "switch-01.lan".to_owned();
    let details = ExactDetails::Ssh {
        relay,
        host,
        port: 22,
    };
    exact(ssh_request(goal("Restart it"), Window::H1).access, details)
}

fn api() -> RuleTarget {
    let grant = ApiGrant {
        secret: "home-api".parse().unwrap(),
        origin: "https://api.example.com".to_owned(),
        methods: vec!["GET".to_owned()],
        path_prefix: "/v1/".to_owned(),
        header: "authorization".to_owned(),
        digest: "1".repeat(64),
    };
    let access = api_request(goal("Read devices"), &["GET"]).access;
    exact(access, ExactDetails::Api(grant))
}

fn signing() -> RuleTarget {
    let grant = CommitSigningGrant {
        key_fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
        digest: "1".repeat(64),
    };
    exact(Access::CommitSigning {}, ExactDetails::CommitSigning(grant))
}

fn release() -> RuleTarget {
    let access = Access::Release {
        repository: "example-owner/example-repo".parse().unwrap(),
        tag: "v1.2.3".parse().unwrap(),
        commit: "1".repeat(40).parse().unwrap(),
    };
    let details = ExactDetails::Release {
        facts_digest: "3".repeat(64),
        manifest: None,
        publish: true,
        tag_in_place: false,
        off_default_branch: false,
    };
    exact(access, details)
}

fn installation() -> RuleTarget {
    RuleTarget::Installation {
        file_owner: None,
        app_digest: "example".to_owned(),
        installation_id: 1234,
        permissions: InstallationPermissions::Selected(
            PermissionSet::parse("pull_requests:write").unwrap(),
        ),
        full_reach: true,
    }
}

fn operation() -> RuleTarget {
    let asked = view(&DEPLOY, goal("Deploy the nightly build"), false, None);
    RuleTarget::Operation(Box::new(asked.operation.unwrap().rule_scope().unwrap()))
}

const KEY: &str = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";

const TOKENS: &str =
    "This revokes its GitHub token grants. Tokens already issued can work for up to an hour.";

#[test]
fn each_kind_of_rule_says_what_ends_and_what_does_not() {
    for (target, said) in [
        (
            Some(operation()),
            "This revokes the calls that it approved and that have not finished. What was already \
             sent may still take effect.",
        ),
        (Some(page_fixture().0.scope.target), TOKENS),
        (Some(installation()), TOKENS),
        (
            Some(ssh(true)),
            "This revokes its SSH grants and closes their open sessions. Commands already started \
             on the target can go on.",
        ),
        (
            Some(ssh(false)),
            "This revokes its SSH grants. Certificates already issued work until they expire, and \
             open sessions can continue.",
        ),
        (
            Some(api()),
            "This revokes its API grants and stops calls in progress. What was already sent may \
             still take effect.",
        ),
        (
            Some(signing()),
            "This revokes its commit signing grants. Commits already signed stay signed.",
        ),
        (
            Some(release()),
            "This revokes its release grants. A step that already started may still take effect.",
        ),
        (
            Some(RuleTarget::Releases(releases_example(2))),
            "This revokes its release grants. A step that already started may still take effect.",
        ),
        (
            // Of any kind, so everything that may go on is said.
            None,
            "This revokes what it approved. Certificates and tokens already issued can work until \
             they expire, and SSH sessions may stay open. What was already sent may still take \
             effect.",
        ),
    ] {
        let target = target.as_ref();
        assert_eq!(
            before(target, KEY),
            format!("{said} Future requests need approval.")
        );
        assert_eq!(after(target, KEY, true), format!("Rule removed. {said}"));
        assert_eq!(after(target, KEY, false), format!("Rule paused. {said}"));
    }
}

/// Access and details of different kinds are no kind that warden knows.
#[test]
fn a_rule_of_mixed_kinds_leaves_out_nothing_that_may_go_on() {
    let RuleTarget::Exact(signing) = signing() else {
        panic!("not exact")
    };
    let RuleTarget::Exact(mut mixed) = ssh(true) else {
        panic!("not exact")
    };
    mixed.details = signing.details;
    assert_eq!(
        before(Some(&RuleTarget::Exact(mixed)), KEY),
        before(None, KEY)
    );
}

/// The question and the answer after it say alike what a device keeps.
#[test]
fn a_rule_of_a_device_says_what_the_device_keeps() {
    let target = api();
    let kept = "Separate device GETs enabled by the operator stay available.";
    let said = before(Some(&target), "device:phone");
    assert!(said.contains(kept), "{said}");
    for deleted in [true, false] {
        let said = after(Some(&target), "device:phone", deleted);
        assert!(said.ends_with(kept), "{said}");
    }
    assert!(!before(Some(&target), KEY).contains(kept));
}

/// A date is shown to the minute, and is another date when only its seconds differ.
#[test]
fn a_review_lists_an_end_that_differs_by_seconds() {
    let listed = |was: i64, is: i64| {
        let ending = |at| {
            let mut scope = page_fixture().0.scope;
            scope.expires_at = Some(at);
            scope
        };
        let changed = rule_changes::section(&ending(was), &ending(is), None, None).into_string();
        changed.contains("<bdi>End</bdi>")
    };
    assert!(listed(1_800_000_000, 1_800_000_030));
    assert!(!listed(1_800_000_000, 1_800_000_000));
}
