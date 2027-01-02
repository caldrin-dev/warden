//! Calls that are asked for ahead by the name of their operation.

use serde_json::{Value, json};
use warden_broker_proto::aws::catalog::{self, Service, operations};
use warden_broker_proto::permissions::OperationPermission;

use super::super::{Limit, Limits, asked_at, named};
use super::s3::sample;
use super::whole_catalog::{CATALOG, calls, in_parts};
use super::*;
use crate::operation::permission::{Place, summary_ahead};

/// A permission for the calls of `operation` of `service` in `region`, at `endpoint` if that is
/// said.
fn wanted(
    service: &str,
    operation: &str,
    region: &str,
    endpoint: Option<&str>,
) -> OperationPermission {
    let mut action = json!({"service": service, "operation": operation});
    if let Some(endpoint) = endpoint {
        action["endpoint"] = json!(endpoint);
    }
    with_action(&json!({ "aws": action }), region)
}

fn with_action(action: &Value, region: &str) -> OperationPermission {
    let wanted = json!({
        "provider": {"aws": {
            "account": "123456789012", "role": "warden-build", "region": region,
        }},
        "target": "build",
        "repository": "example/build",
        "project": "00000000000000000000000000000001",
        "action": action,
    });
    serde_json::from_value(wanted).unwrap()
}

/// What a rule holds for the calls of `operation` of S3.
pub(super) fn ahead(operation: &str) -> (Permission, Place) {
    asked_at(&wanted("s3", operation, "eu-west-1", None), &target()).unwrap()
}

/// What a rule made from `found` holds of it.
pub(super) fn held(found: Classification) -> (Permission, Place) {
    let place = found.permission.action.place(&found.provider);
    (found.permission, place)
}

/// How many calls are exactly what was asked for ahead, how many of those are of a global service,
/// and the operations of those that cannot be asked for.
#[derive(Default)]
struct Ahead {
    equal: usize,
    global: usize,
    refused: Vec<String>,
}

impl Ahead {
    /// Compare each call of the operation `name` of `service`, which has these `routes`, with what
    /// is asked for by that name.
    fn check(&mut self, service: &Service, name: &str, routes: &str, target: &AwsTarget) {
        let (prefix, entries) = (service.prefix, operations(service, name));
        let asked = wanted(prefix, name, "eu-west-1", Some(prefix));
        let asked = asked_at(&asked, target);
        for call in calls(service, name, routes) {
            // What commits to an approval of the call is no part of what a rule holds.
            let Ok(found) = call.read(|request| named(request, Limits::of(target))) else {
                assert!(asked.is_err(), "{prefix}:{name}");
                continue;
            };
            match &asked {
                Ok(asked) => {
                    let place = found.permission.action.place(&found.provider);
                    assert_eq!(*asked, (found.permission, place), "{prefix}:{name}");
                    self.equal += 1;
                    self.global += usize::from(service.global);
                }
                // Which of several APIs is meant cannot be said, and no role limits the others.
                Err(why) => {
                    let has_reason =
                        entries.len() > 1 || entries.iter().any(|entry| entry.unsigned);
                    assert!(has_reason, "{prefix}:{name}: {why}");
                    self.refused.push(name.to_owned());
                }
            }
        }
    }
}

/// Each operation that can be asked for is exactly what its real calls are, in each form that a
/// tool can give them, whether or not the target sends it with the whole role.
#[test]
fn an_operation_of_the_catalog_asked_for_ahead_is_what_its_calls_are() {
    let mut chosen = Vec::new();
    let mut service = None;
    for (index, line) in CATALOG.lines().enumerate() {
        let fields: Vec<_> = line.split('\t').collect();
        if !fields[0].is_empty() {
            service = catalog::service(fields[0]);
            continue;
        }
        let (service, name): (&Service, _) = (service.unwrap(), fields[1]);
        let entries = operations(service, name);
        if service.prefix == "s3" {
            continue;
        }
        // A part of those that nothing sets apart is enough, and all of them take seconds.
        if entries.len() == 1 && !entries[0].unsigned && index % 8 != 0 {
            continue;
        }
        chosen.push((service, name, fields[2]));
    }
    let narrowed = target();
    let parts = in_parts(&chosen, |part| {
        let mut found = Ahead::default();
        for (service, name, routes) in part {
            found.check(service, name, routes, &narrowed);
        }
        found
    });
    let equal: usize = parts.iter().map(|part| part.equal).sum();
    let global: usize = parts.iter().map(|part| part.global).sum();
    let refused: Vec<_> = parts.iter().flat_map(|part| &part.refused).collect();
    assert!(equal > 2_000 && global > 20, "{equal} {global}");
    assert!(refused.len() < 200, "{refused:?}");
}

/// Its real calls have only what they need, or all that they can have. None has a deprecated name,
/// so a rule for one would cover nothing.
#[test]
fn an_operation_of_s3_is_found_as_itself_and_asked_for_ahead_or_refused_for_a_reason() {
    let target = target();
    let (mut exact, mut renamed, mut elsewhere) = (0, Vec::new(), Vec::new());
    for entry in catalog::routes(catalog::service("s3").unwrap()) {
        let name = entry.name;
        let calls = [sample(entry, |key| key.required), sample(entry, |_| true)];
        let asked = asked_at(&wanted("s3", name, "eu-west-1", None), &target);
        if let Some(successor) = entry.keys.successor {
            let why = asked.unwrap_err();
            assert!(why.contains(&format!("ask for s3:{successor}")), "{name}");
            for call in calls {
                assert_eq!(operation(&call.found()), format!("s3:{successor}"));
            }
            renamed.push(name);
            continue;
        }
        if entry.keys.other_host {
            let said = format!("does not call {name}:");
            assert!(asked.unwrap_err().contains(&said), "{name}");
            // With nothing of its own, this is the request of ListBuckets.
            let shared = usize::from(name == "ListDirectoryBuckets");
            for call in &calls[shared..] {
                call.refused();
            }
            elsewhere.push(name);
            continue;
        }
        assert!(asked.is_ok(), "{name}");
        for call in calls {
            let found = call.found();
            assert_eq!(operation(&found), format!("s3:{name}"));
            assert!(asked == Ok(held(found)), "{name}");
        }
        exact += 1;
    }
    assert_eq!(exact, 111);
    // AWS has another name for each of these requests now.
    assert_eq!(
        renamed,
        [
            "GetBucketLifecycle",
            "GetBucketNotification",
            "PutBucketLifecycle",
            "PutBucketNotification"
        ]
    );
    // For directory buckets and Object Lambda.
    assert_eq!(
        elsewhere,
        [
            "CreateSession",
            "ListDirectoryBuckets",
            "RenameObject",
            "WriteGetObjectResponse"
        ]
    );
}

/// A call as the CLI makes it, and the words that ask for it ahead.
#[test]
fn the_role_the_region_and_the_target_decide_what_is_asked_for() {
    let iam = || {
        call("POST", "iam.amazonaws.com", "/", ("iam", "us-east-1"))
            .with("content-type", FORM)
            .body("Action=ListUsers&Version=2010-05-08")
    };
    let describe = || ec2("Action=DescribeInstances&Version=2016-11-15&MaxResults=5");
    let of_path = || lambda("PUT", "/2015-03-31/unlisted?b=1&acl");
    for (service, operation, whole_role, real) in [
        ("ec2", "DescribeInstances", "", describe()),
        (
            "ec2",
            "DescribeInstances",
            "ec2:DescribeInstances",
            describe(),
        ),
        // One that the catalog lacks, by the name that the call has.
        ("ec2", "MakeCoffee", "", ec2("Action=MakeCoffee")),
        ("lambda", "PUT /2015-03-31/unlisted?acl&b", "", of_path()),
        // For every region, whatever the region that the agent gives.
        ("iam", "ListUsers", "", iam()),
        (
            "ecr",
            "DescribeImages",
            "",
            call(
                "POST",
                "api.ecr.eu-west-1.amazonaws.com",
                "/",
                ("ecr", "eu-west-1"),
            )
            .with("content-type", JSON)
            .with(
                "x-amz-target",
                "AmazonEC2ContainerRegistry_V20150921.DescribeImages",
            ),
        ),
    ] {
        let target = target_with(whole_role);
        let asked = wanted(service, operation, "eu-west-1", None);
        let asked = asked_at(&asked, &target).unwrap_or_else(|why| panic!("{operation}: {why}"));
        let found = real
            .at_target(&target)
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(asked, held(found), "{service}:{operation} {whole_role}");
    }
}

#[test]
fn what_cannot_be_asked_for_ahead_is_refused_saying_why() {
    let target = target_in("eu-west-1 eu-central-1", "");
    for (service, operation, region, endpoint, said) in [
        (
            "ec2",
            "DescribeInstances",
            "us-west-2",
            None,
            "its regions are eu-west-1, eu-central-1",
        ),
        (
            "nothing",
            "Get",
            "eu-west-1",
            None,
            "does not know the AWS service",
        ),
        // Both have it.
        (
            "ses",
            "TagResource",
            "eu-west-1",
            None,
            "--endpoint: email, mail-manager",
        ),
        (
            "ses",
            "TagResource",
            "eu-west-1",
            Some("ec2"),
            "Its endpoints are: email, mail-manager",
        ),
        (
            "lambda",
            "MakeCoffee",
            "eu-west-1",
            None,
            "does not know the operation",
        ),
        // It has a name.
        (
            "lambda",
            "GET /2015-03-31/functions/nightly",
            "eu-west-1",
            None,
            "ask for lambda:GetFunction",
        ),
        // Two ways to write one name.
        (
            "lambda",
            "PUT /unlisted?b&acl",
            "eu-west-1",
            None,
            "in order",
        ),
        (
            "lambda",
            "PUT /unlisted?acl=1",
            "eu-west-1",
            None,
            "in order",
        ),
        (
            "sts",
            "AssumeRoleWithWebIdentity",
            "eu-west-1",
            None,
            "no rule can cover it. Make the call when you need it",
        ),
        // A rule for it would match no call, as warden refuses each.
        (
            "s3",
            "GET /build-artifacts/key?acl&tagging",
            "eu-west-1",
            None,
            "so it refuses it",
        ),
        // Only S3 Control, which shares the name `s3`, has it.
        ("s3", "CreateJob", "eu-west-1", None, "not S3 Control"),
        (
            "ec2",
            "Describe Instances",
            "eu-west-1",
            None,
            "no method and path",
        ),
        (
            "ec2",
            "x\r\ny",
            "eu-west-1",
            None,
            "does not name an operation",
        ),
    ] {
        let why = asked_at(&wanted(service, operation, region, endpoint), &target).unwrap_err();
        assert!(why.contains(said), "{service}:{operation}: {why}");
    }
}

/// In the wrong case, or as the AWS CLI writes it.
#[test]
fn another_spelling_of_an_operation_is_refused_with_its_name() {
    for (service, operation, name) in [
        ("lambda", "getfunction", Some("lambda:GetFunction")),
        ("ec2", "describeinstances", Some("ec2:DescribeInstances")),
        ("ec2", "describe-instances", Some("ec2:DescribeInstances")),
        ("rds", "create-db-instance", Some("rds:CreateDBInstance")),
        // Two services have the name `s3`, and one of them the operation.
        ("s3", "list-objects-v2", Some("s3:ListObjectsV2")),
        // Both have it, and warden calls only one of them.
        ("s3", "create-bucket", Some("s3:CreateBucket")),
        ("lambda", "make-coffee", None),
    ] {
        let wanted = wanted(service, operation, "eu-west-1", None);
        let why = asked_at(&wanted, &target()).unwrap_err();
        let meant = name.map(|name| format!("Did you mean {name}?"));
        let is_said = meant.map_or(!why.contains("Did you mean"), |said| why.contains(&said));
        assert!(is_said, "{operation}: {why}");
    }
}

/// Nothing that an agent can send says what limits the calls.
#[test]
fn only_names_are_read_of_what_is_asked_for() {
    let full = json!({"service": "ec2", "operation": "RunInstances",
        "limit": {"actions": ["ec2:DescribeInstances"]}, "groups": ["read"]});
    for action in [
        json!({ "aws": full }),
        json!({"aws": "x"}),
        json!({"nomad": "list_jobs"}),
    ] {
        assert!(asked_at(&with_action(&action, "eu-west-1"), &target()).is_err());
    }
    let mut other = wanted("ec2", "DescribeInstances", "eu-west-1", None);
    for (account, role) in [
        ("210987654321", "warden-build"),
        ("123456789012", "warden-other"),
    ] {
        other.provider = Provider::Aws {
            account: account.to_owned(),
            role: role.to_owned(),
            region: "eu-west-1".to_owned(),
        };
        assert!(asked_at(&other, &target()).is_err());
    }
}

#[test]
fn an_operation_that_warden_does_not_know_is_noted_to_have_the_whole_role() {
    for (operation, whole_role, noted) in [
        ("DescribeInstances", "", None),
        (
            "DescribeInstances",
            "ec2:DescribeInstances",
            Some("whole_role"),
        ),
        ("MakeCoffee", "", Some("does not know")),
    ] {
        let asked = wanted("ec2", operation, "eu-west-1", None);
        let (found, place) = asked_at(&asked, &target_with(whole_role)).unwrap();
        let Action::Aws(call) = found.action else {
            panic!("{operation}")
        };
        assert_eq!(matches!(call.limit, Limit::WholeRole(_)), noted.is_some());
        let note = call.whole_role_note(&place);
        assert_eq!(note.is_some(), noted.is_some());
        assert!(note.unwrap_or_default().contains(noted.unwrap_or_default()));
    }
}

/// The line of the notification, of the pending list and of History.
#[test]
fn a_line_says_what_is_asked_for_as_whom_and_where() {
    const ONLY: &str = "DescribeInstances, as role warden-build of account 123456789012 in region \
                        eu-west-1";
    const WHOLE: &str = "DescribeInstances, with the whole role warden-build of account";
    for (operation, whole_role, said) in [
        ("DescribeInstances", Some(""), ONLY),
        ("DescribeInstances", Some("ec2:DescribeInstances"), WHOLE),
        // Nothing says what the target is.
        (
            "DescribeInstances",
            None,
            "DescribeInstances, with up to the whole role warden-build",
        ),
        ("MakeCoffee", None, "does not know, with the whole role"),
    ] {
        let wanted = wanted("ec2", operation, "eu-west-1", None);
        let found = whole_role.map(|listed| asked_at(&wanted, &target_with(listed)).unwrap());
        let found = found
            .as_ref()
            .map(|(permission, place)| (permission, place));
        let line = summary_ahead(&wanted, found);
        assert!(line.contains(said), "{said}");
    }
}
