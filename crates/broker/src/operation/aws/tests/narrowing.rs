//! What the credential of a call is narrowed to, and what the owner is warned of.

use warden_broker_proto::aws::catalog;

use super::super::danger::{self, Group};
use super::super::{Whole, narrowed, policy};
use super::{Call, FORM, actions, call, cbor, ec2, target_with};

fn groups(prefix: &str, operation: &str) -> Vec<Group> {
    let found = danger::of(prefix, operation, false);
    found.iter().map(|warning| warning.group).collect()
}

#[test]
fn a_known_operation_is_narrowed_to_its_actions() {
    let found = ec2("Action=RunInstances").found();
    assert_eq!(
        actions(&found.narrowing).unwrap(),
        ["ec2:CreateTags", "ec2:RunInstances", "iam:PassRole"]
    );
}

#[test]
fn the_policy_allows_and_denies() {
    let found = ec2("Action=DescribeInstances").found();
    assert_eq!(
        policy(&found.narrowing).unwrap().canonical(),
        r#"{"Statement":[{"Action":["ec2:DescribeInstances"],"Effect":"Allow","Resource":["*"]},{"Effect":"Deny","NotAction":["ec2:DescribeInstances"],"Resource":["*"]}],"Version":"2012-10-17"}"#
    );
}

#[test]
fn no_actions_is_whole_role() {
    let host = "sts.eu-west-1.amazonaws.com";
    let found = call("POST", host, "/", ("sts", "eu-west-1"))
        .with("content-type", FORM)
        .body("Action=AssumeRoleWithSAML")
        .found();
    assert_eq!(actions(&found.narrowing), Err(Whole::NoActions));
    assert!(policy(&found.narrowing).is_none());
}

#[test]
fn a_policy_over_1800_is_whole_role_too_large() {
    let many = |count: usize| {
        let action = |index: usize| catalog::Action {
            name: format!("ec2:Synthetic{index:07}").leak(),
            write: false,
            list: false,
            permissions: false,
            tagging: false,
        };
        actions(&narrowed(&(0..count).map(action).collect::<Vec<_>>()).unwrap())
    };
    assert_eq!(many(30).unwrap().len(), 30);
    assert_eq!(many(60), Err(Whole::TooLarge));
}

#[test]
fn an_action_that_is_none_refuses_the_call() {
    let action = |name: &'static str| catalog::Action {
        name,
        write: false,
        list: false,
        permissions: false,
        tagging: false,
    };
    let good = action("ec2:DescribeInstances");
    narrowed(&[good]).unwrap();
    narrowed(&[good, action("ec2:Describe Instances")]).unwrap_err();
    // It is too long for a policy, but not for want of other actions.
    narrowed(&[action(format!("ec2:{}", "a".repeat(1_800)).leak())]).unwrap_err();
}

#[test]
fn an_operation_the_target_lists_is_whole_role_listed() {
    let describe = ec2("Action=DescribeInstances");
    let narrowing = |call: &Call, listed: &str| {
        let found = call.at_target(&target_with(listed)).ok().unwrap();
        actions(&found.narrowing)
    };
    assert_eq!(
        narrowing(&describe, "ec2:RunInstances ec2:DescribeInstances"),
        Err(Whole::Listed)
    );
    for other in [
        "ec2:DescribeImages",
        "ec2:describeinstances",
        "rds:DescribeInstances",
    ] {
        assert!(narrowing(&describe, other).is_ok(), "{other}");
    }
    // An entry can have IAM's name of a service where that is no prefix.
    let metrics = cbor("/service/GraniteServiceVersion20100801/operation/ListMetrics");
    for listed in ["monitoring:ListMetrics", "cloudwatch:ListMetrics"] {
        assert_eq!(narrowing(&metrics, listed), Err(Whole::Listed), "{listed}");
    }
    // `bedrock` is another prefix, so its entries are for that one only.
    let agent = call(
        "POST",
        "bedrock-agent-runtime.eu-west-1.amazonaws.com",
        "/agents/session-1",
        ("bedrock", "eu-west-1"),
    );
    assert!(narrowing(&agent, "bedrock:InvokeInlineAgent").is_ok());
}

#[test]
fn an_approval_of_a_narrowed_call_is_none_for_the_whole_role() {
    let call = ec2("Action=DescribeInstances");
    let narrowed = call.found();
    assert_eq!(narrowed.authority, call.found().authority);
    let whole = call.at_target(&target_with("ec2:DescribeInstances"));
    assert_ne!(whole.ok().unwrap().authority, narrowed.authority);
    let other = ec2("Action=DescribeImages").found();
    assert_ne!(other.authority, narrowed.authority);
}

#[test]
fn get_secret_value_returns_a_secret() {
    assert_eq!(groups("secretsmanager", "GetSecretValue"), [Group::Secret]);
}

#[test]
fn send_command_runs_code() {
    let warnings = danger::of("ssm", "SendCommand", false);
    let code = warnings.iter().find(|warning| warning.group == Group::Code);
    assert!(code.unwrap().reason.is_some());
}

#[test]
fn put_role_policy_is_permissions() {
    let change = Group::Change { deletes: false };
    assert_eq!(groups("iam", "PutRolePolicy"), [Group::Permissions, change]);
}

#[test]
fn whatever_gives_access_is_permissions() {
    for (prefix, operation) in [
        // Only `iam:PassRole` among its actions says so.
        ("glue", "CreateCrawler"),
        // AWS marks these as writes only, or does not say.
        ("organizations", "CreateAccount"),
        ("sts", "AssumeRoleWithSAML"),
        ("iam", "MakeCoffee"),
    ] {
        let groups = groups(prefix, operation);
        assert!(groups.contains(&Group::Permissions), "{prefix}:{operation}");
    }
    assert_eq!(groups("iam", "ListRoles"), [Group::Read]);
}

#[test]
fn terminate_instances_is_a_deleting_change() {
    let deletes = [Group::Change { deletes: true }];
    assert_eq!(groups("ec2", "TerminateInstances"), deletes);
    assert_eq!(groups("lambda", "DELETE /2015-03-31/unlisted"), deletes);
}

#[test]
fn describe_instances_is_read_only() {
    assert_eq!(groups("ec2", "DescribeInstances"), [Group::Read]);
}

#[test]
fn an_operation_in_two_groups_has_both() {
    let change = Group::Change { deletes: false };
    assert_eq!(
        groups("sts", "AssumeRole"),
        [Group::Permissions, Group::Secret, change]
    );
    assert_eq!(
        groups("ec2", "RunInstances"),
        [Group::Permissions, Group::Code, change]
    );
}

#[test]
fn every_line_of_the_curated_list_names_a_catalog_operation() {
    for text in danger::LIST.lines() {
        let (operation, _) = danger::line(text).unwrap_or_else(|| panic!("{text}"));
        let (prefix, name) = operation.split_once(':').unwrap();
        let service = catalog::service(prefix).unwrap_or_else(|| panic!("{text}"));
        assert!(!catalog::operations(service, name).is_empty(), "{text}");
    }
    assert!(danger::LIST.lines().is_sorted_by(|a, b| a < b));
}
