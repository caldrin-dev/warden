//! What the curated list and the name of an operation say of its danger, and that no operation
//! which looks like it returns a credential is missing from the list by oversight.

use std::collections::BTreeSet;

use warden_broker_proto::aws::catalog;

use super::super::danger::{self, Group, LIST};
use super::narrowing::groups;
use super::whole_catalog::CATALOG;

/// `service:Operation` and a reason on each line, sorted: the operations whose names look like they
/// return a credential, but that return none. What is not sure belongs in the list instead.
const WAIVED: &str = include_str!("../danger-waived.tsv");

const CHANGE: Group = Group::Change { deletes: false };
const DELETES: Group = Group::Change { deletes: true };

/// Every operation of the catalog, as `service:Operation`.
fn all() -> BTreeSet<String> {
    let mut prefix = "";
    let mut names = BTreeSet::new();
    for line in CATALOG.lines() {
        let mut fields = line.split('\t');
        match fields.next().unwrap() {
            "" => {
                names.insert(format!("{prefix}:{}", fields.next().unwrap()));
            }
            service => prefix = service,
        }
    }
    names
}

fn looks_like_a_credential(operation: &str) -> bool {
    let parts = [
        "Credential",
        "Token",
        "Password",
        "Secret",
        "ApiKey",
        "APIKey",
        "StreamKey",
        "Presigned",
        "AuthCode",
        "AccessKey",
        "PrivateKey",
        "KeyPair",
    ];
    parts.iter().any(|part| operation.contains(part))
        || operation.ends_with("Url")
        || operation.ends_with("URL")
}

#[test]
fn every_line_of_the_curated_list_names_a_catalog_operation() {
    let mut seen = BTreeSet::new();
    for text in LIST.lines() {
        let (operation, warning) = danger::line(text).unwrap_or_else(|| panic!("{text}"));
        let (prefix, name) = operation.split_once(':').unwrap();
        let service = catalog::service(prefix).unwrap_or_else(|| panic!("{text}"));
        assert!(!catalog::operations(service, name).is_empty(), "{text}");
        assert!(seen.insert((operation, warning.group)), "twice: {text}");
        let shown = danger::of(prefix, name, false);
        assert!(shown.contains(&warning), "{text}");
        assert!(
            shown.is_sorted_by(|a, b| a.group < b.group),
            "a group is shown twice: {text}"
        );
    }
    assert!(LIST.lines().is_sorted_by(|a, b| a < b));
}

#[test]
fn an_operation_that_looks_like_a_credential_is_listed_or_waived() {
    let listed: BTreeSet<_> = LIST
        .lines()
        .map(|line| line.split_once('\t').unwrap().0)
        .collect();
    let mut waived = BTreeSet::new();
    for line in WAIVED.lines() {
        let (name, reason) = line.split_once('\t').unwrap_or_else(|| panic!("{line}"));
        assert!(!reason.is_empty() && !reason.contains('\t'), "{line}");
        waived.insert(name);
    }
    assert!(WAIVED.lines().is_sorted_by(|a, b| a < b));

    let all = all();
    let looks: BTreeSet<_> = all
        .iter()
        .map(String::as_str)
        .filter(|name| looks_like_a_credential(name.split_once(':').unwrap().1))
        .collect();
    let undecided: Vec<_> = looks
        .iter()
        .filter(|name| !listed.contains(*name) && !waived.contains(*name))
        .collect();
    assert!(
        undecided.is_empty(),
        "add each to danger.tsv, or to danger-waived.tsv if it surely returns no credential: \
         {undecided:?}"
    );
    let needless: Vec<_> = waived
        .iter()
        .filter(|name| !looks.contains(*name) || listed.contains(*name))
        .collect();
    assert!(needless.is_empty(), "waived for nothing: {needless:?}");
}

#[test]
fn a_listed_grant_of_access_is_permissions() {
    // AWS marks each only as a write.
    for (prefix, operation) in [
        ("eks", "AssociateAccessPolicy"),
        ("cognito-idp", "AdminSetUserPassword"),
        ("lakeformation", "GrantPermissions"),
    ] {
        let found = danger::of(prefix, operation, false);
        assert_eq!(found[0].group, Group::Permissions, "{prefix}:{operation}");
        assert!(found[0].reason.is_some(), "{prefix}:{operation}");
    }
}

#[test]
fn an_answer_with_something_that_aws_marks_as_sensitive_is_a_secret() {
    let secret = |prefix, operation| {
        let found = danger::of(prefix, operation, false);
        let of_secret: Vec<_> = found.iter().filter(|w| w.group == Group::Secret).collect();
        let [warning] = *of_secret else {
            panic!("{prefix}:{operation}: {found:?}")
        };
        warning.reason.unwrap()
    };
    let marked = "Its answer has fields that AWS marks as sensitive.";
    // Neither the list nor its name says anything of the first. The second is waived, which
    // answers only for the name.
    for (prefix, operation) in [
        ("cloudcontrolapi", "GetResourceRequestStatus"),
        ("voice-chime", "ListVoiceConnectorTerminationCredentials"),
    ] {
        assert_eq!(groups(prefix, operation), [Group::Secret]);
        assert_eq!(secret(prefix, operation), marked);
    }
    // What the list says of it comes first.
    assert_eq!(
        secret("amplify", "GetApp"),
        "Its answer includes environment variables, which can hold secrets."
    );
    // Listed for another group only.
    assert_eq!(secret("cloudcontrolapi", "CreateResource"), marked);
    assert_eq!(groups("ec2", "DescribeRegions"), [Group::Read]);
}

#[test]
fn a_verb_that_changes_something_is_no_read_whatever_aws_says() {
    assert_eq!(groups("context", "ExecuteSql"), [Group::Secret, CHANGE]);
    for (prefix, operation) in [
        ("airflow-serverless", "CreateAirflowUiUrl"),
        ("kinesisanalytics", "CreateApplicationPresignedUrl"),
    ] {
        assert_eq!(groups(prefix, operation), [Group::Secret, CHANGE]);
    }
    for (prefix, operation) in [("ec2", "DescribeInstances"), ("iam", "ListRoles")] {
        assert_eq!(groups(prefix, operation), [Group::Read]);
    }

    let verbs = "Create Update Delete Put Set Start Stop Run Invoke Execute Send Modify Attach \
                 Detach Associate Disassociate Register Deregister Enable Disable Import Restore \
                 Reboot Terminate Cancel Add Remove Reset Rotate Revoke Grant Publish Apply Accept \
                 Reject";
    for verb in verbs.split_whitespace() {
        assert!(danger::changes(&format!("{verb}Thing")), "{verb}");
    }
    for verb in ["Get", "List", "Describe"] {
        assert!(!danger::changes(&format!("{verb}Thing")), "{verb}");
    }
}

#[test]
fn an_operation_that_deletes_is_a_deleting_change() {
    for word in ["Delete", "Terminate", "Remove", "Deregister", "Purge"] {
        for before in ["", "Batch", "Admin"] {
            let name = format!("{before}{word}Things");
            assert_eq!(groups("ec2", &name), [DELETES], "{name}");
        }
    }
    for (prefix, operation) in [
        ("ec2", "TerminateInstances"),
        ("api.ecr", "BatchDeleteImage"),
        ("cognito-idp", "AdminDeleteUser"),
        ("kms", "ScheduleKeyDeletion"),
        ("lambda", "DELETE /2015-03-31/unlisted"),
        // The verb comes later in the name.
        ("discovery", "StartBatchDeleteConfigurationTask"),
        ("fsx", "DetachAndDeleteS3AccessPoint"),
        ("medialive", "StartDeleteMonitorDeployment"),
        ("transfer", "StartRemoteDelete"),
    ] {
        assert_eq!(groups(prefix, operation), [DELETES], "{prefix}:{operation}");
    }
    for (prefix, operation) in [
        ("kms", "CancelKeyDeletion"),
        ("ec2", "ScheduleThing"),
        ("ec2", "StartDeletedThing"),
        ("network-firewall", "UpdateFirewallDeleteProtection"),
    ] {
        assert_eq!(groups(prefix, operation), [CHANGE], "{prefix}:{operation}");
    }
    for (prefix, operation) in [
        ("discovery", "DescribeBatchDeleteConfigurationTask"),
        ("frauddetector", "GetDeleteEventsByEventTypeStatus"),
    ] {
        assert_eq!(groups(prefix, operation), [Group::Read]);
    }
}
