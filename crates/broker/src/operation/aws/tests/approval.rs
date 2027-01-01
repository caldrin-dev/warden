//! What an approval is bound to, and what is never sent.

use super::super::danger::{Group, Warning};
use super::super::{Approved, Limit, SCOPE_REGION, Whole, classify};
use super::{Call, EC2, ec2, target, target_in};
use crate::operation::aws;
use crate::operation::permission::{Action, Permission};
use warden_broker_proto::operation::{Provider, Transport};

fn provider(account: &str, role: &str, region: &str) -> Provider {
    Provider::Aws {
        account: account.to_owned(),
        role: role.to_owned(),
        region: region.to_owned(),
    }
}

/// To call `operation` with a credential for the action of the same name.
fn permission(service: &str, iam: &str, operation: &str) -> Permission {
    Permission {
        action: Action::Aws(aws::Call {
            service: service.to_owned(),
            operation: operation.to_owned(),
            limit: Limit::Actions(vec![format!("{iam}:{operation}")]),
            groups: vec![Group::Read],
        }),
        resource: None,
    }
}

#[test]
fn each_fact_of_a_call_changes_what_its_approval_is_bound_to() {
    let base = provider("123456789012", "warden-build", "eu-west-1");
    let account = provider("210987654321", "warden-build", "eu-west-1");
    let role = provider("123456789012", "warden-other", "eu-west-1");
    let region = provider("123456789012", "warden-build", "eu-north-1");
    let describe = permission("ec2", "ec2", "DescribeInstances");
    let run = permission("ec2", "ec2", "RunInstances");
    let (read, change) = (
        [Warning::from(Group::Read)],
        [Warning::from(Group::Change { deletes: false })],
    );
    let approved = Approved {
        provider: &base,
        role: "arn:aws:iam::123456789012:role/warden-build",
        signed_for: "ec2",
        permission: &describe,
        whole: None,
        actions: &["ec2:DescribeInstances"],
        effects: "It reads.",
        danger: &read,
        version: None,
    };
    // Each differs from `approved` in one fact.
    let mut others = [approved; 12];
    others[0].provider = &account;
    others[1].provider = &role;
    others[2].provider = &region;
    others[3].role = "arn:aws:iam::123456789012:role/path/warden-build";
    others[4].signed_for = "ec2-other";
    others[5].permission = &run;
    others[6].whole = Some(Whole::Listed);
    others[7].whole = Some(Whole::Unknown);
    others[8].actions = &["ec2:DescribeInstances", "ec2:RunInstances"];
    others[9].effects = "It writes.";
    others[10].danger = &change;
    others[11].version = Some("2016-11-15");
    let mut seen = vec![approved.authority().unwrap()];
    for (index, other) in others.iter().enumerate() {
        let authority = other.authority().unwrap();
        assert!(!seen.contains(&authority), "{index}");
        seen.push(authority);
    }
}

#[test]
fn an_approval_is_bound_to_the_facts_of_the_call_and_of_the_target() {
    // A service that signs by another name than its host has.
    let host = "email.eu-west-1.amazonaws.com";
    let found = super::call("GET", host, "/v2/email/contact-lists", ("ses", "eu-west-1")).found();
    let approved = Approved {
        provider: &provider("123456789012", "warden-build", "eu-west-1"),
        role: "arn:aws:iam::123456789012:role/warden-build",
        signed_for: "ses",
        permission: &permission("email", "ses", "ListContactLists"),
        whole: None,
        actions: &["ses:ListContactLists"],
        effects: "The credential for this call allows only: ses:ListContactLists. It allows this \
                  on anything that the role warden-build can reach.",
        danger: &[Warning::from(Group::Read)],
        version: None,
    };
    assert_eq!(found.authority, approved.authority().unwrap());
}

#[test]
fn an_approval_is_bound_to_the_region_of_the_call() {
    let regions = target_in("eu-north-1 eu-west-1", "");
    let here = ec2("Action=DescribeInstances");
    let mut there = here.clone().without(SCOPE_REGION);
    there.host = EC2.replace("west", "north");
    let there = there.with(SCOPE_REGION, "eu-north-1");
    let authority = |call: &Call| call.at_target(&regions).ok().unwrap().authority;
    assert_eq!(authority(&here), here.found().authority);
    assert_ne!(authority(&here), authority(&there));
}

#[test]
fn a_web_socket_is_refused() {
    // Without a body, as a handshake is.
    let get = super::call(
        "GET",
        EC2,
        "/?Action=DescribeInstances",
        ("ec2", "eu-west-1"),
    );
    get.found();
    let why = get.read(|mut request| {
        request.transport = Transport::WebSocket;
        classify(request, &target()).err()
    });
    assert_eq!(why.unwrap(), "warden sends no WebSocket to AWS");
}

#[test]
fn a_header_that_names_another_method_is_refused() {
    for name in [
        "x-http-method",
        "x-http-method-override",
        "x-method-override",
    ] {
        assert_eq!(
            ec2("Action=DescribeInstances")
                .with(name, "DELETE")
                .refused(),
            format!("warden does not send the header {name} to AWS")
        );
    }
}
