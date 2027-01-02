//! What an approval is bound to, and what is never sent.

use super::super::danger::{Group, Warning};
use super::super::{Approved, Classification, Limit, SCOPE_REGION, Whole, classify};
use super::whole_catalog::{all_operations, calls, in_parts};
use super::{Call, EC2, Narrowing, ec2, target, target_in, target_with};
use crate::operation::permission::{Action, Permission};
use crate::operation::{aws, nomad};
use warden_broker_proto::operation::{Digest, Provider, Transport};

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

/// What `approved` is bound to if `serde_json` writes it.
fn by_serde(approved: &Approved<'_>) -> Digest {
    let text = serde_json::to_string(approved).unwrap();
    Digest::of(format!("aws-v1/{text}").as_bytes())
}

/// Check that `found`, a call that says `version`, is bound to what `serde_json` writes of it.
#[track_caller]
fn check_by_serde(found: &Classification, version: Option<&str>) {
    let (whole, actions) = match &found.narrowing {
        Narrowing::Actions(narrowed) => (None, narrowed.actions()),
        Narrowing::WholeRole(why) => (Some(*why), [].as_slice()),
    };
    let approved = Approved {
        provider: &found.provider,
        role: "arn:aws:iam::123456789012:role/warden-build",
        signed_for: found.service.signing_name,
        permission: &found.permission,
        whole,
        actions,
        effects: &found.effects,
        danger: &found.danger,
        version,
    };
    assert_eq!(found.authority, by_serde(&approved), "{approved:?}");
}

#[test]
fn an_approval_is_bound_to_what_serde_json_writes_of_the_calls_of_the_catalog() {
    // One in eight has every kind of limit and warning, and all of them take long.
    let some: Vec<_> = all_operations().into_iter().step_by(8).collect();
    let target = target();
    let parts = in_parts(&some, |part| {
        let calls = part.flat_map(|(service, name, routes)| calls(service, name, routes));
        let found = calls.filter_map(|call| call.at_target(&target).ok());
        found.map(|found| check_by_serde(&found, None)).count()
    });
    let checked: usize = parts.into_iter().sum();
    assert!(checked > 2_000, "{checked}");

    let version = "Action=DescribeInstances&Version=2016-11-15";
    check_by_serde(&ec2(version).found(), Some("2016-11-15"));
    check_by_serde(&ec2("Action=DescribeNothing").found(), None);
    let listed = target_with("ec2:DescribeInstances");
    let listed = ec2("Action=DescribeInstances").at_target(&listed);
    check_by_serde(&listed.ok().unwrap(), None);
}

#[test]
fn an_approval_is_bound_to_what_serde_json_writes_of_any_text() {
    // All that JSON escapes, and what it could.
    let odd = "\"\\/\u{0}\u{8}\t\n\u{c}\r\u{1f}\u{7f}\u{2028}\u{e9}\u{1f600}{}";
    let odd_call = |limit, groups| Permission {
        action: Action::Aws(aws::Call {
            service: odd.to_owned(),
            operation: odd.to_owned(),
            limit,
            groups,
        }),
        resource: None,
    };
    let groups = vec![
        Group::Unsigned,
        Group::WholeRole,
        Group::Permissions,
        Group::Secret,
        Group::Code,
        Group::Change { deletes: false },
        Group::Change { deletes: true },
        Group::Read,
    ];
    let mut danger: Vec<_> = groups.iter().map(|group| Warning::from(*group)).collect();
    danger.push(Warning {
        group: Group::Secret,
        reason: Some(odd),
    });
    let wholes = [
        Whole::Unknown,
        Whole::NoActions,
        Whole::TooLarge,
        Whole::Listed,
    ];
    let two = vec![odd.to_owned(), "ec2:RunInstances".to_owned()];
    let mut permissions = vec![
        odd_call(Limit::Actions(Vec::new()), Vec::new()),
        odd_call(Limit::Actions(two), groups.clone()),
    ];
    permissions.extend(wholes.map(|whole| odd_call(Limit::WholeRole(whole), groups.clone())));
    for permission in &permissions {
        for provider in [provider(odd, odd, odd), provider("", "", "")] {
            let all = Approved {
                provider: &provider,
                role: odd,
                signed_for: odd,
                permission,
                whole: None,
                actions: &[odd, "ec2:RunInstances"],
                effects: odd,
                danger: &danger,
                version: Some(odd),
            };
            assert_eq!(all.authority().unwrap(), by_serde(&all), "{all:?}");
            for whole in wholes {
                let none = Approved {
                    whole: Some(whole),
                    actions: &[],
                    effects: "",
                    danger: &[],
                    version: None,
                    ..all
                };
                assert_eq!(none.authority().unwrap(), by_serde(&none), "{none:?}");
            }
        }
    }
}

/// Saved requests and rules hold this digest.
#[test]
fn the_text_that_an_approval_is_bound_to_does_not_change() {
    let text = r#"aws-v1/{"provider":{"aws":{"account":"123456789012","role":"warden-build","region":"eu-west-1"}},"role":"arn:aws:iam::123456789012:role/warden-build","signed_for":"ec2","permission":{"action":{"aws":{"service":"ec2","operation":"DescribeInstances","limit":{"actions":["ec2:DescribeInstances"]},"groups":["read"]}}},"whole":null,"actions":["ec2:DescribeInstances"],"effects":"The credential for this call allows only: ec2:DescribeInstances. It allows this on anything that the role warden-build can reach.","danger":[{"group":"read","reason":null}],"version":"2016-11-15"}"#;
    let found = ec2("Action=DescribeInstances&Version=2016-11-15").found();
    assert_eq!(found.authority, Digest::of(text.as_bytes()));
}

#[test]
fn a_permission_that_is_not_for_a_call_to_aws_makes_no_approval() {
    let describe = permission("ec2", "ec2", "DescribeInstances");
    let of_one = Permission {
        resource: Some("one".to_owned()),
        ..describe.clone()
    };
    let other = Permission {
        action: Action::Nomad(nomad::Action::Unclassified {
            method: "GET".to_owned(),
            path: "/v1/jobs".to_owned(),
        }),
        resource: None,
    };
    let base = provider("123456789012", "warden-build", "eu-west-1");
    for (permission, is_bound) in [(&describe, true), (&of_one, false), (&other, false)] {
        let approved = Approved {
            provider: &base,
            role: "arn:aws:iam::123456789012:role/warden-build",
            signed_for: "ec2",
            permission,
            whole: None,
            actions: &["ec2:DescribeInstances"],
            effects: "It reads.",
            danger: &[],
            version: None,
        };
        assert_eq!(approved.authority().is_some(), is_bound, "{permission:?}");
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
