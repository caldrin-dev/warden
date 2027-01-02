use std::sync::{Arc, LazyLock};

use reqwest::Client;
use zeroize::Zeroizing;

use super::AwsTarget;
use crate::issuer::Issuer;
use crate::policy::PolicyError;
use crate::testkit::github_app::RSA2048_PKCS8;

const ROLE: &str = "arn:aws:iam::123456789012:role/warden-build";

fn issuer(url: &str) -> Arc<Issuer> {
    let issuer = Issuer::parse("issuer", |label| {
        Ok(Zeroizing::new(match label {
            "issuer" => url.to_owned(),
            _ => String::from_utf8(RSA2048_PKCS8.to_vec()).unwrap(),
        }))
    });
    Arc::new(issuer.unwrap())
}

/// One for every target, as a catalog has it: making one reads all the trusted roots.
static CLIENT: LazyLock<Client> = LazyLock::new(|| super::client().unwrap());

/// The target of the item `id`, with `changed` in place of its good fields.
fn parse_at(id: &str, url: &str, changed: &[(&str, &str)]) -> Result<AwsTarget, PolicyError> {
    let good = [
        ("role_arn", ROLE),
        ("regions", "eu-west-1"),
        ("max_window", "1h"),
    ];
    let make = AwsTarget::parse(&"build".parse().unwrap(), id, |label| {
        let mut fields = changed.iter().chain(&good);
        let found = fields.find(|(name, _)| *name == label);
        Ok(found.map(|(_, value)| Zeroizing::new((*value).to_owned())))
    })?;
    Ok(make(issuer(url), CLIENT.clone()))
}

fn parse(changed: &[(&str, &str)]) -> Result<AwsTarget, PolicyError> {
    parse_at("item", "https://issuer.example.org", changed)
}

#[track_caller]
fn assert_names(field: &str, value: &str) {
    let error = parse(&[(field, value)]).map(drop).unwrap_err();
    assert!(
        matches!(&error, PolicyError::Invalid { field: named, .. } if named == field),
        "{field} {value:?}: {error}"
    );
}

#[test]
fn regions_are_required() {
    let name = "build".parse().unwrap();
    let error = AwsTarget::parse(&name, "item", |label| {
        let value = match label {
            "role_arn" => ROLE,
            "max_window" => "1h",
            _ => return Ok(None),
        };
        Ok(Some(Zeroizing::new(value.to_owned())))
    });
    let error = error.map(drop).unwrap_err().to_string();
    assert!(
        error.contains("\"build\"") && error.contains("\"regions\""),
        "{error}"
    );
}

#[test]
fn regions_are_region_names() {
    let all = ["eu-west-1", "us-east-1", "ap-southeast-2"];
    let found = parse(&[("regions", &all.join(" "))]).unwrap().regions;
    assert_eq!(found, all);
    let many = |count: usize| {
        let names = (0..count).map(|n| {
            let letter = char::from(b'a' + u8::try_from(n).unwrap());
            format!("eu-{letter}-1")
        });
        names.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(parse(&[("regions", &many(16))]).unwrap().regions.len(), 16);
    for bad in [
        "",
        "EU-WEST-1",
        "eu_west_1",
        "eu-1",
        "eu-west",
        "eu-west-12",
        "eu--west-1",
        "eur-west-1",
        "eu-west-1.example.net",
        "eu-west-1  us-east-1",
        "eu-west-1 ",
        "eu-west-1\nus-east-1",
        "eu-west-1 eu-west-1",
        "cn-north-1",
        "us-gov-west-1",
        "us-iso-east-1",
        "us-isob-east-1",
        &many(17),
    ] {
        assert_names("regions", bad);
    }
}

#[test]
fn whole_role_lines_are_service_operation() {
    assert_eq!(parse(&[]).unwrap().whole_role, Vec::<String>::new());
    let listed = "cloudformation:CreateStack\nec2:RunInstances";
    assert_eq!(
        parse(&[("whole_role", listed)]).unwrap().whole_role,
        ["cloudformation:CreateStack", "ec2:RunInstances"]
    );
    let many = |count: usize| {
        let lines = (0..count).map(|n| format!("ec2:Run{n}"));
        lines.collect::<Vec<_>>().join("\n")
    };
    assert!(parse(&[("whole_role", &many(64))]).is_ok());
    for bad in [
        "",
        "ec2",
        "ec2:",
        ":RunInstances",
        "ec2:*",
        "EC2:RunInstances",
        "ec2:Run:Instances",
        "ec2:RunInstances,ec2:StopInstances",
        "ec2:RunInstances\nec2:RunInstances",
        // IAM reads an action's name in any case.
        "ec2:RunInstances\nec2:runinstances",
        &many(65),
    ] {
        assert_names("whole_role", bad);
    }
}

#[test]
fn the_destination_changes_with_the_role_the_regions_the_whole_role_list_and_the_issuer() {
    const URL: &str = "https://issuer.example.org";
    let base = parse(&[]).unwrap();
    let other_role = [("role_arn", "arn:aws:iam::123456789012:role/other")];
    for other in [
        parse(&other_role),
        parse(&[("regions", "eu-central-1")]),
        parse(&[("regions", "eu-west-1 eu-central-1")]),
        parse(&[("whole_role", "ec2:RunInstances")]),
        parse_at("item", "https://other.example.org", &[]),
        parse_at("other", URL, &[]),
    ] {
        let other = other.unwrap();
        assert_ne!(other.destination, base.destination);
        assert_ne!(
            other.controller_destination(),
            base.controller_destination()
        );
    }
    // The order says which region is the default.
    let swapped = ["eu-west-1 eu-central-1", "eu-central-1 eu-west-1"]
        .map(|regions| parse(&[("regions", regions)]).unwrap().destination);
    assert_ne!(swapped[0], swapped[1]);
    // That of the whole-role operations says nothing.
    let listed = [
        "ec2:RunInstances",
        "ec2:RunInstances sqs:SendMessage",
        "sqs:SendMessage ec2:RunInstances",
    ]
    .map(|listed| parse(&[("whole_role", listed)]).unwrap().destination);
    assert_ne!(listed[0], listed[1]);
    assert_eq!(listed[1], listed[2]);
    let same = parse(&[("description", "the build account")]).unwrap();
    assert_eq!(same.destination, base.destination);
}

/// An operation of a native controller goes where these say, so its approval covers them.
#[test]
fn a_native_operation_is_also_bound_to_the_fields_that_only_it_reads() {
    const HARMLESS: &str = r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}}"#;
    const OTHER: &str = r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"}}"#;
    let service = [("custom", "allow"), ("service", "ec2")];
    // A target is only not sensitive with a harmless policy, which excludes a service.
    let preset = [("policy", HARMLESS)];
    for (fields, change, is_sensitive) in [
        (&service[..], ("service", "sqs"), true),
        (&service, ("return_body", "yes"), true),
        (&service, ("max_window", "4h"), true),
        (&preset, ("sensitive", "yes"), true),
        (&preset, ("policy", OTHER), false),
        (&preset, ("custom", "allow"), false),
    ] {
        let base = parse(fields).unwrap();
        let changed = parse(&[&[change][..], fields].concat()).unwrap();
        assert_eq!(changed.is_sensitive(), is_sensitive, "{change:?}");
        assert_eq!(changed.destination, base.destination, "{change:?}");
        assert_ne!(
            changed.controller_destination(),
            base.controller_destination(),
            "{change:?}"
        );
    }
    assert!(!parse(&preset).unwrap().is_sensitive());
}
