use std::{collections::BTreeMap, path::Path};

use warden_broker_proto::{TargetName, offers::AwsOffer};

use super::{CONFIG, Choice, Tool, check_folder, environment};
use crate::{EXIT_USAGE, Exit};

/// The target and the arguments of `aws` with `args` in a checkout that is enrolled for `cluster`
/// and `enrolled`, of which `cluster` alone is not at AWS. Or what is said with exit code 64.
fn chosen(
    enrolled: &[&str],
    target: Option<&str>,
    profile: Option<&str>,
    args: &[&str],
) -> Result<(Option<String>, Vec<String>), String> {
    let names: Vec<TargetName> = enrolled.iter().map(|name| name.parse().unwrap()).collect();
    let offered: Vec<AwsOffer> = names
        .iter()
        .chain([&"elsewhere".parse().unwrap()])
        .map(|name| AwsOffer {
            name: name.clone(),
            account: "123456789012".to_owned(),
            role: "warden-build".to_owned(),
            regions: vec!["eu-west-1".to_owned()],
        })
        .collect();
    let cluster = "cluster".parse().unwrap();
    let enrolled: Vec<&TargetName> = [&cluster].into_iter().chain(&names).collect();
    let target = target.map(|name| name.parse().unwrap());
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    let choice = Choice {
        target: target.as_ref(),
        profile,
        enrolled: &enrolled,
        offered: &offered,
    };
    match choice.of(&args) {
        Ok((target, args)) => Ok((target.map(|name| name.to_string()), args)),
        Err(why) => {
            let exit = why.downcast::<Exit>().unwrap();
            assert_eq!(exit.code, EXIT_USAGE);
            Err(exit.message)
        }
    }
}

const TWO: &[&str] = &["build", "audit"];

#[test]
fn the_profile_names_the_target() {
    let audit = Some("audit".to_owned());
    for (profile, args) in [
        (None, &["--profile", "audit", "sts"][..]),
        (None, &["sts", "--profile=audit"]),
        (Some("audit"), &["sts"]),
        // As for the AWS CLI, the flag counts first.
        (Some("build"), &["sts", "--profile", "audit"]),
    ] {
        let (target, _) = chosen(TWO, None, profile, args).unwrap();
        assert_eq!(target, audit, "{profile:?} {args:?}");
    }
}

#[test]
fn the_only_aws_target_needs_no_name() {
    for profile in [None, Some("")] {
        let (target, _) = chosen(&["build"], None, profile, &["sts"]).unwrap();
        assert_eq!(target.as_deref(), Some("build"));
    }
    // The same tool calls R2, where a profile is the tool's own.
    let args = ["s3", "ls", "--profile", "other"];
    let (target, kept) = chosen(&[], None, Some("more"), &args).unwrap();
    assert_eq!(target, None);
    assert_eq!(kept, args);
}

#[test]
fn several_targets_and_no_name_exits_64_naming_them() {
    let said = chosen(TWO, None, None, &["sts"]).unwrap_err();
    assert!(said.contains("build, audit"), "{said}");
    assert!(!said.contains("cluster"), "{said}");
}

#[test]
fn an_unknown_profile_exits_64_naming_the_targets() {
    // The broker has the second, but this checkout is not enrolled for it.
    for profile in ["other", "elsewhere"] {
        let said = chosen(TWO, None, Some(profile), &["sts"]).unwrap_err();
        assert!(said.contains("build, audit"), "{said}");
        assert!(said.contains(profile), "{said}");
    }
}

#[test]
fn a_profile_that_differs_from_the_target_flag_exits_64() {
    for (profile, args) in [(None, &["--profile", "audit"][..]), (Some("audit"), &[])] {
        let said = chosen(TWO, Some("build"), profile, args).unwrap_err();
        assert!(said.contains("audit") && said.contains("build"), "{said}");
    }
    let same = chosen(TWO, Some("build"), Some("build"), &[]).unwrap();
    assert_eq!(same.0.as_deref(), Some("build"));
    // Neither names a target for sure.
    for args in [
        &["--profile", "audit", "--profile=build"][..],
        &["--profile"],
    ] {
        assert!(chosen(TWO, None, None, args).is_err(), "{args:?}");
    }
}

#[test]
fn the_profile_does_not_reach_the_tool() {
    for args in [
        &["--profile", "build", "ec2", "describe-instances"][..],
        &["ec2", "--profile=build", "describe-instances"],
        &["ec2", "describe-instances", "--profile", "build"],
    ] {
        for target in [None, Some("build")] {
            let (_, kept) = chosen(TWO, target, None, args).unwrap();
            assert_eq!(kept, ["ec2", "describe-instances"], "{args:?}");
        }
    }
}

#[test]
fn the_aws_environment_is_complete_and_nothing_else() {
    let environment = |region| {
        let (trust, config) = (Path::new("/ca.pem"), Path::new("/aws.config"));
        environment(9000, trust, config, region)
            .into_iter()
            .map(|(name, value)| (name, value.into_string().unwrap()))
            .collect::<Vec<_>>()
    };
    let expected = BTreeMap::from(
        [
            ("AWS_ACCESS_KEY_ID", "warden-placeholder"),
            ("AWS_CA_BUNDLE", "/ca.pem"),
            ("AWS_CONFIG_FILE", "/aws.config"),
            ("AWS_DEFAULT_REGION", "eu-west-1"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_MAX_ATTEMPTS", "1"),
            ("AWS_PAGER", ""),
            ("AWS_REQUEST_CHECKSUM_CALCULATION", "when_required"),
            ("AWS_SECRET_ACCESS_KEY", "warden-placeholder"),
            ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null"),
            ("CURL_CA_BUNDLE", "/ca.pem"),
            ("HOME", "/dev/null"),
            ("HTTPS_PROXY", "http://127.0.0.1:9000"),
            ("HTTP_PROXY", "http://127.0.0.1:9000"),
            ("REQUESTS_CA_BUNDLE", "/ca.pem"),
            ("SSL_CERT_FILE", "/ca.pem"),
            ("http_proxy", "http://127.0.0.1:9000"),
            ("https_proxy", "http://127.0.0.1:9000"),
        ]
        .map(|(name, value)| (name, value.to_owned())),
    );
    let all = environment(Some("eu-west-1"));
    assert_eq!(all.len(), expected.len());
    assert_eq!(BTreeMap::from_iter(all), expected);
    // A target that the broker does not list has no region that is known here.
    let without = environment(None);
    assert_eq!(without.len() + 1, expected.len());
    assert!(
        !without
            .iter()
            .any(|(name, _)| *name == "AWS_DEFAULT_REGION")
    );
    assert_eq!(
        CONFIG,
        "[default]\ns3 =\n  preferred_transfer_client = classic\n  addressing_style = path\n"
    );
}

#[test]
fn a_tool_as_a_plain_path_still_parses() {
    let tools: BTreeMap<String, Tool> = toml::from_str(
        "curl = '/usr/bin/curl'\naws = { path = '/opt/aws-cli/aws', args = ['--cli-read-timeout', \
         '0'] }",
    )
    .unwrap();
    let read = |name: &str| {
        let tool = tools.get(name).unwrap();
        (tool.path().to_str().unwrap(), tool.args().to_vec())
    };
    assert_eq!(read("curl"), ("/usr/bin/curl", vec![]));
    let fixed = ["--cli-read-timeout", "0"].map(str::to_owned).to_vec();
    assert_eq!(read("aws"), ("/opt/aws-cli/aws", fixed));
    let other = "aws = { path = '/opt/aws-cli/aws', environment = [] }";
    assert!(toml::from_str::<BTreeMap<String, Tool>>(other).is_err());
}

#[test]
fn a_tool_beside_private_files_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let (home, own) = (root.join("home"), root.join("home/aws-cli"));
    std::fs::create_dir_all(&own).unwrap();
    for (folder, is_taken) in [(&own, true), (&home, false), (&root, false)] {
        let client = folder.join("aws");
        std::fs::write(&client, "").unwrap();
        let checkout = home.join("checkout");
        let checked = check_folder(&client, &checkout, Some(&home));
        assert_eq!(checked.is_ok(), is_taken, "{}", folder.display());
    }
}
