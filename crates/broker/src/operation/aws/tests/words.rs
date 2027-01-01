//! What the owner is told of a call in each group, and what is stored of it.

use serde_json::json;

use super::super::Classification;
use super::{FORM, JSON, call, ec2, lambda, target_with};
use crate::operation::permission::Severity::{self, Change, Danger, Note};
use crate::operation::permission::{Action, Place};

fn told(found: &Classification) -> Vec<(Severity, String)> {
    let action = &found.permission.action;
    let warnings = action.warnings(&action.place(&found.provider));
    let told = warnings
        .into_iter()
        .map(|warning| (warning.severity, warning.text.into_owned()));
    told.collect()
}

/// A form to the service `prefix`, which signs as itself.
fn form(prefix: &str, operation: &str) -> Classification {
    let host = format!("{prefix}.eu-west-1.amazonaws.com");
    call("POST", &host, "/", (prefix, "eu-west-1"))
        .with("content-type", FORM)
        .body(&format!("Action={operation}"))
        .found()
}

/// Each group has its own words, the worst first. The curated list says it of one operation, if it
/// has it.
#[test]
fn each_group_is_said_in_its_own_words() {
    let whole = "AWS limits this call only by the role warden-build";
    let changes = "It changes something in the account.";
    let cases: [(Classification, &[(Severity, &str)]); 8] = [
        (
            ec2("Action=DescribeInstances").found(),
            &[(
                Note,
                "It reads data from the account and returns it to the session.",
            )],
        ),
        (ec2("Action=StopInstances").found(), &[(Change, changes)]),
        (
            ec2("Action=TerminateInstances").found(),
            &[(Danger, "It deletes something in the account.")],
        ),
        (
            ec2("Action=CreateKeyPair").found(),
            &[(Danger, "It returns a private key."), (Change, changes)],
        ),
        (
            ec2("Action=RunInstances").found(),
            &[
                (
                    Danger,
                    "It can give access that lives outside warden and that warden cannot end.",
                ),
                (
                    Danger,
                    "It starts machines, which run their start-up scripts.",
                ),
                (Change, changes),
            ],
        ),
        (
            ec2("Action=MakeCoffee").found(),
            &[
                (
                    Danger,
                    &format!("{whole}: warden does not know this operation."),
                ),
                (Change, "It can change something in the account."),
            ],
        ),
        (
            lambda("DELETE", "/2015-03-31/unlisted").found(),
            &[
                (
                    Danger,
                    &format!("{whole}: warden does not know this operation."),
                ),
                (Danger, "It deletes something in the account."),
            ],
        ),
        (
            ec2("Action=DescribeInstances")
                .at_target(&target_with("ec2:DescribeInstances"))
                .ok()
                .unwrap(),
            &[(
                Danger,
                &format!("{whole}: the target lists this operation in whole_role."),
            )],
        ),
    ];
    for (found, expected) in cases {
        let expected: Vec<_> = expected
            .iter()
            .map(|(severity, text)| (*severity, (*text).to_owned()))
            .collect();
        assert_eq!(told(&found), expected, "{}", super::operation(&found));
    }
}

/// AWS marks descriptions and addresses as sensitive too, so such an answer is not called a
/// credential.
#[test]
fn an_answer_that_only_aws_marks_is_not_called_a_credential() {
    let host = "appstream2.eu-west-1.amazonaws.com";
    let found = call("POST", host, "/", ("appstream", "eu-west-1"))
        .with("content-type", JSON)
        .with("x-amz-target", "PhotonAdminProxyService.DescribeUsers")
        .body("{}")
        .found();
    let marked = "Its answer has fields that AWS marks as sensitive.";
    assert_eq!(told(&found), [(Danger, marked.to_owned())]);
}

/// The sentence says what the credential allows, as a few operations of AWS need none.
#[test]
fn the_allowed_actions_are_those_of_the_credential() {
    let run = ec2("Action=RunInstances").found();
    let said = "The credential for this call allows only: ec2:CreateTags, ec2:RunInstances, \
                iam:PassRole. It allows this on anything that the role warden-build can reach.";
    assert_eq!(run.effects, said);
    let place = run.permission.action.place(&run.provider);
    assert_eq!(
        run.permission.action.more(&place, None).as_deref(),
        Some(said)
    );
    // AWS looks at no credential of the second.
    for other in [ec2("Action=MakeCoffee").found(), cognito("SignUp")] {
        assert_eq!(other.effects, "");
        assert_eq!(other.permission.action.more(&place, None), None);
    }
}

fn cognito(operation: &str) -> Classification {
    let target = format!("AWSCognitoIdentityProviderService.{operation}");
    super::json("cognito-idp", &target).found()
}

/// The role limits nothing there, whatever warden narrows the credential to.
#[test]
fn a_call_that_aws_takes_without_a_signature_says_so_first() {
    let no_limit = "AWS takes this call without a credential. Neither the role warden-build nor \
                    warden limits it: what it does depends only on what it sends.";
    let login = "It returns credentials for a role or an account.";
    let web = form("sts", "AssumeRoleWithWebIdentity");
    let sts = target_with("sts:AssumeRoleWithWebIdentity");
    let listed = call(
        "POST",
        "sts.eu-west-1.amazonaws.com",
        "/",
        ("sts", "eu-west-1"),
    )
    .with("content-type", FORM)
    .body("Action=AssumeRoleWithWebIdentity")
    .at_target(&sts)
    .ok()
    .unwrap();
    for (found, second) in [
        (web, login),
        (listed, login),
        (
            cognito("SignUp"),
            "Its answer has fields that AWS marks as sensitive.",
        ),
    ] {
        let told = told(&found);
        assert_eq!(told[0], (Danger, no_limit.to_owned()));
        assert!(told.iter().any(|(_, text)| text == second), "{told:?}");
        let role = told.iter().any(|(_, text)| text.contains("only by the"));
        assert!(!role, "{told:?}");
    }
    for signed in [form("sts", "AssumeRole"), cognito("AdminGetUser")] {
        let told = told(&signed);
        let said = told.iter().any(|(_, text)| text.contains("credential."));
        assert!(!said, "{told:?}");
        assert!(signed.effects.contains("allows only"));
    }
}

/// Without known actions, only its name tells that an operation changes something.
#[test]
fn a_change_that_is_only_presumed_is_not_said_for_certain() {
    let proton = |operation: &str, whole_role: &str| {
        let target = format!("AwsProton20200720.{operation}");
        let found = super::json("proton", &target).at_target(&target_with(whole_role));
        told(&found.ok().unwrap()).pop().unwrap()
    };
    let presumed = (Change, "It can change something in the account.".to_owned());
    let certain = (Change, "It changes something in the account.".to_owned());
    for (name, expected) in [("GetEnvironment", presumed), ("UpdateEnvironment", certain)] {
        assert_eq!(proton(name, ""), expected);
        assert_eq!(proton(name, &format!("proton:{name}")), expected);
    }
}

/// Every reason for the whole role that a page can give.
#[test]
fn a_whole_role_call_says_why() {
    let why = |found: &Classification| told(found).remove(0).1;
    assert_eq!(
        why(&super::json("proton", "AwsProton20200720.GetEnvironment").found()),
        "AWS limits this call only by the role warden-build: AWS does not say which actions this \
         operation needs."
    );
    // No operation of the catalog has so many actions today.
    assert_eq!(
        told_of(&json!({
            "service": "ec2", "operation": "DescribeInstances",
            "limit": {"whole_role": "too_large"}, "groups": ["whole_role"],
        })),
        [
            "AWS limits this call only by the role warden-build: the actions of this operation do \
             not fit in a session policy."
        ]
    );
}

/// What is said of a call that was stored as `aws`.
fn told_of(aws: &serde_json::Value) -> Vec<String> {
    let action: Action = serde_json::from_value(json!({ "aws": aws })).unwrap();
    let place = Place {
        role: Some("warden-build".to_owned()),
        ..Place::default()
    };
    let warnings = action.warnings(&place).into_iter();
    warnings.map(|warning| warning.text.into_owned()).collect()
}

/// The groups are those that the owner saw, also if warden has another reason for them now, or
/// none, or would add one.
#[test]
fn a_stored_call_keeps_the_kinds_of_warning_that_it_had() {
    let stored = |operation: &str, group: &str| {
        told_of(&json!({
            "service": "ec2", "operation": operation,
            "limit": {"actions": ["ec2:DescribeInstances"]}, "groups": [group],
        }))
    };
    for (operation, group, said) in [
        (
            "DescribeInstances",
            "secret",
            "Its answer can hold a secret.",
        ),
        (
            "DescribeInstances",
            "code",
            "It can run anything that the machine or function it acts on may do.",
        ),
        ("CreateKeyPair", "secret", "It returns a private key."),
        (
            "CreateKeyPair",
            "read",
            "It reads data from the account and returns it to the session.",
        ),
    ] {
        assert_eq!(stored(operation, group), [said], "{operation} {group}");
    }
}

/// These would show fewer warnings than the call had.
#[test]
fn a_stored_call_whose_kinds_of_warning_do_not_fit_cannot_be_read() {
    let (narrow, whole) = (
        json!({"actions": ["ec2:X"]}),
        json!({"whole_role": "listed"}),
    );
    for (limit, groups, is_read) in [
        (
            &narrow,
            json!(["secret", {"change": {"deletes": false}}]),
            true,
        ),
        (&whole, json!(["whole_role", "secret"]), true),
        (&whole, json!(["unsigned", "secret"]), true),
        (&narrow, json!(["unsigned"]), true),
        (&narrow, json!([]), false),
        (&narrow, json!(["secret", "secret"]), false),
        (&narrow, json!(["code", "secret"]), false),
        (&narrow, json!(["whole_role"]), false),
        (&whole, json!(["read"]), false),
        (&narrow, json!(["of_a_later_version"]), false),
    ] {
        let stored = json!({"aws": {
            "service": "ec2", "operation": "X", "limit": limit, "groups": groups,
        }});
        let read = serde_json::from_value::<Action>(stored).is_ok();
        assert_eq!(read, is_read, "{limit} {groups}");
    }
}

/// A saved rule holds this form.
#[test]
fn what_is_stored_of_a_call_does_not_change() {
    for (found, stored) in [
        (
            ec2("Action=DescribeInstances").found(),
            json!({"aws": {
                "service": "ec2", "operation": "DescribeInstances",
                "limit": {"actions": ["ec2:DescribeInstances"]}, "groups": ["read"],
            }}),
        ),
        (
            lambda("GET", "/2015-03-31/unlisted?b=1&a").found(),
            json!({"aws": {
                "service": "lambda", "operation": "GET /2015-03-31/unlisted?a&b",
                "limit": {"whole_role": "unknown"},
                "groups": ["whole_role", {"change": {"deletes": false}}],
            }}),
        ),
        // Two reasons for one group are one group.
        (
            cognito("InitiateAuth"),
            json!({"aws": {
                "service": "cognito-idp", "operation": "InitiateAuth",
                "limit": {"actions": ["cognito-idp:InitiateAuth"]},
                "groups": ["unsigned", "secret", {"change": {"deletes": false}}],
            }}),
        ),
    ] {
        assert_eq!(found.permission.action.stored(), stored);
    }
}
