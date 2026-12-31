//! What the owner is told of a call in each group, and what is stored of it.

use serde_json::json;

use super::super::{Classification, Limit, Whole};
use super::{FORM, JSON, call, ec2, lambda, target_with};
use crate::operation::permission::Severity::{self, Change, Danger, Note};
use crate::operation::permission::{Action, Place, Warning};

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
                (
                    Change,
                    "It can change something in the account: warden cannot tell.",
                ),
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
    let whole = ec2("Action=MakeCoffee").found();
    assert_eq!(whole.effects, "");
    assert_eq!(whole.permission.action.more(&place, None), None);
}

/// Every reason for the whole role that a page can give.
#[test]
fn a_whole_role_call_says_why() {
    let why = |found: &Classification| told(found).remove(0).1;
    assert_eq!(
        why(&form("sts", "AssumeRoleWithSAML")),
        "AWS limits this call only by the role warden-build: AWS does not say which actions this \
         operation needs."
    );
    // No operation of the catalog has so many actions today.
    let mut large = ec2("Action=DescribeInstances").found().permission.action;
    let Action::Aws(call) = &mut large else {
        panic!("{large:?}")
    };
    call.limit = Limit::WholeRole(Whole::TooLarge);
    let place = Place {
        role: Some("warden-build".to_owned()),
        ..Place::default()
    };
    let Some(Warning { text, .. }) = large.warnings(&place).into_iter().next() else {
        panic!("no warning")
    };
    assert_eq!(
        text,
        "AWS limits this call only by the role warden-build: the actions of this operation do not \
         fit in a session policy."
    );
}

/// A saved rule holds this form.
#[test]
fn what_is_stored_of_a_call_does_not_change() {
    for (found, stored) in [
        (
            ec2("Action=DescribeInstances").found(),
            json!({"aws": {
                "service": "ec2", "operation": "DescribeInstances",
                "limit": {"actions": ["ec2:DescribeInstances"]},
            }}),
        ),
        (
            lambda("GET", "/2015-03-31/unlisted?b=1&a").found(),
            json!({"aws": {
                "service": "lambda", "operation": "GET /2015-03-31/unlisted?a&b",
                "limit": {"whole_role": "unknown"},
            }}),
        ),
    ] {
        assert_eq!(found.permission.action.stored(), stored);
    }
}
