//! Whether warden can log in to the role of each AWS target.

use serde::Deserialize;
use warden_broker_proto::aws_policy::PolicyDocument;
use warden_broker_proto::doctor::Check;

use crate::github_http;
use crate::policy::{AwsTarget, PolicyError, SecretBackend};
use crate::requests::Clock;
use crate::upstream::aws::login::{FORM, LoginError, Names, VERSION, endpoint, login};
use crate::upstream::aws::{only, signed};

const NAME: &str = "aws.login";
/// What doctor did, for the report.
pub(super) const EFFECTS: &str = "Logged in to the role of each AWS target, with a session that \
     can do nothing but ask whose it is, and asked that.";

const SETUP: &str = "See docs/aws.md.";
/// What doctor's sessions are called in the AWS account's own log.
const SESSION: &str = "warden-doctor";
/// The one action that doctor's sessions may use.
const ACTION: &str = "sts:GetCallerIdentity";
/// The largest answer read.
const MAX_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Answer {
    get_caller_identity_result: Caller,
}

/// Whose session it is, as AWS says.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct Caller {
    arn: String,
    account: String,
}

/// The check for each AWS target of `backend`.
pub(super) async fn ask(backend: &dyn SecretBackend, clock: &dyn Clock) -> Vec<Check> {
    let targets = match backend.list_aws().await {
        Ok(targets) => targets,
        Err(PolicyError::Unavailable(detail)) => {
            return vec![Check::could_not_check(
                NAME,
                format!("The AWS targets could not be read: {detail}."),
                "Make sure that 1Password Connect answers, then run doctor again.",
            )];
        }
        Err(_) => {
            return vec![Check::fail(
                NAME,
                "There is no usable item tagged `warden:issuer`, so warden cannot log in to AWS.",
                "Add or correct the item: see \"Issuer\" in docs/1password-items.md.",
            )];
        }
    };
    let mut checks = Vec::new();
    for (_, target) in targets {
        checks.push(role(&target, clock).await);
    }
    checks
}

/// Log in to the role of `target`, and see that the session is of that role.
async fn role(target: &AwsTarget, clock: &dyn Clock) -> Check {
    let name = &target.name;
    match caller(target, clock).await {
        Ok(found) if found == expected(target) => Check::pass(
            NAME,
            format!(
                "{name}: warden logs in: account {}, role {}.",
                target.role.account(),
                target.role.name()
            ),
        ),
        // What AWS said is not repeated.
        Ok(_) => Check::fail(
            NAME,
            format!("{name}: AWS says that the session is not of the role in the item."),
            format!("Compare the item's `role_arn` with the role in the AWS account. {SETUP}"),
        ),
        Err(LoginError::Refused(status @ 400..=499)) => Check::fail(
            NAME,
            format!(
                "AWS refused warden's login for the target {name} ({status}): check the identity \
                 provider and the role's trust policy"
            ),
            format!(
                "See that `issuer.files` passes, that the identity provider in the AWS account has \
                 the issuer's URL and the audience `sts.amazonaws.com`, and that the role's trust \
                 policy names the subject `warden:aws:{name}`. {SETUP}"
            ),
        ),
        Err(LoginError::Refused(_) | LoginError::Unavailable) => Check::could_not_check(
            NAME,
            format!("{name}: AWS gave no answer that warden can use."),
            "Make sure that warden can reach the STS host of the target's first region on port \
             443, then run doctor again.",
        ),
    }
}

/// What AWS says of a session of doctor's for `target`.
fn expected(target: &AwsTarget) -> Caller {
    let (account, role) = (target.role.account(), target.role.name());
    Caller {
        arn: format!("arn:aws:sts::{account}:assumed-role/{role}/{SESSION}"),
        account: account.to_owned(),
    }
}

/// Log in to the role of `target`, and ask AWS whose session it is.
async fn caller(target: &AwsTarget, clock: &dyn Clock) -> Result<Caller, LoginError> {
    let unusable = || LoginError::Unavailable;
    let region = target.regions.first().ok_or_else(unusable)?;
    let policy: PolicyDocument = only(&[ACTION], "*").map_err(|_| unusable())?;
    let names = Names {
        source_identity: SESSION,
        session_name: SESSION,
    };
    let session = login(target, region, names, Some(&policy), clock.now()).await?;
    let request = target
        .client
        .post(endpoint(region)?)
        .header(reqwest::header::CONTENT_TYPE, FORM)
        .body(format!("Action=GetCallerIdentity&Version={VERSION}"))
        .build()
        .map_err(|_| unusable())?;
    let request = signed(request, region, "sts", session.credentials(), clock.now())
        .map_err(|_| unusable())?;
    let response = target
        .client
        .execute(request)
        .await
        .map_err(|_| unusable())?;
    if !response.status().is_success() {
        return Err(unusable());
    }
    let body = github_http::read_answer(response, MAX_BYTES)
        .await
        .map_err(|_| unusable())?;
    let text = std::str::from_utf8(&body).map_err(|_| unusable())?;
    let answer: Answer = quick_xml::de::from_str(text).map_err(|_| unusable())?;
    Ok(answer.get_caller_identity_result)
}
