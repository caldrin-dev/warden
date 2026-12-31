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

/// The step that failed. It holds nothing that AWS said but a status.
enum Failed {
    Login(LoginError),
    /// AWS refused to say whose session it is, with this status.
    Refused(u16),
    /// AWS gave no answer to that, or none that warden can use.
    Unknown,
}

impl From<LoginError> for Failed {
    fn from(error: LoginError) -> Self {
        Self::Login(error)
    }
}

/// The check for each AWS target of `backend`.
pub(super) async fn ask(backend: &dyn SecretBackend, clock: &dyn Clock) -> Vec<Check> {
    let targets = match backend.list_aws().await {
        Ok(targets) => targets,
        Err(error) => return vec![unlisted(&error)],
    };
    let mut checks = Vec::new();
    for (_, target) in targets {
        checks.push(role(&target, clock).await);
    }
    checks
}

/// Why there are no targets to log in to. An item with another key can be the cause, because the
/// issuer's key is compared with it: `error` names the item.
fn unlisted(error: &PolicyError) -> Check {
    match error {
        PolicyError::Unavailable(detail) => Check::could_not_check(
            NAME,
            format!("The AWS targets could not be read: {detail}."),
            "Make sure that 1Password Connect answers, then run doctor again.",
        ),
        PolicyError::NotFound(_) => Check::fail(
            NAME,
            "There is no item tagged `warden:issuer`, so warden cannot log in to AWS.",
            "Add the item: see \"Issuer\" in docs/1password-items.md.",
        ),
        error => Check::fail(
            NAME,
            format!("warden cannot log in to AWS: {error}."),
            "Correct the item that this names: the rules are in docs/1password-items.md.",
        ),
    }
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
        Err(failed) => failure(target, &failed),
    }
}

/// What to say of the step that failed for `target`.
fn failure(target: &AwsTarget, failed: &Failed) -> Check {
    const AGAIN: &str = "Run doctor again in a few minutes.";
    let name = &target.name;
    let region = target.regions.first().map_or("", String::as_str);
    match failed {
        Failed::Login(LoginError::Refused(status @ 400..=499)) => Check::fail(
            NAME,
            format!(
                "AWS refused warden's login for the target {name} ({status}): check the identity \
                 provider, the role's trust policy and the broker's clock"
            ),
            format!(
                "See that `issuer.files` passes, that the identity provider in the AWS account has \
                 the issuer's URL and the audience `sts.amazonaws.com`, that the role's trust \
                 policy names the subject `warden:aws:{name}`, and that the broker's host has the \
                 right time: a pass lives for 60 seconds. {SETUP}"
            ),
        ),
        Failed::Login(LoginError::Refused(status)) => Check::could_not_check(
            NAME,
            format!(
                "{name}: AWS answered warden's login with status {status}, not with a session."
            ),
            AGAIN,
        ),
        Failed::Login(LoginError::Unusable) => Check::could_not_check(
            NAME,
            format!("{name}: the login gave no credential that warden can use."),
            format!(
                "See that the broker's host has the right time: warden uses no credential that \
                 seems to have ended or to last too long. {AGAIN}"
            ),
        ),
        Failed::Login(LoginError::Unanswered) => Check::could_not_check(
            NAME,
            format!("{name}: sts.{region}.amazonaws.com did not answer warden's login."),
            "Make sure that warden can reach that host on port 443, then run doctor again.",
        ),
        Failed::Refused(status) => Check::could_not_check(
            NAME,
            format!(
                "{name}: warden logged in, but AWS refused to say whose session it is ({status})."
            ),
            format!("See that the broker's host has the right time. {AGAIN}"),
        ),
        Failed::Unknown => Check::could_not_check(
            NAME,
            format!(
                "{name}: warden logged in, but AWS gave no usable answer to whose session it is."
            ),
            AGAIN,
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
async fn caller(target: &AwsTarget, clock: &dyn Clock) -> Result<Caller, Failed> {
    let region = target.regions.first().ok_or(LoginError::Unusable)?;
    let policy: PolicyDocument = only(&[ACTION], "*").map_err(|_| LoginError::Unusable)?;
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
        .map_err(|_| Failed::Unknown)?;
    let request = signed(request, region, "sts", session.credentials(), clock.now())
        .map_err(|_| Failed::Unknown)?;
    let sent = target.client.execute(request).await;
    let response = sent.map_err(|_| Failed::Unknown)?;
    if !response.status().is_success() {
        return Err(Failed::Refused(response.status().as_u16()));
    }
    let body = github_http::read_answer(response, MAX_BYTES)
        .await
        .map_err(|_| Failed::Unknown)?;
    let text = std::str::from_utf8(&body).map_err(|_| Failed::Unknown)?;
    let answer: Answer = quick_xml::de::from_str(text).map_err(|_| Failed::Unknown)?;
    Ok(answer.get_caller_identity_result)
}
