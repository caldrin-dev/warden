//! warden's login to an AWS role, without an AWS secret: STS exchanges a pass of warden's own
//! issuer for a credential that lasts 15 minutes. What a pass says to AWS is only written here.
//!
//! The pass and the credential are secrets. No error holds anything that AWS said but its status.

use std::time::Duration;

use aws_credential_types::Credentials;
use axum::body::Bytes;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Map, json};
use warden_broker_proto::aws_policy::PolicyDocument;
use zeroize::Zeroizing;

use crate::github_http::{self, Failure};
use crate::policy::AwsTarget;

/// Whom a pass is for. The identity provider in the AWS account names the same.
const AUDIENCE: &str = "sts.amazonaws.com";
/// What the subject of a pass starts with, before the target's name.
const SUBJECT: &str = "warden:aws:";
/// What each claim that only AWS reads starts with.
const CLAIM: &str = "https://aws.amazon.com/";
/// How long a session lasts, in seconds: the shortest that AWS gives.
const SESSION_SECS: i64 = 900;
/// How much longer a session may seem to last, for clocks that differ.
const DRIFT_SECS: i64 = 60;
/// How long the login may take, its answer included.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The largest answer read.
const MAX_BYTES: usize = 64 * 1024;
/// The media type of a form.
pub(crate) const FORM: &str = "application/x-www-form-urlencoded";
/// The version of STS's API.
pub(crate) const VERSION: &str = "2011-06-15";

/// A credential for one session of a role. Never printed, wiped on drop.
pub(crate) struct Session {
    pub(crate) access_key_id: Zeroizing<String>,
    pub(crate) secret_access_key: Zeroizing<String>,
    pub(crate) token: Zeroizing<String>,
}

impl Session {
    /// What signs a call with it.
    pub(crate) fn credentials(&self) -> Credentials {
        Credentials::new(
            self.access_key_id.as_str(),
            self.secret_access_key.as_str(),
            Some(self.token.to_string()),
            None,
            "sts",
        )
    }
}

/// What a session is called in the AWS account's own log.
#[derive(Clone, Copy)]
pub(crate) struct Names<'a> {
    /// The source identity, which the session cannot change.
    pub(crate) source_identity: &'a str,
    /// The name of the role's session.
    pub(crate) session_name: &'a str,
}

/// There is no credential, and nothing was sent with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginError {
    /// AWS answered with this status.
    Refused(u16),
    /// AWS did not answer, or not to the end.
    Unanswered,
    /// There was no pass to send, or no credential that warden can use in the answer.
    Unusable,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Answer<'a> {
    #[serde(borrow)]
    assume_role_with_web_identity_result: Assumed<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Assumed<'a> {
    #[serde(borrow)]
    credentials: Temporary<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Temporary<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: &'a str,
    expiration: &'a str,
}

/// Where STS is in `region`, which is the name of a region.
pub(crate) fn endpoint(region: &str) -> Result<Url, LoginError> {
    Url::parse(&format!("https://sts.{region}.amazonaws.com/")).map_err(|_| LoginError::Unusable)
}

/// Log in to the role of `target` at STS in `region`. The session can do what both the role and
/// `policy` allow, and without `policy` all that the role can.
///
/// # Errors
/// [`LoginError`]. AWS is asked once.
pub(crate) async fn login(
    target: &AwsTarget,
    region: &str,
    names: Names<'_>,
    policy: Option<&PolicyDocument>,
    now: i64,
) -> Result<Session, LoginError> {
    let pass = pass(target, names, now)?;
    let duration = SESSION_SECS.to_string();
    let mut fields = vec![
        ("Action", "AssumeRoleWithWebIdentity"),
        ("Version", VERSION),
        ("RoleArn", target.role.as_str()),
        ("RoleSessionName", names.session_name),
        ("DurationSeconds", &duration),
        ("WebIdentityToken", &pass),
    ];
    fields.extend(policy.map(|policy| ("Policy", policy.canonical())));
    let answer = post(&target.client, endpoint(region)?, form(&fields)).await?;
    session(&answer, now).ok_or(LoginError::Unusable)
}

/// The pass for one login to `target`.
fn pass(target: &AwsTarget, names: Names<'_>, now: i64) -> Result<Zeroizing<String>, LoginError> {
    let claims = [
        ("roles", json!([target.role.as_str()])),
        ("source_identity", json!(names.source_identity)),
        ("role_session_name", json!(names.session_name)),
        ("session_duration", json!(SESSION_SECS)),
    ];
    let claims: Map<_, _> = claims
        .into_iter()
        .map(|(name, value)| (format!("{CLAIM}{name}"), value))
        .collect();
    let subject = format!("{SUBJECT}{}", target.name);
    target
        .issuer
        .pass_with(&subject, AUDIENCE, now, &claims)
        .map_err(|_| LoginError::Unusable)
}

/// `fields` as a form, in memory that is wiped.
fn form(fields: &[(&str, &str)]) -> Zeroizing<Vec<u8>> {
    // Room for all of it, so that no copy is left behind when it grows. A byte becomes 3 at most.
    let bytes: usize = fields.iter().map(|(k, v)| k.len() + 3 * v.len() + 2).sum();
    let mut form = url::form_urlencoded::Serializer::new(String::with_capacity(bytes));
    Zeroizing::new(form.extend_pairs(fields).finish().into_bytes())
}

/// Send `form` once, unsigned, as a call that carries a pass is. The answer, if it is a success.
async fn post(
    client: &Client,
    url: Url,
    form: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, LoginError> {
    let sent = client
        .post(url)
        .header(CONTENT_TYPE, FORM)
        .timeout(TIMEOUT)
        .body(Bytes::from_owner(form))
        .send()
        .await;
    let response = sent.map_err(|_| LoginError::Unanswered)?;
    if !response.status().is_success() {
        return Err(LoginError::Refused(response.status().as_u16()));
    }
    github_http::read_answer(response, MAX_BYTES)
        .await
        .map_err(|failure| match failure {
            Failure::Unreachable => LoginError::Unanswered,
            Failure::Key | Failure::TooLarge | Failure::Encoded => LoginError::Unusable,
        })
}

/// The credential in STS's `answer`, if it is temporary and ends when it should.
fn session(answer: &[u8], now: i64) -> Option<Session> {
    let answer: Answer<'_> = quick_xml::de::from_str(std::str::from_utf8(answer).ok()?).ok()?;
    let found = answer.assume_role_with_web_identity_result.credentials;
    let expires = found
        .expiration
        .parse::<jiff::Timestamp>()
        .ok()?
        .as_second();
    let is_usable = expires > now
        && expires <= now.saturating_add(SESSION_SECS + DRIFT_SECS)
        && found.access_key_id.starts_with("ASIA")
        && !found.secret_access_key.is_empty()
        && !found.session_token.is_empty();
    let held = |text: &str| Zeroizing::new(text.to_owned());
    is_usable.then(|| Session {
        access_key_id: held(found.access_key_id),
        secret_access_key: held(found.secret_access_key),
        token: held(found.session_token),
    })
}

/// The parts of what [`session`] takes from `answer`, for the fuzz target.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_session(answer: &[u8], now: i64) -> Option<[String; 3]> {
    let found = session(answer, now)?;
    let parts = [found.access_key_id, found.secret_access_key, found.token];
    Some(parts.map(|part| part.as_str().to_owned()))
}

#[cfg(test)]
mod tests;
