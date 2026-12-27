//! Whether the public files of warden's own issuer say what its item says. A service that
//! trusts the issuer reads them to verify a pass.

use std::time::Duration;

use reqwest::{Client, StatusCode, Url, header};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use warden_broker_proto::doctor::Check;

use super::Environment;
use crate::github_http::{self, Failure};
use crate::issuer::Published;

const NAME: &str = "issuer.files";
/// Largest file read: a real one is under 2 KiB.
const MAX_BYTES: usize = 64 * 1024;
/// How long a file has to arrive.
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Listed>,
}

/// A key of the file. One of another type has no `n` and `e`.
#[derive(Deserialize)]
struct Listed {
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

/// Compare the two files with what `issuer` says.
pub(super) async fn check(issuer: &Published, env: &dyn Environment) -> Check {
    match compare(issuer, env).await {
        Ok(0) => Check::pass(
            NAME,
            format!(
                "The two public files of {} are published and list its key.",
                issuer.issuer
            ),
        ),
        Ok(others) => Check::could_not_check(
            NAME,
            format!(
                "{} lists the key of the issuer and {others} more. warden cannot tell whose they \
                 are, and whoever holds one can pose as warden.",
                issuer.jwks
            ),
            "While you replace the key, two are expected. Otherwise run `warden-server issuer \
             files`, publish the files again, and find out who changed them.",
        ),
        Err(problem) => Check::fail(
            NAME,
            format!("{problem} Services that trust the issuer refuse warden's passes."),
            "Run `warden-server issuer files` and publish both files at the issuer's URL: see \
             \"Publish the issuer's files\" in docs/deployment.md.",
        ),
    }
}

/// How many keys are listed beside the issuer's own, or what is wrong, naming the URL.
/// Nothing that a file says is repeated.
async fn compare(issuer: &Published, env: &dyn Environment) -> Result<usize, String> {
    let discovery: Discovery = read(&issuer.discovery, env).await?;
    if discovery.issuer != issuer.issuer {
        return Err(format!(
            "{} names another issuer than {}.",
            issuer.discovery, issuer.issuer
        ));
    }
    if discovery.jwks_uri != issuer.jwks.as_str() {
        return Err(format!(
            "{} sends services to another file of keys than {}.",
            issuer.discovery, issuer.jwks
        ));
    }
    let Jwks { keys } = read(&issuer.jwks, env).await?;
    let own = &issuer.key;
    let others = keys
        .iter()
        .filter(|key| {
            key.kid.as_ref() != Some(&own.kid)
                || key.n.as_ref() != Some(&own.n)
                || key.e.as_ref() != Some(&own.e)
        })
        .count();
    if others == keys.len() {
        return Err(format!(
            "{} does not list the key of the issuer's item, {}.",
            issuer.jwks, own.kid
        ));
    }
    Ok(others)
}

async fn read<T: DeserializeOwned>(url: &Url, env: &dyn Environment) -> Result<T, String> {
    let body = env
        .fetch_public(url)
        .await
        .map_err(|reason| format!("{url} {reason}."))?;
    serde_json::from_slice(&body)
        .map_err(|_| format!("{url} is not the JSON that `warden-server issuer files` writes."))
}

/// The JSON file at `url`, or what is wrong with it, to follow its URL.
pub(super) async fn fetch(client: &Client, url: &Url) -> Result<Vec<u8>, String> {
    let response = client
        .get(url.clone())
        .header(header::ACCEPT_ENCODING, "identity")
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(|_| said(Failure::Unreachable))?;
    let status = response.status();
    if status.is_redirection() {
        return Err("answers with a redirect, which services do not follow".to_owned());
    }
    if status != StatusCode::OK {
        return Err(format!("answers with status {}", status.as_u16()));
    }
    if !is_json(response.headers()) {
        return Err("is not served as application/json".to_owned());
    }
    github_http::read_body(response, MAX_BYTES)
        .await
        .map(|body| body.to_vec())
        .map_err(said)
}

fn said(failure: Failure) -> String {
    match failure {
        Failure::TooLarge => "is over 64 KiB",
        Failure::Encoded => "is sent compressed, though warden asked for it as it is",
        Failure::Unreachable | Failure::Key => "cannot be read over HTTPS within 10 seconds",
    }
    .to_owned()
}

/// Whether the content type is `application/json`, or a kind of it such as
/// `application/jwk-set+json`.
fn is_json(headers: &header::HeaderMap) -> bool {
    let Some(Ok(value)) = headers.get(header::CONTENT_TYPE).map(|v| v.to_str()) else {
        return false;
    };
    let media = value.split(';').next().unwrap_or_default().trim();
    let media = media.to_ascii_lowercase();
    media
        .strip_prefix("application/")
        .is_some_and(|kind| kind == "json" || kind.ends_with("+json"))
}
