//! Whether the public files of warden's own issuer say what its item says. A service that
//! trusts the issuer reads them to verify a pass.

use std::time::Duration;

use reqwest::{Client, StatusCode, Url, header};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use warden_broker_proto::doctor::Check;

use super::Environment;
use crate::github_http::{self, Failure};
use crate::issuer::{DiscoveryFile, KeysFile, ListedKey, Published};

const NAME: &str = "issuer.files";
/// Largest file read: a real one is under 2 KiB.
const MAX_BYTES: usize = 64 * 1024;
/// How long a file has to arrive.
const TIMEOUT: Duration = Duration::from_secs(10);

/// What is wrong with the published files.
enum Problem {
    /// The file of keys lists the issuer's key, and this many more.
    OtherKeys(usize),
    /// The file of keys lists this many keys, and not the issuer's.
    NotItsKey(usize),
    /// Anything else, naming the URL.
    Wrong(String),
}

/// Compare the two files with what `issuer` says.
pub(super) async fn check(issuer: &Published, env: &dyn Environment) -> Check {
    match compare(issuer, env).await {
        Ok(()) => Check::pass(
            NAME,
            format!(
                "The two public files of {} are published and list its key.",
                issuer.issuer
            ),
        ),
        Err(Problem::OtherKeys(others)) => Check::fail(
            NAME,
            format!(
                "{} lists the key of the issuer and {others} more. Whoever holds one of those \
                 can sign as warden to every service that trusts the issuer.",
                issuer.jwks
            ),
            "Two keys are expected only while you replace the key: this check fails until you \
             publish the files without the old one. Otherwise run `warden-server issuer files`, \
             publish the files again, and find out who changed them.",
        ),
        Err(Problem::NotItsKey(others)) => Check::fail(
            NAME,
            format!(
                "{} does not list the key of the issuer's item, {}, but {others} other(s). \
                 Services that trust the issuer refuse warden's passes, and whoever holds one of \
                 those keys can sign as warden to them.",
                issuer.jwks, issuer.key.kid
            ),
            "Run `warden-server issuer files`, publish both files again, and find out who changed \
             them: see \"Publish the issuer's files\" in docs/deployment.md.",
        ),
        Err(Problem::Wrong(problem)) => Check::fail(
            NAME,
            format!("{problem} Services that trust the issuer may refuse warden's passes."),
            "Run `warden-server issuer files` and publish both files at the issuer's URL: see \
             \"Publish the issuer's files\" in docs/deployment.md.",
        ),
    }
}

/// Whether both files say what warden writes, and nothing more. Nothing that a file says is
/// repeated.
async fn compare(issuer: &Published, env: &dyn Environment) -> Result<(), Problem> {
    let (body, discovery) = read(&issuer.discovery, env).await?;
    let wrong = |problem: String| Err(Problem::Wrong(problem));
    if discovery["issuer"] != issuer.issuer.as_str() {
        return wrong(format!(
            "{} names another issuer than {}.",
            issuer.discovery, issuer.issuer
        ));
    }
    if discovery["jwks_uri"] != issuer.jwks.as_str() {
        return wrong(format!(
            "{} sends services to another file of keys than {}.",
            issuer.discovery, issuer.jwks
        ));
    }
    if !as_written(&body, &DiscoveryFile::of(&issuer.issuer)) {
        return wrong(differs(&issuer.discovery));
    }

    let (body, file) = read(&issuer.jwks, env).await?;
    let Some(keys) = file["keys"].as_array() else {
        return wrong(differs(&issuer.jwks));
    };
    let own = &issuer.key;
    let others = keys
        .iter()
        .filter(|key| {
            key["kid"] != own.kid.as_str()
                || key["n"] != own.n.as_str()
                || key["e"] != own.e.as_str()
        })
        .count();
    if others > 0 && others == keys.len() {
        return Err(Problem::NotItsKey(others));
    }
    if keys.is_empty() {
        return wrong(format!(
            "{} does not list the key of the issuer's item, {}.",
            issuer.jwks, own.kid
        ));
    }
    if others > 0 {
        return Err(Problem::OtherKeys(others));
    }
    let keys = vec![ListedKey::of(own)];
    if !as_written(&body, &KeysFile { keys }) {
        return wrong(differs(&issuer.jwks));
    }
    Ok(())
}

/// The file at `url`, as sent and as JSON.
async fn read(url: &Url, env: &dyn Environment) -> Result<(Vec<u8>, Value), Problem> {
    let body = env
        .fetch_public(url)
        .await
        .map_err(|reason| Problem::Wrong(format!("{url} {reason}.")))?;
    match serde_json::from_slice(&body) {
        Ok(value) => Ok((body, value)),
        Err(_) => Err(Problem::Wrong(differs(url))),
    }
}

fn differs(url: &Url) -> String {
    format!("{url} is not the JSON that `warden-server issuer files` writes.")
}

/// Whether `body` says what `written` does, and nothing more. Read as a `T`, a name that is
/// there twice is refused, of which other readers may take another one. Compared as JSON, a
/// list in the place of an object is refused too.
fn as_written<T>(body: &[u8], written: &T) -> bool
where
    T: DeserializeOwned + Serialize + PartialEq,
{
    serde_json::from_slice::<T>(body).is_ok_and(|file| file == *written)
        && serde_json::from_slice::<Value>(body).is_ok_and(|file| file == json!(written))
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
    github_http::read_public_body(response, MAX_BYTES)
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
