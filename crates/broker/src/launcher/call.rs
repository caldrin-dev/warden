//! What a call does, read from the bytes that make it: an app is never asked what they do.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use warden_broker_proto::launch::call::{Call, CallAction, Shown};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;

use super::enrolment::Enrolled;
use crate::delegate::intent::Action;
use crate::github_http;
use crate::policy::GithubTokenPolicy;
use crate::upstream::failure::Failure;
use crate::upstream::github;

#[cfg(test)]
mod tests;

/// Whether the call in `bytes` leaves the form of the answer to warden, which is GitHub's JSON. The
/// owner is not shown an `accept`, which can have a `GET` answered with a diff, a patch or a raw
/// file, so a call that names another is not described. `true` for what is no call at all.
pub(crate) fn takes_json(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Asked {
        #[serde(default)]
        accept: String,
    }
    serde_json::from_slice(bytes).map_or(true, |Asked { accept }| github::is_json(&accept))
}

/// The call that `bytes` make, as whoever asks for it must describe it, and its repository. The
/// bytes, the calls that are taken and the permissions that each needs are those of a delegate's,
/// but for the calls that [`takes_json`] leaves out.
///
/// The body is the one that GitHub gets, which can be written differently in `bytes`.
///
/// # Errors
/// Those of [`github::parse`], [`Failure::Invalid`] for a call that asks for another answer than
/// JSON, and [`Failure::Denied`] for one that could not be read again.
pub(crate) fn describe(bytes: &[u8]) -> Result<(RepoName, Call), Failure> {
    if !takes_json(bytes) {
        return Err(Failure::Invalid);
    }
    let parsed = github::parse(bytes)?;
    // `parse` makes no other action. One that it did would be refused.
    let Action::Github {
        method,
        path,
        right,
    } = parsed.action()
    else {
        return Err(Failure::Denied);
    };
    let call = Call::Github {
        method: method.clone(),
        path: path.clone(),
        query: parsed.query().to_owned(),
        right: right.clone(),
        body: Shown::of(parsed.body()),
    };
    call.check().map_err(|_| Failure::Denied)?;
    Ok((parsed.repository().clone(), call))
}

/// Refuse `call` on `repository`, as an app describes it, if [`describe`] could not have said that
/// of any bytes. So nobody is asked about a call that is not taken, is of another repository or
/// names other permissions than it needs.
///
/// A call whose body is known is described again. If only the size and hash of the body are known,
/// the route says the permissions. Those of a GraphQL call are in its body, so then they are the
/// word of the app, until it hands over the bytes.
///
/// # Errors
/// [`Failure::Denied`], or [`Failure::Invalid`] for a body that no call has.
pub(crate) fn check(repository: &RepoName, call: &Call) -> Result<(), Failure> {
    call.check().map_err(|_| Failure::Invalid)?;
    let Call::Github {
        method,
        path,
        query,
        right,
        body,
    } = call;
    let is_taken = if body.bytes == 0 || body.text.is_some() {
        let sent = body.text.as_deref().unwrap_or_default();
        let payload = json!({
            "repository": repository,
            "method": method,
            "path": path,
            "query": query,
            "body_b64": STANDARD.encode(sent),
        });
        let (of, described) = describe(payload.to_string().as_bytes())?;
        of == *repository && described == *call
    } else {
        let is_known = if path == "/graphql" {
            method == "POST"
        } else {
            github::right_to_write(repository, method, path) == Some(right.as_str())
        };
        let action = Action::Github {
            method: method.clone(),
            path: path.clone(),
            right: right.clone(),
        };
        is_known && query.is_empty() && action.valid(repository)
    };
    if is_taken {
        Ok(())
    } else {
        Err(Failure::Denied)
    }
}

/// What the approval of a call is bound to beside the call itself. All of it is what the broker
/// knows, and none of it is what the app says.
pub(crate) struct Bound {
    /// Where it goes, and as which GitHub App.
    pub(crate) destination: Digest,
    /// What lets the project ask for it, and the permissions it needs.
    pub(crate) authority: Digest,
    /// What the app gets back.
    pub(crate) output: Digest,
}

impl Bound {
    /// For `action`, which the project may ask for by `enrolled`, at GitHub's API at `api` as `app`.
    pub(crate) fn new(
        api: &Url,
        app: &GithubTokenPolicy,
        enrolled: &Enrolled,
        action: &CallAction,
    ) -> Self {
        let CallAction::Github { right, .. } = action;
        let digest = |parts: Value| Digest::of(parts.to_string().as_bytes());
        Self {
            destination: digest(json!([
                "warden-launcher-github-destination-v1",
                api.as_str(),
                github_http::API_VERSION,
                app.destination_digest(),
            ])),
            authority: digest(json!([
                "warden-launcher-github-authority-v1",
                right,
                enrolled.repository,
                enrolled.repository_id,
                enrolled.revision,
            ])),
            output: digest(json!([
                "warden-launcher-github-output-v1",
                github_http::JSON,
            ])),
        }
    }
}
