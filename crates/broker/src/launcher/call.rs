//! What a call does, read from the bytes that make it: an app is never asked what they do.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use warden_broker_proto::launch::call::{Call, CallAction, Shown};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;

use super::enrolment::Enrolled;
use crate::api::PROXY_BODY_LIMIT;
use crate::delegate::intent::Action;
use crate::github_http;
use crate::upstream::failure::Failure;
use crate::upstream::{git, github};

mod commit;
pub(crate) mod destination;
pub(crate) mod live;
mod service;
mod ssh;
#[cfg(test)]
mod tests;
pub(crate) mod verify;

/// The most bytes of a body that a payload has room for, as base64.
const MAX_BODY: usize = PROXY_BODY_LIMIT / 4 * 3;

/// Why the broker does not describe a call.
#[derive(Debug)]
pub(crate) enum NotDescribed {
    /// It names the form of the answer, and not GitHub's JSON. The owner is not shown an `accept`,
    /// which can have a `GET` answered with a diff, a patch or a raw file.
    MediaType,
    /// It is a push that no bytes make which are sent.
    Push,
    /// It is a call to a service that no bytes make which are sent.
    Service,
    /// It is a command that no bytes make which are taken.
    Command,
    /// It is a signature on what is seen to be no commit.
    Commit,
    Failed(Failure),
}

/// Whether `body` can be of so many bytes: its hash is that of none if it says that it has none.
fn is_sized(body: &Shown) -> bool {
    body.bytes != 0 || *body == Shown::of(b"")
}

impl From<Failure> for NotDescribed {
    fn from(e: Failure) -> Self {
        Self::Failed(e)
    }
}

/// The call that `bytes` make, as whoever asks for it must describe it, and its repository. The
/// calls that are taken and the permissions that each needs are those of a delegate's. But `bytes`
/// must be a JSON object, which names each field, and the call must leave the form of the answer to
/// warden.
///
/// The body is the one that GitHub gets, which can be written differently in `bytes`.
///
/// # Errors
/// [`NotDescribed::MediaType`]; the failures of [`github::parse`]; [`Failure::Invalid`] for what is
/// no object; [`Failure::Denied`] for a call that could not be read again.
pub(crate) fn describe(bytes: &[u8]) -> Result<(RepoName, Call), NotDescribed> {
    let (parsed, call) = read(bytes)?;
    Ok((parsed.repository().clone(), call))
}

/// As [`describe`], with the call in the form in which it is sent.
fn read(bytes: &[u8]) -> Result<(github::Call, Call), NotDescribed> {
    // serde reads the fields from a list too, by their place.
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(Failure::Invalid.into());
    }
    let wire = github::Wire::read(bytes)?;
    if !wire.takes_json() {
        return Err(NotDescribed::MediaType);
    }
    let parsed = github::classify(wire)?;
    // `classify` makes no other action. One that it did would be refused.
    let Action::Github {
        method,
        path,
        right,
    } = parsed.action()
    else {
        return Err(Failure::Denied.into());
    };
    let call = Call::Github {
        method: method.clone(),
        path: path.clone(),
        query: parsed.query().to_owned(),
        right: right.clone(),
        body: Shown::of(parsed.body()),
    };
    call.check().map_err(|_| Failure::Denied)?;
    Ok((parsed, call))
}

/// Refuse `call` on `repository`, as an app describes it, if [`describe`] could not have said that
/// of any bytes. So nobody is asked about a call that is not taken, is of another repository or
/// names other permissions than it needs.
///
/// A call of GitHub's API whose body is known is described again. If only the size and hash of the
/// body are known, the route says the permissions. Those of a GraphQL call are in its body, so then they are the
/// word of the app, until it hands over the bytes.
///
/// Of a push all that is described is compared with its bytes once they are handed over. Here it is
/// only refused if none could make it.
///
/// # Errors
/// [`Failure::Denied`], [`NotDescribed::Push`], or [`Failure::Invalid`] for a body that no call has.
pub(crate) fn check(repository: &RepoName, call: &Call) -> Result<(), NotDescribed> {
    call.check().map_err(|_| Failure::Invalid)?;
    let (method, path, query, right, body) = match call {
        Call::Github {
            method,
            path,
            query,
            right,
            body,
        } => (method, path, query, right, body),
        // Nothing of these is described. Their bytes are read once they are handed over.
        Call::Fetch {} | Call::PushRefs {} => return Ok(()),
        Call::Push {
            branch,
            old,
            new,
            pack,
        } => {
            let fits = usize::try_from(pack.bytes)
                .is_ok_and(|bytes| (git::MIN_PACK..=git::max_pack(branch)).contains(&bytes));
            return if fits && git::is_change(old, new, branch) {
                Ok(())
            } else {
                Err(NotDescribed::Push)
            };
        }
        Call::Api { path, body, .. } => {
            return if service::is_possible(path, body) {
                Ok(())
            } else {
                Err(NotDescribed::Service)
            };
        }
        Call::Ssh { command, stdin, .. } => {
            return if ssh::is_possible(command, stdin) {
                Ok(())
            } else {
                Err(NotDescribed::Command)
            };
        }
        Call::Commit { object } => {
            return if commit::is_possible(object) {
                Ok(())
            } else {
                Err(NotDescribed::Commit)
            };
        }
    };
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
        let most = if path == "/graphql" {
            MAX_BODY
        } else {
            github::MAX_REST_BODY
        };
        let fits = usize::try_from(body.bytes).is_ok_and(|bytes| bytes <= most);
        fits && query.is_empty() && writes(repository, (method, path), right)
    };
    if is_taken {
        Ok(())
    } else {
        Err(Failure::Denied.into())
    }
}

/// Whether a call of `method` at `path` that has a body needs `right`. Those of a GraphQL call are in
/// its body, so any right is taken for one.
fn writes(repository: &RepoName, (method, path): (&str, &str), right: &str) -> bool {
    let is_known = if path == "/graphql" {
        method == "POST"
    } else {
        github::right_to_write(repository, method, path) == Some(right)
    };
    let action = Action::Github {
        method: method.to_owned(),
        path: path.to_owned(),
        right: right.to_owned(),
    };
    is_known && action.valid(repository)
}

/// As [`check`], for a call of which only `action` is known: refused if no call that does this is
/// taken, whatever else it has.
///
/// # Errors
/// Those of [`check`].
pub(crate) fn check_action(repository: &RepoName, action: &CallAction) -> Result<(), NotDescribed> {
    match action {
        CallAction::Github {
            method,
            path,
            right,
        } => {
            if writes(repository, (method, path), right) {
                return Ok(());
            }
            let without_body = Call::Github {
                method: method.clone(),
                path: path.clone(),
                query: String::new(),
                right: right.clone(),
                body: Shown::of(b""),
            };
            check(repository, &without_body)
        }
        CallAction::Push { branch } if git::is_reserved(branch) => Err(NotDescribed::Push),
        CallAction::Api { path, .. } if !service::is_possible(path, &Shown::of(b"")) => {
            Err(NotDescribed::Service)
        }
        // What else is wrong with one of these is in what it sends.
        CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. }
        | CallAction::Ssh { .. }
        | CallAction::Commit {} => Ok(()),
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
    /// For `action`, which the project may ask for by `enrolled`, at `destination`.
    pub(crate) fn at(destination: Digest, enrolled: &Enrolled, action: &CallAction) -> Self {
        let output = match action {
            CallAction::Github { .. } => {
                json!(["warden-launcher-github-output-v1", github_http::JSON])
            }
            CallAction::Fetch {} => json!(["warden-launcher-git-output-v1", "git-upload-pack"]),
            CallAction::PushRefs {} | CallAction::Push { .. } => {
                json!(["warden-launcher-git-output-v1", "git-receive-pack"])
            }
            // The answer as the proxy gives it, without the credential.
            CallAction::Api { .. } => json!(["warden-launcher-service-output-v1", "redacted"]),
            CallAction::Ssh { .. } => {
                json!(["warden-launcher-ssh-output-v1", "status, stdout and stderr"])
            }
            CallAction::Commit {} => {
                json!([
                    "warden-launcher-commit-output-v1",
                    "signature, commit and public_key"
                ])
            }
        };
        Self {
            destination,
            authority: authority(enrolled, action),
            output: Digest::of(output.to_string().as_bytes()),
        }
    }
}

/// [`Bound::authority`] alone, which needs nothing of the backend.
pub(crate) fn authority(enrolled: &Enrolled, action: &CallAction) -> Digest {
    let asked = match action {
        CallAction::Github { right, .. } => right,
        // The method and the prefix are those of the revision, and the path is in the call.
        CallAction::Api { .. } => "api",
        // The target and the user are those of the revision.
        CallAction::Ssh { .. } => "ssh",
        CallAction::Commit {} => "commit",
        // No list of permissions, each of which has a colon.
        CallAction::Fetch {} => "fetch",
        CallAction::PushRefs {} => "push_refs",
        // The prefix is that of the revision, and the branch is in the call.
        CallAction::Push { .. } => "push",
    };
    let parts = json!([
        "warden-launcher-github-authority-v1",
        asked,
        enrolled.repository,
        enrolled.repository_id,
        enrolled.revision,
    ]);
    Digest::of(parts.to_string().as_bytes())
}
