//! Where a call goes, and by which credential: read from the backend when it is asked for, when it is
//! approved and when it is sent, and compared each time.

use serde_json::json;
use url::Url;
use warden_broker_proto::launch::call::{Call, CallAction};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;

use super::{commit, service, ssh};
use crate::AppState;
use crate::approval::words::host_and_port;
use crate::github_http;
use crate::launcher::lookups::in_time;
use crate::policy::PolicyError;
use crate::proxy::Refusal;
use crate::upstream::app_for;

/// The destination of `action`: at GitHub's API at `api` as the App, or at the service, whose
/// policy has the digest `policy`. That is the one of
/// [`GithubTokenPolicy`](crate::policy::GithubTokenPolicy::destination_digest) or of
/// [`ApiSecretPolicy`](crate::policy::ApiSecretPolicy::destination_digest).
pub(crate) fn destination(api: &Url, action: &CallAction, policy: &str) -> Digest {
    let parts = match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => json!([
            "warden-launcher-github-destination-v1",
            api.as_str(),
            github_http::API_VERSION,
            policy,
        ]),
        CallAction::Api { service, .. } => {
            json!(["warden-launcher-service-destination-v1", service, policy])
        }
        CallAction::Ssh { target, .. } => {
            json!(["warden-launcher-ssh-destination-v1", target, policy])
        }
        CallAction::Commit {} => json!(["warden-launcher-commit-destination-v1", policy]),
    };
    Digest::of(parts.to_string().as_bytes())
}

/// Why a call has no destination that the owner can be asked about.
#[derive(Debug)]
pub(crate) enum NoDestination {
    /// The broker has no GitHub App.
    NoApp,
    /// It has no service of that name, or none that a launcher can call.
    NoService,
    /// It has no SSH target of that name, or cannot log in there as that user.
    NoTarget,
    /// It has no key that it can sign commits with.
    NoKey,
    /// The service does not take the call.
    Refused(Refusal),
    Failed(PolicyError),
}

impl From<PolicyError> for NoDestination {
    fn from(e: PolicyError) -> Self {
        Self::Failed(e)
    }
}

/// Where a call would go, as the owner is asked about it.
pub(crate) struct Destination {
    /// What [`destination`] gives, to which the approval is bound.
    pub(crate) digest: Digest,
    /// The scheme and the host of a service, the host and the port of an SSH target, or the
    /// fingerprint of the key that signs, by the policy that `digest` is of. The page of a call of
    /// GitHub names no address: it is the same for every one.
    pub(crate) address: Option<String>,
    /// For whom the key of a signature on a commit signs, if warden knows that. The approval is not
    /// bound to it.
    pub(crate) signer: Option<String>,
}

/// What a service is sent beside the method and the path, by which it can refuse a call.
#[derive(Clone, Copy, Default)]
pub(crate) struct Sent<'a> {
    pub(super) query: &'a str,
    pub(super) headers: &'a [(String, String)],
    /// The size of the body.
    pub(super) bytes: u64,
}

impl<'a> Sent<'a> {
    /// That of `call`: nothing if it is to no service.
    pub(crate) fn of(call: &'a Call) -> Self {
        match call {
            Call::Api {
                query,
                headers,
                body,
                ..
            } => Self {
                query,
                headers,
                bytes: body.bytes,
            },
            Call::Github { .. }
            | Call::Fetch {}
            | Call::PushRefs {}
            | Call::Push { .. }
            | Call::Ssh { .. }
            | Call::Commit { .. } => Self::default(),
        }
    }
}

/// Where a call of `repository` that does `action` would go, by what the backend has now. A service
/// must take it with what is `sent`: what it refuses would be refused after the owner approved it.
///
/// # Errors
/// [`NoDestination`].
pub(crate) async fn destination_to_ask(
    state: &AppState,
    repository: &RepoName,
    action: &CallAction,
    sent: Sent<'_>,
) -> Result<Destination, NoDestination> {
    let api = state.github.base();
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => {
            let reading = state.backend.github_app(repository.owner());
            let app = in_time(reading).await.map_err(|e| match e {
                PolicyError::NoGithubApp => NoDestination::NoApp,
                e => e.into(),
            })?;
            let policy = app.policy().destination_digest();
            Ok(Destination {
                digest: destination(api, action, &policy),
                address: None,
                signer: None,
            })
        }
        CallAction::Api {
            service,
            method,
            path,
        } => {
            let policy = in_time(service::policy(state, service)).await?;
            let policy = policy.ok_or(NoDestination::NoService)?;
            let most = state.config.proxy.max_request_bytes;
            service::check_taken(&policy, (method, path), sent, most)
                .map_err(NoDestination::Refused)?;
            Ok(Destination {
                digest: destination(api, action, &policy.destination_digest()),
                address: Some(policy.origin.ascii_serialization()),
                signer: None,
            })
        }
        CallAction::Ssh { target, user } => {
            let found = in_time(ssh::target(state, target, user)).await?;
            let found = found.ok_or(NoDestination::NoTarget)?;
            Ok(Destination {
                digest: destination(api, action, &found.destination_digest()),
                address: Some(host_and_port(&found.host, found.port)),
                signer: None,
            })
        }
        CallAction::Commit {} => {
            let found = in_time(commit::policy_and_signer(state)).await?;
            let (policy, signer) = found.ok_or(NoDestination::NoKey)?;
            Ok(Destination {
                digest: destination(api, action, &policy.destination_digest()),
                address: Some(policy.key_fingerprint),
                signer,
            })
        }
    }
}

/// Where a call of `repository` that does `action` goes, by what the backend has now. `None` when
/// the App of its owner does not permit what the call needs, or the service is gone.
///
/// # Errors
/// Those of the backend.
pub(crate) async fn destination_now(
    state: &AppState,
    repository: &RepoName,
    action: &CallAction,
) -> Result<Option<Digest>, PolicyError> {
    let policy = match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => {
            let Some(rights) = action.rights() else {
                return Ok(None);
            };
            let github = app_for(state, repository, rights).await?;
            github.map(|(github, _)| github.policy().destination_digest())
        }
        CallAction::Api { service, .. } => {
            let policy = service::policy(state, service).await?;
            policy.map(|policy| policy.destination_digest())
        }
        CallAction::Ssh { target, user } => {
            let found = ssh::target(state, target, user).await?;
            found.map(|target| target.destination_digest())
        }
        CallAction::Commit {} => {
            let policy = commit::policy(state).await?;
            policy.map(|policy| policy.destination_digest())
        }
    };
    Ok(policy.map(|policy| destination(state.github.base(), action, &policy)))
}
