//! Where a call goes, and by which credential: read from the backend when it is asked for, when it is
//! approved and when it is sent, and compared each time.

use serde_json::json;
use url::Url;
use warden_broker_proto::launch::call::{Call, CallAction};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{SecretName, TargetName, UnixUser};

use super::{commit, service, ssh};
use crate::AppState;
use crate::approval::words::host_and_port;
use crate::github_http;
use crate::launcher::lookups::in_time;
use crate::policy::{ApiSecretPolicy, CommitSigningPolicy, PolicyError, SshTarget};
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

/// What the backend is read for to tell where a call goes. Calls that differ in nothing else than what
/// they do there have the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Place {
    /// The GitHub App of this account.
    App(String),
    Service(SecretName),
    Target(TargetName, UnixUser),
    /// The key that signs commits.
    Key,
}

/// What the backend has for a [`Place`], if anything.
pub(crate) enum Found {
    /// The digest of the policy of the App.
    App(Option<String>),
    Service(Option<Box<ApiSecretPolicy>>),
    Target(Option<Box<SshTarget>>),
    /// With the signer, if warden knows that.
    Key(Option<(CommitSigningPolicy, Option<String>)>),
}

impl Place {
    /// That of a call of `repository` that does `action`.
    pub(crate) fn of(repository: &RepoName, action: &CallAction) -> Self {
        match action {
            CallAction::Github { .. }
            | CallAction::Fetch {}
            | CallAction::PushRefs {}
            | CallAction::Push { .. } => Self::App(repository.owner().to_owned()),
            CallAction::Api { service, .. } => Self::Service(service.clone()),
            CallAction::Ssh { target, user } => Self::Target(target.clone(), user.clone()),
            CallAction::Commit {} => Self::Key,
        }
    }

    /// What the backend has for it now.
    ///
    /// # Errors
    /// Those of the backend, also if it takes too long.
    pub(crate) async fn read(&self, state: &AppState) -> Result<Found, PolicyError> {
        Ok(match self {
            Self::App(owner) => match in_time(state.backend.github_app(owner)).await {
                Ok(app) => Found::App(Some(app.policy().destination_digest())),
                Err(PolicyError::NoGithubApp) => Found::App(None),
                Err(e) => return Err(e),
            },
            Self::Service(service) => {
                let policy = in_time(service::policy(state, service)).await?;
                Found::Service(policy.map(Box::new))
            }
            Self::Target(target, user) => {
                let found = in_time(ssh::target(state, target, user)).await?;
                Found::Target(found.map(Box::new))
            }
            Self::Key => Found::Key(in_time(commit::policy_and_signer(state)).await?),
        })
    }
}

impl Found {
    /// Where a call that does `action` would go, if this was read for its [`Place`]. A service must
    /// take it with what is `sent`: what it refuses would be refused after the owner approved it.
    ///
    /// # Errors
    /// [`NoDestination`], but for a failure.
    pub(crate) fn destination(
        &self,
        state: &AppState,
        action: &CallAction,
        sent: Sent<'_>,
    ) -> Result<Destination, NoDestination> {
        let (policy, address, signer) = match self {
            Self::App(policy) => (policy.clone().ok_or(NoDestination::NoApp)?, None, None),
            Self::Service(policy) => {
                let policy = policy.as_ref().ok_or(NoDestination::NoService)?;
                let done = match action {
                    CallAction::Api { method, path, .. } => (method.as_str(), path.as_str()),
                    CallAction::Github { .. }
                    | CallAction::Fetch {}
                    | CallAction::PushRefs {}
                    | CallAction::Push { .. }
                    | CallAction::Ssh { .. }
                    | CallAction::Commit {} => return Err(NoDestination::NoService),
                };
                let most = state.limits.proxy.max_request_bytes;
                service::check_taken(policy, done, sent, most).map_err(NoDestination::Refused)?;
                let address = policy.origin.ascii_serialization();
                (policy.destination_digest(), Some(address), None)
            }
            Self::Target(target) => {
                let target = target.as_ref().ok_or(NoDestination::NoTarget)?;
                let address = host_and_port(&target.host, target.port);
                (target.destination_digest(), Some(address), None)
            }
            Self::Key(key) => {
                let (policy, signer) = key.as_ref().ok_or(NoDestination::NoKey)?;
                let address = policy.key_fingerprint.clone();
                (policy.destination_digest(), Some(address), signer.clone())
            }
        };
        Ok(Destination {
            digest: destination(state.github.base(), action, &policy),
            address,
            signer,
        })
    }
}

/// Where a call of `repository` that does `action` would go with what is `sent`, by what the backend
/// has now: see [`Found::destination`].
///
/// # Errors
/// [`NoDestination`].
pub(crate) async fn destination_to_ask(
    state: &AppState,
    repository: &RepoName,
    action: &CallAction,
    sent: Sent<'_>,
) -> Result<Destination, NoDestination> {
    let found = Place::of(repository, action).read(state).await?;
    found.destination(state, action, sent)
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
