//! The calls of GitHub tokens: minting one for a repository, and asking the broker
//! whether it scopes GitHub grants to repositories.

use reqwest::{Method, StatusCode};
use url::Url;
use warden_broker_proto::InfoResponse;
use warden_broker_proto::github_token::{GithubTokenRequest, GithubTokenResponse};
use warden_broker_proto::release::RepoName;
use zeroize::Zeroizing;

use super::{CallError, Client, failure, fetch_info, json_body};
use crate::github_token::AskedSet;
use crate::pin::ServerKey;
use crate::{EXIT_ERROR, Exit};

/// What the agent is told when the broker predates repository-scoped GitHub grants.
const OLD_BROKER: &str = "the broker does not support repository-scoped GitHub grants: upgrade \
                          the broker before asking for GitHub access";

impl Client {
    /// Have the broker mint a GitHub token for `repository` under this agent's
    /// active grant, with all that the grant holds for [`AskedSet::Default`] and exactly
    /// the named permissions otherwise. The body is parsed here, so that no error can quote the token.
    ///
    /// # Errors
    /// If the server is unreachable or refuses.
    pub(crate) async fn github_token(
        &self,
        repository: &RepoName,
        asked: &AskedSet,
        fresh: bool,
    ) -> Result<GithubTokenResponse, CallError> {
        let mut url = self.url("v1/github-token")?;
        if matches!(self.auth, super::Auth::Device(_)) {
            // Older brokers ignore the query and still mint on every call.
            url.set_query(Some(if fresh {
                "cache=refresh"
            } else {
                "cache=reuse"
            }));
        }
        let body = json_body(&GithubTokenRequest {
            repository: repository.clone(),
            permissions: match asked {
                AskedSet::Default => None,
                AskedSet::Exactly(set) => Some(set.clone()),
            },
        })?;
        self.fetch_token(url, body).await
    }

    pub(crate) async fn read_token(
        &self,
        request: &warden_broker_proto::github_token::GithubReadRequest,
    ) -> Result<GithubTokenResponse, CallError> {
        self.fetch_token(self.url("v1/github-read-token")?, json_body(request)?)
            .await
    }

    async fn fetch_token(&self, url: Url, body: Vec<u8>) -> Result<GithubTokenResponse, CallError> {
        let resp = self.call(Method::POST, url, Some(body)).await?;
        if resp.status() != StatusCode::OK {
            return Err(failure(resp).await);
        }
        let body = Zeroizing::new(
            resp.bytes()
                .await
                .map_err(|e| {
                    CallError::Unavailable(format!("cannot read the broker's response: {e}"))
                })?
                .to_vec(),
        );
        serde_json::from_slice(&body)
            .map_err(|_| CallError::Refused("the broker sent an unexpected response".to_owned()))
    }
}

/// What the agent is told when the broker predates extra GitHub permissions.
const OLD_BROKER_PERMISSIONS: &str = "the broker does not support extra GitHub permissions: \
                                      upgrade the broker before asking for them";

/// Whether the broker whose `/v1/info` answer is `info` scopes GitHub grants to
/// repositories. A broker that cannot be asked is refused too, with the reason.
///
/// # Errors
/// [`Exit`] with [`EXIT_ERROR`] when it does not say so.
pub(crate) fn scoped_or_refuse(info: Result<InfoResponse, CallError>) -> anyhow::Result<()> {
    match info {
        Ok(info) if info.scoped_github_tokens => Ok(()),
        answer => Err(not_supported(answer, OLD_BROKER).into()),
    }
}

/// Whether the broker whose `/v1/info` answer is `info` takes extra GitHub
/// permissions (and so also scopes grants to repositories). A broker that cannot
/// be asked is refused too, with the reason.
///
/// # Errors
/// [`Exit`] with [`EXIT_ERROR`] when it does not say so.
fn permissions_or_refuse(info: Result<InfoResponse, CallError>) -> anyhow::Result<()> {
    match info {
        Ok(info) if info.scoped_github_tokens && info.github_token_permissions => Ok(()),
        answer => Err(not_supported(answer, OLD_BROKER_PERMISSIONS).into()),
    }
}

/// The refusal for a `/v1/info` answer that does not name a capability: `old_broker`
/// when the broker answered (one that predates the route refuses it), and the error
/// itself when it could not.
fn not_supported(answer: Result<InfoResponse, CallError>, old_broker: &str) -> Exit {
    match answer {
        Err(e @ (CallError::Unavailable(_) | CallError::CallStopped(_))) => Exit::new(
            EXIT_ERROR,
            format!(
                "cannot ask the broker what it supports: {e}. `warden doctor` checks the \
                 connection"
            ),
        ),
        _ => Exit::new(EXIT_ERROR, old_broker),
    }
}

/// Refuse unless the broker at `server` takes extra GitHub permissions. Called
/// before a request that names some is created, so that an older broker, which would
/// refuse the field or ignore it, is never sent one.
///
/// # Errors
/// [`Exit`] with [`EXIT_ERROR`] when the broker does not say it does, or cannot be
/// asked.
pub(crate) async fn require_permissions(
    server: &Url,
    key: Option<&ServerKey>,
) -> anyhow::Result<()> {
    permissions_or_refuse(fetch_info(server, key).await)
}

/// Refuse unless the broker at `server` scopes GitHub grants to repositories.
/// Called before a GitHub request is created, and before a token is minted that the
/// cache does not hold, so that nothing is asked of a broker that would grant more
/// than the agent names.
///
/// # Errors
/// [`Exit`] with [`EXIT_ERROR`] when the broker does not say it does, or cannot be
/// asked.
pub(crate) async fn require_scoped(server: &Url, key: Option<&ServerKey>) -> anyhow::Result<()> {
    scoped_or_refuse(fetch_info(server, key).await)
}

#[cfg(test)]
mod tests;
