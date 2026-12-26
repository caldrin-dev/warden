//! Doctor's own calls to GitHub: `GET`s, and short-lived read-only installation tokens
//! that are revoked once used.
//!
//! The requests, their size limits and their errors are those of the release client
//! ([`crate::github_release`]), so no text GitHub sent reaches an error.

use std::fmt::Write as _;

use http::{Method, StatusCode};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::time::{Instant, timeout, timeout_at};
use warden_broker_proto::release::RepoName;
use zeroize::Zeroizing;

use super::{CALL_LIMIT, RUN_LIMIT};
use crate::github_app::GithubApi;
use crate::github_http::{self, Payload};
use crate::github_release::{Call, GithubError, call, endpoint};
use crate::requests::{Clock as _, SystemClock};

/// The largest answer read. A list of installations or repositories repeats much text.
const MAX_BYTES: usize = 1024 * 1024;

/// A token that reads, for one installation.
#[derive(Debug)]
pub(super) struct ReadToken(SecretString);

impl ReadToken {
    pub(super) fn secret(&self) -> &str {
        self.0.expose_secret()
    }
}

/// Why GitHub gave doctor no answer to judge.
#[derive(Debug)]
pub(super) enum AskError {
    /// The call failed.
    Call(GithubError),
    /// The time for all the checks was up, before the call or during it.
    OutOfTime,
}

impl From<GithubError> for AskError {
    fn from(error: GithubError) -> Self {
        Self::Call(error)
    }
}

/// The answer to a mint. Only the token is needed to read it, so that a token is revoked
/// whatever the rest looks like.
#[derive(Deserialize)]
struct TokenAnswer {
    token: String,
    #[serde(default)]
    permissions: Value,
    #[serde(default)]
    repositories: Value,
}

impl TokenAnswer {
    /// Whether the token reads all of `permissions` and nothing else, in `repo` alone if
    /// there is one. What the answer does not say is not as asked.
    fn is_as_asked(&self, permissions: &[&str], repo: Option<&RepoName>) -> bool {
        let Some(given) = self.permissions.as_object() else {
            return false;
        };
        let all_given = permissions.iter().all(|name| given.contains_key(*name));
        // GitHub adds `metadata: read` to every token.
        let only_reads = given.iter().all(|(name, level)| {
            level == "read" && (name == "metadata" || permissions.contains(&name.as_str()))
        });
        let as_limited = repo.is_none_or(|repo| {
            matches!(self.repositories.as_array().map(Vec::as_slice), Some([only])
                if only["full_name"]
                    .as_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(repo.as_str())))
        });
        all_given && only_reads && as_limited
    }
}

/// GitHub's API as doctor uses it, and what became of the tokens it minted.
pub(super) struct Github<'a> {
    api: &'a GithubApi,
    /// When the time for all the checks is up. Only a revocation is made after it.
    deadline: Instant,
    minted: usize,
    revoked: usize,
    /// Mints whose answer never came or was not understood: GitHub may have made a token.
    unknown: usize,
}

impl<'a> Github<'a> {
    /// The time for all the checks starts now.
    pub(super) fn new(api: &'a GithubApi) -> Self {
        Self {
            api,
            deadline: Instant::now() + RUN_LIMIT,
            minted: 0,
            revoked: 0,
            unknown: 0,
        }
    }

    pub(super) const fn api(&self) -> &GithubApi {
        self.api
    }

    /// Now, as the App JWTs and nothing else need it.
    pub(super) fn now() -> i64 {
        SystemClock.now()
    }

    /// [`AskError::OutOfTime`] once the time for all the checks is up.
    fn time_left(&self) -> Result<(), AskError> {
        if Instant::now() < self.deadline {
            Ok(())
        } else {
            Err(AskError::OutOfTime)
        }
    }

    /// What `work` gives, or [`GithubError::Unreachable`] once [`CALL_LIMIT`] has passed.
    /// `work` does not start, or is dropped, once the time for all the checks is up.
    pub(super) async fn in_time<T>(
        &self,
        work: impl Future<Output = Result<T, GithubError>>,
    ) -> Result<T, AskError> {
        self.time_left()?;
        let until = self.deadline.min(Instant::now() + CALL_LIMIT);
        let done = timeout_at(until, work)
            .await
            .unwrap_or(Err(GithubError::Unreachable));
        if matches!(done, Err(GithubError::Unreachable)) {
            self.time_left()?;
        }
        Ok(done?)
    }

    /// The body of a good answer to a `GET` of the path `segments`.
    pub(super) async fn bytes(
        &self,
        credential: &str,
        accept: &'static str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Zeroizing<Vec<u8>>, AskError> {
        let mut url = endpoint(self.api.base(), segments)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let get = Call {
            accept,
            limit: MAX_BYTES,
            ..Call::json(Method::GET, url, Payload::Empty, StatusCode::OK)
        };
        self.in_time(call(self.api, credential, get)).await
    }

    /// The same, as JSON.
    pub(super) async fn get<T: DeserializeOwned>(
        &self,
        credential: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T, AskError> {
        let raw = self
            .bytes(credential, github_http::JSON, segments, query)
            .await?;
        serde_json::from_slice(&raw).map_err(|_| GithubError::Unreadable.into())
    }

    /// A token for `installation` that reads `permissions` and nothing else, limited to
    /// `repo` if there is one. The caller hands it to [`Self::revoke`] when done.
    ///
    /// A token that GitHub's answer does not show to be as asked is revoked at once.
    pub(super) async fn mint(
        &mut self,
        jwt: &str,
        installation: u64,
        permissions: &[&str],
        repo: Option<&RepoName>,
    ) -> Result<ReadToken, AskError> {
        // Without time nothing is sent, so there is no token to count as unknown.
        self.time_left()?;
        let mut body = json!({
            "permissions": permissions
                .iter()
                .map(|name| ((*name).to_owned(), json!("read")))
                .collect::<serde_json::Map<_, _>>(),
        });
        if let Some(repo) = repo {
            body["repositories"] = json!([repo.name()]);
        }
        let installation = installation.to_string();
        let url = endpoint(
            self.api.base(),
            &["app", "installations", &installation, "access_tokens"],
        )?;
        let post = Call {
            limit: MAX_BYTES,
            ..Call::json(
                Method::POST,
                url,
                Payload::Json(body.to_string()),
                StatusCode::CREATED,
            )
        };
        let answer = self
            .in_time(call(self.api, jwt, post))
            .await
            .and_then(|raw| {
                serde_json::from_slice::<TokenAnswer>(&raw)
                    .map_err(|_| GithubError::Unreadable.into())
            });
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                // After a server error GitHub may have made a token all the same.
                let none_made = match &e {
                    AskError::Call(GithubError::Refused(status)) => !status.is_server_error(),
                    AskError::Call(GithubError::NotFound | GithubError::RateLimited) => true,
                    _ => false,
                };
                if !none_made {
                    self.unknown += 1;
                }
                return Err(e);
            }
        };
        self.minted += 1;
        let as_asked = answer.is_as_asked(permissions, repo);
        let token = ReadToken(SecretString::from(answer.token));
        if as_asked {
            Ok(token)
        } else {
            self.revoke(token).await;
            Err(GithubError::Unreadable.into())
        }
    }

    /// End `token` at GitHub. A failure is counted, for [`Self::effects`]. It has
    /// [`CALL_LIMIT`] of its own, also when the time for all the checks is up.
    pub(super) async fn revoke(&mut self, token: ReadToken) {
        let Ok(url) = endpoint(self.api.base(), &["installation", "token"]) else {
            return;
        };
        let delete = Call::json(Method::DELETE, url, Payload::Empty, StatusCode::NO_CONTENT);
        let ended = timeout(CALL_LIMIT, call(self.api, token.secret(), delete)).await;
        if matches!(ended, Ok(Ok(_))) {
            self.revoked += 1;
        }
    }

    /// The sentences that say what these calls did.
    pub(super) fn effects(&self) -> String {
        let mut text = "Asked GitHub about the Apps, their installations and the release \
                        repositories, and changed nothing there."
            .to_owned();
        if self.minted > 0 {
            let _ = write!(
                text,
                " Minted {} read-only installation token(s) for it and revoked {} of them.",
                self.minted, self.revoked
            );
        }
        let left = self.minted - self.revoked;
        if left > 0 {
            let _ = write!(
                text,
                " {left} could not be revoked: GitHub ends it within an hour."
            );
        }
        if self.unknown > 0 {
            let _ = write!(
                text,
                " {} request(s) for a token got no usable answer: if GitHub made one, it only \
                 reads and ends within an hour.",
                self.unknown
            );
        }
        text
    }
}

/// `error` for a report. It holds nothing GitHub said.
pub(super) fn reason(error: &AskError) -> String {
    match error {
        AskError::OutOfTime => format!(
            "the {} seconds doctor has for all its questions to GitHub were up",
            RUN_LIMIT.as_secs()
        ),
        AskError::Call(GithubError::Unreachable) => {
            "GitHub could not be reached, or did not answer in time".to_owned()
        }
        AskError::Call(GithubError::Refused(status)) => {
            format!("GitHub answered HTTP {}", status.as_u16())
        }
        AskError::Call(GithubError::RateLimited) => "GitHub limits the calls for now".to_owned(),
        AskError::Call(GithubError::NotFound) => "GitHub answered HTTP 404".to_owned(),
        AskError::Call(GithubError::TooLarge) => "GitHub's answer was too large".to_owned(),
        AskError::Call(GithubError::Unreadable) => "GitHub's answer was not understood".to_owned(),
    }
}
