//! Doctor's own calls to GitHub: `GET`s, and short-lived read-only installation tokens
//! that are revoked once used.
//!
//! The requests, their size limits and their errors are those of the release client
//! ([`crate::github_release`]), so no text GitHub sent reaches an error.

use std::fmt::Write as _;
use std::time::Duration;

use http::{Method, StatusCode};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use warden_broker_proto::release::RepoName;
use zeroize::Zeroizing;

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

#[derive(Deserialize)]
struct TokenAnswer {
    token: String,
    #[serde(default)]
    permissions: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    repositories: Vec<TokenRepository>,
}

#[derive(Deserialize)]
struct TokenRepository {
    full_name: String,
}

/// GitHub's API as doctor uses it, and what became of the tokens it minted.
pub(super) struct Github<'a> {
    api: &'a GithubApi,
    /// How long one call may take.
    limit: Duration,
    minted: usize,
    revoked: usize,
    /// Mints whose answer never came or was not understood: GitHub may have made a token.
    unknown: usize,
}

impl<'a> Github<'a> {
    pub(super) const fn new(api: &'a GithubApi, limit: Duration) -> Self {
        Self {
            api,
            limit,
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

    /// What `work` gives, or [`GithubError::Unreachable`] once the limit has passed.
    pub(super) async fn in_time<T>(
        &self,
        work: impl Future<Output = Result<T, GithubError>>,
    ) -> Result<T, GithubError> {
        tokio::time::timeout(self.limit, work)
            .await
            .unwrap_or(Err(GithubError::Unreachable))
    }

    /// The body of a good answer to a `GET` of the path `segments`.
    pub(super) async fn bytes(
        &self,
        credential: &str,
        accept: &'static str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Zeroizing<Vec<u8>>, GithubError> {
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
    ) -> Result<T, GithubError> {
        let raw = self
            .bytes(credential, github_http::JSON, segments, query)
            .await?;
        serde_json::from_slice(&raw).map_err(|_| GithubError::Unreadable)
    }

    /// A token for `installation` that reads `permissions` and nothing else, limited to
    /// `repo` if there is one. The caller hands it to [`Self::revoke`] when done.
    ///
    /// A token that GitHub's answer shows to be wider than asked is revoked at once.
    pub(super) async fn mint(
        &mut self,
        jwt: &str,
        installation: u64,
        permissions: &[&str],
        repo: Option<&RepoName>,
    ) -> Result<ReadToken, GithubError> {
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
                serde_json::from_slice::<TokenAnswer>(&raw).map_err(|_| GithubError::Unreadable)
            });
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                if matches!(e, GithubError::Unreachable | GithubError::Unreadable) {
                    self.unknown += 1;
                }
                return Err(e);
            }
        };
        self.minted += 1;
        let token = ReadToken(SecretString::from(answer.token));
        // GitHub adds `metadata: read` to every token.
        let only_reads = answer.permissions.iter().all(|(name, level)| {
            level == "read" && (name == "metadata" || permissions.contains(&name.as_str()))
        });
        let as_limited = repo.is_none_or(|repo| {
            matches!(answer.repositories.as_slice(), [only]
                if only.full_name.eq_ignore_ascii_case(repo.as_str()))
        });
        if only_reads && as_limited {
            Ok(token)
        } else {
            self.revoke(token).await;
            Err(GithubError::Unreadable)
        }
    }

    /// End `token` at GitHub. A failure is counted, for [`Self::effects`].
    pub(super) async fn revoke(&mut self, token: ReadToken) {
        let Ok(url) = endpoint(self.api.base(), &["installation", "token"]) else {
            return;
        };
        let delete = Call::json(Method::DELETE, url, Payload::Empty, StatusCode::NO_CONTENT);
        let ended = self.in_time(call(self.api, token.secret(), delete)).await;
        if ended.is_ok() {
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
pub(super) fn reason(error: &GithubError) -> String {
    match error {
        GithubError::Unreachable => {
            "GitHub could not be reached, or did not answer in time".to_owned()
        }
        GithubError::Refused(status) => format!("GitHub answered HTTP {}", status.as_u16()),
        GithubError::NotFound => "GitHub answered HTTP 404".to_owned(),
        GithubError::Unreadable => "GitHub's answer was not understood".to_owned(),
    }
}
