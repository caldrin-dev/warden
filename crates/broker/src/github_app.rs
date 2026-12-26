//! Minting GitHub App installation tokens: the broker signs a short-lived App
//! JWT with the App's private key and exchanges it at GitHub for a token
//! limited to a [`PermissionSet`]. Neither the JWT nor the token is ever logged,
//! and no error carries text from GitHub, which could echo them.

use std::time::Duration;

use http::{Method, StatusCode};
use reqwest::Client;
use serde_json::json;
use url::Url;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::release::{RepoName, STEP_MAX_SECS};
use zeroize::Zeroizing;

use self::answer::Answer;
use crate::github_http::{self, Failure, Payload};
use crate::policy::GithubAppKey;

/// Where GitHub's API and its uploads host are, and whom to trust there. Clones share
/// the HTTP client and what is remembered of GitHub's answers.
#[derive(Debug, Clone)]
pub struct GithubApi {
    reference: std::sync::Arc<tokio::sync::Mutex<reference::Cache>>,
    memory: std::sync::Arc<memory::Memory>,
    /// Built at the first call.
    client: std::sync::Arc<std::sync::OnceLock<Client>>,
    base: Url,
    uploads: Url,
    ca_pem: Option<Vec<u8>>,
    reread_waits: [Duration; 5],
    step_limits: StepLimits,
}

/// How long the broker may work on a step of a release, so that its answer reaches a
/// client that waits for it.
#[derive(Debug, Clone, Copy)]
pub struct StepLimits {
    /// From the call until the step is claimed.
    pub before_claim: Duration,
    /// From the claim until the last call to GitHub ends. Longer than `publish` and all
    /// the waits of [`GithubApi::reread_waits`] together.
    pub after_claim: Duration,
    /// For the call that publishes a release, within `after_claim`. Longer than GitHub
    /// works on one request.
    pub publish: Duration,
}

const STEP_LIMITS: StepLimits = StepLimits {
    before_claim: Duration::from_secs(15),
    after_claim: Duration::from_secs(30),
    publish: Duration::from_secs(12),
};

const _: () = assert!(
    STEP_LIMITS.before_claim.as_secs() + STEP_LIMITS.after_claim.as_secs() == STEP_MAX_SECS,
    "the limits add up to what the protocol promises"
);

const _: () = {
    let mut used = STEP_LIMITS.publish.as_secs();
    let mut rest: &[Duration] = &REREAD_WAITS;
    while let [wait, others @ ..] = rest {
        used += wait.as_secs();
        rest = others;
    }
    assert!(
        used < STEP_LIMITS.after_claim.as_secs(),
        "a publish without an answer leaves time to read the release again"
    );
};

/// The waits before each read of a release whose publish got no usable answer. They
/// add up to more than the 10 seconds after which GitHub ends a request it has not
/// answered, so that a release still a draft at the last read stays one.
const REREAD_WAITS: [Duration; 5] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

impl GithubApi {
    /// `https://api.github.com` and `https://uploads.github.com`, trusting the
    /// system roots.
    ///
    /// # Panics
    /// Never: the URLs are constants.
    #[must_use]
    pub fn public() -> Self {
        Self {
            reference: std::sync::Arc::default(),
            memory: std::sync::Arc::default(),
            client: std::sync::Arc::default(),
            #[expect(clippy::expect_used, reason = "a constant URL that parses")]
            base: Url::parse("https://api.github.com").expect("constant URL"),
            #[expect(clippy::expect_used, reason = "a constant URL that parses")]
            uploads: Url::parse("https://uploads.github.com").expect("constant URL"),
            ca_pem: None,
            reread_waits: REREAD_WAITS,
            step_limits: STEP_LIMITS,
        }
    }

    /// The same API with other limits for a release step. For tests.
    #[must_use]
    pub const fn with_step_limits(mut self, limits: StepLimits) -> Self {
        self.step_limits = limits;
        self
    }

    /// How long a step of a release may take.
    #[must_use]
    pub const fn step_limits(&self) -> StepLimits {
        self.step_limits
    }

    /// `base` and `uploads`, trusting only the CAs in `ca_pem`, with no wait between
    /// the reads of [`Self::reread_waits`]. For tests.
    #[must_use]
    pub fn pinned(base: Url, uploads: Url, ca_pem: Vec<u8>) -> Self {
        Self {
            reference: std::sync::Arc::default(),
            memory: std::sync::Arc::default(),
            client: std::sync::Arc::default(),
            base,
            uploads,
            ca_pem: Some(ca_pem),
            reread_waits: [Duration::ZERO; 5],
            step_limits: STEP_LIMITS,
        }
    }

    /// How long to wait before each read of a release whose publish got no usable
    /// answer.
    #[must_use]
    pub const fn reread_waits(&self) -> &[Duration] {
        &self.reread_waits
    }

    /// The API's origin, where tokens, tags and releases are.
    #[must_use]
    pub const fn base(&self) -> &Url {
        &self.base
    }

    /// The uploads host's origin, where release assets go.
    #[must_use]
    pub const fn uploads(&self) -> &Url {
        &self.uploads
    }

    /// The one client of every call, which keeps connections open for the next. It
    /// holds no credential: each request carries its own.
    pub(crate) fn client(&self) -> Result<Client, Failure> {
        if let Some(client) = self.client.get() {
            return Ok(client.clone());
        }
        // A failure is not kept, and two first calls at once keep one client.
        let client = github_http::client(self.ca_pem.as_deref())?;
        Ok(self.client.get_or_init(|| client).clone())
    }
}

mod answer;
pub(crate) mod catalogue;
mod installation;
mod memory;
mod reference;

pub use self::installation::{InstallationPermissions, installation_permissions};
pub use crate::github_http::InstallationToken;

/// Why no token was minted. The messages are fixed and carry nothing GitHub said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MintError {
    /// The App's key could not sign the JWT.
    #[error("the GitHub App key could not sign")]
    Key,
    /// No TLS session could be made, or the call broke or timed out.
    #[error("GitHub could not be reached")]
    Unreachable,
    /// GitHub answered with a status other than 201.
    #[error("GitHub refused the request")]
    Refused(u16),
    /// The answer was not the expected JSON, or its expiry is not credible.
    #[error("GitHub's answer was not understood")]
    Malformed,
    /// The answer is larger than the limit.
    #[error("GitHub's answer was too large")]
    TooLarge,
    /// The answer is encoded in a way the broker does not read.
    #[error("GitHub's answer was compressed")]
    Compressed,
    /// GitHub says the App cannot reach a repository asked for. A mint for a
    /// permission the installation lacks can end here too.
    #[error("GitHub says the App cannot reach that repository")]
    NotAccessible,
    /// The token's answer shows it was not limited as asked.
    #[error("GitHub's token was not limited as asked")]
    WrongScope,
}

impl From<Failure> for MintError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Key => Self::Key,
            Failure::Unreachable => Self::Unreachable,
            Failure::TooLarge => Self::TooLarge,
            Failure::Encoded => Self::Compressed,
        }
    }
}

/// The status GitHub answers with when a repository asked for is not reachable by
/// the installation (measured against the real API: all-or-nothing for a list).
const INACCESSIBLE_STATUS: u16 = 422;

/// A repository as GitHub names it: its id and its name in GitHub's case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRepository {
    /// GitHub's id for the repository.
    pub id: u64,
    /// `owner/name` as GitHub spells it today.
    pub name: RepoName,
}

/// The App JWT, for the App `key` names.
fn jwt(key: &GithubAppKey, now: i64) -> Result<Zeroizing<String>, MintError> {
    Ok(github_http::app_jwt(key.app_id(), now, |msg| {
        // The fixed reason is replaced by `Failure::Key`: it is not passed on.
        key.sign_rs256(msg)
            .map_err(|_| "the App's key could not sign")
    })?)
}

fn permissions_body(permissions: &PermissionSet) -> serde_json::Value {
    permissions
        .iter()
        .map(|p| (p.name().to_owned(), json!(p.level().as_str())))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Ask GitHub for a token with `body` and parse the answer. Nothing is checked
/// beyond the shape, the token and its expiry: the callers check the scope. A failure
/// can mean that the App lost a permission or its installation, so it ends what is
/// remembered of them.
async fn request(
    api: &GithubApi,
    key: &GithubAppKey,
    body: &serde_json::Value,
    now: i64,
) -> Result<Answer, MintError> {
    let answer = ask_for_token(api, key, body, now).await;
    if answer.is_err() {
        api.forget_permissions(key);
    }
    answer
}

async fn ask_for_token(
    api: &GithubApi,
    key: &GithubAppKey,
    body: &serde_json::Value,
    now: i64,
) -> Result<Answer, MintError> {
    let signer = key.clone();
    // RSA signing takes milliseconds of CPU: keep it off the async workers.
    let jwt = tokio::task::spawn_blocking(move || jwt(&signer, now))
        .await
        .map_err(|_| MintError::Key)??;
    let url = api
        .base
        .join(&format!(
            "app/installations/{}/access_tokens",
            key.installation_id()
        ))
        .map_err(|_| MintError::Unreachable)?;
    let request = github_http::request(
        &api.client()?,
        Method::POST,
        url,
        jwt.as_str(),
        github_http::JSON,
        Payload::Json(body.to_string()),
    )?;
    let response = github_http::send(request).await?;
    let status = response.status();
    if status.as_u16() == INACCESSIBLE_STATUS {
        // The body is never read: nothing GitHub says is passed on.
        return Err(MintError::NotAccessible);
    }
    if status != StatusCode::CREATED {
        return Err(MintError::Refused(status.as_u16()));
    }
    let raw = github_http::read_body(response, github_http::MAX_RESPONSE_BYTES).await?;
    Answer::parse(&raw, now)
}

/// A token with the permissions GitHub says it holds.
#[derive(Debug)]
pub struct Minted {
    /// The token and its expiry.
    pub token: InstallationToken,
    /// What GitHub granted: within what was asked, possibly less.
    pub granted: PermissionSet,
}

/// Mint an installation token for `key`'s installation with `permissions`,
/// limited to `repository_id` under the approved `owner`. `now` is Unix seconds.
/// Every token an agent can get comes from here, so each names a repository. Only
/// doctor mints one for a whole installation, to list its repositories: it reads
/// metadata and is never handed out.
///
/// The client trusts the system roots (or the pinned CA), refuses redirects and
/// never retries.
///
/// # Errors
/// A [`MintError`]; nothing partial is returned. [`MintError::WrongScope`] when
/// GitHub's answer does not show a token limited to exactly that repository
/// with no more than the permissions asked.
pub async fn mint(
    api: &GithubApi,
    key: &GithubAppKey,
    repository_id: u64,
    owner: &str,
    permissions: &PermissionSet,
    now: i64,
) -> Result<Minted, MintError> {
    mint_scoped(api, key, repository_id, owner, None, permissions, now).await
}

/// Native requests pin the operator's repository ID and name. A rename
/// or transfer requires new enrollment even within the same installation.
pub(crate) async fn mint_native(
    api: &GithubApi,
    key: &GithubAppKey,
    repository_id: u64,
    repo: &RepoName,
    permissions: &PermissionSet,
    now: i64,
) -> Result<Minted, MintError> {
    mint_scoped(
        api,
        key,
        repository_id,
        repo.owner(),
        Some(repo),
        permissions,
        now,
    )
    .await
}

async fn mint_scoped(
    api: &GithubApi,
    key: &GithubAppKey,
    repository_id: u64,
    owner: &str,
    repo: Option<&RepoName>,
    permissions: &PermissionSet,
    now: i64,
) -> Result<Minted, MintError> {
    let body = json!({
        "permissions": permissions_body(permissions),
        "repository_ids": [repository_id],
    });
    let answer = request(api, key, &body, now).await?;
    let granted = answer.check_minted(repository_id, owner, permissions)?;
    if repo.is_some_and(|r| !answer.names_only(r)) {
        return Err(MintError::WrongScope);
    }
    Ok(Minted {
        token: answer.token,
        granted,
    })
}

/// What `names` are today, by GitHub's account: each one's id and its name in
/// GitHub's case. The token that tells it is limited to reading metadata and is
/// dropped unused.
///
/// The owner part of a name is not sent (GitHub takes bare names within the
/// installation's account); it is checked against the answer instead.
///
/// # Errors
/// A [`MintError`]; [`MintError::NotAccessible`] when GitHub cannot reach one of
/// them or answers a name with another owner, [`MintError::WrongScope`] when the answer
/// is not one entry per name.
pub async fn resolve(
    api: &GithubApi,
    key: &GithubAppKey,
    names: &[RepoName],
    now: i64,
) -> Result<Vec<ResolvedRepository>, MintError> {
    let bare: Vec<&str> = names.iter().map(RepoName::name).collect();
    let body = json!({
        "permissions": permissions_body(&PermissionSet::metadata_only()),
        "repositories": bare,
    });
    request(api, key, &body, now).await?.check_names(names)
}

/// What the repositories with `ids` are called today, for renewing a grant whose
/// repositories may have been renamed. The token is dropped unused.
///
/// # Errors
/// As [`resolve`]; the answer must hold exactly those ids.
pub async fn current_names(
    api: &GithubApi,
    key: &GithubAppKey,
    ids: &[u64],
    now: i64,
) -> Result<Vec<ResolvedRepository>, MintError> {
    let body = json!({
        "permissions": permissions_body(&PermissionSet::metadata_only()),
        "repository_ids": ids,
    });
    request(api, key, &body, now).await?.check_ids(ids)
}

#[cfg(test)]
mod tests;
