//! The calls made upstream with an approved operation.
//! Each adapter constructs its own upstream call. No endpoint returns a key.
use crate::commit_signing;
use axum::body::Bytes;
pub(crate) mod api;
pub(crate) mod authority;
pub(crate) mod aws;
pub(crate) mod failure;
pub(crate) mod git;
pub(crate) mod github;
pub(crate) mod nomad;
use authority::Step;
pub(crate) use authority::{
    GithubNeed, Use, send_command, send_git, send_github, send_service, sign_commit,
};
use failure::Failure;
pub(crate) use github::app_for;
pub(crate) use nomad::{agent_login, management_login, read_health};
pub(crate) mod ssh;

use sha2::{Digest as _, Sha256};

#[cfg(feature = "fuzzing")]
pub(crate) use {git::packet_directions, github::graph_right};

/// A commit signature with what its audit entry says.
pub(crate) struct Signed {
    pub signature: String,
    pub commit: String,
    pub public_key: String,
    pub key_fingerprint: String,
    /// Computed from the very bytes that were signed.
    pub payload_sha256: String,
}

/// Sign the approved commit, and no other. The caller puts the signature on record before it
/// gives it out.
pub(crate) async fn sign(grant: &Use<'_>, bytes: Bytes) -> Result<Signed, Failure> {
    let payload_sha256 = hex::encode(Sha256::digest(&bytes));
    grant.same_payload(&payload_sha256)?;
    let parsed = commit_signing::payload::parse(&bytes).map_err(|_| Failure::Invalid)?;
    let key = grant
        .state()
        .backend
        .commit_signing_key_of_its_own()
        .await?;
    let policy = key.policy()?;
    let compared = grant.same_destination(&policy.destination_digest())?;
    grant.before_checked_send(Step::Before, &compared).await?;
    let signed = tokio::task::spawn_blocking(move || commit_signing::sign(&key, &bytes, &parsed))
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;
    Ok(Signed {
        signature: signed.signature,
        commit: signed.commit,
        public_key: policy.public_key,
        key_fingerprint: policy.key_fingerprint,
        payload_sha256,
    })
}
