//! What the owner decides on: a pending request, or what a choice leaves of it, with the
//! digest that binds their passkey to it.

use std::sync::Arc;

use warden_broker_proto::{AgentName, CreateRequest, Fingerprint, Id};

use super::{ApiPart, Destination, GithubPending, ReleaseFacts, sha256_hex};
use crate::api::launch::Review;

/// What the approval page shows for a pending request.
#[derive(Debug, Clone)]
pub struct PendingView {
    /// Request id.
    pub id: Id,
    /// Requesting agent.
    pub agent: AgentName,
    /// Fingerprint the agent also sees.
    pub fingerprint: Fingerprint,
    /// The request as made.
    pub request: CreateRequest,
    /// The current policy of what it asks for.
    pub destination: Destination,
    /// When the request expires, Unix seconds.
    pub expires_at: i64,
    /// What GitHub said when a release was requested; `None` for other kinds.
    pub release: Option<ReleaseFacts>,
    /// What the repositories of a GitHub token request resolved to; `None` for
    /// other kinds.
    pub github: Option<GithubPending>,
    /// What the owner keeps of an API request, when that is not all of it; `None` for all
    /// of it and for other kinds.
    pub api: Option<ApiPart>,
    /// Whether the command behind the call of a trusted app stopped waiting.
    pub(crate) is_left: bool,
    /// The call of an operation request, held in memory only; `None` for other kinds.
    pub(crate) operation: Option<Arc<Review>>,
}

impl PendingView {
    pub(crate) fn provider_window(&self) -> Option<warden_broker_proto::Window> {
        match &self.destination {
            Destination::Api(policy) => policy.provider_max.map(|max| self.request.window.min(max)),
            _ => None,
        }
    }

    /// Lowercase hex digest of what approving binds the owner's passkey to:
    /// [`Destination::digest`], for a GitHub token also the repositories it
    /// resolved to and the grants approving would end, for a part of an API request
    /// the methods granted and left out, and for a release whether its commit is on the
    /// default branch. That of a call whose command stopped waiting is another one than before, as
    /// its approval does something else.
    #[must_use]
    pub fn destination_digest(&self) -> String {
        let digest = self.digest_as_asked();
        if self.is_left {
            sha256_hex(&format!("left:{digest}"))
        } else {
            digest
        }
    }

    /// What [`Self::destination_digest`] was before the command behind the call stopped waiting.
    /// `None` if none did.
    pub(crate) fn digest_before_leaving(&self) -> Option<String> {
        self.is_left.then(|| self.digest_as_asked())
    }

    fn digest_as_asked(&self) -> String {
        match (&self.destination, &self.github, &self.api) {
            (Destination::GithubToken(policy), Some(github), _) => {
                github.digest(&policy.destination_digest())
            }
            (Destination::Api(policy), _, Some(part)) => {
                policy.part_digest(&part.kept, &part.left_out)
            }
            (Destination::Release(policy), ..) if let Some(facts) = &self.release => {
                facts.approval_digest(policy)
            }
            _ => self.destination.digest(),
        }
    }
}
