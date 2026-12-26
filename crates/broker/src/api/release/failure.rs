//! How a call for a step ends when it does not end with the step's result: refused
//! before the step was claimed, or failed after it.

use std::borrow::Cow;

use axum::http::StatusCode;
use warden_broker_proto::AgentName;

use super::refused;
use super::supervised::{Progress, Recorded};
use crate::AppState;
use crate::api::Failure;
use crate::requests::{ActiveRelease, ReleaseStep};

/// How a claimed step ended, when not with its usual result. The step stays used, so
/// every message says so, or says that the release is or may be public. None invites a
/// repeat and none is a 5xx, because calling again cannot help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StepFailure {
    /// The start could not be written to the audit log.
    NotStarted,
    /// The grant was revoked, or ended, before the step acted on GitHub.
    GrantEnded,
    /// The release key could not sign.
    NotSigned,
    /// GitHub made a tag object other than the one the broker signed.
    TagDiffers,
    /// GitHub made the signed tag object, and refused to put the tag in place at it.
    RefRefused {
        /// The id of the tag object, which the broker computed.
        object: String,
    },
    /// Another tag of the same name was made before the signed one was in place.
    TagAppeared,
    /// GitHub failed, or did not answer in time. It may have done part of the step.
    Github,
    /// The tag was created, and its audit entry could not be written.
    TagUnrecorded,
    /// The manifest was attached, and the digests or the audit entry could not be
    /// written.
    ManifestUnrecorded,
    /// The time of the publish step was over before the publish was sent.
    NotSent,
    /// The release is still a draft.
    NotPublished,
    /// The broker could not find out whether the release was published.
    PublishUnconfirmed,
    /// The release was published, but not as it was checked, or the two could not be
    /// compared.
    PublishedChanged,
    /// The release was published as checked, but its audit entry could not be written.
    PublishedUnrecorded,
    /// The step's task died, so how far it came is not known.
    BrokeOff,
}

impl StepFailure {
    /// What the agent is told, and the audit log keeps. Nothing GitHub said: fixed text, or
    /// made of values the broker validated or computed.
    pub(super) fn message(&self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            // Without the tag, whose name the agent chose, so that nobody copies it from here
            // into a command.
            Self::RefRefused { object } => {
                return Cow::Owned(format!(
                    "GitHub refused to put the signed tag in place, and the step is used; do not \
                     call again or ask for a new grant, which can end the same way. The signed tag \
                     is on GitHub as object {object}: ask the owner to put it in place as \"When \
                     GitHub refuses the tag\" in docs/github-app.md says, then go on with the \
                     steps left under this grant"
                ));
            }
            Self::TagAppeared => {
                "a tag of this name appeared on GitHub before the signed one was in place, and \
                 the step is used; do not call again, and do not delete or move that tag: ask the \
                 owner to find out who made it"
            }
            Self::NotStarted => {
                "the broker could not write the start of the step to its audit log, so GitHub was \
                 not changed, and the step is used; do not call again, ask the owner for a new \
                 release grant"
            }
            // Begins with `NO_ACTIVE_GRANT`, which clients look for.
            Self::GrantEnded => {
                "no active release grant for this agent: it ended before the step changed GitHub"
            }
            Self::NotSigned => {
                "the broker could not sign for the step, so GitHub was not changed, and the step \
                 is used; do not call again, ask the owner for a new release grant"
            }
            Self::TagDiffers => {
                "GitHub did not create the tag that was signed, so no tag was put in place, and \
                 the step is used; do not call again, ask the owner for a new release grant"
            }
            Self::Github => {
                "GitHub could not complete the step, and the step is used; do not call again, \
                 check on GitHub what was done, then ask the owner for a new release grant"
            }
            Self::TagUnrecorded => {
                "the tag was created, but the broker could not write that to its audit log, and \
                 the step is used; do not call again, tell the owner"
            }
            Self::ManifestUnrecorded => {
                "the manifest was signed and attached to the draft, but the broker could not \
                 record that, and the step is used; do not call again, tell the owner"
            }
            Self::NotSent => {
                "the time of the step ran out before the release was published, so GitHub was not \
                 changed, and the step is used; do not call again, ask the owner for a new \
                 release grant"
            }
            Self::NotPublished => {
                "GitHub did not publish the release: it is still a draft, and the step is used; \
                 ask the owner for a new release grant"
            }
            Self::PublishUnconfirmed => {
                "the release may have been published: GitHub gave no usable answer and the \
                 release could not be read again; do not call again, tell the owner"
            }
            Self::PublishedChanged => {
                "the release was published, but its files or tag changed, or could not be compared, \
                 after they were checked; do not call again, tell the owner"
            }
            Self::PublishedUnrecorded => {
                "the release was published, but the broker could not write that to its audit log; \
                 do not call again, tell the owner"
            }
            Self::BrokeOff => {
                "the broker failed during the step, which is used and may have taken effect; do \
                 not call again, check the release on GitHub and tell the owner"
            }
        })
    }

    /// The answer to the agent.
    pub(super) fn refusal(&self) -> Failure {
        refused(self.status(), self.message())
    }

    const fn status(&self) -> StatusCode {
        match self {
            Self::GrantEnded => StatusCode::FORBIDDEN,
            _ => StatusCode::CONFLICT,
        }
    }

    /// Whether the audit log has an entry of its own for this, which tells the owner
    /// too.
    const fn has_own_entry(&self) -> bool {
        matches!(self, Self::PublishUnconfirmed | Self::PublishedChanged)
    }
}

/// Why a call for a step did not end with the step's result.
pub(super) enum StepError {
    /// The step was not claimed by this call. The refusal is still to be recorded.
    Refused(Failure),
    /// The step was claimed, and how it ended is recorded.
    Ended(Failure),
}

impl<E: Into<Failure>> From<E> for StepError {
    fn from(refusal: E) -> Self {
        Self::Refused(refusal.into())
    }
}

/// The `result` of `step` of `release`, which was claimed, with a failure recorded in
/// the audit log.
pub(super) async fn end<T>(
    state: &AppState,
    agent: &AgentName,
    release: &ActiveRelease,
    step: ReleaseStep,
    result: Result<T, StepFailure>,
    progress: &Progress,
) -> Result<T, StepError> {
    let failure = match result {
        Ok(done) => return Ok(done),
        Err(failure) => failure,
    };
    tracing::error!(agent = %agent, grant = %release.grant_id(), step = step.name(), failure = ?failure, "a claimed release step failed");
    if !failure.has_own_entry() {
        state
            .requests
            .release_step_failed(agent, release, step, &failure.message())
            .await;
        progress.recorded(Recorded::Outcome);
    }
    Err(StepError::Ended(failure.refusal()))
}

/// The answer to a call for `step`: `result`, with a refusal logged and audited
/// (throttled).
pub(super) async fn answer<T>(
    state: &AppState,
    agent: &AgentName,
    step: ReleaseStep,
    grant_id: Option<warden_broker_proto::Id>,
    result: Result<T, StepError>,
) -> Result<T, Failure> {
    match result {
        Ok(done) => Ok(done),
        Err(StepError::Ended(failure)) => Err(failure),
        Err(StepError::Refused(failure)) => {
            let reason = failure.outcome();
            tracing::info!(agent = %agent, step = step.name(), reason = %reason, "release step refused");
            state
                .requests
                .record_release_refusal(agent, grant_id, step.name(), reason)
                .await;
            Err(failure)
        }
    }
}
