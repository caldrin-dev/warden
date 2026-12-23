//! Runs a call for a step on tasks of its own, and records how the step ended when its
//! task dies after the claim.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Json;
use warden_broker_proto::{AgentName, Id};

use super::failure::{StepError, StepFailure, answer};
use crate::AppState;
use crate::api::Failure;
use crate::requests::{ActiveRelease, ReleaseStep, RequestError};

/// What the owner is told when the broker broke off before it compared a release that it
/// published.
const NOT_COMPARED: &str = "it could not be compared with what was checked";

/// How much of the outcome of a claimed step is in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Recorded {
    /// Nothing.
    Nothing,
    /// The release is recorded as published, and not yet compared with what was checked.
    Published,
    /// All of it.
    Outcome,
}

/// How far a call for a step came, kept outside its task.
#[derive(Debug, Clone, Default)]
pub(super) struct Progress(Arc<Mutex<Known>>);

#[derive(Debug, Default)]
struct Known {
    /// The grant the call is for.
    grant: Option<Id>,
    /// The release whose step this call claimed.
    claimed: Option<(ActiveRelease, Recorded)>,
}

impl Progress {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The call is for `grant`.
    pub(super) fn found(&self, grant: Id) {
        self.known().grant = Some(grant);
    }

    /// This call claimed its step of `release`.
    pub(super) fn claimed(&self, release: ActiveRelease) {
        self.known().claimed = Some((release, Recorded::Nothing));
    }

    /// `now` of the claimed step's outcome is in the audit log.
    pub(super) fn recorded(&self, now: Recorded) {
        if let Some((_, recorded)) = &mut self.known().claimed {
            *recorded = now;
        }
    }

    /// What a call whose task died is answered with.
    fn broken_off(&self) -> Failure {
        match self.known().claimed {
            None => Failure::Request(RequestError::Internal("release step task failed")),
            Some((_, Recorded::Published)) => StepFailure::PublishedChanged.refusal(),
            Some((_, Recorded::Nothing | Recorded::Outcome)) => StepFailure::BrokeOff.refusal(),
        }
    }
}

/// The answer to a call for `step`, which `work` does.
///
/// `work` runs on its own task and is watched from another, so that neither a
/// disconnecting agent nor a panic keeps a claimed step out of the audit log. When its
/// task dies, the place of the step among the grant's steps is free again.
pub(super) async fn supervised<T, F>(
    state: AppState,
    agent: AgentName,
    step: ReleaseStep,
    work: impl FnOnce(AppState, AgentName, Progress) -> F,
) -> Result<Json<T>, Failure>
where
    T: Send + 'static,
    F: Future<Output = Result<T, StepError>> + Send + 'static,
{
    let progress = Progress::default();
    let working = work(state.clone(), agent.clone(), progress.clone());
    let watched = progress.clone();
    let background = state.requests.background();
    let watch = async move {
        let task = state.requests.background().spawn({
            let (state, agent, progress) = (state.clone(), agent.clone(), watched.clone());
            async move {
                let result = working.await;
                let grant = progress.known().grant.clone();
                answer(&state, &agent, step, grant, result).await
            }
        });
        match task.await {
            Ok(answered) => answered,
            Err(_) => Err(record_broken_off(&state, &agent, step, &watched).await),
        }
    };
    background
        .spawn(watch)
        .await
        // Recording it failed in the same way. The answer still says what is known.
        .unwrap_or_else(|_| Err(progress.broken_off()))
        .map(Json)
}

/// Record what the audit log lacks about `step`, whose task died, and give the answer to
/// the call. The reason of the death is not logged here, as it could quote anything.
async fn record_broken_off(
    state: &AppState,
    agent: &AgentName,
    step: ReleaseStep,
    progress: &Progress,
) -> Failure {
    let claimed = progress.known().claimed.clone();
    if let Some((release, recorded)) = claimed {
        tracing::error!(agent = %agent, grant = %release.grant_id(), step = step.name(), "a claimed release step broke off");
        let requests = &state.requests;
        match (recorded, step) {
            (Recorded::Outcome, _) => {}
            (Recorded::Published, _) => {
                requests
                    .release_published_changed(agent, &release, NOT_COMPARED)
                    .await;
            }
            (Recorded::Nothing, ReleaseStep::Publish) => {
                requests.release_publish_unconfirmed(agent, &release).await;
            }
            (Recorded::Nothing, ReleaseStep::Tag | ReleaseStep::Manifest) => {
                let reason = StepFailure::BrokeOff.message();
                requests
                    .release_step_failed(agent, &release, step, reason)
                    .await;
            }
        }
    }
    progress.broken_off()
}
