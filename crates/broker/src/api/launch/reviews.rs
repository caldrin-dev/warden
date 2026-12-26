//! The calls that wait for the owner or for their dispatch, with every byte of them. They
//! are held here only: a restart loses them and cannot silently resume a dispatch.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use warden_broker_proto::{
    AgentName, Goal, Id, launch,
    operation::{Operation, Principal, Scope},
};
use zeroize::Zeroizing;

use super::{
    Failure, Identity, Ledger, denied,
    operation::{Launch, Step, Workflow, current},
};
use crate::{
    AppState,
    operation::permission::Permission,
    requests::{RequestError, automatic::OperationScope},
};

/// Calls that can be held at once.
const COUNT: usize = 128;

/// Bytes of all of them, as the owner reviews them.
const BYTES: usize = 16 * 1024 * 1024;

/// Room for one call.
pub(super) struct Capacity {
    _count: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

/// One call, as the owner reviews it and as it is sent.
pub(crate) struct Review {
    pub(super) workflow: Option<Workflow>,
    pub(super) step: Option<Step>,
    pub(super) _capacity: Capacity,
    pub(super) launch: Launch,
    pub(super) encoded: String,
    pub(crate) op: Operation,
    /// The type of permission that it needs. A rule covers that, never the call.
    pub(super) permission: Permission,
    pub(crate) effects: String,
    pub(crate) disclosure: String,
    pub(crate) line: String,
    pub(crate) details: Zeroizing<String>,
}

/// Shows nothing of the call: it can hold secrets.
impl fmt::Debug for Review {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Review")
            .field("digest", &self.op.digest())
            .finish_non_exhaustive()
    }
}

/// What the pages say of a call.
#[cfg(test)]
pub(crate) struct Texts {
    pub(crate) line: &'static str,
    pub(crate) details: &'static str,
    pub(crate) effects: &'static str,
    pub(crate) disclosure: &'static str,
}

/// What a call of the fixtures is.
#[cfg(test)]
pub(crate) enum Extent {
    Call,
    /// With the log it returns, if it returns one.
    Deployment(Option<launch::Log>),
}

#[cfg(test)]
impl Review {
    /// A call for the fixtures of the pages.
    pub(crate) fn fixture(
        op: Operation,
        permission: Permission,
        who: (AgentName, Goal, bool),
        texts: &Texts,
        extent: Extent,
    ) -> Self {
        let (agent, goal, device) = who;
        Self {
            workflow: match extent {
                Extent::Call => None,
                Extent::Deployment(log) => Some(Workflow::fixture(&op, log)),
            },
            step: None,
            _capacity: Reviews::default().reserve(0, 1).expect("room for a call"),
            launch: Launch::fixture(&op, agent, goal, device),
            encoded: String::new(),
            op,
            permission,
            effects: texts.effects.to_owned(),
            disclosure: texts.disclosure.to_owned(),
            line: texts.line.to_owned(),
            details: Zeroizing::new(texts.details.to_owned()),
        }
    }
}

impl Review {
    pub(crate) fn device_wide(&self) -> bool {
        self.launch.device_wide()
    }

    pub(crate) fn deployment_log(&self) -> Option<&launch::Log> {
        self.workflow.as_ref()?.log.as_ref()
    }

    pub(crate) fn deployment(&self) -> bool {
        self.workflow.is_some()
    }

    /// What a rule for calls such as this one covers.
    pub(crate) fn rule_scope(&self) -> OperationScope {
        let scope = self.op.scope();
        OperationScope {
            target: scope.target.clone(),
            project: scope.project.clone(),
            repository: scope.repository.clone(),
            place: self.permission.action.place(&scope.provider),
            permission: self.permission.clone(),
            logs: self.deployment_log().is_some(),
            destination: scope.destination.clone(),
            origin: self.launch.origin.clone(),
            policy_revision: self.launch.revision,
        }
    }

    pub(super) fn goal(&self) -> &Goal {
        &self.launch.goal
    }

    fn agent(&self) -> &AgentName {
        &self.launch.agent
    }

    pub(crate) fn origin(&self) -> &str {
        &self.launch.origin
    }

    /// The scope of the call if its launch, policy and destination are still the ones the
    /// owner reviews.
    pub(crate) async fn live(&self, state: &AppState) -> Option<Scope> {
        let scope = self.op.scope();
        // Check the lease and policy *after* any slow catalog I/O.
        if self.launch.destination(state).await.ok()? != scope.destination {
            return None;
        }
        let (fresh, deadline) = current(
            state,
            self.agent(),
            &self.launch.fingerprint,
            &scope.generation,
        )
        .await
        .ok()?;
        if let Some(step) = &self.step {
            Ledger::new(state).workflow_live(step).await.ok()?;
        }
        (self.launch == fresh && scope.end_before <= deadline && state.audience == scope.audience)
            .then(|| scope.clone())
    }

    /// Whether it belongs to `agent`'s launch `generation`.
    fn is_of(&self, agent: &AgentName, generation: &Id) -> bool {
        self.agent() == agent && &self.op.scope().generation == generation
    }
}

/// The calls held, each under the id of its request. A step that the broker derives from a
/// deployment has no request: it is held under the id of its operation.
pub(crate) struct Reviews {
    entries: Mutex<HashMap<Id, Arc<Review>>>,
    count: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

impl Default for Reviews {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            count: Arc::new(Semaphore::new(COUNT)),
            bytes: Arc::new(Semaphore::new(BYTES)),
        }
    }
}

impl Reviews {
    fn lock(&self) -> MutexGuard<'_, HashMap<Id, Arc<Review>>> {
        // Every update is one call to the map, which leaves it whole.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forget the calls whose time is over at `now`.
    pub(crate) fn expire(&self, now: i64) {
        self.lock()
            .retain(|_, review| review.op.scope().end_before > now);
    }

    /// Room for a call of `size` bytes, or `None` if there is none left.
    pub(super) fn reserve(&self, now: i64, size: usize) -> Option<Capacity> {
        self.expire(now);
        let bytes = u32::try_from(size).ok()?;
        Some(Capacity {
            _count: self.count.clone().try_acquire_owned().ok()?,
            _bytes: self.bytes.clone().try_acquire_many_owned(bytes).ok()?,
        })
    }

    /// Hold `review` for request `id`.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] for a second deployment of one launch.
    pub(crate) fn insert(&self, id: &Id, review: Review) -> Result<(), RequestError> {
        let mut entries = self.lock();
        let generation = &review.op.scope().generation;
        if review.deployment()
            && entries
                .values()
                .any(|held| held.deployment() && held.is_of(review.agent(), generation))
        {
            return Err(RequestError::Rejected(
                "this launch has a deployment already".to_owned(),
            ));
        }
        if entries.contains_key(id) {
            return Err(RequestError::Internal("a call has the id of another"));
        }
        entries.insert(id.clone(), Arc::new(review));
        Ok(())
    }

    pub(crate) fn get(&self, id: &Id) -> Option<Arc<Review>> {
        self.lock().get(id).cloned()
    }

    /// Forget the call of request `id`, if it is held. One that is being sent goes on.
    pub(crate) fn end(&self, id: &Id) {
        self.lock().remove(id);
    }

    /// Forget every call of `who`'s launch `generation`.
    pub(crate) fn end_launch(&self, who: &Principal, generation: &Id) {
        if let Principal::Agent(agent) = who {
            self.lock()
                .retain(|_, review| !review.is_of(agent, generation));
        }
    }

    /// The deployment of `agent`'s launch `generation`, if it has one.
    pub(super) fn workflow(&self, agent: &AgentName, generation: &Id) -> Option<Arc<Review>> {
        self.lock()
            .values()
            .find(|review| review.deployment() && review.is_of(agent, generation))
            .cloned()
    }

    /// The call that `signer` made as `encoded`.
    pub(super) fn authenticated(
        &self,
        signer: &Identity,
        encoded: &str,
    ) -> Result<Arc<Review>, Failure> {
        self.lock()
            .values()
            .find(|review| {
                signer.agent() == review.agent()
                    && signer.key_fingerprint() == review.launch.fingerprint
                    && encoded == review.encoded
            })
            .cloned()
            .ok_or_else(denied)
    }
}
