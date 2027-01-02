//! The calls that wait for the owner or for their dispatch, with every byte of them. They
//! are held here only: a restart loses them and cannot silently resume a dispatch.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicI64, Ordering},
    },
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use warden_broker_proto::{
    AgentName, Goal, Id, launch,
    operation::{Operation, Principal, Scope},
};
use zeroize::Zeroizing;

use super::{
    Failure, Ledger,
    agent::Caller,
    denied,
    operation::{Launch, Step, Workflow, current},
};
use crate::{
    AppState,
    operation::{aws::Sent, permission::Permission},
    requests::{RequestError, automatic::OperationScope},
};

mod app;
use app::AppRoom;
pub(crate) use app::{APP_COUNT, AppCall, AppCapacity};

/// Calls of agents that can be held at once.
const COUNT: usize = 128;

/// Calls of them that one agent can hold: its five pending requests, and a deployment with all
/// of its steps.
const AGENT_COUNT: usize = 40;

/// Bytes of all of them, as the owner reviews them.
const BYTES: usize = 16 * 1024 * 1024;

/// Bytes of them that one agent can hold. The largest deployment a request body has room for
/// fits: 3 MiB, of which each byte takes up to four when it is escaped.
const AGENT_BYTES: usize = 12 * 1024 * 1024;

/// Places for calls, and bytes for them.
struct Room {
    count: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

impl Room {
    fn new(count: usize, bytes: usize) -> Self {
        Self {
            count: Arc::new(Semaphore::new(count)),
            bytes: Arc::new(Semaphore::new(bytes)),
        }
    }

    fn take(&self, bytes: u32) -> Option<[OwnedSemaphorePermit; 2]> {
        Some([
            self.count.clone().try_acquire_owned().ok()?,
            self.bytes.clone().try_acquire_many_owned(bytes).ok()?,
        ])
    }
}

/// Room for one call, of its agent's and of all.
pub(super) struct Capacity {
    _agent: [OwnedSemaphorePermit; 2],
    _all: [OwnedSemaphorePermit; 2],
}

/// Whose room is used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Full {
    Agent,
    Broker,
}

/// One call, as the owner reviews it and as it is sent.
pub(crate) struct Review {
    /// The latest its request can wait for the owner.
    pub(crate) waits_until: i64,
    /// When it is over: with its envelope, until its approval says sooner. If the database did
    /// not confirm the approval, the next sweep finds out.
    pub(super) over_at: AtomicI64,
    pub(super) workflow: Option<Workflow>,
    pub(super) step: Option<Step>,
    pub(super) _capacity: Capacity,
    pub(super) launch: Launch,
    pub(super) encoded: String,
    pub(crate) op: Operation,
    /// The type of permission that it needs. A rule covers that, never the call.
    pub(crate) permission: Permission,
    /// The job that a registration, a plan or a deployment names.
    pub(crate) job: Option<String>,
    /// What this call does beyond what `permission` says, or nothing.
    pub(crate) effects: String,
    pub(crate) disclosure: String,
    pub(crate) line: String,
    pub(crate) details: Zeroizing<String>,
    /// What the page of a call to AWS shows of `details` in a readable form.
    pub(crate) sent: Option<Sent>,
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
    pub(crate) job: Option<&'static str>,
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
        let capacity = Reviews::default().reserve(&agent, 0, 1);
        Self {
            waits_until: op.scope().dispatch_before,
            over_at: AtomicI64::new(op.scope().end_before),
            workflow: match extent {
                Extent::Call => None,
                Extent::Deployment(log) => Some(Workflow::fixture(&op, log)),
            },
            step: None,
            _capacity: capacity.expect("room for a call"),
            launch: Launch::fixture(&op, agent, goal, device),
            encoded: String::new(),
            op,
            permission,
            job: texts.job.map(str::to_owned),
            effects: texts.effects.to_owned(),
            disclosure: texts.disclosure.to_owned(),
            line: texts.line.to_owned(),
            details: Zeroizing::new(texts.details.to_owned()),
            sent: None,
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

    /// What a rule for calls such as this one covers. `None` if it is not on a target.
    pub(crate) fn rule_scope(&self) -> Option<OperationScope> {
        let scope = self.op.scope();
        let (target, provider) = scope.on_target()?;
        Some(OperationScope {
            target: target.clone(),
            project: scope.project.clone(),
            repository: scope.repository.clone(),
            place: self.permission.action.place(provider),
            permission: self.permission.clone(),
            logs: self.deployment_log().is_some(),
            destination: scope.destination.clone(),
            origin: self.launch.origin.clone(),
            policy_revision: self.launch.revision,
        })
    }

    pub(super) fn goal(&self) -> &Goal {
        &self.launch.goal
    }

    pub(crate) fn agent(&self) -> &AgentName {
        &self.launch.agent
    }

    pub(crate) fn origin(&self) -> &str {
        &self.launch.origin
    }

    /// The owner approved it: it is over at `live_until`.
    pub(crate) fn approved_until(&self, live_until: i64) {
        self.over_at.store(live_until, Ordering::Release);
    }

    pub(super) fn over_at(&self) -> i64 {
        self.over_at.load(Ordering::Acquire)
    }

    /// The scope of the call if its launch, policy and destination are still the ones the
    /// owner reviews, and the lease of the launch is not over.
    pub(crate) async fn live(&self, state: &AppState) -> Option<Scope> {
        let scope = self.op.scope();
        let (_, provider) = scope.on_target()?;
        // Check the lease and policy *after* any slow catalog I/O.
        let destination = self.launch.destination(state, provider).await;
        if destination.ok()? != scope.destination {
            return None;
        }
        let (fresh, _) = current(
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
        (self.launch == fresh && state.audience == scope.audience).then(|| scope.clone())
    }

    /// Whether it belongs to `agent`'s launch `generation`.
    fn is_of(&self, agent: &AgentName, generation: &Id) -> bool {
        self.agent() == agent && &self.op.scope().generation == generation
    }
}

/// A call that is held, by who asked for it. Whatever reviews, approves or sends the call of an
/// agent takes a [`Review`], so it cannot be given one of an app.
enum Kind {
    Agent(Arc<Review>),
    App(Arc<AppCall>),
}

impl Kind {
    fn agents(&self) -> Option<&Arc<Review>> {
        match self {
            Self::Agent(review) => Some(review),
            Self::App(_) => None,
        }
    }

    fn apps(&self) -> Option<&Arc<AppCall>> {
        match self {
            Self::Agent(_) => None,
            Self::App(call) => Some(call),
        }
    }

    fn over_at(&self) -> i64 {
        match self {
            Self::Agent(review) => review.over_at(),
            Self::App(call) => call.op.scope().end_before,
        }
    }
}

/// The calls held, each under the id of its request. A step that the broker derives from a
/// deployment has no request: it is held under the id of its operation.
pub(crate) struct Reviews {
    entries: Mutex<HashMap<Id, Kind>>,
    /// For the calls of agents. Those of apps take nothing of it.
    all: Room,
    /// What each agent that made a call can hold.
    agents: Mutex<HashMap<AgentName, Room>>,
    /// What each app that asked for a call can hold, by its ID.
    apps: Mutex<HashMap<Id, AppRoom>>,
}

impl Default for Reviews {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            all: Room::new(COUNT, BYTES),
            agents: Mutex::default(),
            apps: Mutex::default(),
        }
    }
}

impl Reviews {
    fn lock(&self) -> MutexGuard<'_, HashMap<Id, Kind>> {
        // Every update is one call to the map, which leaves it whole.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forget the calls whose time is over at `now`.
    pub(crate) fn expire(&self, now: i64) {
        self.lock().retain(|_, held| held.over_at() > now);
    }

    /// Room for a call of `app` that takes `size` bytes to show. `None` if what it can hold is
    /// used up.
    pub(crate) fn reserve_app(&self, app: &Id, now: i64, size: usize) -> Option<AppCapacity> {
        self.expire(now);
        let bytes = u32::try_from(size).ok()?;
        let mut apps = self.apps.lock().unwrap_or_else(PoisonError::into_inner);
        apps.entry(app.clone()).or_default().take(bytes)
    }

    /// Hold `call` for request `id`.
    ///
    /// # Errors
    /// [`RequestError::Internal`] if another call is held for it.
    pub(crate) fn insert_app(&self, id: &Id, call: AppCall) -> Result<(), RequestError> {
        let mut entries = self.lock();
        if entries.contains_key(id) {
            return Err(RequestError::Internal("a call has the id of another"));
        }
        entries.insert(id.clone(), Kind::App(Arc::new(call)));
        Ok(())
    }

    /// The call of an app that is held for request `id`.
    pub(crate) fn app_call(&self, id: &Id) -> Option<Arc<AppCall>> {
        self.lock().get(id)?.apps().cloned()
    }

    /// The launches of apps whose calls are held, each the ID of its app and its generation, with
    /// the requests of those calls.
    pub(crate) fn app_launches(&self) -> HashMap<(Id, Id), Vec<Id>> {
        let mut launches: HashMap<_, Vec<Id>> = HashMap::new();
        for (request, held) in self.lock().iter() {
            let scope = held.apps().map(|call| call.op.scope());
            if let Some(scope) = scope
                && let Principal::Launcher(app) = &scope.principal
            {
                let launch = (app.clone(), scope.generation.clone());
                launches.entry(launch).or_default().push(request.clone());
            }
        }
        launches
    }

    /// Reserve places on an idle broker after the agent's first call.
    #[cfg(feature = "testkit")]
    pub(crate) fn hold_places(
        &self,
        agent: &AgentName,
        free: usize,
    ) -> Option<[OwnedSemaphorePermit; 2]> {
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        let hold = |room: &Room, limit: usize| {
            let count = u32::try_from(limit.checked_sub(free)?).ok()?;
            room.count.clone().try_acquire_many_owned(count).ok()
        };
        Some([
            hold(agents.get(agent)?, AGENT_COUNT)?,
            hold(&self.all, COUNT)?,
        ])
    }

    /// Take the room of `calls` calls of `agent`, with `bytes` in all, from its share and from
    /// that of all.
    #[cfg(feature = "testkit")]
    pub(crate) fn hold_room(
        &self,
        agent: &AgentName,
        calls: u32,
        bytes: u32,
    ) -> Option<[OwnedSemaphorePermit; 4]> {
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        let share = agents.get(agent)?;
        let hold = |room: &Arc<Semaphore>, some| room.clone().try_acquire_many_owned(some).ok();
        Some([
            hold(&share.count, calls)?,
            hold(&share.bytes, bytes)?,
            hold(&self.all.count, calls)?,
            hold(&self.all.bytes, bytes)?,
        ])
    }

    /// Room for a call of `agent` with `size` bytes.
    ///
    /// # Errors
    /// Whose room is used up.
    pub(super) fn reserve(
        &self,
        agent: &AgentName,
        now: i64,
        size: usize,
    ) -> Result<Capacity, Full> {
        self.expire(now);
        let bytes = u32::try_from(size).map_err(|_| Full::Agent)?;
        let mut agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        let share = agents
            .entry(agent.clone())
            .or_insert_with(|| Room::new(AGENT_COUNT, AGENT_BYTES));
        Ok(Capacity {
            _agent: share.take(bytes).ok_or(Full::Agent)?,
            _all: self.all.take(bytes).ok_or(Full::Broker)?,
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
                .filter_map(Kind::agents)
                .any(|held| held.deployment() && held.is_of(review.agent(), generation))
        {
            return Err(RequestError::Rejected(
                "this launch has a deployment already".to_owned(),
            ));
        }
        if entries.contains_key(id) {
            return Err(RequestError::Internal("a call has the id of another"));
        }
        entries.insert(id.clone(), Kind::Agent(Arc::new(review)));
        Ok(())
    }

    /// The call of an agent that is held for request `id`.
    pub(crate) fn get(&self, id: &Id) -> Option<Arc<Review>> {
        self.lock().get(id)?.agents().cloned()
    }

    /// Forget the call of request `id`, if it is held. One that is being sent goes on.
    pub(crate) fn end(&self, id: &Id) {
        self.lock().remove(id);
    }

    /// Forget the call `op`, which cannot be sent again.
    pub(super) fn end_call(&self, op: &Operation) {
        let id = &op.scope().operation;
        self.retain_agents(|review| &review.op.scope().operation != id);
    }

    /// Forget the calls of agents that are not to `keep`.
    fn retain_agents(&self, keep: impl Fn(&Review) -> bool) {
        self.lock()
            .retain(|_, held| held.agents().is_none_or(|review| keep(review)));
    }

    /// The calls of agents whose time is still that of their envelope, by the id they are held
    /// under: no approval is known.
    pub(crate) fn with_whole_time(&self) -> HashMap<Id, Arc<Review>> {
        self.lock()
            .iter()
            .filter_map(|(id, held)| Some((id, held.agents()?)))
            .filter(|(_, review)| review.over_at() == review.op.scope().end_before)
            .map(|(id, review)| (id.clone(), review.clone()))
            .collect()
    }

    /// The agents whose calls are held.
    pub(crate) fn agents(&self) -> HashSet<AgentName> {
        let held = self.lock();
        let reviews = held.values().filter_map(Kind::agents);
        reviews.map(|review| review.agent().clone()).collect()
    }

    /// The launches of agents whose calls are held, each with the ids these are held under.
    pub(crate) fn agent_launches(&self) -> HashMap<(AgentName, Id), Vec<Id>> {
        let mut launches: HashMap<_, Vec<Id>> = HashMap::new();
        for (id, held) in self.lock().iter() {
            if let Some(review) = held.agents() {
                let launch = (review.agent().clone(), review.op.scope().generation.clone());
                launches.entry(launch).or_default().push(id.clone());
            }
        }
        launches
    }

    /// Forget every call of `agent`.
    pub(crate) fn end_agent(&self, agent: &AgentName) {
        self.retain_agents(|review| review.agent() != agent);
    }

    /// Forget every call of `who`'s launch `generation`.
    pub(crate) fn end_launch(&self, who: &Principal, generation: &Id) {
        match who {
            Principal::Agent(agent) => {
                self.retain_agents(|review| !review.is_of(agent, generation));
            }
            Principal::Launcher(_) => self
                .lock()
                .retain(|_, held| held.apps().is_none_or(|call| !call.is_of(who, generation))),
            // No call of a delegate is held.
            Principal::Delegate(_) => {}
        }
    }

    /// The deployment of `agent`'s launch `generation`, if it has one that is not over at `now`.
    pub(super) fn workflow(
        &self,
        agent: &AgentName,
        generation: &Id,
        now: i64,
    ) -> Option<Arc<Review>> {
        self.lock()
            .values()
            .filter_map(Kind::agents)
            .find(|review| {
                review.deployment() && review.is_of(agent, generation) && review.over_at() > now
            })
            .cloned()
    }

    /// The call that `caller` made as `encoded`, or whoever has the same launch or key.
    pub(super) fn authenticated(
        &self,
        caller: &Caller,
        encoded: &str,
    ) -> Result<Arc<Review>, Failure> {
        self.lock()
            .values()
            .filter_map(Kind::agents)
            .find(|review| {
                let launch = &review.launch;
                caller.agent() == review.agent()
                    && caller.key_fingerprint() == launch.fingerprint
                    && caller.may_act(&review.op.scope().generation, launch.has_credential)
                    && encoded == review.encoded
            })
            .cloned()
            .ok_or_else(denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_agent_cannot_use_up_the_room() {
        let (greedy, other) = ("greedy".parse().unwrap(), "other".parse().unwrap());
        for size in [1, AGENT_BYTES / 2] {
            let reviews = Reviews::default();
            let mut held = Vec::new();
            let full = loop {
                match reviews.reserve(&greedy, 0, size) {
                    Ok(capacity) => held.push(capacity),
                    Err(full) => break full,
                }
            };
            assert_eq!(full, Full::Agent, "{size}");
            assert!(reviews.reserve(&other, 0, 1).is_ok(), "{size}");
            held.pop();
            assert!(reviews.reserve(&greedy, 0, size).is_ok(), "{size}");
        }
    }

    #[test]
    fn many_agents_can_use_up_the_room() {
        let reviews = Reviews::default();
        // Within the share of each, and 16 MiB together.
        let held = ["first", "second"].map(|agent| {
            let agent = agent.parse().unwrap();
            reviews.reserve(&agent, 0, BYTES / 2).ok().unwrap()
        });
        let other = "other".parse().unwrap();
        assert_eq!(reviews.reserve(&other, 0, 1).err(), Some(Full::Broker));
        drop(held);
        assert!(reviews.reserve(&other, 0, 1).is_ok());
    }
}
