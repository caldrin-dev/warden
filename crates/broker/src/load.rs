//! Bounds on what callers of the agent API can hold at once, so that agents
//! cannot use up the process the approval UI shares with them.
//!
//! - [`WaitSlots`]: status long-polls in flight, per agent; one more is a 429.
//! - [`BodyBudget`] and [`BodyShares`]: request bodies being read before
//!   their signature is verified: their bytes, overall and per agent, and
//!   their number per agent. A body beyond any of these is a 503.
//! - [`AppLookups`]: what trusted apps have the secret backend read, at once
//!   and lately. A lookup beyond that is a 429.
//! - [`AppBodies`] and [`LaunchWaits`]: the bodies that trusted apps send for the
//!   calls of their launches, and their status calls in flight. One more is a 429.
//! - [`AppChecks`]: the checks of trusted apps under way. One more is a 429.
//! - [`OwnPlaces`]: what trusted apps read of their own rules and requests, and the
//!   rules that they stop. One more is a 429.
//! - [`AppCommands`]: the commands over SSH that run for trusted apps. One more is
//!   a 429.
//! - [`AskStreams`]: the streams of asks that approval screens read. One more is
//!   a 429.
//!
//! The listeners' connection caps are in [`crate::serve`].

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use warden_broker_proto::AgentName;

mod app_lookups;
mod of_apps;

pub use self::of_apps::{
    AppBodies, AppBody, AppCheck, AppChecks, AppCommand, AppCommands, AskStream, AskStreams,
    CHECKS_PER_APP, COMMANDS, COMMANDS_PER_APP, LaunchWait, LaunchWaits, MAX_WAITS_PER_LAUNCH,
    OWN_PER_APP, OwnPlace, OwnPlaces, STREAMS_PER_APP,
};

pub use self::app_lookups::{
    AppLookup, AppLookups, LOOKUP_WINDOW, LOOKUPS, LOOKUPS_PER_APP, LookupsFull, RECENT_LOOKUPS,
};

/// Most status long-polls one agent may have waiting at once. Each
/// `warden request` holds one while it waits, so this covers sixteen
/// sessions of one agent waiting together, far more than one agent runs.
pub const MAX_WAITS_PER_AGENT: usize = 16;

/// Most bytes of request bodies read at once before their signature is
/// verified, over all callers. A caller whose signature carries an agent's
/// public key needs no private key to make the broker read a body, so this
/// bounds the memory such callers can hold: sixteen proxied calls of the
/// largest size, or a thousand small requests, at a time.
pub const PRE_SIGNATURE_BODY_BUDGET: usize = 32 * 1024 * 1024;

/// Most of [`PRE_SIGNATURE_BODY_BUDGET`] that bodies sent with one agent's key
/// may take: a quarter, or four proxied calls of the largest size at a time.
pub const PRE_SIGNATURE_BODY_SHARE: usize = PRE_SIGNATURE_BODY_BUDGET / 4;

/// Most bodies sent with one agent's key that may be read at once before their
/// signature is verified. [`PRE_SIGNATURE_BODY_SHARE`] bounds their bytes, and
/// this their number, so that small slow bodies cannot hold the listener's
/// connections. An agent's own bodies arrive in milliseconds.
pub const MAX_UNVERIFIED_BODIES_PER_KEY: usize = 32;

/// The unit [`BodyBudget`] and [`BodyShares`] count in: a semaphore's permits
/// are a `u32`.
const BUDGET_UNIT: usize = 1024;

/// What the agent API's routes share to apply these bounds. Clones share the
/// same counts.
#[derive(Clone, Debug)]
pub struct ApiLoad {
    /// Status long-polls in flight, per agent.
    pub waits: WaitSlots,
    /// Bodies being read before their signature is verified, overall.
    pub bodies: BodyBudget,
    /// The same bodies, per agent.
    pub body_shares: BodyShares,
    /// What trusted apps have the secret backend read.
    pub lookups: AppLookups,
}

impl Default for ApiLoad {
    fn default() -> Self {
        Self {
            waits: WaitSlots::new(MAX_WAITS_PER_AGENT),
            bodies: BodyBudget::new(PRE_SIGNATURE_BODY_BUDGET),
            body_shares: BodyShares::new(PRE_SIGNATURE_BODY_SHARE),
            lookups: AppLookups::default(),
        }
    }
}

/// How much of something each holder has, such as an agent, at most `max_each`.
/// One that holds nothing takes no memory.
#[derive(Clone, Debug)]
struct Counts<K: Eq + Hash> {
    max_each: usize,
    held: Arc<Mutex<HashMap<K, usize>>>,
}

/// What a holder took from [`Counts`], given back when dropped.
#[derive(Debug)]
struct Count<K: Eq + Hash> {
    held: Arc<Mutex<HashMap<K, usize>>>,
    holder: K,
    amount: usize,
}

impl<K: Eq + Hash + Clone> Counts<K> {
    fn new(max_each: usize) -> Self {
        Self {
            max_each,
            held: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Take `amount` for `holder`, or `None` if that is more than it has left.
    fn try_take(&self, holder: &K, amount: usize) -> Option<Count<K>> {
        // Every update is a single insertion or subtraction, so the counts
        // stay consistent even if a holder panicked while holding the lock.
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.get(holder).copied().unwrap_or(0).checked_add(amount)?;
        if count > self.max_each {
            return None;
        }
        held.insert(holder.clone(), count);
        Some(Count {
            held: Arc::clone(&self.held),
            holder: holder.clone(),
            amount,
        })
    }

    /// Whether `holder` has taken anything.
    fn holds(&self, holder: &K) -> bool {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.contains_key(holder)
    }
}

impl<K: Eq + Hash> Drop for Count<K> {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.holder) {
            *count = count.saturating_sub(self.amount);
            if *count == 0 {
                held.remove(&self.holder);
            }
        }
    }
}

/// Counts the status long-polls each agent has waiting.
#[derive(Clone, Debug)]
pub struct WaitSlots(Counts<AgentName>);

/// A waiting long-poll's place, given back when dropped.
#[derive(Debug)]
pub struct WaitSlot {
    // Only held, for its drop.
    _count: Count<AgentName>,
}

impl WaitSlots {
    /// Slots for at most `max_per_agent` waits per agent.
    #[must_use]
    pub fn new(max_per_agent: usize) -> Self {
        Self(Counts::new(max_per_agent))
    }

    /// Take a place for one of `agent`'s waits, or `None` if it already has
    /// as many as allowed.
    #[must_use]
    pub fn try_acquire(&self, agent: &AgentName) -> Option<WaitSlot> {
        self.0
            .try_take(agent, 1)
            .map(|count| WaitSlot { _count: count })
    }
}

/// Counts the bodies each signer, an agent or a trusted app, has being read
/// before their signature is verified, and their bytes. The signer is the one
/// whose enrolled key the signature carries, never a name the caller only
/// claims, so those counted are enrolled ones.
#[derive(Clone, Debug)]
pub struct BodyShares {
    bytes: Counts<AgentName>,
    reads: Counts<AgentName>,
}

/// One body's place among those its agent may have read at once, given back
/// when dropped.
#[derive(Debug)]
pub struct BodyPlace {
    // Only held, for its drop.
    _count: Count<AgentName>,
}

/// One body's part of its agent's share, given back when dropped.
#[derive(Debug)]
pub struct BodyShare {
    // Only held, for its drop.
    _count: Count<AgentName>,
}

impl BodyShares {
    /// A share of `bytes` (rounded up to whole KiB) and
    /// [`MAX_UNVERIFIED_BODIES_PER_KEY`] bodies at once for each agent.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            bytes: Counts::new(bytes.div_ceil(BUDGET_UNIT)),
            reads: Counts::new(MAX_UNVERIFIED_BODIES_PER_KEY),
        }
    }

    /// Take a place for one of `agent`'s bodies while it is read, or `None` if
    /// it already has as many being read as allowed.
    #[must_use]
    pub fn try_place(&self, agent: &AgentName) -> Option<BodyPlace> {
        self.reads
            .try_take(agent, 1)
            .map(|count| BodyPlace { _count: count })
    }

    /// Reserve room for a body of at most `bytes` in `agent`'s share, or `None`
    /// if the share has not that much left. An empty body takes nothing.
    #[must_use]
    pub fn try_reserve(&self, agent: &AgentName, bytes: usize) -> Option<BodyShare> {
        self.bytes
            .try_take(agent, bytes.div_ceil(BUDGET_UNIT))
            .map(|count| BodyShare { _count: count })
    }
}

/// Bytes that bodies read before their signature is verified may take.
#[derive(Clone, Debug)]
pub struct BodyBudget {
    units: Arc<Semaphore>,
}

/// Bytes reserved for one body, given back when dropped.
#[derive(Debug)]
pub struct BodyReservation {
    // Only held, for its drop.
    _permit: Option<OwnedSemaphorePermit>,
}

impl BodyBudget {
    /// A budget of `bytes` (rounded up to whole KiB, at most `u32::MAX` KiB).
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            units: Arc::new(Semaphore::new(
                usize::try_from(units(bytes))
                    .unwrap_or(usize::MAX)
                    .min(Semaphore::MAX_PERMITS),
            )),
        }
    }

    /// Reserve room for a body of at most `bytes`, or `None` if the budget
    /// has not that much left. An empty body takes nothing.
    #[must_use]
    pub fn try_reserve(&self, bytes: usize) -> Option<BodyReservation> {
        let wanted = units(bytes);
        if wanted == 0 {
            return Some(BodyReservation { _permit: None });
        }
        Arc::clone(&self.units)
            .try_acquire_many_owned(wanted)
            .ok()
            .map(|permit| BodyReservation {
                _permit: Some(permit),
            })
    }
}

/// `bytes` in [`BUDGET_UNIT`]s, rounded up; a size beyond `u32::MAX` units
/// is more than any budget holds.
fn units(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(BUDGET_UNIT)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(name: &str) -> AgentName {
        AgentName::try_from(name.to_owned()).unwrap()
    }

    #[test]
    fn waits_are_counted_per_agent_and_given_back() {
        let slots = WaitSlots::new(2);
        let (a, b) = (agent("build-agent"), agent("other-agent"));
        let a1 = slots.try_acquire(&a).unwrap();
        let a2 = slots.try_acquire(&a).unwrap();
        assert!(slots.try_acquire(&a).is_none());
        // Another agent has its own slots.
        let _b1 = slots.try_acquire(&b).unwrap();
        drop(a1);
        let _a3 = slots.try_acquire(&a).unwrap();
        assert!(slots.try_acquire(&a).is_none());
        drop(a2);
        assert!(slots.try_acquire(&a).is_some());
    }

    #[test]
    fn body_shares_are_counted_per_agent_and_forgotten_when_unused() {
        let shares = BodyShares::new(4 * 1024);
        let (a, b) = (agent("build-agent"), agent("other-agent"));
        let three = shares.try_reserve(&a, 3 * 1024).unwrap();
        // A partial KiB counts as a whole one.
        assert!(shares.try_reserve(&a, 1025).is_none());
        let one = shares.try_reserve(&a, 1).unwrap();
        assert!(shares.try_reserve(&a, 1).is_none());
        assert!(shares.try_reserve(&a, 0).is_some());
        // Another agent has its own share.
        let whole = shares.try_reserve(&b, 4 * 1024).unwrap();
        drop(three);
        assert!(shares.try_reserve(&a, 3 * 1024).is_some());
        drop((one, whole));
        // More than a share never fits, and leaves nothing behind.
        assert!(shares.try_reserve(&a, 4 * 1024 + 1).is_none());
        assert!(shares.try_reserve(&a, usize::MAX).is_none());
        assert!(shares.bytes.held.lock().unwrap().is_empty());
    }

    #[test]
    fn body_places_are_counted_per_agent_and_forgotten_when_unused() {
        let shares = BodyShares::new(4 * 1024);
        let (a, b) = (agent("build-agent"), agent("other-agent"));
        let mut held: Vec<_> = (0..MAX_UNVERIFIED_BODIES_PER_KEY)
            .map(|_| shares.try_place(&a).unwrap())
            .collect();
        assert!(shares.try_place(&a).is_none());
        // Another agent has its own places.
        let other = shares.try_place(&b).unwrap();
        held.pop();
        held.push(shares.try_place(&a).unwrap());
        assert!(shares.try_place(&a).is_none());
        drop((held, other));
        assert!(shares.reads.held.lock().unwrap().is_empty());
    }

    #[test]
    fn body_budget_counts_bytes_and_empty_bodies_take_nothing() {
        let budget = BodyBudget::new(4 * 1024);
        let three = budget.try_reserve(3 * 1024).unwrap();
        // A partial KiB counts as a whole one.
        assert!(budget.try_reserve(1025).is_none());
        let one = budget.try_reserve(1).unwrap();
        assert!(budget.try_reserve(1).is_none());
        assert!(budget.try_reserve(0).is_some());
        drop(three);
        drop(one);
        assert!(budget.try_reserve(4 * 1024).is_some());
        // More than the whole budget never fits.
        assert!(budget.try_reserve(usize::MAX).is_none());
    }
}
