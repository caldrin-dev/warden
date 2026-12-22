//! How many relayed sessions may run, and how many connections may be
//! logging in at once.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use warden_broker_proto::Id;

/// Which limit refused a new session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotRefusal {
    /// The grant already has its maximum of sessions.
    Grant,
    /// The relay as a whole is at its maximum.
    Total,
}

impl SlotRefusal {
    /// What the agent is told (in the SSH disconnect message).
    #[must_use]
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Grant => "warden relay: too many sessions for this grant",
            Self::Total => "warden relay: too many relay sessions; try again later",
        }
    }
}

#[derive(Debug, Default)]
struct SlotCounts {
    total: usize,
    per_grant: HashMap<Id, usize>,
}

/// Counts live relay sessions, overall and per grant.
#[derive(Debug)]
pub(crate) struct SessionSlots {
    max_total: usize,
    max_per_grant: usize,
    counts: Mutex<SlotCounts>,
}

/// A session's place, given back when dropped.
#[derive(Debug)]
pub(crate) struct SessionSlot {
    slots: Arc<SessionSlots>,
    grant_id: Id,
}

impl SessionSlots {
    pub(crate) fn new(max_total: usize, max_per_grant: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_grant,
            counts: Mutex::new(SlotCounts::default()),
        })
    }

    /// Take a place for a session of `grant_id`, if both limits allow.
    pub(crate) fn try_acquire(self: &Arc<Self>, grant_id: &Id) -> Result<SessionSlot, SlotRefusal> {
        // The counts stay consistent even if a holder panicked mid-update:
        // every update is a single increment or decrement.
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let held = counts.per_grant.get(grant_id).copied().unwrap_or(0);
        if held >= self.max_per_grant {
            return Err(SlotRefusal::Grant);
        }
        if counts.total >= self.max_total {
            return Err(SlotRefusal::Total);
        }
        counts.total += 1;
        *counts.per_grant.entry(grant_id.clone()).or_insert(0) += 1;
        Ok(SessionSlot {
            slots: Arc::clone(self),
            grant_id: grant_id.clone(),
        })
    }

    #[cfg(test)]
    fn live(&self) -> (usize, usize) {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        (counts.total, counts.per_grant.len())
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        let mut counts = self
            .slots
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        if let Some(held) = counts.per_grant.get_mut(&self.grant_id) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.per_grant.remove(&self.grant_id);
            }
        }
    }
}

/// How often connections that do not log in may come: `burst` at once, and then one
/// more every `every`.
#[derive(Debug, Clone, Copy)]
struct Pace {
    burst: u32,
    every: Duration,
}

/// The pace for one peer address: 100 at once, then 5 a second.
const PACE_PER_IP: Pace = Pace {
    burst: 100,
    every: Duration::from_millis(200),
};

/// The pace over all peers: 200 at once, then 10 a second. Twice that of one address,
/// so that one address alone never uses it up.
const PACE_TOTAL: Pace = Pace {
    burst: 200,
    every: Duration::from_millis(100),
};

impl Pace {
    /// When the whole burst is available again if one more connection comes at `now`,
    /// or `None` if it comes too soon. `whole_at` is that time before it comes; `None`
    /// or a time past means the burst is whole now.
    fn one_more(self, whole_at: Option<Instant>, now: Instant) -> Option<Instant> {
        let next = whole_at.map_or(now, |at| at.max(now)) + self.every;
        (next <= now + self.every * self.burst).then_some(next)
    }
}

#[derive(Debug, Default)]
struct PreAuthCounts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
    /// When [`PACE_TOTAL`]'s burst is whole again.
    total_whole_at: Option<Instant>,
    /// The same of [`PACE_PER_IP`], for each address whose burst is not whole yet. Each
    /// address here was let in under [`PACE_TOTAL`], and leaves once its burst is whole,
    /// so that pace also bounds how many there are, to a few hundred.
    ip_whole_at: HashMap<IpAddr, Instant>,
}

/// Limits connections that have not logged in yet, overall and per peer address, so
/// that unauthenticated peers can neither exhaust the relay nor feed its SSH library
/// input as fast as they can reconnect: how many there are at once, and how often ones
/// come that end without a login. One that logs in does not count towards the second, so
/// agents opening many sessions do not reach it, and one that is refused counts for
/// nothing.
///
/// Addresses are not grouped into /64 networks as in the audit log's limits: all nodes
/// of a tailnet can share one, and one node could then use up the pace of the others.
#[derive(Debug)]
pub(crate) struct PreAuthLimiter {
    max_total: usize,
    max_per_ip: usize,
    counts: Mutex<PreAuthCounts>,
}

/// A pre-login place, given back when dropped (at login or disconnect).
#[derive(Debug)]
pub(crate) struct PreAuthPermit {
    limiter: Arc<PreAuthLimiter>,
    ip: IpAddr,
}

impl PreAuthLimiter {
    pub(crate) fn new(max_total: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            counts: Mutex::new(PreAuthCounts::default()),
        })
    }

    /// Admit a new connection from `ip`, if every limit allows.
    pub(crate) fn try_admit(self: &Arc<Self>, ip: IpAddr) -> Option<PreAuthPermit> {
        let now = Instant::now();
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let from_ip = counts.per_ip.get(&ip).copied().unwrap_or(0);
        if from_ip >= self.max_per_ip || counts.total >= self.max_total {
            return None;
        }
        let ip_whole_at = PACE_PER_IP.one_more(counts.ip_whole_at.get(&ip).copied(), now)?;
        counts.total_whole_at = Some(PACE_TOTAL.one_more(counts.total_whole_at, now)?);
        counts.ip_whole_at.retain(|_, whole_at| *whole_at > now);
        counts.ip_whole_at.insert(ip, ip_whole_at);
        counts.total += 1;
        *counts.per_ip.entry(ip).or_insert(0) += 1;
        Some(PreAuthPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl PreAuthPermit {
    /// The connection logged in: free its place, and do not count it towards the pace.
    pub(crate) fn logged_in(self) {
        let mut guard = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let counts = &mut *guard;
        counts.total_whole_at = counts
            .total_whole_at
            .and_then(|whole_at| whole_at.checked_sub(PACE_TOTAL.every));
        if let Some(whole_at) = counts.ip_whole_at.get_mut(&self.ip)
            && let Some(earlier) = whole_at.checked_sub(PACE_PER_IP.every)
        {
            *whole_at = earlier;
        }
        // Dropping the permit, which frees the place, takes the lock again.
        drop(guard);
    }
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        if let Some(held) = counts.per_ip.get_mut(&self.ip) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.per_ip.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use warden_broker_proto::Id;

    use super::{PreAuthLimiter, SessionSlots, SlotRefusal};

    #[test]
    fn sessions_limited_per_grant_and_overall() {
        let slots = SessionSlots::new(3, 2);
        let (a, b) = (Id::random(), Id::random());
        let a1 = slots.try_acquire(&a).unwrap();
        let a2 = slots.try_acquire(&a).unwrap();
        assert_eq!(slots.try_acquire(&a).unwrap_err(), SlotRefusal::Grant);
        let b1 = slots.try_acquire(&b).unwrap();
        assert_eq!(slots.try_acquire(&b).unwrap_err(), SlotRefusal::Total);
        drop(a1);
        let b2 = slots.try_acquire(&b).unwrap();
        assert_eq!(slots.live(), (3, 2));
        drop((a2, b1, b2));
        // Nothing is left behind for grants with no session.
        assert_eq!(slots.live(), (0, 0));
    }

    #[test]
    fn unauthenticated_connections_limited_per_address_and_overall() {
        let limiter = PreAuthLimiter::new(3, 2);
        let ip = |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        let first = limiter.try_admit(ip(1)).unwrap();
        let _second = limiter.try_admit(ip(1)).unwrap();
        assert!(limiter.try_admit(ip(1)).is_none());
        let _third = limiter.try_admit(ip(2)).unwrap();
        assert!(limiter.try_admit(ip(3)).is_none());
        drop(first);
        assert!(limiter.try_admit(ip(3)).is_some());
        let again = limiter.try_admit(ip(1));
        assert!(again.is_some());
    }

    fn peer(n: u16) -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    /// How many of `tries` connections from `ip`, each ending before the next, get in.
    fn admitted(limiter: &std::sync::Arc<PreAuthLimiter>, ip: IpAddr, tries: usize) -> usize {
        (0..tries)
            .filter(|_| limiter.try_admit(ip).is_some())
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn reconnecting_without_a_login_is_paced_per_address_and_overall() {
        let limiter = PreAuthLimiter::new(10, 5);
        assert_eq!(admitted(&limiter, peer(1), 1000), 100);
        // Another address has a pace of its own, also in the same /64 network, and two
        // of them use up the overall one.
        assert_eq!(admitted(&limiter, peer(2), 1000), 100);
        assert_eq!(admitted(&limiter, peer(3), 1000), 0);
        // Refused connections do not put the next one off.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(admitted(&limiter, peer(1), 1000), 5);
        assert_eq!(admitted(&limiter, peer(3), 1000), 5);
        // A quiet while gives the whole burst back, and no more.
        tokio::time::advance(Duration::from_hours(1)).await;
        assert_eq!(admitted(&limiter, peer(1), 1000), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn connections_that_log_in_do_not_count_towards_the_pace() {
        let limiter = PreAuthLimiter::new(10, 5);
        for n in 0..1000 {
            let permit = limiter.try_admit(peer(1));
            assert!(permit.is_some(), "{n}");
            permit.unwrap().logged_in();
        }
        // Their places are free, and the whole burst is left.
        assert_eq!(limiter.counts.lock().unwrap().total, 0);
        assert_eq!(admitted(&limiter, peer(1), 1000), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_remembered_for_the_pace_are_bounded() {
        let limiter = PreAuthLimiter::new(10, 5);
        let mut most = 0;
        for n in 0..5000 {
            drop(limiter.try_admit(peer(n)));
            most = most.max(limiter.counts.lock().unwrap().ip_whole_at.len());
            tokio::time::advance(Duration::from_micros(100)).await;
        }
        assert!((100..=210).contains(&most), "{most}");
        tokio::time::advance(Duration::from_mins(1)).await;
        drop(limiter.try_admit(peer(1)));
        assert_eq!(limiter.counts.lock().unwrap().ip_whole_at.len(), 1);
    }
}
