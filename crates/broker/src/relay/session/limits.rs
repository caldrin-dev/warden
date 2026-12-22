//! How many relayed sessions may run, how many connections may be logging in
//! at once, and how often ones that do not log in may come.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;
use warden_broker_proto::Id;

use super::pace::{Pace, Spent};
use crate::relay::RelayLimits;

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

/// The connections of one address that have not logged in.
#[derive(Debug, Default)]
struct FromAddress {
    places: usize,
    /// Held by the one whose turn is next, so that they get theirs in order.
    next: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, Default)]
struct PreAuthCounts {
    total: usize,
    per_ip: HashMap<IpAddr, FromAddress>,
    /// What is spent of the overall pace.
    spent: Spent,
    /// The same for each address whose burst is not whole. Each address here got a turn
    /// under the overall pace, and leaves once its burst is whole, so that pace also
    /// bounds how many there are, to a few hundred.
    ip_spent: HashMap<IpAddr, Spent>,
}

/// Limits connections that have not logged in yet, overall and per peer address, so
/// that unauthenticated peers can neither exhaust the relay nor feed its SSH library
/// input as fast as they can reconnect.
///
/// - How many there are at once: one more is refused.
/// - How often one gets its turn to use the SSH library: one that comes too soon keeps
///   its place and waits ([`PreAuthPermit::turn`]). It is not refused, since agents can
///   share an address, and one client that reconnects in a loop without logging in would
///   then get every turn that comes free before they do. Turns are given in order, so
///   such a client delays the others by one turn at a time. A connection that logs in
///   gives its turn back, so agents opening many sessions do not reach the pace.
///
/// Addresses are not grouped into /64 networks as in the audit log's limits: all nodes
/// of a tailnet can share one, and one node could then use up the pace of the others.
#[derive(Debug)]
pub(crate) struct PreAuthLimiter {
    max_total: usize,
    max_per_ip: usize,
    pace_total: Pace,
    pace_per_ip: Pace,
    counts: Mutex<PreAuthCounts>,
    /// Held by the connection, first of its address, whose turn is next overall.
    next: tokio::sync::Mutex<()>,
    /// Tells those waiting that a turn was given back.
    given_back: Notify,
}

/// A pre-login place, given back when dropped (at login or disconnect).
#[derive(Debug)]
pub(crate) struct PreAuthPermit {
    limiter: Arc<PreAuthLimiter>,
    ip: IpAddr,
}

impl PreAuthLimiter {
    pub(crate) fn new(limits: &RelayLimits) -> Arc<Self> {
        Arc::new(Self {
            max_total: limits.max_unauthenticated,
            max_per_ip: limits.max_unauthenticated_per_ip,
            pace_total: limits.unauthenticated_pace,
            pace_per_ip: limits.unauthenticated_pace_per_ip,
            counts: Mutex::default(),
            next: tokio::sync::Mutex::default(),
            given_back: Notify::new(),
        })
    }

    /// Give a new connection from `ip` a place, if there is one.
    pub(crate) fn try_admit(self: &Arc<Self>, ip: IpAddr) -> Option<PreAuthPermit> {
        let mut counts = self.counts();
        let from_ip = counts.per_ip.get(&ip).map_or(0, |from| from.places);
        if from_ip >= self.max_per_ip || counts.total >= self.max_total {
            return None;
        }
        counts.total += 1;
        counts.per_ip.entry(ip).or_default().places += 1;
        Some(PreAuthPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }

    fn counts(&self) -> MutexGuard<'_, PreAuthCounts> {
        // No update leaves the counts half-written.
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How long until `ip` may have one more turn: zero if it may now.
    fn wait_of_address(&self, ip: IpAddr) -> Duration {
        let mut counts = self.counts();
        let Some(spent) = counts.ip_spent.get_mut(&ip) else {
            return Duration::ZERO;
        };
        let wait = spent.wait(self.pace_per_ip, Instant::now());
        if !wait.is_zero() && spent.first_held() {
            tracing::warn!(peer = %ip, "relay: connections from this address keep coming without a login; delaying them");
        }
        wait
    }

    /// Take a turn for `ip`, which may have one, if the overall pace allows it now. If
    /// not, how long until it does.
    fn take_turn(&self, ip: IpAddr) -> Duration {
        let now = Instant::now();
        let mut counts = self.counts();
        let wait = counts.spent.wait(self.pace_total, now);
        if wait.is_zero() {
            counts.spent.spend(self.pace_total, now);
            counts.ip_spent.retain(|_, spent| !spent.is_whole(now));
            let spent = counts.ip_spent.entry(ip).or_default();
            spent.spend(self.pace_per_ip, now);
        } else if counts.spent.first_held() {
            tracing::warn!("relay: connections keep coming without a login; delaying new ones");
        }
        wait
    }

    /// Resolves once `wait` returns zero, asked again after the time it returns and
    /// when a turn is given back.
    async fn until_zero(&self, wait: impl Fn() -> Duration) {
        loop {
            // Made before asking, so that no turn given back after it is missed.
            let given_back = self.given_back.notified();
            let left = wait();
            if left.is_zero() {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(left) => {}
                () = given_back => {}
            }
        }
    }
}

impl PreAuthPermit {
    /// Wait for this connection's turn, which it takes: only then may the SSH library
    /// read from it. Dropped before that, it takes none.
    ///
    /// Each connection of the same address that came before and is still waiting delays
    /// it by one turn at most: by [`RelayLimits::unauthenticated_pace_per_ip`], or, if
    /// that takes longer, until each other address that waits has had a turn overall.
    pub(crate) async fn turn(&self) {
        let limiter = &self.limiter;
        let address = limiter
            .counts()
            .per_ip
            .get(&self.ip)
            .map(|from| Arc::clone(&from.next))
            .unwrap_or_default();
        let _next_of_address = address.lock().await;
        limiter
            .until_zero(|| limiter.wait_of_address(self.ip))
            .await;
        // Only now, so that an address waiting for its own pace holds up no other. Its
        // turn stays free meanwhile: only the first of its connections can take it.
        let _next = limiter.next.lock().await;
        limiter.until_zero(|| limiter.take_turn(self.ip)).await;
    }

    /// The connection had its turn and logged in: free its place and give the turn back.
    pub(crate) fn logged_in(self) {
        let limiter = Arc::clone(&self.limiter);
        {
            let mut counts = limiter.counts();
            counts.spent.give_back(limiter.pace_total);
            if let Some(spent) = counts.ip_spent.get_mut(&self.ip) {
                spent.give_back(limiter.pace_per_ip);
            }
        }
        limiter.given_back.notify_waiters();
    }
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        let mut counts = self.limiter.counts();
        counts.total = counts.total.saturating_sub(1);
        if let Some(from) = counts.per_ip.get_mut(&self.ip) {
            from.places = from.places.saturating_sub(1);
            if from.places == 0 {
                counts.per_ip.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::{Future as _, poll_fn};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::task::Poll;
    use std::time::Duration;

    use tokio::task::{JoinSet, unconstrained};
    use tokio::time::Instant;
    use warden_broker_proto::Id;

    use super::{Pace, PreAuthLimiter, PreAuthPermit, SessionSlots, SlotRefusal};
    use crate::relay::RelayLimits;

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
        let limiter = PreAuthLimiter::new(&RelayLimits {
            max_unauthenticated: 3,
            max_unauthenticated_per_ip: 2,
            ..RelayLimits::default()
        });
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

    fn default_limiter() -> Arc<PreAuthLimiter> {
        PreAuthLimiter::new(&RelayLimits::default())
    }

    fn peer(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    /// Whether `permit` gets its turn without waiting.
    async fn at_once(permit: &PreAuthPermit) -> bool {
        // Unconstrained: tokio otherwise makes a task that never waits pause now and then.
        let mut turn = pin!(unconstrained(permit.turn()));
        poll_fn(|cx| Poll::Ready(turn.as_mut().poll(cx).is_ready())).await
    }

    /// How many of `tries` connections from `ip`, each ending before the next and none
    /// waiting, get a turn.
    async fn turns(limiter: &Arc<PreAuthLimiter>, ip: IpAddr, tries: usize) -> usize {
        let mut had = 0;
        for _ in 0..tries {
            had += usize::from(at_once(&limiter.try_admit(ip).unwrap()).await);
        }
        had
    }

    #[tokio::test(start_paused = true)]
    async fn reconnecting_without_a_login_is_paced_per_address_and_overall() {
        let limiter = default_limiter();
        assert_eq!(turns(&limiter, peer(1), 1000).await, 100);
        // Another address has a pace of its own, also in the same /64 network, and two
        // of them use up the overall one.
        assert_eq!(turns(&limiter, peer(2), 1000).await, 100);
        assert_eq!(turns(&limiter, peer(3), 1000).await, 0);
        // Connections that leave before their turn do not put the next one off.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(turns(&limiter, peer(1), 1000).await, 5);
        assert_eq!(turns(&limiter, peer(3), 1000).await, 5);
        // A quiet while gives the whole burst back, and no more.
        tokio::time::advance(Duration::from_hours(1)).await;
        assert_eq!(turns(&limiter, peer(1), 1000).await, 100);
    }

    #[tokio::test(start_paused = true)]
    async fn connections_that_log_in_do_not_count_towards_the_pace() {
        let limiter = default_limiter();
        for n in 0..1000 {
            let permit = limiter.try_admit(peer(1)).unwrap();
            assert!(at_once(&permit).await, "{n}");
            permit.logged_in();
        }
        // Their places are free, and the whole burst is left.
        assert_eq!(limiter.counts().total, 0);
        assert_eq!(turns(&limiter, peer(1), 1000).await, 100);
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_gives_its_turn_to_one_that_waits() {
        let once = Pace {
            burst: 1,
            every: Duration::from_hours(1),
        };
        let many = Pace { burst: 100, ..once };
        // Whether it is the address's pace or the overall one that holds it back.
        for (total, per_ip) in [(many, once), (once, many)] {
            let limiter = PreAuthLimiter::new(&RelayLimits {
                unauthenticated_pace: total,
                unauthenticated_pace_per_ip: per_ip,
                ..RelayLimits::default()
            });
            let began = Instant::now();
            let first = limiter.try_admit(peer(1)).unwrap();
            assert!(at_once(&first).await);
            let second = limiter.try_admit(peer(1)).unwrap();
            let mut turn = pin!(second.turn());
            let waits = poll_fn(|cx| Poll::Ready(turn.as_mut().poll(cx).is_pending())).await;
            assert!(waits);
            first.logged_in();
            turn.await;
            assert_eq!(began.elapsed(), Duration::ZERO);
        }
    }

    /// How long a client takes to come back after its connection ended.
    const RESTART: Duration = Duration::from_millis(10);

    /// Clients that connect from `ip` one after the other and never log in, `clients` of
    /// them at a time. Counts their turns in `had`.
    fn looping(
        tasks: &mut JoinSet<()>,
        limiter: &Arc<PreAuthLimiter>,
        ip: IpAddr,
        clients: usize,
        had: &Arc<AtomicU32>,
    ) {
        for _ in 0..clients {
            let (limiter, had) = (Arc::clone(limiter), Arc::clone(had));
            tasks.spawn(async move {
                loop {
                    if let Some(permit) = limiter.try_admit(ip) {
                        permit.turn().await;
                        had.fetch_add(1, Ordering::Relaxed);
                    }
                    tokio::time::sleep(RESTART).await;
                }
            });
        }
    }

    /// Behind Tailscale Serve every agent has the same address, so a client in a loop
    /// must not keep the others out, nor make them wait for long.
    #[tokio::test(start_paused = true)]
    async fn clients_in_a_loop_only_delay_the_logins_of_their_address() {
        for (clients, at_most) in [(1, 400), (4, 1000)] {
            let limiter = default_limiter();
            let had = Arc::new(AtomicU32::new(0));
            let mut tasks = JoinSet::new();
            looping(&mut tasks, &limiter, peer(1), clients, &had);
            // Until the burst is gone.
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert!(had.load(Ordering::Relaxed) > 100);
            for n in 0..200 {
                let began = Instant::now();
                let permit = limiter.try_admit(peer(1));
                assert!(permit.is_some(), "{clients} in a loop, login {n}");
                let permit = permit.unwrap();
                permit.turn().await;
                let waited = began.elapsed().as_millis();
                assert!(waited <= at_most, "{clients} in a loop: {waited} ms");
                permit.logged_in();
                // At another moment of the loop's each time.
                tokio::time::sleep(Duration::from_millis(37)).await;
            }
        }
    }

    /// The most turns that peers which never log in get, however many places they hold.
    #[tokio::test(start_paused = true)]
    async fn what_reaches_the_ssh_library_without_a_login_is_bounded() {
        for (addresses, at_most) in [(1_u16, 100 + 60 * 5), (2, 200 + 60 * 10), (5, 800)] {
            let limiter = default_limiter();
            let had = Arc::new(AtomicU32::new(0));
            let mut tasks = JoinSet::new();
            for n in 1..=addresses {
                looping(&mut tasks, &limiter, peer(n), 5, &had);
            }
            tokio::time::sleep(Duration::from_mins(1)).await;
            let had = had.load(Ordering::Relaxed);
            // All of them are used, but for what the clock's granularity costs.
            assert!(
                (at_most * 9 / 10..=at_most + 1).contains(&had),
                "{addresses}: {had}"
            );
        }
    }

    /// With every place taken, by peers of different addresses that never log in, the
    /// wait stays well inside the 10 s that clients commonly allow.
    #[tokio::test(start_paused = true)]
    async fn the_longest_wait_is_three_seconds() {
        let limiter = default_limiter();
        turns(&limiter, peer(1), 100).await;
        turns(&limiter, peer(2), 100).await;
        let had = Arc::new(AtomicU32::new(0));
        let mut tasks = JoinSet::new();
        // Each of these spends nothing of its own pace.
        for n in 3..8 {
            looping(&mut tasks, &limiter, peer(n), 1, &had);
        }
        looping(&mut tasks, &limiter, peer(1), 4, &had);
        tokio::time::sleep(Duration::from_secs(5)).await;
        for _ in 0..20 {
            let permit = limiter.try_admit(peer(1)).unwrap();
            let began = Instant::now();
            permit.turn().await;
            assert!(began.elapsed() <= Duration::from_millis(3100));
            drop(permit);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_remembered_for_the_pace_are_bounded() {
        let limiter = default_limiter();
        let mut most = 0;
        for n in 0..5000 {
            turns(&limiter, peer(n), 1).await;
            most = most.max(limiter.counts().ip_spent.len());
            tokio::time::advance(Duration::from_micros(100)).await;
        }
        assert!((100..=210).contains(&most), "{most}");
        tokio::time::advance(Duration::from_mins(1)).await;
        turns(&limiter, peer(1), 1).await;
        assert_eq!(limiter.counts().ip_spent.len(), 1);
        assert!(limiter.counts().per_ip.is_empty());
    }
}
