//! How many relayed sessions may run, how many connections may be logging in
//! at once, and how often ones that do not log in may come.

use std::collections::{BTreeMap, HashMap};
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
    /// The reason on record.
    #[must_use]
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Grant => "session limit of the grant",
            Self::Total => "session limit of the relay",
        }
    }

    /// What the agent is told (in the SSH disconnect message).
    #[must_use]
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Grant => "warden relay: too many sessions for this grant",
            Self::Total => "warden relay: too many relay sessions; try again later",
        }
    }
}

/// Whose sessions are counted together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum SlotHolder {
    /// A grant of an agent, or a launch of a delegate, which has made up its ID itself.
    Grant(Id),
    /// A launch of a trusted app. The app makes up its generation, so that alone names nobody.
    Launch { principal: String, generation: Id },
}

impl From<&Id> for SlotHolder {
    fn from(grant: &Id) -> Self {
        Self::Grant(grant.clone())
    }
}

#[derive(Debug, Default)]
struct SlotCounts {
    total: usize,
    per_grant: HashMap<SlotHolder, usize>,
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
    holder: SlotHolder,
}

impl SessionSlots {
    pub(crate) fn new(max_total: usize, max_per_grant: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_grant,
            counts: Mutex::new(SlotCounts::default()),
        })
    }

    /// Take a place for a session of `holder`, such as a grant, if both limits allow.
    pub(crate) fn try_acquire(
        self: &Arc<Self>,
        holder: impl Into<SlotHolder>,
    ) -> Result<SessionSlot, SlotRefusal> {
        let holder = holder.into();
        // The counts stay consistent even if a holder panicked mid-update:
        // every update is a single increment or decrement.
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let held = counts.per_grant.get(&holder).copied().unwrap_or(0);
        if held >= self.max_per_grant {
            return Err(SlotRefusal::Grant);
        }
        if counts.total >= self.max_total {
            return Err(SlotRefusal::Total);
        }
        counts.total += 1;
        *counts.per_grant.entry(holder.clone()).or_insert(0) += 1;
        Ok(SessionSlot {
            slots: Arc::clone(self),
            holder,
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
        if let Some(held) = counts.per_grant.get_mut(&self.holder) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.per_grant.remove(&self.holder);
            }
        }
    }
}

#[derive(Debug, Default)]
struct PreAuthCounts {
    /// Connections logging in.
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
    /// The address of each connection that waits for its turn, by [`Waiting::number`],
    /// so in the order they came.
    waiting: BTreeMap<u64, IpAddr>,
    /// The number of the next one that has to wait.
    next_number: u64,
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
/// - How many log in at once: one more is refused.
/// - How often one gets its turn to use the SSH library: one that comes too soon waits
///   ([`Waiting::turn`]). It is not refused, since agents can share an address, and one
///   client that reconnects in a loop without logging in would then get every turn that
///   comes free before they do. Turns are given in order, so such a client delays the
///   others by one turn at a time. A connection that logs in gives its turn back, so
///   agents opening many sessions do not reach the pace.
/// - How many wait at once: one more is refused. They are counted apart from those
///   logging in, so that clients in a loop, which mostly wait, do not take the places of
///   agents that log in.
///
/// In order means that a turn goes to the connection that came first of those whose
/// address may have one, and the turns an address cannot take while others go first are
/// not lost to it. So neither pace adds to the wait of the other, and with the default
/// limits both let a full waiting room through in 4 s: 20 of one address at 5 a second,
/// and 40 at 10 a second.
///
/// Addresses are not grouped into /64 networks as in the audit log's limits: all nodes
/// of a tailnet can share one, and one node could then use up the pace of the others.
#[derive(Debug)]
pub(crate) struct PreAuthLimiter {
    max_total: usize,
    max_per_ip: usize,
    max_waiting: usize,
    max_waiting_per_ip: usize,
    pace_total: Pace,
    pace_per_ip: Pace,
    counts: Mutex<PreAuthCounts>,
    /// Tells those waiting that one of them had its turn or left, or that a turn was
    /// given back.
    changed: Notify,
}

/// What a new connection gets.
#[derive(Debug)]
pub(crate) enum Admission {
    /// Its turn, and a place to log in.
    LogIn(PreAuthPermit),
    /// A place to wait for its turn.
    Wait(Waiting),
}

/// A place to log in, given back when dropped (at login or disconnect).
#[derive(Debug)]
pub(crate) struct PreAuthPermit {
    limiter: Arc<PreAuthLimiter>,
    ip: IpAddr,
    /// Whether the connection logged in, which gives its turn back too.
    has_logged_in: bool,
}

/// A place among the connections that wait for their turn, given back when dropped.
#[derive(Debug)]
pub(crate) struct Waiting {
    limiter: Arc<PreAuthLimiter>,
    number: u64,
    ip: IpAddr,
}

/// Why a connection cannot have its turn now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotYet {
    /// The pace allows it after this long.
    Pace(Duration),
    /// One that came before may have the turn, and is about to take it.
    Behind,
}

impl PreAuthLimiter {
    pub(crate) fn new(limits: &RelayLimits) -> Arc<Self> {
        Arc::new(Self {
            max_total: limits.max_unauthenticated,
            max_per_ip: limits.max_unauthenticated_per_ip,
            max_waiting: limits.max_waiting,
            max_waiting_per_ip: limits.max_waiting_per_ip,
            pace_total: limits.unauthenticated_pace,
            pace_per_ip: limits.unauthenticated_pace_per_ip,
            counts: Mutex::default(),
            changed: Notify::new(),
        })
    }

    /// Let a new connection from `ip` log in if it may have its turn at once, else wait
    /// for it. `None` if there is no place for that: it is refused, and takes no turn.
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Admission> {
        let now = Instant::now();
        let mut counts = self.counts();
        if self.turn_of(&mut counts, ip, u64::MAX, now).is_ok() {
            let permit = self.place(&mut counts, ip)?;
            self.spend_turn(&mut counts, ip, now);
            return Some(Admission::LogIn(permit));
        }
        let from_ip = counts.waiting.values().filter(|from| **from == ip).count();
        if from_ip >= self.max_waiting_per_ip || counts.waiting.len() >= self.max_waiting {
            return None;
        }
        let number = counts.next_number;
        counts.next_number += 1;
        counts.waiting.insert(number, ip);
        Some(Admission::Wait(Waiting {
            limiter: Arc::clone(self),
            number,
            ip,
        }))
    }

    fn counts(&self) -> MutexGuard<'_, PreAuthCounts> {
        // No update leaves the counts half-written.
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place to log in for a connection from `ip`, if there is one.
    fn place(self: &Arc<Self>, counts: &mut PreAuthCounts, ip: IpAddr) -> Option<PreAuthPermit> {
        let from_ip = counts.per_ip.get(&ip).copied().unwrap_or(0);
        if from_ip >= self.max_per_ip || counts.total >= self.max_total {
            return None;
        }
        counts.total += 1;
        *counts.per_ip.entry(ip).or_default() += 1;
        Some(PreAuthPermit {
            limiter: Arc::clone(self),
            ip,
            has_logged_in: false,
        })
    }

    /// Whether a connection from `ip` may have its turn at `now`, those waiting with a
    /// number below `number` having come before it.
    fn turn_of(
        &self,
        counts: &mut PreAuthCounts,
        ip: IpAddr,
        number: u64,
        now: Instant,
    ) -> Result<(), NotYet> {
        if let Some(spent) = counts.ip_spent.get_mut(&ip) {
            let wait = spent.wait(self.pace_per_ip, now);
            if !wait.is_zero() {
                if spent.first_held() {
                    tracing::warn!(peer = %ip, "relay: connections from this address keep coming without a login; delaying them");
                }
                return Err(NotYet::Pace(wait));
            }
        }
        let wait = counts.spent.wait(self.pace_total, now);
        if !wait.is_zero() {
            if counts.spent.first_held() {
                tracing::warn!("relay: connections keep coming without a login; delaying new ones");
            }
            return Err(NotYet::Pace(wait));
        }
        // One whose address has to wait for its own pace holds up no other.
        let may_have_one = |from: &IpAddr| {
            let spent = counts.ip_spent.get(from);
            spent.is_none_or(|spent| spent.wait(self.pace_per_ip, now).is_zero())
        };
        if counts
            .waiting
            .range(..number)
            .any(|(_, from)| may_have_one(from))
        {
            return Err(NotYet::Behind);
        }
        Ok(())
    }

    fn spend_turn(&self, counts: &mut PreAuthCounts, ip: IpAddr, now: Instant) {
        counts.spent.spend(self.pace_total, now);
        counts.ip_spent.retain(|_, spent| !spent.is_whole(now));
        let spent = counts.ip_spent.entry(ip).or_default();
        spent.spend(self.pace_per_ip, now);
    }
}

impl Waiting {
    /// Wait for this connection's turn, which it takes: only then may the SSH library
    /// read from it. `None` if there is no place to log in then, and it is refused: the
    /// turn is spent all the same, so that those behind are not all refused with it.
    ///
    /// Dropped before its turn, it takes none.
    pub(crate) async fn turn(self) -> Option<PreAuthPermit> {
        let limiter = &self.limiter;
        loop {
            // Made before asking, so that no change after it is missed.
            let changed = limiter.changed.notified();
            let not_yet = {
                let now = Instant::now();
                let mut counts = limiter.counts();
                match limiter.turn_of(&mut counts, self.ip, self.number, now) {
                    Ok(()) => {
                        limiter.spend_turn(&mut counts, self.ip, now);
                        return limiter.place(&mut counts, self.ip);
                    }
                    Err(not_yet) => not_yet,
                }
            };
            match not_yet {
                NotYet::Behind => changed.await,
                NotYet::Pace(wait) => tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = changed => {}
                },
            }
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.limiter.counts().waiting.remove(&self.number);
        self.limiter.changed.notify_waiters();
    }
}

impl PreAuthPermit {
    /// The connection had its turn and logged in: free its place and give the turn back.
    pub(crate) fn logged_in(mut self) {
        self.has_logged_in = true;
    }
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        {
            // Both at once: one that waits and gets the turn needs the place too.
            let mut counts = self.limiter.counts();
            counts.total = counts.total.saturating_sub(1);
            if let Some(places) = counts.per_ip.get_mut(&self.ip) {
                *places = places.saturating_sub(1);
                if *places == 0 {
                    counts.per_ip.remove(&self.ip);
                }
            }
            if !self.has_logged_in {
                return;
            }
            counts.spent.give_back(self.limiter.pace_total);
            if let Some(spent) = counts.ip_spent.get_mut(&self.ip) {
                spent.give_back(self.limiter.pace_per_ip);
            }
        }
        self.limiter.changed.notify_waiters();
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

    use tokio::task::JoinSet;
    use tokio::time::Instant;
    use warden_broker_proto::Id;

    use super::{
        Admission, Pace, PreAuthLimiter, PreAuthPermit, SessionSlots, SlotHolder, SlotRefusal,
    };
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

    /// An app makes up its generations. One that is the ID of a grant, or a generation of another
    /// app, takes no place of theirs, and none of its own from them.
    #[test]
    fn launches_of_apps_share_no_places_with_others_of_the_same_id() {
        let slots = SessionSlots::new(8, 1);
        let id = Id::random();
        let launch = |principal: &str| SlotHolder::Launch {
            principal: principal.to_owned(),
            generation: id.clone(),
        };
        let _of_grant = slots.try_acquire(&id).unwrap();
        let of_app = slots.try_acquire(launch("launcher:one")).unwrap();
        let _of_other = slots.try_acquire(launch("launcher:other")).unwrap();
        assert_eq!(slots.live(), (3, 3));
        for full in [SlotHolder::from(&id), launch("launcher:one")] {
            assert_eq!(slots.try_acquire(full).unwrap_err(), SlotRefusal::Grant);
        }
        drop(of_app);
        assert_eq!(slots.live(), (2, 2));
        assert_eq!(slots.try_acquire(&id).unwrap_err(), SlotRefusal::Grant);
    }

    #[test]
    fn unauthenticated_connections_limited_per_address_and_overall() {
        let limiter = PreAuthLimiter::new(&RelayLimits {
            max_unauthenticated: 3,
            max_unauthenticated_per_ip: 2,
            ..RelayLimits::default()
        });
        let ip = |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        let first = at_once(&limiter, ip(1)).unwrap();
        let _second = at_once(&limiter, ip(1)).unwrap();
        // Refused and not made to wait, and without spending a turn.
        for _ in 0..1000 {
            assert!(limiter.admit(ip(1)).is_none());
        }
        let _third = at_once(&limiter, ip(2)).unwrap();
        assert!(limiter.admit(ip(3)).is_none());
        drop(first);
        assert!(at_once(&limiter, ip(3)).is_some());
        assert!(at_once(&limiter, ip(1)).is_some());
    }

    fn default_limiter() -> Arc<PreAuthLimiter> {
        PreAuthLimiter::new(&RelayLimits::default())
    }

    fn peer(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    /// A connection from `ip` that logs in without waiting; `None` if it has to wait or
    /// is refused.
    fn at_once(limiter: &Arc<PreAuthLimiter>, ip: IpAddr) -> Option<PreAuthPermit> {
        match limiter.admit(ip)? {
            Admission::LogIn(permit) => Some(permit),
            Admission::Wait(_) => None,
        }
    }

    /// How many of `tries` connections from `ip`, each ending before the next and none
    /// waiting, get a turn.
    fn turns(limiter: &Arc<PreAuthLimiter>, ip: IpAddr, tries: usize) -> usize {
        (0..tries)
            .filter(|_| at_once(limiter, ip).is_some())
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn reconnecting_without_a_login_is_paced_per_address_and_overall() {
        let limiter = default_limiter();
        assert_eq!(turns(&limiter, peer(1), 1000), 100);
        // Another address has a pace of its own, also in the same /64 network, and two
        // of them use up the overall one.
        assert_eq!(turns(&limiter, peer(2), 1000), 100);
        assert_eq!(turns(&limiter, peer(3), 1000), 0);
        // Connections that leave before their turn do not put the next one off.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(turns(&limiter, peer(1), 1000), 5);
        assert_eq!(turns(&limiter, peer(3), 1000), 5);
        // A quiet while gives the whole burst back, and no more.
        tokio::time::advance(Duration::from_hours(1)).await;
        assert_eq!(turns(&limiter, peer(1), 1000), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn connections_that_log_in_do_not_count_towards_the_pace() {
        let limiter = default_limiter();
        for n in 0..1000 {
            let permit = at_once(&limiter, peer(1));
            permit.unwrap_or_else(|| panic!("{n}")).logged_in();
        }
        // Their places are free, and the whole burst is left.
        assert_eq!(limiter.counts().total, 0);
        assert_eq!(turns(&limiter, peer(1), 1000), 100);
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
            let first = at_once(&limiter, peer(1)).unwrap();
            let mut second = pin!(admitted(&limiter, peer(1)));
            let waits = poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx).is_pending())).await;
            assert!(waits);
            first.logged_in();
            assert!(second.await.is_some());
            assert_eq!(began.elapsed(), Duration::ZERO);
        }
    }

    /// On several threads, as only then can one that waits run while the login before it
    /// is still giving its turn and its place back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_login_gives_its_place_with_its_turn() {
        let once = Pace {
            burst: 1,
            every: Duration::from_hours(1),
        };
        for _ in 0..200 {
            let limiter = PreAuthLimiter::new(&RelayLimits {
                max_unauthenticated: 1,
                unauthenticated_pace: once,
                unauthenticated_pace_per_ip: once,
                ..RelayLimits::default()
            });
            let first = at_once(&limiter, peer(1)).unwrap();
            let mut waiting = JoinSet::new();
            for _ in 0..16 {
                let Some(Admission::Wait(place)) = limiter.admit(peer(1)) else {
                    panic!("did not have to wait");
                };
                waiting.spawn(async move { place.turn().await.map(PreAuthPermit::logged_in) });
            }
            first.logged_in();
            while let Some(got) = waiting.join_next().await {
                assert_eq!(got.unwrap(), Some(()), "refused at its turn");
            }
        }
    }

    /// How long a client takes to come back after its connection ended.
    const RESTART: Duration = Duration::from_millis(10);

    /// How long a connection takes from its turn until it logs in or is over.
    const EXCHANGE: Duration = Duration::from_millis(100);

    /// A connection from `ip` once it had its turn; `None` if it was refused.
    async fn admitted(limiter: &Arc<PreAuthLimiter>, ip: IpAddr) -> Option<PreAuthPermit> {
        match limiter.admit(ip)? {
            Admission::LogIn(permit) => Some(permit),
            Admission::Wait(waiting) => waiting.turn().await,
        }
    }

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
                    if let Some(permit) = admitted(&limiter, ip).await {
                        had.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(EXCHANGE).await;
                        drop(permit);
                    }
                    tokio::time::sleep(RESTART).await;
                }
            });
        }
    }

    /// While `clients` connect in a loop, `logins` at once are all admitted, 100 times
    /// over. Each waits for at most one turn of every client and login, 0.2 s apart.
    async fn logins_beside_a_loop_only_wait(clients: usize, logins: usize) {
        let at_most = Duration::from_millis(200) * u32::try_from(clients + logins).unwrap();
        let limiter = default_limiter();
        let had = Arc::new(AtomicU32::new(0));
        let mut loops = JoinSet::new();
        looping(&mut loops, &limiter, peer(1), clients, &had);
        // Until the burst is gone.
        tokio::time::sleep(Duration::from_secs(25)).await;
        assert!(had.load(Ordering::Relaxed) > 100);
        for round in 0..100 {
            let mut together = JoinSet::new();
            for _ in 0..logins {
                let limiter = Arc::clone(&limiter);
                together.spawn(async move {
                    let began = Instant::now();
                    let permit = admitted(&limiter, peer(1)).await?;
                    let waited = began.elapsed();
                    tokio::time::sleep(EXCHANGE).await;
                    permit.logged_in();
                    Some(waited)
                });
            }
            for waited in together.join_all().await {
                let waited = waited.unwrap_or_else(|| panic!("refused in round {round}"));
                assert!(waited <= at_most, "round {round}: {waited:?}");
            }
            // At another moment of the loop's each time.
            tokio::time::sleep(Duration::from_millis(37)).await;
        }
    }

    /// Behind Tailscale Serve every agent has the same address: clients in a loop must
    /// neither keep the others out nor make them wait for long.
    #[tokio::test(start_paused = true)]
    async fn a_login_beside_five_clients_in_a_loop_only_waits() {
        logins_beside_a_loop_only_wait(5, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn five_logins_beside_a_client_in_a_loop_only_wait() {
        logins_beside_a_loop_only_wait(1, 5).await;
    }

    /// Uses up the overall burst, with the bursts of two addresses.
    fn use_up_the_burst(limiter: &Arc<PreAuthLimiter>) {
        for n in [1, 2] {
            assert_eq!(turns(limiter, peer(n), 100), 100);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_full_waiting_room_refuses_connections_that_come_too_soon() {
        let limiter = default_limiter();
        use_up_the_burst(&limiter);
        let began = Instant::now();
        let mut waiting = JoinSet::new();
        let mut wait = |ip| {
            let limiter = Arc::clone(&limiter);
            waiting.spawn(async move { admitted(&limiter, ip).await.is_some() });
        };
        // The most of one address, then the most overall.
        (0..20).for_each(|_| wait(peer(1)));
        tokio::task::yield_now().await;
        assert!(admitted(&limiter, peer(1)).await.is_none());
        (3..23).for_each(|n| wait(peer(n)));
        tokio::task::yield_now().await;
        assert!(admitted(&limiter, peer(23)).await.is_none());
        assert_eq!(began.elapsed(), Duration::ZERO);
        // Refused at once, and those that wait all get their turn.
        assert_eq!(waiting.join_all().await, [true; 40]);
        assert!(began.elapsed() <= Duration::from_millis(4100));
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

    /// With the waiting room full, however its places are spread over addresses, the wait
    /// stays well inside the 10 s that clients commonly allow.
    #[test]
    fn the_longest_wait_is_four_seconds() {
        // Each on a clock of its own.
        std::thread::scope(|scope| {
            for (addresses, each) in [(20, 1), (4, 5), (2, 10), (1, 20)] {
                scope.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .start_paused(true)
                        .build()
                        .unwrap()
                        .block_on(longest_wait(addresses, each));
                });
            }
        });
    }

    async fn longest_wait(addresses: u16, each: usize) {
        let limiter = default_limiter();
        use_up_the_burst(&limiter);
        let had = Arc::new(AtomicU32::new(0));
        let mut tasks = JoinSet::new();
        // These come first.
        for n in 2..2 + addresses {
            looping(&mut tasks, &limiter, peer(n), each, &had);
        }
        tokio::task::yield_now().await;
        looping(&mut tasks, &limiter, peer(1), 19, &had);
        tokio::task::yield_now().await;
        let mut longest = Duration::ZERO;
        for n in 0..20 {
            let began = Instant::now();
            let permit = admitted(&limiter, peer(1)).await;
            assert!(permit.is_some(), "{addresses} addresses, login {n}");
            longest = longest.max(began.elapsed());
        }
        // As long as the documentation says.
        assert!(
            (3900..=4100).contains(&longest.as_millis()),
            "{addresses} addresses: {longest:?}"
        );
    }

    /// Those waiting when every place to log in is taken are refused one turn at a time,
    /// so that the ones behind can have the places that come free.
    #[tokio::test(start_paused = true)]
    async fn a_turn_without_a_place_to_log_in_refuses_one_connection() {
        let limiter = default_limiter();
        let logging_in: Vec<_> = (0..5).map(|_| at_once(&limiter, peer(1))).collect();
        assert!(logging_in.iter().all(Option::is_some));
        // The rest of the burst; none of these has a place to log in either.
        {
            let now = Instant::now();
            let mut counts = limiter.counts();
            (5..100).for_each(|_| limiter.spend_turn(&mut counts, peer(1), now));
        }
        let mut waiting = JoinSet::new();
        for _ in 0..2 {
            let limiter = Arc::clone(&limiter);
            waiting.spawn(async move { admitted(&limiter, peer(1)).await.is_some() });
        }
        assert!(!waiting.join_next().await.unwrap().unwrap());
        drop(logging_in);
        assert!(waiting.join_next().await.unwrap().unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_remembered_for_the_pace_are_bounded() {
        let limiter = default_limiter();
        let mut most = 0;
        for n in 0..5000 {
            turns(&limiter, peer(n), 1);
            most = most.max(limiter.counts().ip_spent.len());
            tokio::time::advance(Duration::from_micros(100)).await;
        }
        assert!((100..=210).contains(&most), "{most}");
        tokio::time::advance(Duration::from_mins(1)).await;
        turns(&limiter, peer(1), 1);
        assert_eq!(limiter.counts().ip_spent.len(), 1);
        assert!(limiter.counts().per_ip.is_empty());
        assert!(limiter.counts().waiting.is_empty());
    }
}
