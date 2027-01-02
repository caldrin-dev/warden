//! The relay's SSH server: agents log in with the ephemeral public key
//! bound into an approved relay request (user name = target name), and get
//! one session channel relayed to the target.
//!
//! Policy, in order:
//! - Before login: at most [`RelayLimits::max_unauthenticated`] connections
//!   (and [`RelayLimits::max_unauthenticated_per_ip`] per address) may be
//!   logging in at once. When ones that do not log in come faster than
//!   [`RelayLimits::unauthenticated_pace`] and
//!   [`RelayLimits::unauthenticated_pace_per_ip`], new ones wait for their
//!   turn before the SSH library reads from them, at most
//!   [`RelayLimits::max_waiting`] at once (and
//!   [`RelayLimits::max_waiting_per_ip`] per address), counted apart from
//!   those logging in; a peer that leaves while waiting frees its place. At
//!   its turn a connection takes a place among those logging in, or is
//!   refused if there is none. From then, each has
//!   [`RelayLimits::auth_timeout`] and
//!   [`RelayLimits::max_auth_attempts`] public-key attempts. Only public-key
//!   login exists. An unknown target, a key nobody approved and an inactive
//!   grant are all refused the same way, as is an attempt whose grant
//!   lookup takes longer than [`RelayLimits::grant_query_timeout`].
//! - After login: at most [`RelayLimits::max_sessions_per_grant`] sessions
//!   per grant and [`RelayLimits::max_sessions`] overall. A connection that
//!   starts no session within [`RelayLimits::start_timeout`] is hung up, as
//!   is one whose session is over and that the agent does not leave within
//!   [`RelayLimits::stall_timeout`]. A connection takes its place in the
//!   limits from login until it is gone.
//! - One session channel per connection. `pty-req`, `env` (`LANG`, `LC_*`,
//!   `TERM`), `window-change`, `signal`, then `shell` or `exec`. Port
//!   forwarding, agent forwarding, X11 and subsystems (sftp included) are
//!   refused with a message on the session's stderr.
//! - Before the session starts, at most 32 messages or 64 KiB of input are
//!   accepted on it; past that the connection is hung up, on record.
//! - When the session starts, the grant and the target's policy are read
//!   again (one read, with the credential); `relay_session_started` is
//!   written before anything reaches the target; `relay_session_ended`
//!   follows when it ends, also when the relay stops mid-setup. The onward
//!   connection negotiates only the host key types of the pinned keys.
//! - A running session ends, both connections cut within seconds, when its
//!   grant or agent is revoked (told at once by the request service; found
//!   by a check every [`RelayLimits::grant_check_every`] when another process revoked
//!   it), when the grant's window ends, or after
//!   [`RelayLimits::idle_timeout`] with no bytes either way. When no query
//!   of the state of grants has succeeded for
//!   [`RelayLimits::fail_closed_after`], the
//!   relay fails closed: every session ends and none starts until one does.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use russh::server::{self};
use russh::{MethodKind, MethodSet, SshId};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::audit::{AuditEvent, AuditLog};
use crate::audit_throttle::{Allowance, Summary, Throttle};
use crate::policy::SecretBackend;
use crate::requests::Requests;
use warden_broker_proto::Id;

use super::host_key::RelayHostKey;
use super::session::{self, Buffers, Pace, PreAuthLimiter, SessionSlots};

mod conn;
mod grant_check;
mod handler;
mod start;

use conn::{LoginTally, connection, login_refusal_throttle};
use grant_check::check_grants_every;
use start::Refusal;

pub(crate) use conn::stopping;

/// Told to an agent whose grant or target changed since it logged in.
const NO_LONGER_VALID: &str = "warden relay: this access is no longer valid";
/// Told to an agent when the policy cannot be read.
const UNAVAILABLE: &str = "warden relay: the target's policy cannot be read right now";
/// Told to an agent when the session task failed unexpectedly.
const INTERNAL: &str = "warden relay: internal error";
/// Told to an agent when `relay_session_started` cannot be written.
const UNRECORDED: &str = "warden relay: the session could not be recorded; not starting it";
/// Exit status of a session the relay could not start (OpenSSH's own
/// status for its errors).
const REFUSED_EXIT_STATUS: u32 = 255;
/// Refusal notices, written to the session's stderr.
const NO_FORWARDING: &str = "warden relay: port forwarding is not allowed";
const NO_SUBSYSTEMS: &str = "warden relay: subsystems (such as sftp) are not allowed";
const NO_X11: &str = "warden relay: X11 forwarding is not allowed";
const NO_AGENT: &str = "warden relay: agent forwarding is not allowed";
const ONE_SESSION: &str = "warden relay: one session per connection";
/// Messages (data or requests) a session may receive before it starts.
const MAX_PRE_START_MESSAGES: usize = 32;
/// Bytes of data a session may receive before it starts.
const MAX_PRE_START_BYTES: usize = 64 * 1024;
/// Told to an agent that sent too much before starting its session.
const TOO_MUCH_INPUT: &str = "warden relay: too much input before the session started";
/// Disconnect messages.
const LOGIN_TIMEOUT: &str = "warden relay: login timed out";
const SHUTTING_DOWN: &str = "warden relay: shutting down";
const NOT_STARTED: &str = "warden relay: no session started in time";
const SESSION_OVER: &str = "warden relay: session over";

/// The default of [`RelayLimits::grant_check_every`].
const GRANT_CHECK_EVERY: Duration = Duration::from_secs(1);

/// The default of [`RelayLimits::fail_closed_after`].
const FAIL_CLOSED_AFTER: Duration = Duration::from_secs(10);

/// The default of [`RelayLimits::grant_query_timeout`].
const GRANT_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);

/// The default of [`RelayLimits::forced_close_wait`].
const FORCED_CLOSE_WAIT: Duration = Duration::from_secs(1);

/// The default of [`RelayLimits::target_read_timeout`].
const TARGET_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The default of [`RelayLimits::auth_rejection_time`].
const AUTH_REJECTION_TIME: Duration = Duration::from_secs(1);

/// A session refused because its grant could not be looked up in time.
const GRANT_LOOKUP_FAILED: Refusal =
    Refusal::new("grant lookup failed", session::reason::GRANT_STATE_NOTICE);

/// A session refused because its target is no longer a relay target.
const NOT_A_RELAY_TARGET: Refusal =
    Refusal::new("target is no longer a relay target", NO_LONGER_VALID);

/// How often a run of failed grant queries is logged.
const CHECK_FAILURE_LOG_EVERY: Duration = Duration::from_secs(30);

/// Longest pseudo-terminal type name passed on.
const MAX_TERM_LEN: usize = 64;
/// Recorded in `relay_login_refused` for a user name that is not a valid
/// target name.
const INVALID_USER: &str = "<invalid>";

/// The relay's limits. [`RelayLimits::default`] holds the documented values;
/// `max_sessions` comes from `WARDEN_RELAY_MAX_SESSIONS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayLimits {
    /// Sessions open at once, across all grants (16).
    pub max_sessions: usize,
    /// Sessions open at once per grant (4).
    pub max_sessions_per_grant: usize,
    /// Connections logging in at once, across all peers (10).
    pub max_unauthenticated: usize,
    /// Connections logging in at once from one IP address (5).
    pub max_unauthenticated_per_ip: usize,
    /// Connections waiting for their turn to log in, across all peers (40). With
    /// this and the limit per address, none waits for longer than about 4 s, well
    /// inside the 10 s that clients commonly allow.
    pub max_waiting: usize,
    /// The same from one IP address (20).
    pub max_waiting_per_ip: usize,
    /// How often connections that end without a login may come across all peers
    /// before new ones wait for their turn (200 at once, then 10 a second). Twice
    /// that of one address, so that one address alone never uses it up.
    pub unauthenticated_pace: Pace,
    /// The same for one IP address (100 at once, then 5 a second).
    pub unauthenticated_pace_per_ip: Pace,
    /// Login attempts per connection (3).
    pub max_auth_attempts: usize,
    /// Time to log in, from the connection's turn: a wait for it does not
    /// count (10 s).
    pub auth_timeout: Duration,
    /// Time for each step of the onward connection: connecting with the
    /// host key check, logging in, opening and starting the session (10 s).
    pub onward_timeout: Duration,
    /// Time a direction of a session may hold data without delivering any
    /// of it (its destination not reading) before the session ends (60 s).
    /// Also the time an agent has, once its session is over, to take the
    /// rest of its output (the exit status included) and leave before the
    /// connection is hung up.
    pub stall_timeout: Duration,
    /// Time both directions of a session may be held up at once with
    /// nothing delivered before the session ends (2 s): the two SSH
    /// connections are then waiting on each other.
    pub wedge_timeout: Duration,
    /// Time a session may carry no bytes either way before it ends (15 min).
    pub idle_timeout: Duration,
    /// Time from login to starting the session (`shell` or `exec`) before
    /// the connection is hung up (30 s).
    pub start_timeout: Duration,
    /// Time the grant check may go without a successful query before the
    /// relay fails closed: every session ends and none starts until one
    /// succeeds (10 s).
    pub fail_closed_after: Duration,
    /// How often the grants of live sessions are checked for revocation (by
    /// another process; this one's are told at once) and expiry (1 s). A
    /// failure of the check is seen at the next one, so the relay fails
    /// closed within this much after [`RelayLimits::fail_closed_after`].
    pub grant_check_every: Duration,
    /// Longest a grant query may take (a check, a login, a session start
    /// or its daily count); past it, it counts as failed (1.5 s).
    pub grant_query_timeout: Duration,
    /// Longest read of a relay target's item (policy and credential) when
    /// a session starts; past it, the session is refused (10 s).
    pub target_read_timeout: Duration,
    /// How long a session whose agent left goes on while the agent's input
    /// is held up with nothing of it delivered to the target (2 s).
    pub agent_left_grace: Duration,
    /// Longest a session the relay ends (revoked, expired, idle, grant state
    /// unavailable) gets to close gracefully, each side taking the relay's
    /// close, before both connections are cut (1 s).
    pub forced_close_wait: Duration,
    /// Longest each side of a session that ended otherwise gets to take the
    /// relay's close before its connection is cut (2 s).
    pub close_wait: Duration,
    /// Longest wait for an agent's connection to end after the relay hung up on
    /// it, before it is cut (2 s).
    pub goodbye_wait: Duration,
    /// How often a session checks whether it makes progress (250 ms): the limits on
    /// one that does not are reached within this much after.
    pub watch_every: Duration,
    /// Pause before answering each refused login attempt but a first
    /// `none` probe, which slows down guessing keys (1 s).
    pub auth_rejection_time: Duration,
    /// Refused sessions written one by one per grant per minute, the rest being
    /// counted (30).
    pub session_refusals_per_minute: u32,
    /// How much of a session's data the relay holds.
    pub buffers: Buffers,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_sessions: 16,
            max_sessions_per_grant: 4,
            max_unauthenticated: 10,
            max_unauthenticated_per_ip: 5,
            max_waiting: 40,
            max_waiting_per_ip: 20,
            unauthenticated_pace: Pace {
                burst: 200,
                every: Duration::from_millis(100),
            },
            unauthenticated_pace_per_ip: Pace {
                burst: 100,
                every: Duration::from_millis(200),
            },
            max_auth_attempts: 3,
            auth_timeout: Duration::from_secs(10),
            onward_timeout: Duration::from_secs(10),
            stall_timeout: Duration::from_secs(60),
            wedge_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_mins(15),
            start_timeout: Duration::from_secs(30),
            fail_closed_after: FAIL_CLOSED_AFTER,
            grant_check_every: GRANT_CHECK_EVERY,
            grant_query_timeout: GRANT_QUERY_TIMEOUT,
            target_read_timeout: TARGET_READ_TIMEOUT,
            agent_left_grace: Duration::from_secs(2),
            forced_close_wait: FORCED_CLOSE_WAIT,
            close_wait: Duration::from_secs(2),
            goodbye_wait: Duration::from_secs(2),
            watch_every: Duration::from_millis(250),
            auth_rejection_time: AUTH_REJECTION_TIME,
            session_refusals_per_minute: 30,
            buffers: Buffers::default(),
        }
    }
}

/// What every connection shares.
struct Shared {
    requests: Requests,
    backend: Arc<dyn SecretBackend>,
    audit: Arc<AuditLog>,
    limits: RelayLimits,
    slots: Arc<SessionSlots>,
    preauth: Arc<PreAuthLimiter>,
    /// Whether the relay failed closed: the state of grants has not been
    /// readable for [`RelayLimits::fail_closed_after`].
    grant_state_lost: AtomicBool,
    /// What has been recorded of sessions refused before they started, per grant.
    /// Keyed by grant ids from stored grants only: a refusal is made after the
    /// login, which a stored grant's key alone passes.
    session_refusals: Arc<Throttle<Id, u64>>,
    /// What has been recorded of refused logins, per address.
    login_refusals: Arc<Throttle<IpAddr, LoginTally>>,
}

/// The SSH relay listener.
pub struct RelayServer {
    shared: Arc<Shared>,
    config: Arc<server::Config>,
}

impl std::fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayServer")
            .field("limits", &self.shared.limits)
            .finish_non_exhaustive()
    }
}

impl RelayServer {
    /// A relay presenting `host_key`, admitting agents by the relay grants
    /// of `requests`, logging in to targets with credentials from
    /// `backend`, and recording sessions in `audit`.
    #[must_use]
    pub fn new(
        requests: Requests,
        backend: Arc<dyn SecretBackend>,
        audit: Arc<AuditLog>,
        host_key: &RelayHostKey,
        limits: RelayLimits,
    ) -> Self {
        let config = server::Config {
            // No implementation or version in the banner.
            server_id: SshId::Standard("SSH-2.0-warden".into()),
            methods: MethodSet::from(&[MethodKind::PublicKey][..]),
            auth_rejection_time: limits.auth_rejection_time,
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: vec![host_key.private_key()],
            max_auth_attempts: limits.max_auth_attempts,
            // Logins are bounded by `auth_timeout`; live sessions by the
            // keepalives below, which a vanished agent stops answering.
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            nodelay: true,
            window_size: limits.buffers.agent_window,
            ..server::Config::default()
        };
        let session_refusals = requests.audit_throttles().throttle(
            "a refused relay session",
            Allowance {
                per_key: limits.session_refusals_per_minute,
                overall: None,
            },
            Summary::PerKey(|grant_id, count| AuditEvent::RelaySessionsRefusedHeld {
                grant_id,
                count,
            }),
        );
        let login_refusals = login_refusal_throttle(requests.audit_throttles());
        let slots = requests.relay_slots(limits.max_sessions, limits.max_sessions_per_grant);
        Self {
            shared: Arc::new(Shared {
                requests,
                backend,
                audit,
                limits,
                slots,
                preauth: PreAuthLimiter::new(&limits),
                grant_state_lost: AtomicBool::new(false),
                session_refusals,
                login_refusals,
            }),
            config: Arc::new(config),
        }
    }

    /// Accept agents on `listener` until `stop` turns true (or its sender
    /// goes away), then hang up on every connection, end their sessions
    /// (recording `relay_session_ended`) and return once all are gone.
    pub async fn serve(self, listener: TcpListener, mut stop: watch::Receiver<bool>) {
        let mut connections = JoinSet::new();
        let checking = check_grants_every(&self.shared, self.shared.limits.grant_check_every);
        tokio::pin!(checking);
        loop {
            tokio::select! {
                () = stopping(&mut stop) => break,
                () = &mut checking => {}
                accepted = listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let Some(admission) = self.shared.preauth.admit(peer.ip()) else {
                            tracing::debug!(peer = %peer.ip(), "relay: too many connections logging in or waiting to; closing");
                            continue;
                        };
                        connections.spawn(connection(
                            Arc::clone(&self.shared),
                            Arc::clone(&self.config),
                            socket,
                            peer,
                            admission,
                            stop.clone(),
                        ));
                    }
                    Err(e) => {
                        // Typically out of file descriptors: back off.
                        tracing::warn!(error = %e, "relay: accepting a connection failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                Some(joined) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(e) = joined {
                        tracing::error!(error = %e, "relay: connection task failed");
                    }
                }
            }
        }
        drop(listener);
        while let Some(joined) = connections.join_next().await {
            if let Err(e) = joined {
                tracing::error!(error = %e, "relay: connection task failed");
            }
        }
    }
}
