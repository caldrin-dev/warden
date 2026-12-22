//! Telling the owner that the audit log is refused, or cannot be checked or written.
//!
//! Both stop everything that has to be recorded first. A log that was cut, replaced or
//! changed may also mean that someone tampered with it, so the owner hears of it at
//! once. Anything else, such as a full disk or a lock that is never released, is told
//! once it has lasted [`PATIENCE_SECS`]. Every sweep checks the log, so no agent has to
//! ask for anything first. The notices hold fixed text only: nothing from the log or
//! from an agent.
//!
//! A running server keeps in memory when it last told the owner, so changing the
//! database does not silence it. The database has a copy, read when a server starts, so
//! that one restarted over and over does not tell the owner each time, and for
//! `warden-server doctor`. A server that does not start and cannot store that copy
//! stays up for [`HOLD`] instead: see [`NotStarted`].

use std::path::Path;
use std::time::Duration;

use sqlx::{Row as _, SqlitePool};
use url::Url;

use super::limits::due;
use super::{Clock, Requests};
use crate::audit::AuditError;
use crate::notify::{Doorbell, Notifier};
use crate::store;

/// How long after a notice that was delivered the owner is told again, while the
/// trouble lasts.
const AGAIN_SECS: i64 = 86_400;

/// How long after a notice that no channel took it is tried again. Also the least time
/// between two notices of the same kind of trouble, for a log that comes and goes.
const RETRY_SECS: i64 = 3_600;

/// How long the log cannot be checked or written before the owner is told.
const PATIENCE_SECS: i64 = 300;

/// How long a server that does not start stays up after a notice it could not store, so
/// that being restarted cannot make it tell the owner more often than it otherwise would.
const HOLD: Duration = Duration::from_secs(3_600);

/// Longest a check of the log may take before it counts as one that failed: a disk that
/// no longer answers returns no error.
const CHECK_WAIT: Duration = Duration::from_secs(60);

/// What can be wrong with the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trouble {
    /// It is not the log warden wrote: it was cut, replaced or changed.
    Refused,
    /// It could not be checked or written, which says nothing of what it holds.
    Unavailable,
}

impl Trouble {
    /// Its name in the database.
    const fn name(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
        }
    }

    /// How long it lasts before the owner is told, in seconds.
    const fn patience(self) -> i64 {
        match self {
            Self::Refused => 0,
            Self::Unavailable => PATIENCE_SECS,
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::Refused => {
                "The audit log was cut, replaced or changed, and not by warden. Whatever must be \
                 recorded first has stopped: requests, approvals, API calls, relay sessions, \
                 signatures and tokens. Revoking still works. Someone may have tampered with the \
                 log. Look at the server's log, run warden-server doctor on the host, and follow \
                 \"If the audit log was cut or replaced\" in docs/deployment.md before you accept \
                 another log."
            }
            Self::Unavailable => {
                "For 5 minutes or more, warden could not check or write its audit log. Whatever \
                 must be recorded first has stopped: requests, approvals, API calls, relay \
                 sessions, signatures and tokens. Revoking still works. The disk may be full, or \
                 the file may be locked or unreadable. Look at the server's log, run \
                 warden-server doctor on the host, and follow \"If the audit log cannot be \
                 written\" in docs/deployment.md."
            }
        }
    }
}

impl From<&AuditError> for Trouble {
    fn from(e: &AuditError) -> Self {
        if e.is_refusal() {
            Self::Refused
        } else {
            Self::Unavailable
        }
    }
}

/// What is remembered of one kind of trouble. Times are Unix seconds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Notice {
    /// When the trouble that still lasts began. `None` when it is over.
    began_at: Option<i64>,
    /// When the owner was last told of this kind of trouble, also of one that is over.
    tried_at: Option<i64>,
    /// Whether a channel took that notice, for the trouble that still lasts.
    delivered: bool,
}

impl Notice {
    /// The trouble is there at `now`. A clock set back does not make it last longer.
    fn begin(&mut self, now: i64) {
        self.began_at = Some(self.began_at.map_or(now, |began| began.min(now)));
    }

    /// The trouble is over. What was delivered was about it, not about the next.
    fn end(&mut self) {
        self.began_at = None;
        self.delivered = false;
    }

    /// For how long the trouble has lasted at `now`, in seconds.
    fn lasted(&self, now: i64) -> i64 {
        self.began_at
            .map_or(0, |began| now.saturating_sub(began).max(0))
    }

    /// Whether the owner is due a notice of `trouble` at `now`.
    fn is_due(&self, trouble: Trouble, now: i64) -> bool {
        let every = if self.delivered {
            AGAIN_SECS
        } else {
            RETRY_SECS
        };
        self.began_at.is_some()
            && self.lasted(now) >= trouble.patience()
            && due(self.tried_at, now, every)
    }

    /// Store it, and return whether that worked.
    async fn store(&self, pool: &SqlitePool, trouble: Trouble) -> bool {
        let stored = sqlx::query(
            "INSERT INTO audit_notices (trouble, began_at, tried_at, delivered) \
             VALUES (?, ?, ?, ?) ON CONFLICT (trouble) DO UPDATE SET \
             began_at = excluded.began_at, tried_at = excluded.tried_at, \
             delivered = excluded.delivered",
        )
        .bind(trouble.name())
        .bind(self.began_at)
        .bind(self.tried_at)
        .bind(self.delivered)
        .execute(pool)
        .await;
        if let Err(e) = &stored {
            tracing::error!(error = %e, "could not store what the owner knows of the audit log");
        }
        stored.is_ok()
    }

    /// What the database has of `trouble`: nothing yet reads as the default.
    async fn load(pool: &SqlitePool, trouble: Trouble) -> Result<Self, sqlx::Error> {
        let row = sqlx::query(
            "SELECT began_at, tried_at, delivered FROM audit_notices WHERE trouble = ?",
        )
        .bind(trouble.name())
        .fetch_optional(pool)
        .await?;
        let Some(row) = row else {
            return Ok(Self::default());
        };
        Ok(Self {
            began_at: row.try_get("began_at")?,
            tried_at: row.try_get("tried_at")?,
            delivered: row.try_get("delivered")?,
        })
    }
}

/// How the owner is told.
#[derive(Clone, Copy)]
pub struct Teller<'a> {
    /// What takes the notice.
    pub notifier: &'a dyn Notifier,
    /// Where the owner reaches warden.
    pub public_url: &'a Url,
    /// What dates the notice.
    pub clock: &'a dyn Clock,
}

impl Teller<'_> {
    /// Tell the owner of `trouble` under `title`, note that in `notice`, and return
    /// whether the database has it. It is stored before it is sent, so that a server
    /// killed meanwhile does not repeat it at once. A database that does not take it
    /// does not keep the owner from being told.
    async fn tell(
        &self,
        pool: &SqlitePool,
        trouble: Trouble,
        title: String,
        notice: &mut Notice,
    ) -> bool {
        notice.tried_at = Some(self.clock.now());
        notice.delivered = false;
        let is_stored = notice.store(pool, trouble).await;
        let mut url = self.public_url.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push("grants");
        }
        let bell = Doorbell {
            title,
            message: trouble.message().to_owned(),
            url,
        };
        match self.notifier.ring(&bell).await {
            Ok(channel) => {
                tracing::warn!(
                    channel,
                    trouble = trouble.name(),
                    "told the owner of the audit log"
                );
                notice.delivered = true;
                notice.store(pool, trouble).await && is_stored
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    trouble = trouble.name(),
                    "could not tell the owner of the audit log"
                );
                is_stored
            }
        }
    }
}

/// What a server that could not open its log does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    /// Exit. The database has what the next start needs to know.
    Exit,
    /// Exit after this long: the owner was told, and the next start would not know.
    ExitAfter(Duration),
    /// Open the log again after this long. It may be a hiccup, and the next start would
    /// not know since when it lasts.
    RetryAfter(Duration),
}

/// Telling the owner that the server does not start because of its log.
///
/// A supervisor starts such a server again within seconds, so what limits the notices
/// has to outlast the process: the database, or if that takes nothing, as on a full
/// disk, the process itself, which then stays.
pub(crate) struct NotStarted<'a> {
    pool: &'a SqlitePool,
    teller: Teller<'a>,
    /// Since when this process could not check or write the log.
    unavailable_since: Option<i64>,
}

impl<'a> NotStarted<'a> {
    pub(crate) const fn new(pool: &'a SqlitePool, teller: Teller<'a>) -> Self {
        Self {
            pool,
            teller,
            unavailable_since: None,
        }
    }

    async fn load(&self, trouble: Trouble) -> Notice {
        Notice::load(self.pool, trouble).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "could not read when the owner was last told");
            Notice::default()
        })
    }

    /// The log could not be opened because of `trouble`: tell the owner if they are due
    /// a notice.
    pub(crate) async fn note(&mut self, trouble: Trouble) -> Next {
        let now = self.teller.clock.now();
        let mut notice = self.load(trouble).await;
        match trouble {
            Trouble::Unavailable => notice.began_at = notice.began_at.or(self.unavailable_since),
            Trouble::Refused => {
                // It could be read, so that is over.
                let mut other = self.load(Trouble::Unavailable).await;
                if other.began_at.is_some() {
                    other.end();
                    other.store(self.pool, Trouble::Unavailable).await;
                }
            }
        }
        notice.begin(now);
        if notice.is_due(trouble, now) {
            let title = format!("warden: not started, audit log {}", trouble.name());
            return if self
                .teller
                .tell(self.pool, trouble, title, &mut notice)
                .await
            {
                Next::Exit
            } else {
                Next::ExitAfter(HOLD)
            };
        }
        if notice.store(self.pool, trouble).await {
            return Next::Exit;
        }
        let left = trouble.patience() - notice.lasted(now);
        match u64::try_from(left) {
            Ok(left @ 1..) => {
                self.unavailable_since = notice.began_at;
                Next::RetryAfter(Duration::from_secs(left))
            }
            // The owner was told lately, which the database could still say.
            _ => Next::Exit,
        }
    }
}

/// What the server that uses the database file `db` found wrong with its log when it
/// last looked, read without changing it. A database from before this was stored says
/// nothing.
///
/// # Errors
/// Why the database could not be read.
pub(crate) async fn trouble_read_only(db: &Path) -> Result<Option<Trouble>, String> {
    let pool = store::open_read_only(db).await.map_err(|e| e.to_string())?;
    let found = lasting(&pool).await.map_err(|e| e.to_string());
    pool.close().await;
    found
}

/// The worst trouble that `pool` says still lasts.
async fn lasting(pool: &SqlitePool) -> Result<Option<Trouble>, sqlx::Error> {
    if !store::has_table(pool, "audit_notices").await? {
        return Ok(None);
    }
    for trouble in [Trouble::Refused, Trouble::Unavailable] {
        if Notice::load(pool, trouble).await?.began_at.is_some() {
            return Ok(Some(trouble));
        }
    }
    Ok(None)
}

/// A [`Notice`] that a running server keeps.
#[derive(Debug, Default)]
struct Kept {
    notice: Notice,
    /// Whether the database says the same.
    is_stored: bool,
}

impl Kept {
    /// Take from the database when the owner was last told by an earlier process. That
    /// one's trouble is over, as this server started, so all this can hold back is a
    /// notice within the hour.
    async fn load(&mut self, pool: &SqlitePool, trouble: Trouble) -> Result<(), sqlx::Error> {
        let stored = Notice::load(pool, trouble).await?;
        self.notice.tried_at = self.notice.tried_at.or(stored.tried_at);
        self.is_stored = self.notice == stored;
        Ok(())
    }
}

/// What a running server knows of the trouble with its log.
#[derive(Debug)]
pub(super) struct LogWatch {
    refused: Kept,
    unavailable: Kept,
    /// Whether what an earlier process stored was read.
    is_loaded: bool,
    /// [`CHECK_WAIT`], unless a test shortened it.
    check_wait: Duration,
}

impl Default for LogWatch {
    fn default() -> Self {
        Self {
            refused: Kept::default(),
            unavailable: Kept::default(),
            is_loaded: false,
            check_wait: CHECK_WAIT,
        }
    }
}

impl LogWatch {
    async fn load(&mut self, pool: &SqlitePool) {
        if self.is_loaded {
            return;
        }
        let loaded = async {
            self.refused.load(pool, Trouble::Refused).await?;
            self.unavailable.load(pool, Trouble::Unavailable).await
        };
        match loaded.await {
            Ok(()) => self.is_loaded = true,
            Err(e) => tracing::error!(error = %e, "could not read when the owner was last told"),
        }
    }
}

impl Requests {
    /// Check the audit log, and tell the owner if it is refused, or could not be checked
    /// or written for some minutes: once when that begins, and once a day while it
    /// lasts. Does nothing while an earlier call is still at it.
    pub async fn check_audit_log(&self) {
        let Ok(mut watch) = self.log_watch.try_lock() else {
            return;
        };
        let watch = &mut *watch;
        watch.load(&self.pool).await;
        let found = match tokio::time::timeout(watch.check_wait, self.audit.check()).await {
            Ok(Ok(())) => None,
            Ok(Err(e)) => {
                let trouble = Trouble::from(&e);
                tracing::error!(error = %e, "the audit log is {}", trouble.name());
                Some(trouble)
            }
            Err(_) => {
                tracing::error!("the audit log is unavailable: it did not answer in time");
                Some(Trouble::Unavailable)
            }
        };
        let (refused, unavailable) = (&mut watch.refused, &mut watch.unavailable);
        match found {
            None => {
                self.note_over(refused, Trouble::Refused).await;
                self.note_over(unavailable, Trouble::Unavailable).await;
            }
            Some(Trouble::Refused) => {
                // It could be read.
                self.note_over(unavailable, Trouble::Unavailable).await;
                self.note_trouble(refused, Trouble::Refused).await;
            }
            // Whether an earlier refusal is over is not known.
            Some(Trouble::Unavailable) => {
                self.note_trouble(unavailable, Trouble::Unavailable).await;
            }
        }
    }

    async fn note_over(&self, kept: &mut Kept, trouble: Trouble) {
        if kept.notice.began_at.is_some() {
            kept.notice.end();
            kept.is_stored = false;
        }
        if !kept.is_stored {
            kept.is_stored = kept.notice.store(&self.pool, trouble).await;
        }
    }

    async fn note_trouble(&self, kept: &mut Kept, trouble: Trouble) {
        let now = self.clock.now();
        if kept.notice.began_at.is_none() {
            kept.is_stored = false;
        }
        kept.notice.begin(now);
        if kept.notice.is_due(trouble, now) {
            let teller = Teller {
                notifier: self.notifier.as_ref(),
                public_url: &self.public_url,
                clock: self.clock.as_ref(),
            };
            let title = format!("warden: audit log {}", trouble.name());
            kept.is_stored = teller
                .tell(&self.pool, trouble, title, &mut kept.notice)
                .await;
        } else if !kept.is_stored {
            kept.is_stored = kept.notice.store(&self.pool, trouble).await;
        }
    }

    /// Make each check of the log from now on wait at most `wait` for it, instead of
    /// 60 s, so that a test of a stalled log does not wait out the real limit. Only the
    /// `testkit` feature builds it, so no configuration reaches it.
    #[cfg(feature = "testkit")]
    pub async fn set_log_check_wait(&self, wait: Duration) {
        self.log_watch.lock().await.check_wait = wait;
    }
}
