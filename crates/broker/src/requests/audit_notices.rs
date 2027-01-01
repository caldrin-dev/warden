//! Telling the owner that the audit log is refused, or cannot be checked or written.
//!
//! Both stop everything that has to be recorded first. A log that was cut, replaced or
//! changed may also mean that someone tampered with it, so the owner hears of it at
//! once. Anything else, such as a full disk or a lock that is never released, is told
//! once it has lasted [`PATIENCE_SECS`]. Every sweep checks the end of the log, and once
//! a day all of it, so no agent has to ask for anything first. A log that cannot be written
//! is found by the last entry that failed or hangs. Each sweep then tries one that it rolls
//! back, and it is over once that works. After a full disk or a failed commit, which such
//! an entry may not meet, it is over once a real one is written. The notices hold fixed text
//! only: nothing from the log or from an agent.
//!
//! A running server keeps in memory when it last told the owner, so changing the
//! database does not silence it. The database has a copy, read when a server starts, so
//! that one restarted over and over does not tell the owner each time, and for
//! `warden-server doctor`.

use std::time::Duration;

use sqlx::{PgPool, Row as _};
use url::Url;

use super::limits::due;
use super::{Clock, Requests, begin};
use crate::audit::{AuditError, DATABASE_LATE, DATABASE_WAIT};
use crate::notify::{Doorbell, Notifier, NotifyError};
use crate::store::{self, Deployment};

/// How long after a notice that was delivered the owner is told again, while the
/// trouble lasts.
const AGAIN_SECS: i64 = 86_400;

/// How long after a notice that no channel took it is tried again. Also the least time
/// between two notices of the same kind of trouble, for a log that comes and goes.
const RETRY_SECS: i64 = 3_600;

/// How long the log cannot be checked or written before the owner is told.
const PATIENCE_SECS: i64 = 300;

/// How long after the whole log was verified that is done again.
const VERIFY_SECS: i64 = 86_400;

/// Longest a check of the log's end may take before it counts as one that failed: a
/// database that no longer answers returns no error.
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
                "warden cannot check or write its audit log. This began at least 5 minutes ago. \
                 Whatever must be recorded first has stopped: requests, approvals, API calls, \
                 relay sessions, signatures and tokens. Revoking still works if the database \
                 does. The database may be down, slow, or missing a grant on the log's table. \
                 Look at the server's log, run warden-server doctor on the host, and follow \
                 \"If the audit log cannot be written\" in docs/deployment.md."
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
    ///
    /// The database goes on with a statement that is no longer waited for. In a transaction,
    /// that one is then rolled back, so it cannot replace what is stored after it. A
    /// commit that is no longer waited for has the write lock, so it comes first.
    async fn store(&self, pool: &PgPool, trouble: Trouble) -> bool {
        let stored = async {
            let mut tx = begin(pool).await?;
            sqlx::query(
                "INSERT INTO audit_notices (trouble, began_at, tried_at, delivered) \
                                 VALUES ($1, $2, $3, $4) ON CONFLICT (trouble) DO UPDATE SET \
                                 began_at = excluded.began_at, tried_at = excluded.tried_at, \
                                 delivered = excluded.delivered",
            )
            .bind(trouble.name())
            .bind(self.began_at)
            .bind(self.tried_at)
            .bind(i64::from(self.delivered))
            .execute(&mut *tx)
            .await?;
            tx.commit().await.map_err(|e| match e {
                super::CommitError::Refused(e) => e,
                super::CommitError::Unknown => sqlx::Error::Io(std::io::ErrorKind::TimedOut.into()),
            })
        };
        in_time(stored, "store").await.is_some()
    }

    /// What the database has of `trouble`: nothing yet reads as the default.
    async fn load(pool: &PgPool, trouble: Trouble) -> Result<Self, sqlx::Error> {
        let row = sqlx::query(
            "SELECT began_at, tried_at, delivered = 1 AS delivered FROM audit_notices WHERE trouble = $1",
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

/// The result of `query`, or `None` and an error in the server's log if it failed or the
/// database did not answer in time: the owner is told all the same. `what` is what the
/// query does with the notices.
async fn in_time<T>(
    query: impl Future<Output = Result<T, sqlx::Error>>,
    what: &'static str,
) -> Option<T> {
    let e = match tokio::time::timeout(DATABASE_WAIT, query).await {
        Ok(Ok(done)) => return Some(done),
        Ok(Err(e)) => e.to_string(),
        Err(_) => DATABASE_LATE.to_owned(),
    };
    tracing::error!(error = %e, "could not {what} what the owner knows of the audit log");
    None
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
    /// Tell the owner of `trouble` under `title`, as was due at `now`, and note that in
    /// `kept`. It is stored before it is sent, so that a server killed meanwhile does not
    /// repeat it at once. A database that does not take it does not keep the owner from
    /// being told.
    async fn tell(
        &self,
        pool: &PgPool,
        trouble: Trouble,
        title: String,
        kept: &mut Kept,
        now: i64,
    ) {
        kept.notice.tried_at = Some(now);
        kept.notice.delivered = false;
        kept.store(pool, trouble).await;
        match self.ring(title, trouble.message()).await {
            Ok(channel) => {
                tracing::warn!(
                    channel,
                    trouble = trouble.name(),
                    "told the owner of the audit log"
                );
                kept.notice.delivered = true;
                kept.store(pool, trouble).await;
            }
            Err(e) => tracing::error!(
                error = %e,
                trouble = trouble.name(),
                "could not tell the owner of the audit log"
            ),
        }
    }

    /// Send the owner a notice with a link to the Access page, and return the channel
    /// that took it.
    pub(crate) async fn ring(
        &self,
        title: String,
        message: &str,
    ) -> Result<&'static str, NotifyError> {
        let mut url = self.public_url.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push("grants");
        }
        let bell = Doorbell {
            title,
            message: message.to_owned(),
            url,
        };
        self.notifier.ring(&bell).await
    }
}

/// What the server that uses the database of `db` found wrong with its log when it
/// last looked, read without changing it. A database from before this was stored says
/// nothing.
///
/// # Errors
/// Why the database could not be read.
pub(crate) async fn trouble_read_only(db: &Deployment) -> Result<Option<Trouble>, String> {
    let pool = store::open_read_only(db).await.map_err(|e| e.to_string())?;
    let found = lasting(&pool).await.map_err(|e| e.to_string());
    pool.close().await;
    found
}

/// The worst trouble that `pool` says still lasts.
async fn lasting(pool: &PgPool) -> Result<Option<Trouble>, sqlx::Error> {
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

/// A [`Notice`] that a server keeps, and what the database has of it.
#[derive(Debug, Default)]
struct Kept {
    notice: Notice,
    /// What the database says, as far as this process knows. `None` until it was read or
    /// replaced.
    stored: Option<Notice>,
    /// Whether the last store failed, which does not prove that it changed nothing.
    is_unsure: bool,
}

impl Kept {
    /// Take from the database, unless that was done, when the owner was last told by an
    /// earlier process. If this server started with the same trouble, which `lasts` says,
    /// the notice of it that a channel took counts for the day. Otherwise that trouble is
    /// over, and all this can hold back is a notice within the hour.
    async fn load(
        &mut self,
        pool: &PgPool,
        trouble: Trouble,
        lasts: bool,
    ) -> Result<(), sqlx::Error> {
        if self.stored.is_some() {
            return Ok(());
        }
        let stored = Notice::load(pool, trouble).await?;
        if self.notice.tried_at.is_none() {
            self.notice.tried_at = stored.tried_at;
            self.notice.delivered = lasts && stored.began_at.is_some() && stored.delivered;
        }
        self.stored = Some(stored);
        Ok(())
    }

    async fn store(&mut self, pool: &PgPool, trouble: Trouble) {
        self.is_unsure = !self.notice.store(pool, trouble).await;
        if !self.is_unsure {
            self.stored = Some(self.notice);
        }
    }

    /// Store it unless the database says the same, or was not read yet: when the owner
    /// was last told would be lost.
    async fn store_changes(&mut self, pool: &PgPool, trouble: Trouble) {
        let is_changed = |stored| self.is_unsure || stored != self.notice;
        if self.stored.is_some_and(is_changed) {
            self.store(pool, trouble).await;
        }
    }
}

/// What a running server knows of the trouble with its log.
#[derive(Debug)]
pub(super) struct LogWatch {
    refused: Kept,
    unavailable: Kept,
    /// When this process last read the whole log, in Unix seconds.
    verified_at: Option<i64>,
    /// [`CHECK_WAIT`], unless a test shortened it.
    check_wait: Duration,
}

impl Default for LogWatch {
    fn default() -> Self {
        Self {
            refused: Kept::default(),
            unavailable: Kept::default(),
            verified_at: None,
            check_wait: CHECK_WAIT,
        }
    }
}

impl LogWatch {
    /// `is_refused` says whether the last check of the whole log, at first the one that
    /// opened it, refused it. A log that could not be read did not open.
    async fn load(&mut self, pool: &PgPool, is_refused: bool) {
        let loaded = async {
            self.refused
                .load(pool, Trouble::Refused, is_refused)
                .await?;
            self.unavailable
                .load(pool, Trouble::Unavailable, false)
                .await
        };
        in_time(loaded, "read").await;
    }
}

impl Requests {
    /// Check the end of the audit log, or all of it if that was not done for a day, and
    /// tell the owner if it is refused, or could not be checked for some minutes: once
    /// when that begins, and once a day while it lasts. Does nothing while an earlier call
    /// is still at it.
    pub async fn check_audit_log(&self) {
        let Ok(mut watch) = self.log_watch.try_lock() else {
            return;
        };
        let watch = &mut *watch;
        let is_refused = self.audit.refuse_if_broken().is_err();
        watch.load(&self.pool, is_refused).await;
        let mut end = tokio::time::timeout(watch.check_wait, self.audit.check_end()).await;
        let now = self.clock.now();
        let is_unwritable = matches!(end, Ok(Err(AuditError::Unwritable(_))));
        let is_answering = match &end {
            Ok(Ok(()) | Err(AuditError::Unwritable(_))) => true,
            Ok(Err(e)) => e.is_refusal(),
            Err(_) => false,
        };
        // Also for a log that was refused: only this finds that it was put right. It
        // limits the wait for each entry itself, as a long log takes its time.
        if is_answering && due(watch.verified_at, now, VERIFY_SECS) {
            let whole = self.audit.check().await;
            if whole.as_ref().err().is_none_or(AuditError::is_refusal) {
                watch.verified_at = Some(now);
            }
            // Reading it says nothing of whether it can be written.
            if whole.is_err() || !is_unwritable {
                end = Ok(whole);
            }
        }
        // Its end was right, and so was the rest when it was last read.
        let is_whole = matches!(end, Ok(Ok(()) | Err(AuditError::Unwritable(_))));
        eprintln!("PROBE end={end:?} now={now} {:?}", watch.unavailable);
        let found = match end {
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
        // Otherwise, whether an earlier refusal is over is not known.
        if is_whole {
            self.note_over(refused, Trouble::Refused).await;
        }
        match found {
            None => self.note_over(unavailable, Trouble::Unavailable).await,
            Some(Trouble::Refused) => {
                // It could be read.
                self.note_over(unavailable, Trouble::Unavailable).await;
                self.note_trouble(refused, Trouble::Refused).await;
            }
            Some(Trouble::Unavailable) => {
                self.note_trouble(unavailable, Trouble::Unavailable).await;
            }
        }
    }

    async fn note_over(&self, kept: &mut Kept, trouble: Trouble) {
        kept.notice.end();
        kept.store_changes(&self.pool, trouble).await;
    }

    async fn note_trouble(&self, kept: &mut Kept, trouble: Trouble) {
        let now = self.clock.now();
        kept.notice.begin(now);
        if kept.notice.is_due(trouble, now) {
            let teller = Teller {
                notifier: self.notifier.as_ref(),
                public_url: &self.public_url,
                clock: self.clock.as_ref(),
            };
            let title = format!("warden: audit log {}", trouble.name());
            teller.tell(&self.pool, trouble, title, kept, now).await;
        } else {
            kept.store_changes(&self.pool, trouble).await;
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
