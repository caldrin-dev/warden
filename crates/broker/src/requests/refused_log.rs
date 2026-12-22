//! Telling the owner that the audit log is refused.
//!
//! A log that was cut, replaced or changed stops everything that has to be recorded
//! first, and may mean that someone tampered with it. Every sweep checks the log, so
//! the owner hears of it without an agent asking for anything, and no agent can cause
//! it. The notice holds fixed text only: nothing from the log or from an agent.
//!
//! A running server keeps in memory when it last told the owner, so changing the
//! database does not silence it. The database has a copy for a server that does not
//! start on such a log, which would otherwise tell the owner at each restart, and for
//! `warden-server doctor`.

use std::path::Path;

use sqlx::{Row as _, SqlitePool};
use url::Url;

use super::limits::due;
use super::{Clock, Requests};
use crate::notify::{Doorbell, Notifier};
use crate::store;

/// How long after a notice that was delivered the owner is told again, while the log
/// is still refused.
const AGAIN_SECS: i64 = 86_400;

/// How long after a notice that no channel took it is tried again. Also the least time
/// between the notices of two refusals, for a log that comes and goes.
const RETRY_SECS: i64 = 3_600;

/// The last notice about a refused log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Notice {
    /// When it was sent, Unix seconds.
    tried_at: i64,
    /// Whether a channel took it, for the refusal that still lasts.
    delivered: bool,
}

impl Notice {
    /// Whether the owner is due another at `now`, after `last`.
    fn is_due(last: Option<Self>, now: i64) -> bool {
        last.is_none_or(|last| {
            let every = if last.delivered {
                AGAIN_SECS
            } else {
                RETRY_SECS
            };
            due(Some(last.tried_at), now, every)
        })
    }
}

/// What a running server knows of the refusal of its log.
#[derive(Debug, Default)]
pub(super) struct Refusal {
    last: Option<Notice>,
    /// Whether the log was refused at the last check, and the database says the same.
    /// `None` until both are so.
    is_refused: Option<bool>,
}

/// What the owner is told, and through what.
struct Teller<'a> {
    pool: &'a SqlitePool,
    notifier: &'a dyn Notifier,
    public_url: &'a Url,
    clock: &'a dyn Clock,
}

impl Teller<'_> {
    /// Send `title` and what the refusal means, and return the notice as it went. It is
    /// stored before it is sent, so that a server killed meanwhile does not repeat it at
    /// once. A database that does not take it does not keep the owner from being told.
    async fn tell(&self, title: &str) -> Notice {
        let mut notice = Notice {
            tried_at: self.clock.now(),
            delivered: false,
        };
        store_notice(self.pool, notice).await;
        let mut url = self.public_url.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push("grants");
        }
        let bell = Doorbell {
            title: title.to_owned(),
            message: "The audit log was cut, replaced or changed, and not by warden. Whatever \
                      must be recorded first has stopped: requests, approvals, API calls, relay \
                      sessions, signatures and tokens. Revoking still works. Someone may have \
                      tampered with the log. Look at the server's log, run warden-server doctor \
                      on the host, and follow \"If the audit log was cut or replaced\" in \
                      docs/deployment.md before you accept another log."
                .to_owned(),
            url,
        };
        match self.notifier.ring(&bell).await {
            Ok(channel) => {
                tracing::warn!(channel, "told the owner that the audit log is refused");
                notice.delivered = true;
                store_notice(self.pool, notice).await;
            }
            Err(e) => {
                tracing::error!(error = %e, "could not tell the owner that the audit log is refused");
            }
        }
        notice
    }
}

async fn store_notice(pool: &SqlitePool, notice: Notice) {
    let stored = sqlx::query(
        "INSERT INTO audit_refusal (id, tried_at, delivered) VALUES (1, ?, ?) \
         ON CONFLICT (id) DO UPDATE SET tried_at = excluded.tried_at, \
         delivered = excluded.delivered",
    )
    .bind(notice.tried_at)
    .bind(notice.delivered)
    .execute(pool)
    .await;
    if let Err(e) = stored {
        tracing::error!(error = %e, "could not store that the audit log is refused");
    }
}

async fn stored_notice(pool: &SqlitePool) -> Result<Option<Notice>, sqlx::Error> {
    let row = sqlx::query("SELECT tried_at, delivered FROM audit_refusal WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    row.map(|row| {
        Ok(Notice {
            tried_at: row.try_get("tried_at")?,
            delivered: row.try_get("delivered")?,
        })
    })
    .transpose()
}

/// Tell the owner that the server does not start because its audit log is refused,
/// unless the database says that they were told within the day.
pub async fn tell_not_started(
    pool: &SqlitePool,
    notifier: &dyn Notifier,
    public_url: &Url,
    clock: &dyn Clock,
) {
    let last = stored_notice(pool).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "could not read when the owner was last told; telling them");
        None
    });
    if Notice::is_due(last, clock.now()) {
        let teller = Teller {
            pool,
            notifier,
            public_url,
            clock,
        };
        teller.tell("warden: not started, audit log refused").await;
    }
}

/// Whether the server that uses the database file `db` refused its log when it last
/// looked, read without changing it. A database from before this was stored says no.
///
/// # Errors
/// Why the database could not be read.
pub(crate) async fn is_refused_read_only(db: &Path) -> Result<bool, String> {
    let pool = store::open_read_only(db).await.map_err(|e| e.to_string())?;
    let refused = match store::has_table(&pool, "audit_refusal").await {
        Ok(true) => stored_notice(&pool).await.map(|notice| notice.is_some()),
        other => other,
    };
    pool.close().await;
    refused.map_err(|e| e.to_string())
}

impl Requests {
    /// Check the audit log, and tell the owner if it is refused: when that begins, and
    /// once a day while it lasts. Does nothing while an earlier call is still at it.
    pub async fn check_audit_log(&self) {
        let Ok(mut refusal) = self.log_refusal.try_lock() else {
            return;
        };
        match self.audit.check().await {
            Ok(()) => self.note_whole(&mut refusal).await,
            Err(e) if e.is_refusal() => {
                tracing::error!(error = %e, "the audit log is refused");
                self.note_refused(&mut refusal).await;
            }
            Err(e) => tracing::warn!(error = %e, "could not check the audit log"),
        }
    }

    async fn note_whole(&self, refusal: &mut Refusal) {
        if refusal.is_refused == Some(false) {
            return;
        }
        // What was delivered was about a refusal that is over.
        if let Some(last) = &mut refusal.last {
            last.delivered = false;
        }
        let cleared = sqlx::query("DELETE FROM audit_refusal")
            .execute(&self.pool)
            .await;
        refusal.is_refused = match cleared {
            Ok(_) => Some(false),
            Err(e) => {
                tracing::error!(error = %e, "could not store that the audit log is whole");
                None
            }
        };
    }

    async fn note_refused(&self, refusal: &mut Refusal) {
        let is_new = refusal.is_refused != Some(true);
        refusal.is_refused = Some(true);
        match refusal.last {
            Some(last) if !Notice::is_due(Some(last), self.clock.now()) => {
                if is_new {
                    store_notice(&self.pool, last).await;
                }
            }
            _ => {
                let teller = Teller {
                    pool: &self.pool,
                    notifier: self.notifier.as_ref(),
                    public_url: &self.public_url,
                    clock: self.clock.as_ref(),
                };
                refusal.last = Some(teller.tell("warden: audit log refused").await);
            }
        }
    }
}
