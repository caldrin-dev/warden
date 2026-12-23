//! How a claimed step of a release ended: its audit entry, and the owner's notice when a
//! release is, or may be, public in a way nobody checked.
//!
//! The database keeps whether a claimed publish has its outcome. One that has none when
//! the broker starts was cut by a stop or a crash: the broker then records an outcome and
//! tells the owner.

use sqlx::sqlite::SqliteRow;
use sqlx::{Row as _, SqliteExecutor};
use warden_broker_proto::release::ReleaseGrant;
use warden_broker_proto::{AgentName, GrantAccess, Id};

use super::release_steps::{ActiveRelease, ReleaseStep};
use super::revocation::{StoredEntries, commit_with_entries};
use super::{RequestError, Requests, begin, parse};
use crate::audit::{AuditEvent, bounded_text};
use crate::notify::Doorbell;

/// What the owner is told when the broker broke off, or was stopped, before it compared a
/// release that it published.
const NOT_COMPARED: &str = "it could not be compared with what was checked";

/// What the owner is told of a publish that GitHub did not confirm.
const NO_ANSWER: &str = "The broker started to publish it and could not find out whether GitHub \
                         did. Check the release on GitHub before anyone installs it.";

/// What the owner is told of a publish that was under way when the broker stopped.
const CUT: &str = "The broker stopped while it was publishing it, so it does not know whether \
                   GitHub did. Check the release on GitHub before anyone installs it.";

/// What the database keeps of a claimed publish.
#[derive(Debug, Clone, Copy)]
enum Kept {
    /// The release has its entry as published, and is still to be compared.
    Published,
    /// The publish has its outcome: nothing is left to record or tell.
    Outcome,
}

impl Kept {
    /// Store this for `grant` at `now`. False if it was stored before.
    async fn store(
        self,
        database: impl SqliteExecutor<'_>,
        grant: &Id,
        now: i64,
    ) -> Result<bool, sqlx::Error> {
        let sql = match self {
            Self::Published => {
                "UPDATE release_steps SET publish_recorded_at = ? \
                 WHERE grant_id = ? AND publish_recorded_at IS NULL"
            }
            Self::Outcome => {
                "UPDATE release_steps SET publish_outcome_at = ? \
                 WHERE grant_id = ? AND publish_outcome_at IS NULL"
            }
        };
        let stored = sqlx::query(sql)
            .bind(now)
            .bind(grant.as_str())
            .execute(database)
            .await?;
        Ok(stored.rows_affected() > 0)
    }
}

/// What the owner is told about a release.
struct ReleaseNotice {
    /// Names the notice in the log and the audit log.
    kind: &'static str,
    title: String,
    message: String,
    /// The entry for the notice sent for a grant, through a channel.
    delivered: fn(Id, String) -> AuditEvent,
}

/// The entry and the notice for a release that was published unlike it was checked, for
/// the fixed `reason`.
fn published_changed(
    agent: &AgentName,
    grant_id: &Id,
    grant: &ReleaseGrant,
    reason: &'static str,
) -> (AuditEvent, ReleaseNotice) {
    let event = AuditEvent::ReleasePublishedChanged {
        grant_id: grant_id.clone(),
        agent: agent.clone(),
        repository: grant.repository.clone(),
        tag: grant.tag.clone(),
        reason: reason.to_owned(),
    };
    let notice = ReleaseNotice {
        kind: "changed release notice",
        title: format!(
            "warden: {} {} was published unlike it was checked",
            grant.repository, grant.tag
        ),
        message: format!(
            "The broker published it, then found that {reason}. Check the release on \
             GitHub before anyone installs it."
        ),
        delivered: |grant_id, channel| AuditEvent::ReleasePublishedChangedNotified {
            grant_id,
            channel,
        },
    };
    (event, notice)
}

/// The entry and the notice, which says `message`, for a release that may be public.
fn publish_unconfirmed(
    agent: &AgentName,
    grant_id: &Id,
    grant: &ReleaseGrant,
    message: &'static str,
) -> (AuditEvent, ReleaseNotice) {
    let event = AuditEvent::ReleasePublishUnconfirmed {
        grant_id: grant_id.clone(),
        agent: agent.clone(),
        repository: grant.repository.clone(),
        tag: grant.tag.clone(),
    };
    let notice = ReleaseNotice {
        kind: "unconfirmed publish notice",
        title: format!(
            "warden: {} {} may have been published",
            grant.repository, grant.tag
        ),
        message: message.to_owned(),
        delivered: |grant_id, channel| AuditEvent::ReleasePublishUnconfirmedNotified {
            grant_id,
            channel,
        },
    };
    (event, notice)
}

/// A claimed publish without an outcome, whose grant may have ended since.
struct CutPublish {
    grant_id: Id,
    agent: AgentName,
    grant: ReleaseGrant,
    /// Whether the release has its entry as published.
    is_published: bool,
}

impl CutPublish {
    fn read(row: &SqliteRow) -> Result<Self, RequestError> {
        let view: String = row.try_get("view")?;
        let GrantAccess::Release(grant) = super::stored_view(&view)?.access else {
            return Err(RequestError::Corrupt(
                "release grant changed kind".to_owned(),
            ));
        };
        Ok(Self {
            grant_id: parse(row, "grant_id")?,
            agent: parse(row, "agent")?,
            grant,
            is_published: row.try_get("is_published")?,
        })
    }
}

impl Requests {
    /// Record that the release of `release` was published. Whether the audit log has the
    /// entry: the release is public either way.
    pub(crate) async fn release_published(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
    ) -> bool {
        let grant = release.grant();
        let event = AuditEvent::ReleasePublished {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
        };
        self.record_end(release.grant_id(), Some(Kept::Published), event)
            .await
    }

    /// Keep that the release of `release`, recorded as published, is as it was checked.
    pub(crate) async fn release_compared(&self, release: &ActiveRelease) {
        self.keep(release.grant_id(), Kept::Outcome).await;
    }

    /// Record that `step` of `release`, which was claimed, ended for the fixed `reason`
    /// without its usual entry. Nothing here fails the caller: the step is over.
    pub(crate) async fn release_step_failed(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
        step: ReleaseStep,
        reason: &'static str,
    ) {
        let grant = release.grant();
        let event = AuditEvent::ReleaseStepFailed {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
            step: step.name().to_owned(),
            reason: reason.to_owned(),
        };
        let keeps = (step == ReleaseStep::Publish).then_some(Kept::Outcome);
        self.record_end(release.grant_id(), keeps, event).await;
    }

    /// Record that the release of `release` was published unlike it was checked,
    /// for the fixed `reason`, and tell the owner. Nothing here fails the caller:
    /// the release is published whatever happens to the entry or the notice.
    pub(crate) async fn release_published_changed(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
        reason: &'static str,
    ) {
        let (event, notice) = published_changed(agent, release.grant_id(), release.grant(), reason);
        self.record_and_tell(release.grant_id(), event, notice)
            .await;
    }

    /// [`Requests::release_published_changed`], for a release that the broker published
    /// and could not compare before it broke off.
    pub(crate) async fn release_not_compared(&self, agent: &AgentName, release: &ActiveRelease) {
        self.release_published_changed(agent, release, NOT_COMPARED)
            .await;
    }

    /// Record that the release of `release` may have been published, which the broker
    /// could not find out, and tell the owner. Nothing here fails the caller.
    pub(crate) async fn release_publish_unconfirmed(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
    ) {
        let (event, notice) =
            publish_unconfirmed(agent, release.grant_id(), release.grant(), NO_ANSWER);
        self.record_and_tell(release.grant_id(), event, notice)
            .await;
    }

    /// Tell the owner of each publish that was cut before it had an outcome, and record
    /// one, in the background. Call this once per start, before agents are served: a
    /// publish that is running has no outcome either.
    pub async fn report_cut_publishes(&self) {
        let found = sqlx::query(
            "SELECT s.grant_id, s.publish_recorded_at IS NOT NULL AS is_published, \
             g.agent, g.view \
             FROM release_steps s JOIN grants g ON g.id = s.grant_id \
             WHERE s.publish_claimed_at IS NOT NULL AND s.publish_outcome_at IS NULL",
        )
        .fetch_all(&self.pool)
        .await;
        let rows = match found {
            Ok(rows) => rows,
            Err(e) => {
                tracing::error!(error = %e, "could not look for release publishes that were cut");
                return;
            }
        };
        for row in &rows {
            match CutPublish::read(row) {
                Ok(cut) => {
                    tracing::warn!(agent = %cut.agent, grant = %cut.grant_id, "a release publish was cut before its outcome was recorded");
                    let this = self.clone();
                    self.background
                        .spawn(async move { this.report_cut(cut).await });
                }
                Err(e) => {
                    tracing::error!(error = %e, "could not read a release publish that was cut");
                }
            }
        }
    }

    /// Tell the owner of `cut`, then store its outcome together with its entries. A stop
    /// in between leaves it without an outcome, so the next start tells the owner again
    /// rather than never. The entries wait in the database if the log takes none.
    async fn report_cut(&self, cut: CutPublish) {
        let CutPublish {
            grant_id,
            agent,
            grant,
            is_published,
        } = cut;
        let (event, notice) = if is_published {
            published_changed(&agent, &grant_id, &grant, NOT_COMPARED)
        } else {
            publish_unconfirmed(&agent, &grant_id, &grant, CUT)
        };
        let mut events = vec![event];
        events.extend(self.ring_for(&grant_id, notice).await);
        let now = self.clock.now();
        let stored = async {
            let mut tx = begin(&self.pool).await?;
            if !Kept::Outcome.store(&mut *tx, &grant_id, now).await? {
                return Ok(StoredEntries::default());
            }
            commit_with_entries(tx, events, now).await
        };
        match stored.await {
            Ok(entries) => {
                self.settle_entries(&entries).await;
            }
            Err(e) => {
                tracing::error!(grant = %grant_id, error = %e, "could not record a release publish that was cut; the next start tries again");
            }
        }
    }

    /// Write `event`, which says how a claimed step of `grant` ended, and store that the
    /// database `keeps` it. Whether the log took it in time: otherwise the entry waits in
    /// the database, and one the log takes too late is there twice.
    async fn record_end(&self, grant: &Id, keeps: Option<Kept>, event: AuditEvent) -> bool {
        let appending = self.audit.append(event.clone());
        let cause = match tokio::time::timeout(self.write_wait().await, appending).await {
            Ok(Ok(())) => {
                if let Some(kept) = keeps {
                    self.keep(grant, kept).await;
                }
                return true;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the audit log did not answer in time".to_owned(),
        };
        tracing::error!(grant = %grant, cause, "how a release step ended is not in the audit log yet");
        let now = self.clock.now();
        let stored = async {
            let mut tx = begin(&self.pool).await?;
            if let Some(kept) = keeps {
                kept.store(&mut *tx, grant, now).await?;
            }
            commit_with_entries(tx, vec![event], now).await
        };
        if let Err(e) = stored.await {
            tracing::error!(grant = %grant, error = %e, "how a release step ended is not on record");
        }
        false
    }

    /// Store that `grant` has `kept`. If this fails, the next start tells the owner of a
    /// publish whose outcome is known.
    async fn keep(&self, grant: &Id, kept: Kept) {
        if let Err(e) = kept.store(&self.pool, grant, self.clock.now()).await {
            tracing::error!(grant = %grant, ?kept, error = %e, "could not store that a publish is recorded");
        }
    }

    /// Record `event`, then send `notice` without waiting for it, whatever became of
    /// the entry.
    async fn record_and_tell(&self, grant: &Id, event: AuditEvent, notice: ReleaseNotice) {
        self.record_end(grant, Some(Kept::Outcome), event).await;
        let this = self.clone();
        let grant = grant.clone();
        self.background.spawn(async move {
            if let Some(told) = this.ring_for(&grant, notice).await
                && let Err(e) = this.audit.append(told).await
            {
                tracing::error!(grant = %grant, error = %e, "could not audit a release notice");
            }
        });
    }

    /// Send `notice` about `grant`. The entry that says what became of it, if it could be
    /// sent at all.
    async fn ring_for(&self, grant: &Id, notice: ReleaseNotice) -> Option<AuditEvent> {
        let ReleaseNotice {
            kind,
            title,
            message,
            delivered,
        } = notice;
        let mut url = self.public_url.clone();
        let Ok(mut path) = url.path_segments_mut() else {
            tracing::error!(kind, "public URL cannot be a base; not sending the notice");
            return None;
        };
        path.pop_if_empty().push("grants");
        drop(path);
        let bell = Doorbell {
            title,
            message,
            url,
        };
        Some(match self.notifier.ring(&bell).await {
            Ok(channel) => delivered(grant.clone(), channel.to_owned()),
            Err(e) => {
                tracing::warn!(grant = %grant, error = %e, kind, "a release notice failed");
                AuditEvent::Error {
                    context: kind.to_owned(),
                    message: bounded_text(format!("grant {grant}: {e}")),
                }
            }
        })
    }
}
