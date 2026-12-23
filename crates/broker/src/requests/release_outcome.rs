//! How a claimed step of a release ended: its audit entry, and the owner's notice when a
//! release is, or may be, public in a way nobody checked.
//!
//! The entry is stored in the database first, as for a change that ends access, together
//! with what it settles about a publish. Then the log has a limited time to take it. So
//! the log can neither hold up the step nor lose how it ended.
//!
//! The database keeps whether a claimed publish has its outcome, and whether the owner is
//! still to be told of it. A publish without an outcome when the broker starts was cut by
//! a stop or a crash: the broker then records one. It sends the notices that are left.

use sqlx::sqlite::SqliteRow;
use sqlx::{Row as _, SqliteExecutor};
use warden_broker_proto::release::ReleaseGrant;
use warden_broker_proto::{AgentName, GrantAccess, Id};

use super::release_steps::{ActiveRelease, ReleaseStep};
use super::revocation::commit_with_entries;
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
enum Kept<'a> {
    /// The release has its entry as published, and is still to be compared.
    Published,
    /// The publish has its outcome, and the owner need not be told.
    Settled,
    /// The publish has this outcome, and the owner is still to be told.
    Untold(&'a AuditEvent),
    /// The owner was told of the outcome.
    Told,
}

impl Kept<'_> {
    /// Store this for `grant` at `now`. The first outcome stays.
    async fn store(
        self,
        database: impl SqliteExecutor<'_>,
        grant: &Id,
        now: i64,
    ) -> Result<(), RequestError> {
        let query = match self {
            Self::Published => sqlx::query(
                "UPDATE release_steps SET publish_recorded_at = ? \
                 WHERE grant_id = ? AND publish_recorded_at IS NULL",
            )
            .bind(now),
            Self::Settled => sqlx::query(
                "UPDATE release_steps SET publish_outcome_at = ? \
                 WHERE grant_id = ? AND publish_outcome_at IS NULL",
            )
            .bind(now),
            Self::Untold(outcome) => sqlx::query(
                "UPDATE release_steps SET publish_outcome_at = ?, publish_untold = ? \
                 WHERE grant_id = ? AND publish_outcome_at IS NULL",
            )
            .bind(now)
            .bind(serde_json::to_string(outcome)?),
            Self::Told => {
                sqlx::query("UPDATE release_steps SET publish_untold = NULL WHERE grant_id = ?")
            }
        };
        query.bind(grant.as_str()).execute(database).await?;
        Ok(())
    }
}

/// What the owner is told about the release of a grant.
struct ReleaseNotice {
    grant_id: Id,
    /// Names the notice in the log and the audit log.
    kind: &'static str,
    title: String,
    message: String,
    /// The entry for the notice sent for a grant, through a channel.
    delivered: fn(Id, String) -> AuditEvent,
}

impl ReleaseNotice {
    /// The notice of `outcome`, or `None` for an outcome that the owner is not told of. It
    /// says `unconfirmed` of a release that may be public.
    fn of(outcome: &AuditEvent, unconfirmed: &'static str) -> Option<Self> {
        match outcome {
            AuditEvent::ReleasePublishedChanged {
                grant_id,
                repository,
                tag,
                reason,
                ..
            } => Some(Self {
                grant_id: grant_id.clone(),
                kind: "changed release notice",
                title: format!("warden: {repository} {tag} was published unlike it was checked"),
                message: format!(
                    "The broker published it, then found that {reason}. Check the release on \
                     GitHub before anyone installs it."
                ),
                delivered: |grant_id, channel| AuditEvent::ReleasePublishedChangedNotified {
                    grant_id,
                    channel,
                },
            }),
            AuditEvent::ReleasePublishUnconfirmed {
                grant_id,
                repository,
                tag,
                ..
            } => Some(Self {
                grant_id: grant_id.clone(),
                kind: "unconfirmed publish notice",
                title: format!("warden: {repository} {tag} may have been published"),
                message: unconfirmed.to_owned(),
                delivered: |grant_id, channel| AuditEvent::ReleasePublishUnconfirmedNotified {
                    grant_id,
                    channel,
                },
            }),
            _ => None,
        }
    }
}

/// The entry for a release that was published unlike it was checked, for the fixed
/// `reason`.
fn published_changed(
    agent: &AgentName,
    grant_id: &Id,
    grant: &ReleaseGrant,
    reason: &'static str,
) -> AuditEvent {
    AuditEvent::ReleasePublishedChanged {
        grant_id: grant_id.clone(),
        agent: agent.clone(),
        repository: grant.repository.clone(),
        tag: grant.tag.clone(),
        reason: reason.to_owned(),
    }
}

/// The entry for a release that may be public.
fn publish_unconfirmed(agent: &AgentName, grant_id: &Id, grant: &ReleaseGrant) -> AuditEvent {
    AuditEvent::ReleasePublishUnconfirmed {
        grant_id: grant_id.clone(),
        agent: agent.clone(),
        repository: grant.repository.clone(),
        tag: grant.tag.clone(),
    }
}

/// What a stop or a crash left undone about a claimed publish, whose grant may have ended
/// since.
enum LeftPublish {
    /// It has no outcome: this one is to be recorded, and the owner told.
    Cut { grant_id: Id, outcome: AuditEvent },
    /// Its outcome is recorded, and the owner is still to be told.
    Untold(ReleaseNotice),
}

impl LeftPublish {
    fn read(row: &SqliteRow) -> Result<Self, RequestError> {
        if let Some(untold) = row.try_get::<Option<String>, _>("publish_untold")? {
            return ReleaseNotice::of(&serde_json::from_str(&untold)?, NO_ANSWER)
                .map(Self::Untold)
                .ok_or_else(|| {
                    RequestError::Corrupt("a publish outcome has no notice".to_owned())
                });
        }
        let view: String = row.try_get("view")?;
        let GrantAccess::Release(grant) = super::stored_view(&view)?.access else {
            return Err(RequestError::Corrupt(
                "release grant changed kind".to_owned(),
            ));
        };
        let grant_id = parse(row, "grant_id")?;
        let agent = parse(row, "agent")?;
        let outcome = if row.try_get("is_published")? {
            published_changed(&agent, &grant_id, &grant, NOT_COMPARED)
        } else {
            publish_unconfirmed(&agent, &grant_id, &grant)
        };
        Ok(Self::Cut { grant_id, outcome })
    }
}

impl Requests {
    /// Record that the tag of `release` was created, as the tag object `object`. Whether
    /// that is on record, in the log or waiting for it in the database.
    pub(crate) async fn release_tag_created(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
        object: String,
    ) -> bool {
        let grant = release.grant();
        let event = AuditEvent::ReleaseTagCreated {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
            commit: grant.commit.clone(),
            object,
        };
        self.record_end(release.grant_id(), None, &event).await
    }

    /// Record that the manifest `name` with the digest `sha256` was signed and attached to
    /// the draft of `release`. Whether that is on record, as for
    /// [`Requests::release_tag_created`].
    pub(crate) async fn release_manifest_signed(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
        name: String,
        sha256: String,
    ) -> bool {
        let grant = release.grant();
        let event = AuditEvent::ReleaseManifestSigned {
            grant_id: release.grant_id().clone(),
            agent: agent.clone(),
            repository: grant.repository.clone(),
            tag: grant.tag.clone(),
            name,
            sha256,
        };
        self.record_end(release.grant_id(), None, &event).await
    }

    /// Record that the release of `release` was published. Whether that is on record, as
    /// for [`Requests::release_tag_created`]: the release is public either way.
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
        self.record_end(release.grant_id(), Some(Kept::Published), &event)
            .await
    }

    /// Keep that the release of `release`, recorded as published, is as it was checked.
    pub(crate) async fn release_compared(&self, release: &ActiveRelease) {
        self.keep(release.grant_id(), Kept::Settled).await;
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
        let keeps = (step == ReleaseStep::Publish).then_some(Kept::Settled);
        self.record_end(release.grant_id(), keeps, &event).await;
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
        let outcome = published_changed(agent, release.grant_id(), release.grant(), reason);
        self.record_and_tell(release.grant_id(), &outcome, NO_ANSWER)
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
        let outcome = publish_unconfirmed(agent, release.grant_id(), release.grant());
        self.record_and_tell(release.grant_id(), &outcome, NO_ANSWER)
            .await;
    }

    /// Record an outcome for each publish that was cut before it had one, and tell the
    /// owner of it and of each outcome whose notice was cut, in the background. Call this
    /// once per start, before agents are served: a publish that is running has no outcome
    /// either.
    pub async fn report_cut_publishes(&self) {
        let found = sqlx::query(
            "SELECT s.grant_id, s.publish_recorded_at IS NOT NULL AS is_published, \
             s.publish_untold, g.agent, g.view \
             FROM release_steps s JOIN grants g ON g.id = s.grant_id \
             WHERE (s.publish_claimed_at IS NOT NULL AND s.publish_outcome_at IS NULL) \
             OR s.publish_untold IS NOT NULL",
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
            let this = self.clone();
            match LeftPublish::read(row) {
                Ok(LeftPublish::Cut { grant_id, outcome }) => {
                    tracing::warn!(grant = %grant_id, "a release publish was cut before its outcome was recorded");
                    self.background.spawn(async move {
                        this.record_and_tell(&grant_id, &outcome, CUT).await;
                    });
                }
                Ok(LeftPublish::Untold(notice)) => {
                    tracing::warn!(grant = %notice.grant_id, "the owner was not told how a release publish ended");
                    self.background
                        .spawn(async move { this.tell(notice).await });
                }
                Err(e) => {
                    tracing::error!(error = %e, "could not read a release publish that was cut");
                }
            }
        }
    }

    /// Record `event`, which says how a claimed step of `grant` ended, and store that the
    /// database `keeps` it. Whether it is on record: in the log, or in the database, where
    /// it waits for a log that did not take it in time.
    ///
    /// Only an entry that the database cannot store goes straight to the log.
    async fn record_end(&self, grant: &Id, keeps: Option<Kept<'_>>, event: &AuditEvent) -> bool {
        let now = self.clock.now();
        let stored = async {
            let mut tx = begin(&self.pool).await?;
            if let Some(kept) = keeps {
                kept.store(&mut *tx, grant, now).await?;
            }
            commit_with_entries(tx, vec![event.clone()], now).await
        };
        match stored.await {
            Ok(entries) => {
                self.settle_entries(&entries).await;
                return true;
            }
            Err(e) => {
                tracing::error!(grant = %grant, error = %e, "could not store how a release step ended; writing it to the log");
            }
        }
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
        tracing::error!(grant = %grant, cause, "how a release step ended is not on record");
        false
    }

    /// Store that `grant` has `kept`. If this fails, the next start tells the owner of a
    /// publish whose outcome is known.
    async fn keep(&self, grant: &Id, kept: Kept<'_>) {
        if let Err(e) = kept.store(&self.pool, grant, self.clock.now()).await {
            tracing::error!(grant = %grant, error = %e, "could not store that a publish is recorded");
        }
    }

    /// Record `outcome` of the publish of `grant`, then send its notice without waiting for
    /// it, whatever became of the entry. The notice says `unconfirmed` of a release that may
    /// be public.
    async fn record_and_tell(&self, grant: &Id, outcome: &AuditEvent, unconfirmed: &'static str) {
        self.record_end(grant, Some(Kept::Untold(outcome)), outcome)
            .await;
        if let Some(notice) = ReleaseNotice::of(outcome, unconfirmed) {
            let this = self.clone();
            self.background
                .spawn(async move { this.tell(notice).await });
        }
    }

    /// Send `notice`, then record what became of it. A stop in between leaves it as not
    /// sent, so the next start tells the owner again rather than never.
    async fn tell(&self, notice: ReleaseNotice) {
        let grant = notice.grant_id.clone();
        if let Some(told) = self.ring_for(notice).await {
            self.record_end(&grant, Some(Kept::Told), &told).await;
        }
    }

    /// Send `notice`. The entry that says what became of it, if it could be sent at all.
    async fn ring_for(&self, notice: ReleaseNotice) -> Option<AuditEvent> {
        let ReleaseNotice {
            grant_id,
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
            Ok(channel) => delivered(grant_id, channel.to_owned()),
            Err(e) => {
                tracing::warn!(grant = %grant_id, error = %e, kind, "a release notice failed");
                AuditEvent::Error {
                    context: kind.to_owned(),
                    message: bounded_text(format!("grant {grant_id}: {e}")),
                }
            }
        })
    }
}
