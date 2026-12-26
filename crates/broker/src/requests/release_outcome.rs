//! How a claimed step of a release ended: its audit entry, and the owner's notice when a
//! release is, or may be, public in a way nobody checked.
//!
//! The entry is stored in the database first, as for a change that ends access, together
//! with what it settles about a publish. Then the log has a limited time to take it. So
//! the log can neither hold up the step nor lose how it ended.
//!
//! The database keeps whether a claimed publish has its outcome, and whether the owner is
//! still to be told of it. A publish without an outcome when the broker starts was cut by
//! a stop or a crash: the broker then records one. A notice is kept until a channel takes
//! it: it is sent again at the next start, and by the sweep an hour after the last try.
//! It names the release only if the outcome and the grant agree on which that is.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sqlx::postgres::PgRow;
use sqlx::{PgExecutor, Row as _};
use warden_broker_proto::release::ReleaseGrant;
use warden_broker_proto::{AgentName, GrantAccess, Id};

use super::release_steps::{ActiveRelease, ReleaseStep};
use super::revocation::{StoredEntries, end_access, try_commit_ending};
use super::{RequestError, Requests, begin, parse};
use crate::audit::{AuditEvent, Keep, KnownEntry, Log, bounded_text};
use crate::notify::Doorbell;

/// How long after a notice that no channel took it is tried again, in seconds.
const NOTICE_RETRY_SECS: i64 = 3600;

/// Why a published release counts as unlike it was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublishChange {
    /// Its tag name is another.
    TagName,
    /// The manifest or its signature differs or is missing.
    Files,
    /// The tag is another object, or gone.
    Tag,
    /// The tag could not be read.
    TagUnreadable,
    /// The broker broke off, or was stopped, before it compared the release.
    NotCompared,
}

impl PublishChange {
    const ALL: [Self; 5] = [
        Self::TagName,
        Self::Files,
        Self::Tag,
        Self::TagUnreadable,
        Self::NotCompared,
    ];

    /// What the owner is told and the audit log keeps. Fixed: nothing GitHub said.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::TagName => "its tag name is not the one approved",
            Self::Files => "its manifest or signature is not the one signed",
            Self::Tag => "its tag is not the one checked",
            Self::TagUnreadable => "its tag could not be read back",
            Self::NotCompared => "it could not be compared with what was checked",
        }
    }
}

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
    /// The publish has this outcome, and the owner is still to be told. The first try
    /// comes at once.
    Untold(&'a AuditEvent),
    /// No channel took the notice, which has its audit entry. The owner is still to be
    /// told.
    NotTaken,
    /// A channel took the notice of the outcome.
    Told,
}

impl Kept<'_> {
    /// Store this for `grant` at `now`. The first outcome stays.
    async fn store(
        self,
        database: impl PgExecutor<'_>,
        grant: &Id,
        now: i64,
    ) -> Result<(), RequestError> {
        let query = match self {
            Self::Published => sqlx::query(
                "UPDATE release_steps SET publish_recorded_at = $1 \
                                 WHERE grant_id = $2 AND publish_recorded_at IS NULL",
            )
            .bind(now),
            Self::Settled => sqlx::query(
                "UPDATE release_steps SET publish_outcome_at = $1 \
                                 WHERE grant_id = $2 AND publish_outcome_at IS NULL",
            )
            .bind(now),
            Self::Untold(outcome) => sqlx::query(
                "UPDATE release_steps SET publish_outcome_at = $1, publish_untold = $2, \
                                 publish_notice_tried_at = $1 \
                                 WHERE grant_id = $3 AND publish_outcome_at IS NULL",
            )
            .bind(now)
            .bind(serde_json::to_string(outcome)?),
            Self::NotTaken => sqlx::query(
                "UPDATE release_steps SET publish_notice_failed_at = $1 WHERE grant_id = $2",
            )
            .bind(now),
            Self::Told => {
                sqlx::query("UPDATE release_steps SET publish_untold = NULL WHERE grant_id = $1")
            }
        };
        query.bind(grant.as_str()).execute(database).await?;
        Ok(())
    }
}

/// The grants whose release notice is being sent. Kept in memory only: after a restart,
/// none is.
#[derive(Debug, Clone, Default)]
pub(super) struct NoticesUnderWay(Arc<Mutex<HashSet<Id>>>);

impl NoticesUnderWay {
    fn grants(&self) -> MutexGuard<'_, HashSet<Id>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count the notice of `grant` as being sent until what is returned is dropped. `None`
    /// if it is being sent already.
    fn start(&self, grant: &Id) -> Option<Sending> {
        let is_first = self.grants().insert(grant.clone());
        is_first.then(|| Sending {
            grant_id: grant.clone(),
            under_way: self.clone(),
        })
    }
}

/// The notice of a grant is being sent until this is dropped.
#[derive(Debug)]
struct Sending {
    grant_id: Id,
    under_way: NoticesUnderWay,
}

impl Drop for Sending {
    fn drop(&mut self) {
        self.under_way.grants().remove(&self.grant_id);
    }
}

/// Why the owner is not told which release a notice is about.
#[derive(Debug, Clone, Copy)]
enum Doubt {
    /// What is stored of the outcome or of its grant cannot be read, or is not what the
    /// broker writes.
    Unreadable,
    /// The outcome names another repository or tag than its grant.
    OtherRelease,
}

impl Doubt {
    /// What the owner and the log are told. Fixed: nothing of what is stored.
    const fn reason(self) -> &'static str {
        match self {
            Self::Unreadable => "the broker cannot read what it kept about it",
            Self::OtherRelease => {
                "what the broker kept about it names another release than the grant"
            }
        }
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
    /// Whether an earlier try failed and has its audit entry.
    has_failed: bool,
}

impl ReleaseNotice {
    /// The notice of `outcome`, or `None` for an outcome that the owner is not told of, or
    /// with a reason that is not one of [`PublishChange`]. It says `unconfirmed` of a
    /// release that may be public.
    fn of(outcome: &AuditEvent, unconfirmed: &'static str) -> Option<Self> {
        match outcome {
            AuditEvent::ReleasePublishedChanged {
                grant_id,
                repository,
                tag,
                reason,
                ..
            } => {
                let reason = PublishChange::ALL
                    .map(PublishChange::reason)
                    .into_iter()
                    .find(|known| known == reason)?;
                Some(Self {
                    grant_id: grant_id.clone(),
                    kind: "changed release notice",
                    title: format!(
                        "warden: {repository} {tag} was published unlike it was checked"
                    ),
                    message: format!(
                        "The broker published it, then found that {reason}. Check the release \
                         on GitHub before anyone installs it."
                    ),
                    delivered: |grant_id, channel| AuditEvent::ReleasePublishedChangedNotified {
                        grant_id,
                        channel,
                    },
                    has_failed: false,
                })
            }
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
                has_failed: false,
            }),
            _ => None,
        }
    }

    /// The notice of the release of `grant_id` when there is `doubt` about which it is. It
    /// repeats nothing of what is stored.
    fn in_doubt(grant_id: Id, doubt: Doubt) -> Self {
        let reason = doubt.reason();
        Self {
            kind: "unreadable release notice",
            title: "warden: a release may need checking".to_owned(),
            message: format!(
                "It was published, or may have been, under grant {grant_id}, and {reason}. Look \
                 for that grant in the audit log, and check the release on GitHub before anyone \
                 installs it."
            ),
            delivered: |grant_id, channel| AuditEvent::ReleasePublishUnconfirmedNotified {
                grant_id,
                channel,
            },
            has_failed: false,
            grant_id,
        }
    }

    /// The notice that `row` still holds for its grant.
    ///
    /// # Errors
    /// When the row does not even name a grant.
    fn untold(row: &PgRow) -> Result<Self, RequestError> {
        let grant_id: Id = parse(row, "grant_id")?;
        let has_failed = row.try_get("has_failed")?;
        let notice = Self::kept(row, &grant_id).unwrap_or_else(|doubt| {
            tracing::error!(grant = %grant_id, reason = doubt.reason(), "it is in doubt which release a notice is about; telling the owner so");
            Self::in_doubt(grant_id, doubt)
        });
        Ok(Self {
            has_failed,
            ..notice
        })
    }

    /// The notice of the outcome that `row` keeps, if that outcome is one of the release
    /// that `grant_id` was approved for.
    fn kept(row: &PgRow, grant_id: &Id) -> Result<Self, Doubt> {
        // A value that is not text cannot be read either.
        let outcome: AuditEvent = row
            .try_get::<String, _>("publish_untold")
            .ok()
            .and_then(|untold| serde_json::from_str(&untold).ok())
            .ok_or(Doubt::Unreadable)?;
        let notice = Self::of(&outcome, NO_ANSWER)
            .filter(|notice| notice.grant_id == *grant_id)
            .ok_or(Doubt::Unreadable)?;
        let grant = approved_release(row, grant_id).map_err(|e| {
            tracing::error!(grant = %grant_id, error = %e, "could not read the grant of a release publish");
            Doubt::Unreadable
        })?;
        match &outcome {
            AuditEvent::ReleasePublishedChanged {
                repository, tag, ..
            }
            | AuditEvent::ReleasePublishUnconfirmed {
                repository, tag, ..
            } if grant.repository.matches(repository) && grant.tag == *tag => Ok(notice),
            _ => Err(Doubt::OtherRelease),
        }
    }
}

/// The entry for a release that was published unlike it was checked.
fn published_changed(
    agent: &AgentName,
    grant_id: &Id,
    grant: &ReleaseGrant,
    change: PublishChange,
) -> AuditEvent {
    AuditEvent::ReleasePublishedChanged {
        grant_id: grant_id.clone(),
        agent: agent.clone(),
        repository: grant.repository.clone(),
        tag: grant.tag.clone(),
        reason: change.reason().to_owned(),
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

/// What was approved under `grant_id`, from the `view` in `row`. The grant may have ended
/// since.
fn approved_release(row: &PgRow, grant_id: &Id) -> Result<ReleaseGrant, RequestError> {
    let view: String = row.try_get("view")?;
    let view = super::stored_view(&view)?;
    if view.grant_id != *grant_id {
        return Err(RequestError::Corrupt(
            "release grant names another grant".to_owned(),
        ));
    }
    match view.access {
        GrantAccess::Release(grant) => Ok(grant),
        _ => Err(RequestError::Corrupt(
            "release grant changed kind".to_owned(),
        )),
    }
}

/// The outcome to record for the publish of `grant_id` in `row`, which was cut before it
/// had one.
fn cut_outcome(row: &PgRow, grant_id: &Id) -> Result<AuditEvent, RequestError> {
    let grant = approved_release(row, grant_id)?;
    let agent = parse(row, "agent")?;
    Ok(if row.try_get("is_published")? {
        published_changed(&agent, grant_id, &grant, PublishChange::NotCompared)
    } else {
        publish_unconfirmed(&agent, grant_id, &grant)
    })
}

/// The outcome to record for a publish of `grant_id` that was cut, when the row does not
/// say of which release.
fn cut_unreadable(grant_id: &Id) -> AuditEvent {
    AuditEvent::Error {
        context: "cut release publish".to_owned(),
        message: format!(
            "grant {grant_id}: the broker stopped while it was publishing a release, which may \
             be public, and cannot read what is stored of the grant"
        ),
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

    /// Record that `step` of `release`, which was claimed, ended for `reason`, which
    /// quotes nothing GitHub said, without its usual entry. Nothing here fails the caller:
    /// the step is over.
    pub(crate) async fn release_step_failed(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
        step: ReleaseStep,
        reason: &str,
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

    /// Record that the release of `release` was published unlike it was checked, and how,
    /// and tell the owner. Nothing here fails the caller: the release is published whatever
    /// happens to the entry or the notice.
    pub(crate) async fn release_published_changed(
        &self,
        agent: &AgentName,
        release: &ActiveRelease,
        change: PublishChange,
    ) {
        let outcome = published_changed(agent, release.grant_id(), release.grant(), change);
        self.record_and_tell(release.grant_id(), &outcome, NO_ANSWER)
            .await;
    }

    /// [`Requests::release_published_changed`], for a release that the broker published
    /// and could not compare before it broke off.
    pub(crate) async fn release_not_compared(&self, agent: &AgentName, release: &ActiveRelease) {
        self.release_published_changed(agent, release, PublishChange::NotCompared)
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
    /// owner of it and of each outcome whose notice no channel took, in the background. Call
    /// this once per start, before agents are served and the sweep runs: a publish that is
    /// running has no outcome either.
    pub async fn report_cut_publishes(&self) {
        // First, as an outcome recorded below has its own first try.
        self.tell_untold(0).await;
        let found = sqlx::query(
            "SELECT s.grant_id, s.publish_recorded_at IS NOT NULL AS is_published, \
             g.agent, g.view FROM release_steps s JOIN grants g ON g.id = s.grant_id \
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
            let grant_id: Id = match parse(row, "grant_id") {
                Ok(grant_id) => grant_id,
                Err(e) => {
                    tracing::error!(error = %e, "could not read which release publish was cut");
                    continue;
                }
            };
            tracing::warn!(grant = %grant_id, "a release publish was cut before its outcome was recorded");
            let outcome = cut_outcome(row, &grant_id).unwrap_or_else(|e| {
                tracing::error!(grant = %grant_id, error = %e, "could not read a release publish that was cut; telling the owner without it");
                cut_unreadable(&grant_id)
            });
            let this = self.clone();
            self.background.spawn(async move {
                this.record_and_tell(&grant_id, &outcome, CUT).await;
            });
        }
    }

    /// Tell the owner, in the background, of each release publish whose notice no channel
    /// has taken, once an hour at most for each. The sweep calls this. While the clock is
    /// unusable its time stands still, so each is then tried once, and again as soon as the
    /// clock is repaired.
    pub async fn retry_release_notices(&self) {
        self.tell_untold(NOTICE_RETRY_SECS).await;
    }

    /// Send the notices that [`Requests::untold_notices`] gives for `every`.
    async fn tell_untold(&self, every: i64) {
        for (notice, sending) in self.untold_notices(every).await {
            tracing::warn!(grant = %notice.grant_id, "the owner was not told how a release publish ended; telling them now");
            self.tell_in_background(notice, Some(sending));
        }
    }

    /// Send `notice` on a task of its own: one that is slow, or panics, holds back no other.
    /// It counts as being sent, by `sending`, until what became of it is stored.
    fn tell_in_background(&self, notice: ReleaseNotice, sending: Option<Sending>) {
        let this = self.clone();
        self.background.spawn(async move {
            let _sending = sending;
            this.tell(notice).await;
        });
    }

    /// The notices that are still to be sent, are not being sent, and were last tried
    /// `every` seconds ago or more. This counts as a try of each. A clock set back does not
    /// hold one up.
    async fn untold_notices(&self, every: i64) -> Vec<(ReleaseNotice, Sending)> {
        let now = self.clock.now();
        let claimed = async {
            let mut tx = begin(&self.pool).await?;
            let rows = sqlx::query(
                "UPDATE release_steps SET publish_notice_tried_at = $1 \
                                 WHERE publish_untold IS NOT NULL AND (publish_notice_tried_at IS NULL \
                                 OR publish_notice_tried_at <= $2 OR publish_notice_tried_at > $1) \
                                 RETURNING grant_id, publish_untold, \
                                 publish_notice_failed_at IS NOT NULL AS has_failed, \
                                 (SELECT g.view FROM grants g WHERE g.id = release_steps.grant_id) AS view",
            )
            .bind(now)
            .bind(now.saturating_sub(every))
            .fetch_all(&mut *tx)
            .await?;
            // Before the commit: until then, a notice that is being sent cannot store that a
            // channel took it, so it still counts as being sent here.
            let due = rows
                .iter()
                .filter_map(|row| match ReleaseNotice::untold(row) {
                    Ok(notice) => {
                        let sending = self.notices_under_way.start(&notice.grant_id)?;
                        Some((notice, sending))
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "could not read which release the owner is to be told of");
                        None
                    }
                })
                .collect();
            tx.commit().await?;
            Ok::<_, RequestError>(due)
        };
        claimed.await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "could not look for release notices to send");
            Vec::new()
        })
    }

    /// Record `event`, which says how a claimed step of `grant` ended, and store that the
    /// database `keeps` it. Whether it is on record: in the log, or in the database, where
    /// it waits for a log that did not take it in time.
    ///
    /// Only an entry that cannot be stored to wait goes straight to the log. That is in the
    /// same database, so it helps when only that store failed. When nothing can be written,
    /// the server's log has the entry.
    async fn record_end(&self, grant: &Id, keeps: Option<Kept<'_>>, event: &AuditEvent) -> bool {
        let attempted = Mutex::new(None);
        let stored = end_access(&self.audit, |log| {
            self.record_end_once(log, grant, keeps, event, &attempted)
        });
        match stored.await {
            Ok(entries) => {
                self.settle_entries(&entries).await;
                return true;
            }
            Err(e) => {
                tracing::error!(grant = %grant, error = %e, "could not store how a release step ended; recording it by itself");
            }
        }
        let attempted = attempted
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let recording = self
            .audit
            .record_ended(event.clone(), attempted, Keep::Always);
        let is_recorded = tokio::time::timeout(self.write_wait().await, recording)
            .await
            .unwrap_or(false);
        if is_recorded && let Some(kept) = keeps {
            self.keep(grant, kept).await;
        }
        if !is_recorded {
            tracing::error!(grant = %grant, ?event, "how a release step ended is not on record yet");
        }
        is_recorded
    }

    async fn record_end_once(
        &self,
        log: Log,
        grant: &Id,
        keeps: Option<Kept<'_>>,
        event: &AuditEvent,
        attempted: &Mutex<Option<KnownEntry>>,
    ) -> Result<StoredEntries, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        if let Some(kept) = keeps {
            kept.store(&mut *tx, grant, now).await?;
        }
        let ended = try_commit_ending(&log, tx, vec![event.clone()], now).await;
        ended.map_err(|failed| {
            *attempted.lock().unwrap_or_else(PoisonError::into_inner) = failed.attempted;
            failed.error.into()
        })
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
    /// be public. An outcome that names no release gives one that says so.
    async fn record_and_tell(&self, grant: &Id, outcome: &AuditEvent, unconfirmed: &'static str) {
        // Before the database keeps the notice, from where the sweep would send it too.
        let sending = self.notices_under_way.start(grant);
        self.record_end(grant, Some(Kept::Untold(outcome)), outcome)
            .await;
        let notice = ReleaseNotice::of(outcome, unconfirmed)
            .unwrap_or_else(|| ReleaseNotice::in_doubt(grant.clone(), Doubt::Unreadable));
        self.tell_in_background(notice, sending);
    }

    /// Send `notice`, then record what became of it. It stays to be sent unless a channel
    /// took it, so a stop in between makes the next start tell the owner again rather than
    /// never. Only the first failure gets an audit entry: the channels can be out for long.
    async fn tell(&self, notice: ReleaseNotice) {
        let ReleaseNotice {
            grant_id,
            kind,
            title,
            message,
            delivered,
            has_failed,
        } = notice;
        let mut url = self.public_url.clone();
        let Ok(mut path) = url.path_segments_mut() else {
            tracing::error!(kind, "public URL cannot be a base; not sending the notice");
            return;
        };
        path.pop_if_empty().push("grants");
        drop(path);
        let bell = Doorbell {
            title,
            message,
            url,
        };
        match self.notifier.ring(&bell).await {
            Ok(channel) => {
                let told = delivered(grant_id.clone(), channel.to_owned());
                self.record_end(&grant_id, Some(Kept::Told), &told).await;
            }
            Err(e) => {
                tracing::warn!(grant = %grant_id, error = %e, kind, "a release notice failed; if the database keeps it, it is sent again later");
                if !has_failed {
                    let failed = AuditEvent::Error {
                        context: kind.to_owned(),
                        message: bounded_text(format!("grant {grant_id}: {e}")),
                    };
                    self.record_end(&grant_id, Some(Kept::NotTaken), &failed)
                        .await;
                }
            }
        }
    }
}
