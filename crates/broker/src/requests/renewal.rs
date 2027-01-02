//! Grants an agent renews, commit signing and GitHub tokens. Approving a new commit
//! signing grant ends the one it replaces, in the same transaction, so that revoking
//! the grant on the owner's screen really does stop that agent's access; a GitHub
//! token grant replaces only the grants it shares a repository with
//! (`github_overlap`).
//!
//! They last days, so the owner hears before one ends, and renews it from the grants
//! page with one passkey approval.

use sqlx::PgConnection;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use url::Url;
use warden_broker_proto::github_permissions::Permission;
use warden_broker_proto::github_token::GrantScope;
use warden_broker_proto::{
    Access, AgentName, CreateRequest, GithubTokenAccess, Goal, GrantAccess, Id, Window,
};

use super::decide::{Ending, check_recorded, end_grants};
use super::github_permissions::{extras_slot, grant_extras, snapshot, validate_snapshot};
use super::github_scope::{Resolution, resolution_of};
use super::grants::access_field;
use super::insert::Attached;
use super::transition::detached;
use super::trimmed::never_granted;
use super::{RequestError, Requests, Scope, Unused, approval_token, begin, parse, stored_view};
use crate::audit::{AuditEvent, bounded_text};
use crate::github_app;
use crate::notify::Doorbell;

/// Recorded as `by` for a grant ended by approving its replacement.
const RENEWED: &str = "renewed";

/// The owner hears at most this long before a grant ends, in seconds, and sooner
/// only for a grant so short that a quarter of it is less.
const NOTICE_SECS: i64 = 3 * 86_400;

/// Least time between tries to tell the owner about one grant, in seconds.
const NOTICE_RETRY_SECS: i64 = 3600;

/// Grants of every [`OneAtATime`] kind ending soon at `?1`, whose owner was not told
/// yet and was not tried since `?2`. It passes over one that is not JSON, which must not
/// keep the owner from hearing about the others.
const ENDING_SOON: &str = concat!(
    "SELECT id, agent, not_after, view, ",
    access_field!("view", "kind"),
    " AS kind FROM grants WHERE not_after > $1 AND revoked_at IS NULL \
         AND NOT EXISTS (SELECT 1 FROM automatic_decisions d WHERE d.grant_id = grants.id AND d.reused = 0) \
         AND (",
    access_field!("view", "kind"),
    " = 'commit_signing' OR (",
    access_field!("view", "kind"),
    " = 'github_token' AND ",
    access_field!("view", "repositories[0]"),
    " IS NOT NULL)) AND not_after - $1 <= LEAST($3, window_secs / 4) \
         AND renewal_noticed_at IS NULL \
         AND (renewal_notice_tried_at IS NULL OR renewal_notice_tried_at <= $2)"
);

/// A kind of grant an agent holds one of at a time, and that can be renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OneAtATime {
    CommitSigning,
    GithubToken,
}

impl OneAtATime {
    /// The kind of `access`, or `None` for a kind an agent may hold any number of.
    const fn of(access: &GrantAccess) -> Option<Self> {
        match access {
            GrantAccess::CommitSigning(_) => Some(Self::CommitSigning),
            GrantAccess::GithubToken(_) => Some(Self::GithubToken),
            GrantAccess::Ssh(_)
            | GrantAccess::Relay(_)
            | GrantAccess::Api(_)
            | GrantAccess::Release(_) => None,
        }
    }

    /// The kind stored as `kind` in a grant's view, if it is one of these.
    fn stored(kind: &str) -> Option<Self> {
        match kind {
            "commit_signing" => Some(Self::CommitSigning),
            "github_token" => Some(Self::GithubToken),
            _ => None,
        }
    }

    /// How a grant's view stores this kind; also the end of its requests' dedupe slot.
    const fn kind(self) -> &'static str {
        match self {
            Self::CommitSigning => "commit_signing",
            Self::GithubToken => "github_token",
        }
    }

    /// What its requests are about in the audit log, as `create` writes it.
    const fn subject(self) -> &'static str {
        match self {
            Self::CommitSigning => "commit signing",
            Self::GithubToken => "github token",
        }
    }

    /// What the owner calls it, in notices and logs.
    const fn name(self) -> &'static str {
        match self {
            Self::CommitSigning => "commit signing",
            Self::GithubToken => "GitHub token",
        }
    }

    /// The doorbell telling the owner that `agent`'s grant ends in `left`. It names
    /// the agent and, for a GitHub token, the repositories the owner approved; no other
    /// text the agent wrote. `unused` says for how long nobody used it, and whether it
    /// ends for that before `left` is over.
    fn notice(
        self,
        agent: &AgentName,
        scope: Option<&GrantScope>,
        left: &str,
        unused: Option<Unused>,
        url: Url,
    ) -> Doorbell {
        let unused = unused.map_or_else(String::new, |u| format!(" {}", u.said()));
        let without = match self {
            Self::CommitSigning => "this agent's commits fail once it ends",
            Self::GithubToken => {
                "this agent's next git or gh call to GitHub asks you again once it ends"
            }
        };
        Doorbell {
            title: format!("warden: {} for {agent} ends soon", self.name()),
            message: match scope {
                Some(scope) => format!(
                    "{} for {} ends in {left}.{unused} Renewing takes one passkey approval; \
                     without it, {without}.",
                    self.name(),
                    scope.names()
                ),
                None => format!(
                    "It ends in {left}.{unused} Renewing takes one passkey approval; without it, \
                     {without}."
                ),
            },
            url,
        }
    }

    fn notified(self, grant_id: Id, channel: String) -> AuditEvent {
        match self {
            Self::CommitSigning => AuditEvent::CommitSigningRenewalNotified { grant_id, channel },
            Self::GithubToken => AuditEvent::GithubTokenRenewalNotified { grant_id, channel },
        }
    }
}

/// Whether the owner can renew a grant of `access`, and hears before it ends: the
/// kinds an agent holds one of at a time. A GitHub token grant from before grants were
/// scoped has ended and names no repository to renew. The grants page and the renewal
/// handler both ask this.
#[must_use]
pub(crate) fn renewable(access: &GrantAccess) -> bool {
    match access {
        GrantAccess::GithubToken(grant) => {
            grant.scheduled.is_none() && !grant.repositories.is_legacy()
        }
        other => OneAtATime::of(other).is_some(),
    }
}

/// The stored kind of the grants `access` replaces when approved by kind, or `None`
/// for a kind an agent may hold any number of. GitHub tokens are not replaced by
/// kind but by the repositories they share (`github_overlap`).
pub(super) fn replaced_kind(access: &GrantAccess) -> Option<&'static str> {
    match OneAtATime::of(access) {
        Some(OneAtATime::CommitSigning) => Some(OneAtATime::CommitSigning.kind()),
        Some(OneAtATime::GithubToken) | None => None,
    }
}

/// Refuse while an active grant of `agent` cannot be read, whatever its kind seems to be:
/// that can be damaged too. Passed over, it could let a use fall to a grant that gives
/// more, or a new grant go beside it. Only `agent` is refused, until the grant ends or the
/// owner revokes it.
///
/// # Errors
/// [`RequestError::UnreadableGrant`]; storage failures.
pub(super) async fn refuse_unreadable(
    conn: &mut PgConnection,
    agent: &AgentName,
    now: i64,
) -> Result<(), RequestError> {
    let rows = sqlx::query(
        "SELECT id, view FROM grants WHERE agent = $1 AND revoked_at IS NULL AND not_after > $2",
    )
    .bind(agent.as_str())
    .bind(now)
    .fetch_all(conn)
    .await?;
    let unreadable = rows.iter().find(|row| {
        !row.try_get::<String, _>("view")
            .is_ok_and(|view| stored_view(&view).is_ok())
    });
    unreadable.map_or(Ok(()), |row| Err(unreadable_grant(row, agent)))
}

/// The refusal for the active grant of `agent` in `row`, which has its `id`.
fn unreadable_grant(row: &PgRow, agent: &AgentName) -> RequestError {
    RequestError::UnreadableGrant(match parse::<Id>(row, "id") {
        Ok(id) => format!(
            "Active grant {id} of {agent} cannot be read. Nothing was done. Revoke it on Access first."
        ),
        Err(_) => format!(
            "An active grant of {agent} cannot be read, nor its id. Nothing was done. \
             Access says how to end it."
        ),
    })
}

/// Refuse the active GitHub token grant of `agent` in `row`, which has the columns of
/// `snapshot!` and its `id`, unless it is what its approval says. A grant whose approval
/// cannot be read is refused as one that cannot be read itself.
///
/// # Errors
/// [`RequestError::UnreadableGrant`]; what is wrong with it is logged only.
pub(super) fn refuse_unapproved(row: &PgRow, agent: &AgentName) -> Result<(), RequestError> {
    validate_snapshot(row).map_err(|e| {
        tracing::error!(error = %e, "a GitHub grant is not what its approval says");
        unreadable_grant(row, agent)
    })
}

/// End the other active grants of `kind` of `agent` at `now`, in `tx`, which also
/// stores `kept`, the grant replacing them. Returns their requests. They must be
/// exactly `recorded`, the ones the approval wrote its entries for.
///
/// # Errors
/// [`RequestError::Rejected`] when they are not; storage failures.
pub(super) async fn end_renewed(
    tx: &mut crate::requests::WriteTx,
    agent: &AgentName,
    kept: &Id,
    kind: &str,
    recorded: &[Id],
    now: i64,
) -> Result<Vec<Id>, RequestError> {
    let grants = sqlx::query(
        "SELECT id, request_id FROM grants \
                 WHERE agent = $1 AND id != $2 AND revoked_at IS NULL AND not_after > $3 \
                 AND json_extract(view, '$.access.kind') = $4",
    )
    .bind(agent.as_str())
    .bind(kept.as_str())
    .bind(now)
    .bind(kind)
    .fetch_all(&mut **tx)
    .await?
    .iter()
    .map(Ending::of)
    .collect::<Result<Vec<Ending>, _>>()?;
    check_recorded(&grants, recorded)?;
    end_grants(tx, grants, "renewed", now).await
}

impl Requests {
    /// `agent`'s active grants of `kind`, longest lasting first: not revoked and not
    /// past their end, as read by every use of a grant and every replacement of one.
    /// Rows of `id`, `not_before`, `not_after`, `window_secs`, `view` and `counted_unused`,
    /// whether its unused time is being counted.
    ///
    /// # Errors
    /// Storage failures; [`RequestError::UnreadableGrant`] while any active grant of `agent`
    /// cannot be read (see [`refuse_unreadable`]), or one of these is not what its approval
    /// says (see [`refuse_unapproved`]).
    pub(super) async fn active_rows(
        &self,
        agent: &AgentName,
        kind: &str,
    ) -> Result<Vec<PgRow>, RequestError> {
        let now = self.clock.now();
        refuse_unreadable(&mut *self.pool.acquire().await?, agent, now).await?;
        let rows = sqlx::query(concat!(snapshot!(),
            "id, not_before, not_after, window_secs, view, unused_from IS NOT NULL AS counted_unused, \
                         (SELECT dedupe_key FROM requests WHERE requests.id = grants.request_id) AS request_slot FROM grants \
                         WHERE agent = $1 AND revoked_at IS NULL AND not_after > $2 \
                         AND json_extract(view, '$.access.kind') = $3 \
                         ORDER BY not_after DESC, id"
        ))
        .bind(agent.as_str())
        .bind(now)
        .bind(kind)
        .fetch_all(&self.pool)
        .await?;
        if kind == "github_token" {
            for row in &rows {
                refuse_unapproved(row, agent)?;
            }
        }
        Ok(rows)
    }

    /// The entries for ending the active grants of `kind` that a new grant of
    /// `agent` replaces. Written with the approval, before anything changes.
    pub(super) async fn renewal_events(
        &self,
        agent: &AgentName,
        kind: &str,
    ) -> Result<Vec<AuditEvent>, RequestError> {
        self.active_rows(agent, kind)
            .await?
            .iter()
            .map(|row| {
                Ok(AuditEvent::GrantRevoked {
                    grant_id: parse(row, "id")?,
                    by: RENEWED.to_owned(),
                })
            })
            .collect()
    }

    /// Start renewing grant `grant_id`, a commit signing or GitHub token grant, for
    /// the owner: a request of its agent for the same length, or as long as the server
    /// now allows, with an approval link the owner goes on to approve with a passkey.
    /// If that agent already has a request of that kind waiting, there can be only
    /// one, so this opens it instead, with the goal and window its agent gave: the
    /// approval page shows them, and the owner chooses the window there either way.
    /// Rings nobody, as the owner is the one asking. Returns the request and its link.
    /// Nothing is granted by this, and the grant keeps working until the approval.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if no such grant is active or it is of a kind that
    /// cannot be renewed, [`RequestError::Rejected`] if the broker no longer holds the
    /// key or App it needs, what [`Requests::create`] returns when a request cannot be
    /// made.
    pub async fn renew_grant(&self, grant_id: &Id) -> Result<(Id, Url), RequestError> {
        let row = sqlx::query(concat!(
            snapshot!(),
            "agent, window_secs, view, json_extract(view, '$.access.kind') AS kind \
                         FROM grants WHERE id = $1 AND revoked_at IS NULL AND not_after > $2 \
                         AND (json_extract(view, '$.access.kind') != 'github_token' \
                              OR json_array_length(view, '$.access.repositories') > 0)"
        ))
        .bind(grant_id.as_str())
        .bind(self.clock.now())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        let stored: Option<String> = row.try_get("kind")?;
        let kind = stored
            .as_deref()
            .and_then(OneAtATime::stored)
            .ok_or(RequestError::NotFound)?;
        let agent: AgentName = parse(&row, "agent")?;
        let secs: i64 = row.try_get("window_secs")?;
        let window = Window::from_secs(secs)
            .map_err(|_| RequestError::Corrupt(format!("invalid {} window", kind.name())))?;
        // Check the signing key here. GitHub renewals check the selected App
        // when resolving the grant's current repository names below.
        if kind == OneAtATime::CommitSigning {
            self.approvable_commit_signing_policy().await?;
        }
        let renewing = renewing_scope(&row, kind)?;
        let access = match &renewing {
            Some(scope) => {
                // The agent's extras ride along, so that the renewal keeps them.
                let extras = grant_extras(&row)?;
                Access::GithubToken(
                    GithubTokenAccess::new(
                        scope.list().iter().map(|r| r.name.clone()).collect(),
                        None,
                        extras,
                    )
                    .map_err(|_| RequestError::Corrupt("a grant's repositories".to_owned()))?,
                )
            }
            None => Access::CommitSigning {},
        };
        let left_out = never_granted(&row)?;
        let req = CreateRequest {
            goal: renewal_goal(kind, renewing.as_ref())?,
            access,
            window,
            session: None,
            link: None,
        };
        let this = self.clone();
        detached(&self.background, async move {
            this.create_renewal(&agent, kind, req, renewing, &left_out)
                .await
        })
        .await
    }

    async fn create_renewal(
        &self,
        agent: &AgentName,
        kind: OneAtATime,
        req: CreateRequest,
        renewing: Option<GrantScope>,
        left_out: &[Permission],
    ) -> Result<(Id, Url), RequestError> {
        let dedupe_key = match &req.access {
            Access::GithubToken(github) => format!(
                "{agent}|{}|{}|{}",
                kind.kind(),
                github.slot(),
                extras_slot(github.extra_permissions.as_ref())
            ),
            _ => format!("{agent}|{}", kind.kind()),
        };
        self.expire_due(Scope::Dedupe(dedupe_key.clone())).await?;
        if let Some(existing) = self.pending_in_slot(&dedupe_key).await? {
            // The request already there may hold no resolution yet (the agent's own, not
            // yet opened, or a renewal whose row was not written): without one the page
            // resolves by name, and a repository recreated under it would be taken for
            // the grant's. The first stored answer wins.
            if let Some(scope) = &renewing
                && self.stored_resolution(&existing.id).await?.is_none()
            {
                let resolution = self.current_names(scope).await?;
                self.record_resolution(&existing.id, resolution).await?;
            }
            let link = self.replace_link(&existing.id).await?;
            return Ok((existing.id, link));
        }
        // Asked before the request is stored, so that an outage leaves nothing behind;
        // stored with the request, as what the owner sees on the page (the names are the
        // grant's, the ids are what the grant covers).
        let resolution = match &renewing {
            Some(scope) => Some(self.current_names(scope).await?),
            None => None,
        };
        let permissions = self.renewal_permissions(&req.access, left_out).await?;
        let token = approval_token()?;
        let link = self.approval_link(&token)?;
        let change = self.recorded_change.lock().await;
        let created = self
            .insert(
                agent,
                &req,
                &renewal_subject(kind, &req.access),
                &dedupe_key,
                &token,
                Attached {
                    release: None,
                    resolution: resolution.as_ref(),
                    permissions: permissions.as_ref(),
                    place: None,
                    by_owner: true,
                    app: None,
                    // No client waits for it that could refuse the grant.
                    accepts_partial: true,
                    call: None,
                    sent: None,
                },
            )
            .await;
        drop(change);
        // Not recorded if a limit refuses it: the owner asked, not the agent, and is told
        // on the page.
        let created = created?;
        Ok((created.id, link))
    }

    /// What the repositories of `scope` are called on GitHub now, with the name the
    /// grant has for any that changed. Nothing is stored.
    async fn current_names(&self, scope: &GrantScope) -> Result<Resolution, RequestError> {
        let owner = scope
            .list()
            .first()
            .ok_or(RequestError::NotFound)?
            .name
            .owner();
        if scope
            .list()
            .iter()
            .any(|r| !owner.eq_ignore_ascii_case(r.name.owner()))
        {
            return Err(RequestError::Corrupt("mixed GitHub owners".into()));
        }
        let app = self.backend.github_app(owner).await?;
        let ids: Vec<u64> = scope.list().iter().map(|r| r.id).collect();
        let answer = github_app::current_names(&self.github, &app, &ids, self.clock.now()).await;
        let resolution = resolution_of(answer, Some(scope))?;
        if let Resolution::Resolved(repos) = &resolution
            && repos
                .iter()
                .any(|r| !owner.eq_ignore_ascii_case(r.name.owner()))
        {
            return Err(RequestError::Rejected(
                "repository changed owner; request a new grant".into(),
            ));
        }
        Ok(resolution)
    }

    /// Tell the owner about every commit signing and GitHub token grant about to end.
    /// A grant is told about once, and a failed try is repeated once an hour. The
    /// notice names the agent and nothing it wrote, and links to the grants page,
    /// where renewing takes one passkey approval. Failures are logged and never stop
    /// anything.
    pub async fn notify_ending_grants(&self) {
        let now = self.clock.now();
        let due = sqlx::query(ENDING_SOON)
            .bind(now)
            .bind(now - NOTICE_RETRY_SECS)
            .bind(NOTICE_SECS)
            .fetch_all(&self.pool)
            .await;
        let due = match due {
            Ok(due) => due,
            Err(e) => {
                tracing::error!(error = %e, "could not read which grants end soon");
                return;
            }
        };
        for row in &due {
            if let Err(e) = self.notify_ending(row, now).await {
                tracing::error!(error = %e, "could not tell the owner a grant ends soon");
            }
        }
    }

    async fn notify_ending(&self, row: &PgRow, now: i64) -> Result<(), RequestError> {
        let grant_id: Id = parse(row, "id")?;
        let agent: AgentName = parse(row, "agent")?;
        let not_after: i64 = row.try_get("not_after")?;
        let stored: String = row.try_get("kind")?;
        let kind = OneAtATime::stored(&stored).ok_or(RequestError::Internal(
            "a grant ending soon has another kind",
        ))?;
        // Claimed first, so that a sweep that overlaps this one does not ring too.
        let mut tx = begin(&self.pool).await?;
        let claimed = sqlx::query(
            "UPDATE grants SET renewal_notice_tried_at = $1 WHERE id = $2 \
                         AND renewal_noticed_at IS NULL \
                         AND (renewal_notice_tried_at IS NULL OR renewal_notice_tried_at <= $3)",
        )
        .bind(now)
        .bind(grant_id.as_str())
        .bind(now - NOTICE_RETRY_SECS)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        if claimed == 0 {
            return Ok(());
        }
        let mut url = self.public_url.clone();
        url.path_segments_mut()
            .map_err(|()| RequestError::Internal("public URL cannot be a base"))?
            .pop_if_empty()
            .push("grants");
        let scope = renewing_scope(row, kind)?;
        let unused = match kind {
            OneAtATime::CommitSigning => None,
            OneAtATime::GithubToken => self.unused_grants().await.get(&grant_id).copied(),
        };
        let left = time_left(not_after - now);
        let bell = kind.notice(&agent, scope.as_ref(), &left, unused, url);
        match self.notifier.ring(&bell).await {
            Ok(channel) => {
                sqlx::query("UPDATE grants SET renewal_noticed_at = $1 WHERE id = $2")
                    .bind(now)
                    .bind(grant_id.as_str())
                    .execute(&self.pool)
                    .await?;
                self.audit
                    .append_late(kind.notified(grant_id, channel.to_owned()))
                    .await;
            }
            Err(e) => {
                tracing::warn!(grant = %grant_id, error = %e, "renewal notice failed");
                self.audit
                    .append_late(AuditEvent::Error {
                        context: format!("{} renewal notice", kind.name()),
                        message: bounded_text(format!("grant {grant_id}: {e}")),
                    })
                    .await;
            }
        }
        Ok(())
    }
}

/// The repositories of the GitHub token grant in `row` (with a `view`) being renewed;
/// `None` for another kind.
fn renewing_scope(row: &PgRow, kind: OneAtATime) -> Result<Option<GrantScope>, RequestError> {
    if kind != OneAtATime::GithubToken {
        return Ok(None);
    }
    let view: String = row.try_get("view")?;
    let view = stored_view(&view)?;
    let renewable = renewable(&view.access);
    match view.access {
        GrantAccess::GithubToken(grant) if renewable => Ok(Some(grant.repositories)),
        // A grant that cannot be renewed (one that names no repository has ended).
        GrantAccess::GithubToken(_) => Err(RequestError::NotFound),
        _ => Err(RequestError::Corrupt(
            "GitHub token grant changed kind".to_owned(),
        )),
    }
}

/// `Renew GitHub token for <names>`, or for how many when the names do not fit a goal.
fn renewal_goal(kind: OneAtATime, renewing: Option<&GrantScope>) -> Result<Goal, RequestError> {
    let mut goal = format!("Renew {}", kind.name());
    if let Some(scope) = renewing {
        let names: Vec<&str> = scope.list().iter().map(|r| r.name.as_str()).collect();
        goal = format!("{goal} for {}", names.join(", "));
        if Goal::try_from(goal.clone()).is_err() {
            goal = format!("Renew {} for {} repositories", kind.name(), names.len());
        }
    }
    Goal::try_from(goal).map_err(|_| RequestError::Internal("the renewal goal is not valid"))
}

/// What a renewal is about in the audit log, as `create` writes it.
fn renewal_subject(kind: OneAtATime, access: &Access) -> String {
    match access {
        Access::GithubToken(github) => {
            let names: Vec<&str> = github
                .repositories
                .iter()
                .map(warden_broker_proto::release::RepoName::as_str)
                .collect();
            format!("{} for {}", kind.subject(), names.join(", "))
        }
        _ => kind.subject().to_owned(),
    }
}

/// `secs` for the owner: `3 days`, `1 day`, `5 hours`, `less than an hour`.
fn time_left(secs: i64) -> String {
    match secs {
        ..3600 => "less than an hour".to_owned(),
        3600..7200 => "1 hour".to_owned(),
        7200..86_400 => format!("{} hours", secs / 3600),
        86_400..172_800 => "1 day".to_owned(),
        _ => format!("{} days", secs / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::{ENDING_SOON, OneAtATime, time_left};

    #[test]
    fn time_left_reads_as_people_say_it() {
        assert_eq!(time_left(59), "less than an hour");
        assert_eq!(time_left(3600), "1 hour");
        assert_eq!(time_left(7200), "2 hours");
        assert_eq!(time_left(86_400), "1 day");
        assert_eq!(time_left(3 * 86_400), "3 days");
    }

    #[test]
    fn every_kind_held_one_at_a_time_is_told_about_and_read_back() {
        for kind in [OneAtATime::CommitSigning, OneAtATime::GithubToken] {
            assert!(
                ENDING_SOON.contains(&format!("'{}'", kind.kind())),
                "{kind:?}"
            );
            assert_eq!(OneAtATime::stored(kind.kind()), Some(kind));
        }
    }
}
