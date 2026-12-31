//! What the owner decides about the requests of one set together: reading them behind the
//! link of the set, approving some of them and denying the others in one transaction, and
//! denying all of them.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::{AgentName, CreateRequest, Fingerprint, GrantView, Id, Window};

use super::approve::{Approval, Prepared};
use super::automatic::{PreparedPermission, RulePlan};
use super::decide::same_ids;
use super::revocation::end_access;
use super::transition::detached;
use super::trimmed::Extent;
use super::{
    AuditOutcome, LinkHash, PendingView, RequestError, Requests, begin, commit_recorded, over_by,
    parse, sha256_hex,
};
use crate::approval::passkeys::Assertion;
use crate::approver::proof::{Approver, Proof};
use crate::audit::{AuditEvent, Log};

/// The requests of a set that still wait for the owner. There is at least one.
pub(crate) struct SetReview {
    pub id: Id,
    pub agent: AgentName,
    /// They expire together.
    pub expires_at: i64,
    /// In the order in which the agent asked.
    pub entries: Vec<SetEntry>,
}

/// One request of a set.
pub(crate) struct SetEntry {
    pub id: Id,
    /// `None` if it is damaged. The request then has no `view`, as without a `request`.
    pub fingerprint: Option<Fingerprint>,
    pub request: Option<CreateRequest>,
    /// What approving it would give, or why it cannot be approved now.
    pub view: Result<PendingView, String>,
}

/// Why a request whose row is damaged cannot be approved.
const DAMAGED: &str = "warden cannot read what is stored of this request";

/// Why nothing of a set can be approved whose rows do not all name the same agent.
const TWO_AGENTS: &str = "what is stored of these requests names more than one agent";

/// One request of a set that the owner approved.
pub(crate) struct Chosen {
    pub id: Id,
    pub gives: Gives,
}

/// What approving one request of a set gives its agent.
pub(crate) enum Gives {
    Grant {
        window: Window,
        grant: Box<GrantView>,
        /// The GitHub token grants that the page said approving ends.
        replaces: Vec<Id>,
        extent: Extent,
    },
    /// The rule for a permission that was asked for ahead.
    Rule(Box<RulePlan>),
}

/// An approval that was checked, and that the transaction of the set applies.
enum Next<'a> {
    Grant(Box<Prepared<'a>>),
    Rule(PreparedPermission<'a>),
}

impl Next<'_> {
    fn entries(&self, approver: &Approver) -> Vec<AuditEvent> {
        match self {
            Self::Grant(one) => one.entries(approver),
            Self::Rule(one) => one.entries(approver),
        }
    }
}

/// Why one request of a set cannot be approved while the others can, or `error` if that says
/// something about all of them.
fn why_unapprovable(error: RequestError) -> Result<String, RequestError> {
    match error {
        RequestError::UnknownTarget(_)
        | RequestError::UnknownSecret(_)
        | RequestError::TargetInvalid { .. }
        | RequestError::SecretInvalid { .. }
        | RequestError::Rejected(_) => Ok(error.to_string()),
        RequestError::UnreadableGrant(what) => {
            tracing::error!(error = %what, "refused beside an unreadable grant");
            Ok(what.as_str().to_owned())
        }
        RequestError::Encoding(_) | RequestError::Corrupt(_) => {
            tracing::error!(error = %error, "a request of a set cannot be read");
            Ok(DAMAGED.to_owned())
        }
        other => Err(other),
    }
}

/// The set of `rows`, from the first that names it readably.
fn set_of(rows: &[PgRow]) -> Result<Id, RequestError> {
    let mut read = rows.iter().map(|row| parse(row, "set_id"));
    let first = read.next().ok_or(RequestError::NotFound)?;
    first.or_else(|error| read.find_map(Result::ok).ok_or(error))
}

impl Requests {
    /// The requests behind the link of a set with `token`, each with the current policy of
    /// what it asks for.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if the token is unknown or none of its requests is pending;
    /// [`RequestError::Corrupt`] if an id is damaged, as nothing could then be said about that
    /// request, or if no row names the set; backend and storage failures.
    pub(crate) async fn set_for_token(&self, token: &str) -> Result<SetReview, RequestError> {
        let rows = sqlx::query(
            "SELECT id, set_id, agent, fingerprint, body, expires_at, \
                    accepts_partial = 1 AS partial, left_at IS NOT NULL AS is_left \
             FROM requests WHERE set_token_hash = $1 AND status = 'pending' AND expires_at > $2 \
             ORDER BY set_position",
        )
        .bind(sha256_hex(token))
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        let first = rows.first().ok_or(RequestError::NotFound)?;
        let agent = parse(first, "agent")?;
        let mut of_one_agent = true;
        for row in &rows {
            of_one_agent &= parse::<AgentName>(row, "agent").is_ok_and(|named| named == agent);
        }
        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            entries.push(self.set_entry(row, of_one_agent).await?);
        }
        Ok(SetReview {
            id: set_of(&rows)?,
            agent,
            expires_at: first.try_get("expires_at")?,
            entries,
        })
    }

    /// The request in `row`. A damaged one cannot be approved, which does not keep the owner
    /// from deciding the others. Unless the set is `of_one_agent`, none of it can: the page asks
    /// for one, and nothing says which of them made the set.
    async fn set_entry(&self, row: &PgRow, of_one_agent: bool) -> Result<SetEntry, RequestError> {
        let view = if of_one_agent {
            match self.view_of(row, None).await {
                Ok(view) => Ok(view),
                Err(error) => Err(why_unapprovable(error)?),
            }
        } else {
            Err(TWO_AGENTS.to_owned())
        };
        let body: &str = row.try_get("body")?;
        Ok(SetEntry {
            id: parse(row, "id")?,
            fingerprint: parse(row, "fingerprint").ok(),
            request: serde_json::from_str(body).ok(),
            view,
        })
    }

    /// Approve `chosen` for `agent`, whom the page named, and deny `left_out`, which together
    /// are every request behind the `link` of a set that still waits. All of it is one commit,
    /// with its audit entries, or nothing changes.
    ///
    /// # Errors
    /// Those of [`Requests::mark_approved`], for any of them; [`RequestError::AlreadyDecided`]
    /// if other requests wait behind the link than these; [`RequestError::ReplacedChanged`] if
    /// one of them is of another agent.
    pub(crate) async fn decide_set(
        &self,
        link: &LinkHash,
        agent: AgentName,
        chosen: Vec<Chosen>,
        left_out: Vec<Id>,
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        let link = link.clone();
        detached(&self.background, async move {
            this.decide_set_now(link.as_str(), &agent, &chosen, &left_out, assertion)
                .await
        })
        .await
    }

    async fn decide_set_now(
        &self,
        hash: &str,
        agent: &AgentName,
        chosen: &[Chosen],
        left_out: &[Id],
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let _change = self.recorded_change.lock().await;
        // Checked here so that a decision that cannot apply writes nothing; the updates in
        // the transaction check again.
        let decided: Vec<Id> = chosen
            .iter()
            .map(|one| &one.id)
            .chain(left_out)
            .cloned()
            .collect();
        self.check_waiting(hash, &decided, agent).await?;
        let mut ending = Vec::new();
        let mut prepared = Vec::with_capacity(chosen.len());
        for one in chosen {
            let id = one.id.clone();
            prepared.push(match &one.gives {
                Gives::Grant {
                    window,
                    grant,
                    replaces,
                    extent,
                } => {
                    let approval = Approval::new(*window, grant, replaces, extent)?;
                    let mut next = self
                        .prepare_approval(id, agent.clone(), hash, approval)
                        .await?;
                    next.leave_ended(&mut ending);
                    Next::Grant(Box::new(next))
                }
                Gives::Rule(plan) => Next::Rule(PreparedPermission::new(id, hash, plan)?),
            });
        }

        let (mut tx, enrolled, mut events) = Proof::from(assertion)
            .begin_recorded((&self.audit, &self.pool), &*self.clock, |approver| {
                let approved = prepared.iter().flat_map(|one| one.entries(approver));
                let denied = left_out.iter().map(|id| AuditEvent::Denied {
                    id: id.clone(),
                    app: None,
                });
                approved.chain(denied).collect()
            })
            .await?;
        let mut ended = Vec::with_capacity(prepared.len());
        let mut affected = Vec::new();
        for one in &prepared {
            ended.push(match one {
                Next::Grant(one) => self.apply_approval(&mut tx, &enrolled, one).await?,
                Next::Rule(one) => {
                    let now = self.clock.now();
                    affected.extend(one.apply(&mut tx, &enrolled, now, &mut events).await?);
                    Vec::new()
                }
            });
        }
        let now = self.clock.now();
        let denied = sqlx::query(
            "UPDATE requests SET status = 'denied', ended_by = 'owner', decided_at = $1 \
             WHERE id = ANY($2) AND set_token_hash = $3 AND status = 'pending' \
             AND expires_at > $1",
        )
        .bind(now)
        .bind(left_out.iter().map(Id::as_str).collect::<Vec<_>>())
        .bind(hash)
        .execute(&mut *tx)
        .await?;
        if usize::try_from(denied.rows_affected()) != Ok(left_out.len()) {
            return Err(RequestError::AlreadyDecided);
        }
        commit_recorded(&self.audit, tx, events).await?;

        self.end_rule_activity(affected);
        for (one, ended) in prepared.iter().zip(ended) {
            match one {
                Next::Grant(one) => self.publish_approved(ended, one),
                Next::Rule(one) => self.bus.publish(one.id()),
            }
        }
        for id in left_out {
            self.publish_ended(id);
        }
        Ok(())
    }

    /// Check that exactly `decided` wait behind the link of a set with the token hashed as
    /// `hash`, that they could be approved, and that each is of `agent`.
    async fn check_waiting(
        &self,
        hash: &str,
        decided: &[Id],
        agent: &AgentName,
    ) -> Result<(), RequestError> {
        let rows = sqlx::query(
            "SELECT id, agent FROM requests \
             WHERE set_token_hash = $1 AND status = 'pending' AND expires_at > $2 \
             AND EXISTS (SELECT 1 FROM agents \
                         WHERE agents.name = requests.agent AND agents.revoked_at IS NULL) \
             ORDER BY set_position",
        )
        .bind(hash)
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        let mut waiting: Vec<Id> = Vec::with_capacity(rows.len());
        for row in &rows {
            if parse::<AgentName>(row, "agent")? != *agent {
                return Err(RequestError::ReplacedChanged);
            }
            waiting.push(parse(row, "id")?);
        }
        if waiting.is_empty() || !same_ids(&waiting, decided) {
            return Err(RequestError::AlreadyDecided);
        }
        Ok(())
    }

    /// Which of `shown` are of the set with `token` and do not wait any more, in its order.
    ///
    /// # Errors
    /// [`RequestError::Corrupt`] if one of their ids is damaged; storage failures.
    pub(crate) async fn ended_of_set(
        &self,
        token: &str,
        shown: &[Id],
    ) -> Result<Vec<Id>, RequestError> {
        let rows = sqlx::query(
            "SELECT id FROM requests WHERE set_token_hash = $1 AND id = ANY($2) \
             AND (status <> 'pending' OR expires_at <= $3) ORDER BY set_position",
        )
        .bind(sha256_hex(token))
        .bind(shown.iter().map(Id::as_str).collect::<Vec<_>>())
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|row| parse(row, "id")).collect()
    }

    /// Deny every request that waits behind the link of a set with `token`, as
    /// [`Requests::deny`] does for one.
    ///
    /// # Errors
    /// [`RequestError::AlreadyDecided`] if none is pending any more.
    pub(crate) async fn deny_set(&self, token: &str) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let hash = sha256_hex(token);
        detached(&self.background, async move {
            end_access(&this.audit, |log| this.deny_set_once(log, &hash)).await
        })
        .await
    }

    async fn deny_set_once(&self, log: Log, hash: &str) -> Result<AuditOutcome, RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let rows = sqlx::query(
            "UPDATE requests SET status = 'denied', ended_by = 'owner', decided_at = $1 \
             WHERE set_token_hash = $2 AND status = 'pending' AND expires_at > $3 RETURNING id",
        )
        .bind(now)
        .bind(hash)
        .bind(over_by(now))
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            return Err(RequestError::AlreadyDecided);
        }
        let denied = rows
            .iter()
            .map(|row| parse(row, "id"))
            .collect::<Result<Vec<Id>, _>>()?;
        self.finish_denial(&log, tx, (&denied, None), now).await
    }
}
