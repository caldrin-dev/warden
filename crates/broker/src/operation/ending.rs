//! What ends an approved operation before its time: its owner, its agent, the end of its
//! launch, of its agent or of the rule that approved it, a new key of its agent, or a restart of
//! the broker. The ledger keeps which, and the audit log has an entry for each operation that was
//! ended.

use sqlx::{PgConnection, Row as _, postgres::PgRow};
use warden_broker_proto::{
    AgentName, Id,
    operation::{Operation, Principal},
};

use super::{
    Error, Ledger, Tx, approver_over, ended_unsent, entry, lease_over, principal, role_over,
    steps_left,
};
use crate::audit::{AuditEvent, Log};
use crate::requests::launches::Ending;
use crate::requests::passes::{Passes, end_passes};
use crate::requests::revocation::{commit_ending, end_access};
use crate::requests::{RequestError, begin, is_unusable, over_by, parse};

/// Who or what ended a request that waited, or stopped an approved operation, in the words of
/// the database, the audit log, the API and History.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndedBy {
    Owner,
    Agent,
    LaunchClosed,
    /// Its launcher did not renew the lease of its launch.
    LaunchNotRenewed,
    AgentRevoked,
    BrokerRestarted,
    /// The command that asked stopped waiting: nobody listened any more, or the tool closed the
    /// connection that its launcher held for it.
    CallerTimeout,
    /// The automatic approval rule behind it was paused, removed, changed or put in review.
    /// Never ends a request that waits, as no rule approved that one.
    Rule,
    /// Its agent got another key, which stopped the automatic approval rule behind it. Never
    /// ends a request that waits.
    KeyChanged,
    /// Another call by the same nonce was approved, and the ledger takes each nonce once. Only ends a
    /// request of a trusted app.
    NonceUsed,
    /// The owner did not answer in time.
    NoAnswer,
    /// The owner could not be told of the request.
    NotNotified,
    /// It asked for a GitHub token of every repository, as earlier versions could.
    NoRepositories,
    /// The approved call was not sent in time. Never stored: the time alone says it.
    NotSent,
    /// The provider refused warden's own login or setup, so the approved call was never sent.
    LoginRefused,
    /// One of warden's checks refused the approved call of a trusted app, or one to AWS, right before
    /// it was sent, or warden could not prepare it, so it was never sent.
    NotPrepared,
    /// The approver device or the passkey that approved the call of a trusted app was removed before
    /// the call was sent.
    ApproverRemoved,
}

impl EndedBy {
    /// Each of them. [`Self::of`] finds only what is here.
    pub(crate) const ALL: [Self; 17] = [
        Self::Owner,
        Self::Agent,
        Self::LaunchClosed,
        Self::LaunchNotRenewed,
        Self::AgentRevoked,
        Self::BrokerRestarted,
        Self::CallerTimeout,
        Self::Rule,
        Self::KeyChanged,
        Self::NonceUsed,
        Self::NoAnswer,
        Self::NotNotified,
        Self::NoRepositories,
        Self::NotSent,
        Self::LoginRefused,
        Self::NotPrepared,
        Self::ApproverRemoved,
    ];

    /// The one that `word` names.
    pub(crate) fn of(word: &str) -> Result<Self, RequestError> {
        let mut all = Self::ALL.into_iter();
        all.find(|by| by.as_str() == word)
            .ok_or_else(|| RequestError::Corrupt("unknown cause of an end".to_owned()))
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Agent => "agent",
            Self::LaunchClosed => "launch closed",
            Self::LaunchNotRenewed => "launch not renewed",
            Self::AgentRevoked => "agent revoked",
            Self::BrokerRestarted => "broker restarted",
            Self::CallerTimeout => "caller timeout",
            Self::Rule => "automatic approval rule stopped",
            Self::KeyChanged => "agent key changed",
            Self::NonceUsed => "nonce used",
            Self::NoAnswer => "no answer",
            Self::NotNotified => "not notified",
            Self::NoRepositories => "no repositories named",
            Self::NotSent => "not sent in time",
            Self::LoginRefused => "login refused",
            Self::NotPrepared => "not prepared",
            Self::ApproverRemoved => "approver removed",
        }
    }
}

/// SQL that stops the operations for which `$which` holds and returns them. `$1` is the time,
/// `$2` that time as [`over_by`] has it and `$3` an [`EndedBy`].
///
/// One whose time is over ended by that, so it is left alone. Only the owner still ends one
/// that was not sent, or a deployment with steps left, as a clock set back would make it
/// usable again. The end of a launch leaves an answered plan as it is.
///
/// Nor is one that was not sent when its launch closed ended again: that is what ended it, also
/// if the clock was unusable then and [`stop_launch`] recorded nothing.
///
/// `$launch_over` is SQL for whether the launch of the operation `o` is over at `$2` by itself: by
/// its lease, or by the role of its app. The steps that a deployment had left ended by that.
macro_rules! stop_those {
    ($which:expr) => {
        stop_those!(
            $which,
            concat!(
                "(",
                lease_over!("o.principal", "o.generation", "$2"),
                " OR ",
                role_over!("$2"),
                ")"
            )
        )
    };
    ($which:expr, $launch_over:expr) => {
        concat!(
            "UPDATE proxy_operations o SET stopped=true, changed=$1, ended_by=$3,
                phase=CASE WHEN phase='consumed' THEN phase ELSE 'revoked' END
             WHERE NOT stopped
               AND (phase='consumed' OR $3 IN ('launch closed','launch not renewed')
                    OR NOT EXISTS (SELECT 1 FROM proxy_closed c
                                   WHERE (c.principal,c.generation)=(o.principal,o.generation)))
               AND (phase IN ('approved','consumed') OR (phase='completed' AND ",
            steps_left!(),
            "       AND $3 IN ('owner','agent revoked','broker restarted',
                               'automatic approval rule stopped','agent key changed')
                    AND NOT ",
            $launch_over,
            ")) AND (live_until>$2 OR ($3='owner' AND phase<>'consumed')) AND ",
            $which,
            " RETURNING phase,envelope,request_id"
        )
    };
}

/// What ended the approval of the operation `id` before it was sent, as of `now`, or of a
/// deployment before its last step. `None` if nothing did. What the row does not say itself is as
/// [`ended_unsent`] has it.
///
/// # Errors
/// Storage failures.
pub(crate) async fn ending_of(
    db: impl sqlx::PgExecutor<'_>,
    id: &Id,
    now: i64,
) -> Result<Option<EndedBy>, RequestError> {
    let by: Option<String> = sqlx::query_scalar(concat!(
        "SELECT CASE WHEN o.phase='revoked' THEN o.ended_by
                     WHEN o.phase<>'approved' THEN NULL
                     WHEN o.live_until<=$2 THEN 'not sent in time'
                     ELSE ",
        ended_unsent!("$2"),
        " END
         FROM proxy_operations o WHERE o.operation=$1"
    ))
    .bind(id.as_str())
    .bind(over_by(now))
    .fetch_optional(db)
    .await?
    .flatten();
    by.as_deref().map(EndedBy::of).transpose()
}

/// Whether the database has what ended a request or an operation. An agent can be revoked
/// before migration 0010 is applied.
pub(crate) async fn keeps_causes(tx: &mut Tx) -> Result<bool, RequestError> {
    let keeps = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attname = 'ended_by' AND NOT attisdropped
             AND attrelid = to_regclass(quote_ident(current_schema()) || '.proxy_operations'))",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(keeps)
}

/// The entry for the operation in `row`, which [`stop_those`] returned. One that was perhaps
/// sent was stopped, and only one that was not, or a deployment with steps left, was revoked.
fn stopped_event(row: &PgRow, by: EndedBy) -> Result<AuditEvent, sqlx::Error> {
    let outcome = match row.try_get("phase")? {
        "consumed" => "stopped",
        _ => "revoked",
    };
    let Ok(op) = Operation::decode(row.try_get("envelope")?) else {
        return Ok(AuditEvent::Error {
            context: "operation".to_owned(),
            message: format!(
                "an operation was {outcome} by {}, but its record is damaged",
                by.as_str()
            ),
        });
    };
    Ok(entry(&op, outcome, None, None, Some(by)))
}

fn stopped_events(rows: &[PgRow], by: EndedBy) -> Result<Vec<AuditEvent>, sqlx::Error> {
    rows.iter().map(|row| stopped_event(row, by)).collect()
}

/// End in `tx`, at `now`, the approved operations of `who`'s launch `generation`, which
/// ended. Returns the audit entries for that.
///
/// Does nothing while the clock is unusable, as nobody can tell then which ended by
/// themselves before: the end of the launch refuses all of them for good.
pub(crate) async fn stop_launch(
    tx: &mut Tx,
    who: &Principal,
    generation: &Id,
    by: EndedBy,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    if is_unusable(now) {
        return Ok(Vec::new());
    }
    let stopped = sqlx::query(stop_those!("principal=$4 AND generation=$5"))
        .bind(now)
        .bind(now)
        .bind(by.as_str())
        .bind(principal(who))
        .bind(generation.as_str())
        .fetch_all(&mut **tx)
        .await?;
    Ok(stopped_events(&stopped, by)?)
}

/// End in `tx`, at `now`, the approved operations of `agent`, which was revoked, and the steps
/// its deployments have left. Returns the audit entries for that.
///
/// Does nothing while the clock is unusable, as for [`stop_launch`]: nothing of a revoked
/// agent is sent.
pub(crate) async fn stop_agent(
    tx: &mut Tx,
    agent: &AgentName,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    if is_unusable(now) {
        return Ok(Vec::new());
    }
    // Migration 0010 deletes every earlier operation.
    if !keeps_causes(tx).await? {
        return Ok(Vec::new());
    }
    let by = EndedBy::AgentRevoked;
    // An agent can be revoked before migration 0019 is applied, which adds the column that
    // `lease_over` reads. This finds the same launches: that of an app has no `agent`.
    let stopped = sqlx::query(stop_those!(
        "principal=$4",
        "EXISTS (SELECT 1 FROM proxy_launches l
                 WHERE (l.agent,l.generation)=(substr(o.principal,7),o.generation)
                     AND l.confirmed_before<=$2)"
    ))
    .bind(now)
    .bind(now)
    .bind(by.as_str())
    .bind(principal(&Principal::Agent(agent.clone())))
    .fetch_all(&mut **tx)
    .await?;
    Ok(stopped_events(&stopped, by)?)
}

/// Stop in `tx`, at `now`, the approved call that the launch `generation` of `who` asked for with
/// `request` and gives up, if it was not sent, because of `by`. Returns the audit entry for that.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_unsent_call(
    tx: &mut Tx,
    request: &Id,
    (who, generation): (&Principal, &Id),
    by: EndedBy,
    now: i64,
) -> Result<Option<AuditEvent>, RequestError> {
    let stopped = sqlx::query(stop_those!(
        "phase='approved' AND request_id=$4 AND principal=$5 AND generation=$6"
    ))
    .bind(now)
    .bind(over_by(now))
    .bind(by.as_str())
    .bind(request.as_str())
    .bind(principal(who))
    .bind(generation.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let event = stopped.map(|row| stopped_event(&row, by)).transpose()?;
    Ok(event)
}

/// Stop `op` in `tx`, at `now`, because of `by`: also the steps that a deployment has left, if the
/// owner ends it. Returns the audit entries, none if there was nothing to stop.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_operation(
    tx: &mut Tx,
    op: &Operation,
    by: EndedBy,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let stopped = sqlx::query(stop_those!("operation=$4 AND digest=$5 AND envelope=$6"))
        .bind(now)
        .bind(over_by(now))
        .bind(by.as_str())
        .bind(op.scope().operation.as_str())
        .bind(op.digest().as_str())
        .bind(op.encode())
        .fetch_optional(&mut **tx)
        .await?;
    let Some(stopped) = stopped else {
        return Ok(Vec::new());
    };
    let mut events = vec![stopped_event(&stopped, by)?];
    // The same schema write lock protects approve_step and every advance. Either the new child is
    // stopped by this transaction, or it finds a stopped root and is not made.
    if by == EndedBy::Owner {
        let stopped = sqlx::query(stop_those!("parent=$4"))
            .bind(now)
            .bind(over_by(now))
            .bind(by.as_str())
            .bind(op.scope().operation.as_str())
            .fetch_all(&mut **tx)
            .await?;
        events.extend(stopped_events(&stopped, by)?);
    }
    Ok(events)
}

/// Stop in `tx`, at `now`, the call that was approved by the pass of the request `answered`, as the
/// owner takes that answer back: also one that is being sent, or of which nobody knows what became,
/// as its own revocation does. Returns its request and the audit entry, or `None` if there is nothing
/// left to stop.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_later_call(
    tx: &mut Tx,
    answered: &Id,
    now: i64,
) -> Result<Option<(Id, AuditEvent)>, RequestError> {
    let by = EndedBy::Owner;
    let stopped = sqlx::query(stop_those!(
        "request_id=(SELECT p.used_by FROM launch_passes p WHERE p.request_id=$4)"
    ))
    .bind(now)
    .bind(over_by(now))
    .bind(by.as_str())
    .bind(answered.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let ended = stopped.map(|row| Ok((parse(&row, "request_id")?, stopped_event(&row, by)?)));
    ended.transpose()
}

/// The approvals that ended with the trust in the approver device or the passkey that gave them.
#[derive(Default)]
pub(crate) struct NoApprover {
    /// The requests for the calls.
    pub(crate) requests: Vec<Id>,
    /// The audit entries for that.
    pub(crate) events: Vec<AuditEvent>,
}

/// End in `tx`, at `now`, the approved calls of trusted apps that were not sent and whose approver
/// device or passkey is gone in `tx`. One that is being sent goes on to the next look at its approver,
/// which stops it. What was approved for agents is left as it is.
///
/// Also while the clock is unusable, unlike [`stop_launch`]: whatever ends the call after that would
/// hide who approved it.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_without_approver(
    tx: &mut Tx,
    now: i64,
) -> Result<NoApprover, sqlx::Error> {
    // A passkey or an approver device can be removed before migration 0021 is applied, which takes
    // this cause. No call of an app was ever sent before it.
    if !has_uses(tx).await? {
        return Ok(NoApprover::default());
    }
    let by = EndedBy::ApproverRemoved;
    let stopped = sqlx::query(stop_those!(concat!(
        "phase='approved' AND ",
        approver_over!()
    )))
    .bind(now)
    .bind(over_by(now))
    .bind(by.as_str())
    .fetch_all(&mut **tx)
    .await?;
    let requests = stopped
        .iter()
        .filter_map(|row| parse(row, "request_id").ok());
    let requests = requests.collect();
    let mut events = stopped_events(&stopped, by)?;
    events.extend(end_passes(tx, Passes::WithoutApprover, by, now).await?);
    Ok(NoApprover { requests, events })
}

/// Whether the database can hold the uses of the calls of apps.
async fn has_uses(tx: &mut Tx) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attname = 'used_at' AND NOT attisdropped
             AND attrelid = to_regclass(quote_ident(current_schema()) || '.proxy_operations'))",
    )
    .fetch_one(&mut **tx)
    .await
}

/// Stop, in the transaction of `conn`, what the rule `rule` approved: calls that were not
/// sent, those that run, and the steps that its deployments have left. Returns the entries.
///
/// Also while the clock is unusable, unlike [`stop_launch`]: nothing but this record refuses
/// them.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_of_rule(
    conn: &mut PgConnection,
    rule: &Id,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let by = EndedBy::Rule;
    // By the requests too, which finds a call whose decision lost the operation.
    let stopped = sqlx::query(stop_those!(
        "(o.operation IN (SELECT d.operation FROM automatic_decisions d WHERE d.rule_id=$4)
          OR o.request_id IN (SELECT d.request_id FROM automatic_decisions d WHERE d.rule_id=$4)
          OR o.parent IN (SELECT c.operation FROM automatic_decisions d
                          JOIN proxy_operations c ON c.request_id=d.request_id
                          WHERE d.rule_id=$4))"
    ))
    .bind(now)
    .bind(over_by(now))
    .bind(by.as_str())
    .bind(rule.as_str())
    .fetch_all(conn)
    .await?;
    Ok(stopped_events(&stopped, by)?)
}

/// As [`stop_of_rule`], for every rule of `agent`, which gets another key. That stops its rules
/// and, by a trigger, ends their grants. An operation that no rule is behind is left as it is,
/// like such a grant.
///
/// # Errors
/// Storage failures.
pub(crate) async fn stop_of_changed_key(
    conn: &mut PgConnection,
    agent: &AgentName,
    now: i64,
) -> Result<Vec<AuditEvent>, sqlx::Error> {
    let by = EndedBy::KeyChanged;
    let stopped = sqlx::query(stop_those!(
        "principal=$4 AND EXISTS (SELECT 1 FROM automatic_decisions d
                                  WHERE d.request_id IN (o.request_id,
                                      (SELECT c.request_id FROM proxy_operations c
                                       WHERE c.operation=o.parent)))"
    ))
    .bind(now)
    .bind(over_by(now))
    .bind(by.as_str())
    .bind(principal(&Principal::Agent(agent.clone())))
    .fetch_all(conn)
    .await?;
    stopped_events(&stopped, by)
}

impl Ledger<'_> {
    /// End this caller's approved or active operation.
    ///
    /// # Errors
    /// The operation cannot be stopped or storage failed.
    pub async fn cancel(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, EndedBy::Agent).await
    }

    /// End approved or active use on the owner channel, and the later steps of a
    /// deployment.
    ///
    /// # Errors
    /// The operation cannot be stopped or storage failed.
    pub async fn revoke(self, op: &Operation) -> Result<(), Error> {
        self.stop(op, EndedBy::Owner).await
    }

    async fn stop(self, op: &Operation, by: EndedBy) -> Result<(), Error> {
        let change = |log| self.stop_once(log, op, by);
        match end_access(&self.0.audit, change).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::Refused),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether there was something to stop. When the owner revokes a deployment, a completed
    /// plan is stopped too, and with it the steps it allowed.
    async fn stop_once(self, log: Log, op: &Operation, by: EndedBy) -> Result<bool, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let events = stop_operation(&mut tx, op, by, now).await?;
        if events.is_empty() {
            return Ok(false);
        }
        commit_ending(&log, tx, events, now).await?;
        Ok(true)
    }

    /// End `op`, which `request` asked for, as its command stopped waiting: the request if it
    /// still waits, or its approval if it was not sent. Both are decided in one transaction, so
    /// an approval that comes at the same moment is ended too, unless it was used first: a call
    /// that was sent stays sent. Returns whether there was something to end.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn abandon(self, request: &Id, op: &Operation) -> Result<bool, RequestError> {
        let change = |log| self.abandon_once(log, request, op);
        end_access(&self.0.audit, change).await
    }

    async fn abandon_once(
        self,
        log: Log,
        request: &Id,
        op: &Operation,
    ) -> Result<bool, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let now = self.0.clock.now();
        let by = EndedBy::CallerTimeout;
        let waited = sqlx::query(
            "UPDATE requests SET status='cancelled', ended_by=$1, decided_at=$2
             WHERE id=$3 AND status='pending' AND expires_at>$4",
        )
        .bind(by.as_str())
        .bind(now)
        .bind(request.as_str())
        .bind(over_by(now))
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        let event = if waited {
            AuditEvent::RequestEnded {
                id: request.clone(),
                by: by.as_str().to_owned(),
            }
        } else {
            let stopped = sqlx::query(stop_those!(
                "phase='approved' AND operation=$4 AND digest=$5 AND envelope=$6"
            ))
            .bind(now)
            .bind(over_by(now))
            .bind(by.as_str())
            .bind(op.scope().operation.as_str())
            .bind(op.digest().as_str())
            .bind(op.encode())
            .fetch_optional(&mut *tx)
            .await?;
            let Some(stopped) = stopped else {
                return Ok(false);
            };
            stopped_event(&stopped, by)?
        };
        commit_ending(&log, tx, vec![event], now).await?;
        Ok(true)
    }

    /// Retire a generation permanently: cancel its waiting requests, revoke what was
    /// approved, and refuse whatever races its closure.
    ///
    /// # Errors
    /// A storage failure prevents confirmation of closure.
    pub async fn close(self, who: &Principal, generation: &Id) -> Result<(), Error> {
        let requests = &self.0.requests;
        requests.end_launch(who, generation, Ending::Closed).await?;
        Ok(())
    }

    /// End, as the broker starts, what its last run left: its bytes and the state of its
    /// deployments were in memory. Waiting requests are cancelled, and approved calls, calls
    /// without an answer and deployments with steps left are ended.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn end_lost_calls(self) -> Result<(), RequestError> {
        let cancelled = self.0.requests.cancel_lost_operations().await?;
        let ended = end_access(&self.0.audit, |log| self.stop_lost_once(log)).await?;
        if cancelled + ended > 0 {
            tracing::info!(cancelled, ended, "ended the calls of the last run");
        }
        Ok(())
    }

    /// Leaves the calls while the clock is unusable: it would also end every one whose time ran
    /// out long ago. None of an agent can be sent, as no broker holds its bytes. One of an app, which
    /// has the bytes, can be once the clock is right, if its approval goes on by then. A call whose
    /// launch ended while the clock was wrong ended by that, so it is left alone.
    ///
    /// Passes end by any clock. By an unusable one that includes those whose time ran out, as nobody
    /// can tell them from one that a call could use once the clock is right.
    async fn stop_lost_once(self, log: Log) -> Result<usize, RequestError> {
        let now = self.0.clock.now();
        let mut tx = begin(&self.0.pool).await?;
        let by = EndedBy::BrokerRestarted;
        let stopped = if is_unusable(now) {
            Vec::new()
        } else {
            sqlx::query(stop_those!(
                "NOT EXISTS (SELECT 1 FROM proxy_closed c
                             WHERE (c.principal,c.generation)=(o.principal,o.generation))"
            ))
            .bind(now)
            .bind(now)
            .bind(by.as_str())
            .fetch_all(&mut *tx)
            .await?
        };
        let mut events = stopped_events(&stopped, by)?;
        events.extend(end_passes(&mut tx, Passes::All, by, now).await?);
        if events.is_empty() {
            return Ok(0);
        }

        commit_ending(&log, tx, events, now).await?;
        Ok(stopped.len())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::requests::Clock as _;
    use crate::testkit::{TestBroker, TestLauncher};

    /// The route looks for the call by its launch before, and this does so again, in the
    /// transaction that stops it.
    #[tokio::test]
    async fn only_its_own_launch_gives_up_an_approved_call() {
        let broker = TestBroker::new().await;
        let entries = json!([{"project": Id::random(), "repository": "example/service",
                              "permission": {"kind": "commit"}}]);
        let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let sibling = launcher.register(&Id::random()).await;
        let other = TestLauncher::stored(&broker, "other-app", &entries).await;
        let asked = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let asked = asked.await.unwrap();
        launcher.approve_call(&asked).await;

        let app = Principal::Launcher(launcher.id().await);
        let other = Principal::Launcher(other.id().await);
        let mut tx = begin(&broker.state().pool).await.unwrap();
        for (what, who, generation, is_stopped) in [
            ("another launch", &app, &sibling.generation, false),
            ("another app", &other, &launch.generation, false),
            ("its own", &app, &launch.generation, true),
            ("once more", &app, &launch.generation, false),
        ] {
            let of = (who, generation);
            let stopped = stop_unsent_call(
                &mut tx,
                &asked.request,
                of,
                EndedBy::Agent,
                broker.clock.now(),
            );
            assert_eq!(stopped.await.unwrap().is_some(), is_stopped, "{what}");
        }
    }
}
