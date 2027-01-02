//! Rules for the calls of `warden launch` that this version cannot read: a later version wrote them,
//! an earlier one used a name that has gone, or the database was damaged. Such a rule approves
//! nothing. It is put in review, once, and stands in the way of nothing else.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::Id;

use super::{
    AuditEvent, AuditOutcome, ENABLED, NEEDS_REVIEW, RequestError, Requests, StoredEntries, begin,
    commit_ending, detached, end_access,
};
use crate::audit::Log;

/// A rule for calls that cannot be read.
#[derive(Debug, Clone)]
pub(super) struct LostRule {
    /// As it is stored: it can be damaged too.
    id: String,
    generation: i64,
    is_enabled: bool,
}

impl LostRule {
    /// The rule of `row`, which cannot be read, if it is in the slot of a rule for calls.
    pub(super) fn of(row: &PgRow) -> Option<Self> {
        let slot: String = row.try_get("repository").ok()?;
        let state: String = row.try_get("state").ok()?;
        slot.starts_with("operation:").then_some(())?;
        Some(Self {
            id: row.try_get("id").ok()?,
            generation: row.try_get("generation").ok()?,
            is_enabled: state == ENABLED,
        })
    }

    /// What was done to it, as the owner is told.
    pub(super) fn stopping(&self) -> String {
        match self.id.parse::<Id>() {
            Ok(id) => format!("Stopping automatic approval rule {id}"),
            Err(_) => "Stopping an automatic approval rule with a damaged id".to_owned(),
        }
    }
}

impl Requests {
    /// Put `rule` in review, if it is still enabled and what it was, and write that to the log.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn stop_lost_rule(&self, rule: LostRule) -> Result<(), RequestError> {
        let this = self.clone();
        detached(&self.background, async move {
            let Some(entries) = this.end_lost_rule(&rule).await? else {
                return Ok(());
            };
            if this.settle_entries(&entries).await == AuditOutcome::Missing {
                this.tell_owner_unaudited(rule.stopping());
            }
            Ok(())
        })
        .await
    }

    /// [`Self::stop_lost_rule`], without writing the log. Returns the stored audit entries, or `None`
    /// if there was nothing to stop.
    pub(super) async fn end_lost_rule(
        &self,
        rule: &LostRule,
    ) -> Result<Option<StoredEntries>, RequestError> {
        if !rule.is_enabled {
            return Ok(None);
        }
        let stopped = if let Ok(id) = rule.id.parse::<Id>() {
            let generation = Some(rule.generation);
            self.stop_rule(&id, NEEDS_REVIEW, generation, None).await
        } else {
            end_access(&self.audit, |log| self.stop_nameless_once(log, rule)).await
        };
        match stopped {
            Err(RequestError::NotFound) => Ok(None),
            stopped => stopped.map(Some),
        }
    }

    /// Stop `rule`, whose ID is damaged. No decision names it, so what it approved is not found.
    async fn stop_nameless_once(
        &self,
        log: Log,
        rule: &LostRule,
    ) -> Result<StoredEntries, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let changed = sqlx::query(
            "UPDATE automatic_rules SET state = $1, generation = generation + 1
             WHERE id = $2 AND generation = $3 AND state = 'enabled'",
        )
        .bind(NEEDS_REVIEW)
        .bind(&rule.id)
        .bind(rule.generation)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            return Err(RequestError::NotFound);
        }
        let event = AuditEvent::Error {
            context: "automatic approval".to_owned(),
            message: "a rule for calls cannot be read and was stopped for review, but its id is \
                      damaged"
                .to_owned(),
        };
        commit_ending(&log, tx, vec![event], now).await
    }
}
