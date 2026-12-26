//! A saved decision authorizes fresh one-shot operations. Each reservation
//! spends a use, including interrupted deliveries and failed dispatches.
use super::{Error, Id, Ledger, Operation, begin, event};
use crate::{
    approval::passkeys::Assertion,
    audit::{AuditEvent, Log},
    requests::{
        RequestError,
        revocation::{commit_ending, end_access},
        sha256_hex,
    },
};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use warden_broker_proto::operation::Digest;

pub(crate) struct Pattern {
    pub exact: String,
    pub variable: Option<String>,
    pub label: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Choice {
    pub target: Digest,
    pub duration: i64,
    pub uses: i32,
    pub advance: bool,
}

impl Pattern {
    fn signature(&self, choice: &Choice) -> Result<&str, Error> {
        if choice.advance {
            self.variable.as_deref().ok_or(Error::Refused)
        } else {
            Ok(&self.exact)
        }
    }

    pub(crate) fn challenge(&self, op: &Operation, choice: &Choice) -> Result<String, Error> {
        if choice.target != op.digest()
            || !matches!(choice.duration, 900 | 3600 | 86400)
            || !(1..=100).contains(&choice.uses)
        {
            return Err(Error::Refused);
        }
        let data = serde_json::to_string(&("proxy-rule-v1", choice, self.signature(choice)?))
            .map_err(|_| Error::Refused)?;
        Ok(sha256_hex(&data))
    }
}

pub(crate) type Listing = (String, String, i64, i32);

impl Ledger<'_> {
    pub(crate) async fn save(
        self,
        op: &Operation,
        pattern: &Pattern,
        choice: &Choice,
        assertion: Assertion,
    ) -> Result<bool, Error> {
        let signature = pattern.signature(choice)?;
        let id = Id::random();
        let mut tx = begin(&self.0.pool).await?;
        let passkey = assertion.still_enrolled(&mut tx).await?;
        self.check(&mut tx, op, "pending").await?;
        let now = self.now()?;
        let ends = now.checked_add(choice.duration).ok_or(Error::Refused)?;
        // Reserve under the same writer lock as automatic spending. Match
        // both directions of an overlap between exact and variable rules.
        // A collision leaves the request pending for a one-time decision.
        let mode = match (choice.advance, op.scope().deployment.is_some()) {
            (true, true) => "fresh positive plan index",
            (true, false) => "variable polling",
            _ => "exact",
        };
        let inserted = sqlx::query(
            "INSERT INTO proxy_rules (id,source,signature,label,starts,ends,remaining,variable_signature)
             SELECT $1,$2,$3,$4,$5,$6,$7,$8
             WHERE NOT EXISTS (SELECT FROM proxy_rules
              WHERE (signature IN ($3,$8) OR variable_signature=$3)
                AND NOT stopped AND ends>$5 AND remaining>0
                AND (published OR starts>$5::bigint-300))",
        )
        .bind(id.as_str())
        .bind(op.scope().operation.as_str())
        .bind(signature)
        .bind(format!("{}\nMatching: {mode}\nSource: {}", pattern.label, op.digest()))
        .bind(now)
        .bind(ends)
        .bind(choice.uses)
        .bind(&pattern.variable)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() != 1 {
            return Ok(false);
        }
        let outcome = format!(
            "authorized rule {} {signature} until {ends} uses {}",
            id, choice.uses
        );
        // The source operation, the rule and their entry are published as one.
        sqlx::query("UPDATE proxy_rules SET published=true WHERE id=$1")
            .bind(id.as_str())
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE proxy_operations SET phase='approved',changed=$1,passkey_id=$2,rule_id=$3 WHERE operation=$4")
            .bind(now).bind(passkey.id()).bind(id.as_str()).bind(op.scope().operation.as_str())
            .execute(&mut *tx).await?;
        let authorized = event(op, &outcome, Some(passkey.id().to_owned()));
        self.record(tx, authorized).await?;
        Ok(true)
    }

    pub(crate) async fn automatic(self, op: &Operation, pattern: &Pattern) -> Result<bool, Error> {
        let mut tx = begin(&self.0.pool).await?;
        self.check(&mut tx, op, "pending").await?;
        let now = self.now()?;
        let rows=sqlx::query(
            "SELECT r.id,o.passkey_id FROM proxy_rules r JOIN proxy_operations o ON o.operation=r.source
             WHERE r.signature IN ($1,$2) AND r.published AND NOT r.stopped AND r.remaining>0
               AND r.starts <= $3 AND r.ends > $4 LIMIT 2 FOR UPDATE OF r")
            .bind(&pattern.exact).bind(&pattern.variable).bind(op.scope().issued).bind(now)
            .fetch_all(&mut *tx).await?;
        let [row] = rows.as_slice() else {
            return Ok(false);
        };
        let id: String = row.try_get("id")?;
        let key: String = row.try_get("passkey_id")?;
        sqlx::query("UPDATE proxy_rules SET remaining=remaining-1 WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE proxy_operations SET phase='approved',passkey_id=$1,rule_id=$2,changed=$3 WHERE operation=$4")
            .bind(&key).bind(&id).bind(now).bind(op.scope().operation.as_str()).execute(&mut *tx).await?;
        self.record(tx, event(op, &format!("automatic {id}"), Some(key)))
            .await?;

        Ok(true)
    }

    pub(crate) async fn saved(self) -> Result<Vec<Listing>, Error> {
        Ok(sqlx::query_as("SELECT id,label,ends,remaining FROM proxy_rules WHERE published AND NOT stopped AND ends>$1 ORDER BY ends,id")
            .bind(self.0.clock.usable_now().unwrap_or(i64::MIN)).fetch_all(&self.0.pool).await?)
    }

    pub(crate) async fn remove_rule(self, rule: Id) -> Result<(), Error> {
        let removed = end_access(&self.0.audit, |log| self.remove_rule_once(log, &rule)).await;
        match removed {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::Refused),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether there was a rule to stop.
    async fn remove_rule_once(self, log: Log, rule: &Id) -> Result<bool, RequestError> {
        let mut tx = begin(&self.0.pool).await?;
        let changed = sqlx::query(
            "UPDATE proxy_rules SET stopped=true WHERE id=$1 AND published AND NOT stopped",
        )
        .bind(rule.as_str())
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            return Ok(false);
        }
        let now = self.0.clock.now();
        sqlx::query("UPDATE proxy_operations SET stopped=true, changed=$1,
                phase=CASE WHEN phase IN ('approved','approving') THEN 'revoked' ELSE phase END WHERE rule_id=$2")
                .bind(now).bind(rule.as_str()).execute(&mut *tx).await?;
        let stopped = AuditEvent::ProxyRuleStopped { rule: rule.clone() };
        commit_ending(&log, tx, vec![stopped], now).await?;
        Ok(true)
    }
}
