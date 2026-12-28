//! The rules that approver devices saved. Removing an approver device does not stop them, so
//! whoever removes one is shown them.

use sqlx::PgPool;
use warden_broker_proto::Id;

use super::{BoundKey, RequestError, Rule, UnreadableRule, over_by, parse};
use crate::approver::display::rule_in_words;

/// What the owner is told wherever an approver device is removed.
pub(crate) const REMOVING_LEAVES: &str = "Removing a phone ends neither the rules it saved nor \
                                          the access it approved. End those on Access.";

/// A rule that an approver device saved and that can still approve requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRule {
    /// The approver device.
    pub device: Id,
    /// What the rule lets its agent do, and until when, on one line.
    pub words: String,
}

/// The rules that can still approve requests at `now` and whose version now in force the
/// approver device `device` saved, or any. One that the owner saved again with a passkey is
/// the passkey's. One that cannot be read is listed too, as it is there to be stopped.
///
/// # Errors
/// Storage failures.
pub async fn rules_saved_by_device(
    pool: &PgPool,
    device: Option<&Id>,
    now: i64,
) -> Result<Vec<DeviceRule>, RequestError> {
    let rows = sqlx::query(concat!(
        "SELECT q.*, v.approver_device_id FROM (",
        rules_where!("state = 'enabled'"),
        ") q JOIN automatic_rule_versions v ON v.rule_id = q.id AND v.revision = q.revision
         WHERE v.approver_device_id IS NOT NULL AND ($1::text IS NULL OR v.approver_device_id = $1)
         ORDER BY v.created_at, q.id"
    ))
    .bind(device.map(Id::as_str))
    .fetch_all(pool)
    .await?;
    let mut rules = Vec::new();
    for row in &rows {
        let words = if let Ok(rule) = Rule::from_row(row) {
            if rule.key != BoundKey::Live || rule.ended(over_by(now)) {
                continue;
            }
            rule_in_words(&rule.scope)
        } else {
            let rule = UnreadableRule::of(row);
            if rule.agent_revoked {
                continue;
            }
            let agent = rule.agent;
            let agent = agent.map_or_else(|| "An agent".to_owned(), |agent| agent.to_string());
            format!("{agent} has a rule that cannot be read")
        };
        rules.push(DeviceRule {
            device: parse(row, "approver_device_id")?,
            words,
        });
    }
    Ok(rules)
}
