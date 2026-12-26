//! Which rule stands behind a decision: History and Access both link its version.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::Id;

use super::{RequestError, parse};

/// The version of the rule that approved a request, or that the owner saved with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkedRule {
    pub(crate) rule: Id,
    pub(crate) revision: i64,
}

impl LinkedRule {
    /// The one in `rule_id` and `revision` of `row`, if a rule stands behind it.
    pub(super) fn of(row: &PgRow) -> Result<Option<Self>, RequestError> {
        if row.try_get::<Option<String>, _>("rule_id")?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            rule: parse(row, "rule_id")?,
            revision: row.try_get("revision")?,
        }))
    }
}
