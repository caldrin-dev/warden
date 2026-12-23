//! The rules as the owner's pages list them, also when the database is damaged.

use sqlx::sqlite::SqliteRow;
use warden_broker_proto::{AgentName, Id};

use super::{RequestError, Requests, Rule, parse};

/// The rules that are not deleted.
#[derive(Debug, Default)]
pub(crate) struct RuleList {
    /// Those that can be read.
    pub readable: Vec<Rule>,
    /// The others. None of them approves a request, as reading it fails there too.
    pub unreadable: Vec<UnreadableRule>,
}

/// A rule that cannot be read. It holds what can still be told and is needed to remove
/// it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub(crate) struct UnreadableRule {
    pub id: Option<Id>,
    pub agent: Option<AgentName>,
}

impl UnreadableRule {
    fn of(row: &SqliteRow) -> Self {
        Self {
            id: parse(row, "id").ok(),
            agent: parse(row, "agent").ok(),
        }
    }

    /// The error for whatever needs this rule.
    pub(super) fn error(&self) -> RequestError {
        let named = self.id.as_ref().map_or("with a damaged id", Id::as_str);
        RequestError::Corrupt(format!("automatic approval rule {named} cannot be read"))
    }
}

impl Requests {
    /// The rules for the owner to see and stop. One that cannot be read does not hide the
    /// others: it is listed apart.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn listed_rules(&self) -> Result<RuleList, RequestError> {
        let rows = sqlx::query(
            "SELECT * FROM current_automatic_rules WHERE state != 'deleted'
             ORDER BY agent, repository, extras",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut rules = RuleList::default();
        for row in &rows {
            match Rule::from_row(row) {
                Ok(rule) => rules.readable.push(rule),
                Err(_) => rules.unreadable.push(UnreadableRule::of(row)),
            }
        }
        Ok(rules)
    }

    /// The rules for a decision that needs every one of them.
    ///
    /// # Errors
    /// Storage failures or a rule that cannot be read.
    pub(super) async fn automatic_rules(&self) -> Result<Vec<Rule>, RequestError> {
        let rules = self.listed_rules().await?;
        match rules.unreadable.first() {
            Some(unreadable) => Err(unreadable.error()),
            None => Ok(rules.readable),
        }
    }
}
