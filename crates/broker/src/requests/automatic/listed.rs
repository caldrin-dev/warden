//! The rules as the owner's pages list them, also when the database is damaged.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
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
    /// Its agent is revoked, for good, so it can give nothing whatever it says.
    pub agent_revoked: bool,
}

impl UnreadableRule {
    pub(super) fn of(row: &PgRow) -> Self {
        Self {
            id: parse(row, "id").ok(),
            agent: parse(row, "agent").ok(),
            agent_revoked: row.try_get("agent_revoked").unwrap_or(false),
        }
    }

    /// The error for whatever needs this rule. It says what to do, as it also stops the
    /// server from starting, when there is no page to remove the rule on.
    pub(super) fn error(&self) -> RequestError {
        let named = self.id.as_ref().map_or("with a damaged id", Id::as_str);
        let or_revoke = self.agent.as_ref().map_or_else(String::new, |agent| {
            format!(
                ", or run `warden-server agent revoke {agent}`, which ends everything that \
                 agent holds"
            )
        });
        RequestError::Corrupt(format!(
            "automatic approval rule {named} cannot be read, so the database was damaged or \
             changed by something other than warden; remove the rule under Automatic approvals \
             if the server runs, and otherwise restore the database and the audit log from a \
             backup{or_revoke}"
        ))
    }
}

impl RuleList {
    /// The error of the first rule that cannot be read and could give something if it
    /// were, if there is one.
    pub(super) fn failure(&self) -> Option<RequestError> {
        let mut unreadable = self.unreadable.iter();
        unreadable
            .find(|rule| !rule.agent_revoked)
            .map(UnreadableRule::error)
    }
}

impl Requests {
    /// The rules for the owner to see and stop. One that cannot be read does not hide the
    /// others: it is listed apart.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn listed_rules(&self) -> Result<RuleList, RequestError> {
        self.rules_from(rules_where!(
            "state != 'deleted' ORDER BY agent, repository, extras"
        ))
        .await
    }

    /// The rules of agents that are not deleted. Those for the calls of an app are left out:
    /// nothing that needs every rule of agents needs them, so a damaged one stops none of it.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn listed_agent_rules(&self) -> Result<RuleList, RequestError> {
        self.rules_from(rules_where!(
            "state != 'deleted' AND launcher_app IS NULL ORDER BY agent, repository, extras"
        ))
        .await
    }

    /// The rules for a decision that needs every one of agents.
    ///
    /// # Errors
    /// Storage failures or such a rule that cannot be read, unless its agent is revoked.
    pub(super) async fn automatic_rules(&self) -> Result<Vec<Rule>, RequestError> {
        let rules = self.listed_agent_rules().await?;
        rules.failure().map_or(Ok(rules.readable), Err)
    }

    async fn rules_from(&self, query: &'static str) -> Result<RuleList, RequestError> {
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        let mut rules = RuleList::default();
        for row in &rows {
            match Rule::from_row(row) {
                Ok(rule) => rules.readable.push(rule),
                Err(_) => rules.unreadable.push(UnreadableRule::of(row)),
            }
        }
        Ok(rules)
    }
}
