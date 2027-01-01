//! The rules as the owner's pages list them, also when the database is damaged.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::launch::read::RuleState;
use warden_broker_proto::{AgentName, Id};

use super::lost::LostRule;
use super::{
    CallReach, CallScope, ENABLED, NEEDS_REVIEW, PAUSED, RequestError, Requests, Rule, RuleScope,
    RuleTarget, over_by, parse,
};

/// The rules that are not deleted.
#[derive(Debug, Default)]
pub(crate) struct RuleList {
    /// Those that can be read.
    pub readable: Vec<Rule>,
    /// The others. None of them approves a request, as reading it fails there too.
    pub unreadable: Vec<UnreadableRule>,
    /// Those for the calls of `warden launch` that cannot be read, if the list is for a decision that
    /// needs every rule of agents: they are nothing to such a decision, and to be put in review.
    pub(super) lost: Vec<LostRule>,
}

/// A rule that cannot be read. It holds what can still be told and is needed to remove
/// it, each `None` if that is damaged too.
#[derive(Debug, Clone)]
pub(crate) struct UnreadableRule {
    pub id: Option<Id>,
    pub agent: Option<AgentName>,
    /// Its agent is revoked, for good, so it can give nothing whatever it says.
    pub agent_revoked: bool,
    /// It is for the calls of a trusted app, which `agent` then names.
    pub is_app: bool,
}

impl UnreadableRule {
    pub(super) fn of(row: &PgRow) -> Self {
        let app = row.try_get::<Option<String>, _>("launcher_app");
        let is_app = app.is_ok_and(|app| app.is_some());
        // A rule of an app has the app's ID where that of an agent has its name.
        let named_in = if is_app { "app_name" } else { "agent" };
        Self {
            id: parse(row, "id").ok(),
            agent: parse(row, named_in).ok(),
            agent_revoked: row.try_get("agent_revoked").unwrap_or(false),
            is_app,
        }
    }

    /// The error for whatever needs this rule. It says what to do, as it also stops the
    /// server from starting, when there is no page to remove the rule on.
    pub(super) fn error(&self) -> RequestError {
        let named = self.id.as_ref().map_or("with a damaged id", Id::as_str);
        let agent = self.agent.as_ref().filter(|_| !self.is_app);
        let or_revoke = agent.map_or_else(String::new, |agent| {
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

/// A rule for the calls of a trusted app, with what its launcher is told of it beside what it
/// covers.
pub(crate) struct AppRule {
    pub rule: Rule,
    pub covers: CallScope,
    /// Its state as the pages say it.
    pub state: RuleState,
    /// When its present version was saved.
    pub saved_at: i64,
    /// Whether an approver device saved that, and not the passkey.
    pub by_device: bool,
    /// The last day on which it approved a call, in days since 1970-01-01.
    pub last_used_day: Option<i64>,
}

impl AppRule {
    fn from_row(row: &PgRow, app: &Id, now: i64) -> Result<Self, RequestError> {
        let rule = Rule::of_app(row, app)?.ok_or_else(|| {
            RequestError::Corrupt("a rule of a trusted app is for something else".to_owned())
        })?;
        let RuleTarget::Call(covers) = &rule.scope.target else {
            return Err(RequestError::Corrupt(
                "a rule of a trusted app is not for its calls".to_owned(),
            ));
        };
        let state = match rule.state.as_str() {
            ENABLED if rule.ended(over_by(now)) => RuleState::Expired,
            ENABLED => RuleState::Enabled,
            PAUSED => RuleState::Paused,
            NEEDS_REVIEW => RuleState::NeedsReview,
            _ => {
                return Err(RequestError::Corrupt(
                    "a rule is in no known state".to_owned(),
                ));
            }
        };
        Ok(Self {
            covers: CallScope::clone(covers),
            state,
            saved_at: row.try_get("saved_at")?,
            by_device: row
                .try_get::<Option<String>, _>("approver_device_id")?
                .is_some(),
            last_used_day: row.try_get("use_day")?,
            rule,
        })
    }
}

/// The app, the project and the session that a rule of `scope` is for, if it is for one session or
/// one project, which one for a repository is too.
fn one_launch(scope: &RuleScope) -> Option<(&Id, &Id, Option<&Id>)> {
    match &scope.target {
        RuleTarget::Call(covers) => match &covers.reach {
            CallReach::Session {
                project, session, ..
            } => Some((&covers.app, project, Some(session))),
            CallReach::Repository { project, .. } | CallReach::Project { project, .. } => {
                Some((&covers.app, project, None))
            }
            CallReach::AllSessions { .. } => None,
        },
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Releases(_)
        | RuleTarget::Operation(_) => None,
    }
}

/// The app of a launch, its project and session, and what the launcher calls those two.
type NamedLaunch = (String, String, String, String, String);

/// What its launcher calls the session or the project that a rule of `scope` is for, by the first of
/// `launches` that is of it.
fn label_in(launches: &[NamedLaunch], scope: &RuleScope) -> Option<String> {
    let (app, project, session) = one_launch(scope)?;
    launches
        .iter()
        .find_map(|(of, within, id, project_label, label)| {
            let is_of = of == app.as_str() && within == project.as_str();
            let label = match session {
                Some(session) if session.as_str() == id => label,
                Some(_) => return None,
                None => project_label,
            };
            is_of.then(|| label.clone())
        })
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
        let mut rules = self
            .rules_from(rules_where!(
                "state != 'deleted' ORDER BY agent, repository, extras"
            ))
            .await?;
        // A list without the names still stops every rule.
        if let Err(e) = self.name_reaches(&mut rules.readable).await {
            tracing::warn!(error = %e, "the names of the launches of rules cannot be read");
        }
        Ok(rules)
    }

    /// The rules for the calls of the trusted app `app` that are not deleted, the last saved
    /// first. It goes by the ID, so those of an earlier app of its name are not among them.
    ///
    /// # Errors
    /// Storage failures, and a rule that cannot be read: a list without it would look complete.
    pub(crate) async fn app_rules(&self, app: &Id) -> Result<Vec<AppRule>, RequestError> {
        let rows = sqlx::query(concat!(
            "SELECT q.*, v.created_at AS saved_at, v.approver_device_id, a.use_day FROM (",
            rules_where!("launcher_app = $1 AND state != 'deleted'"),
            ") q JOIN automatic_rules a ON a.id = q.id
             LEFT JOIN automatic_rule_versions v ON v.rule_id = q.id AND v.revision = q.revision
             ORDER BY v.created_at DESC, q.id"
        ))
        .bind(app.as_str())
        .fetch_all(&self.pool)
        .await?;
        let now = self.clock.now();
        let rules = rows.iter().map(|row| AppRule::from_row(row, app, now));
        rules.collect()
    }

    /// Give each of `rules` that is for one session or one project what its launcher calls that. A
    /// rule goes by the ID and stores no name, so it has one only while such a launch goes on.
    async fn name_reaches(&self, rules: &mut [Rule]) -> Result<(), RequestError> {
        if !rules.iter().any(|rule| one_launch(&rule.scope).is_some()) {
            return Ok(());
        }
        let launches = self.named_launches().await?;
        for rule in rules {
            rule.label = label_in(&launches, &rule.scope);
        }
        Ok(())
    }

    /// What its launcher calls the session or the project that a rule of `scope` is for, as
    /// [`Self::listed_rules`] has it. `None` also if that cannot be read, which the log says.
    pub(super) async fn label_of(&self, scope: &RuleScope) -> Option<String> {
        one_launch(scope)?;
        match self.named_launches().await {
            Ok(launches) => label_in(&launches, scope),
            Err(e) => {
                tracing::warn!(error = %e, "the name of the launch of a rule cannot be read");
                None
            }
        }
    }

    /// The launches of apps that go on, the newest first.
    async fn named_launches(&self) -> Result<Vec<NamedLaunch>, RequestError> {
        let launches = sqlx::query_as(
            "SELECT launcher_app, project, session_id, project_label, session_label
             FROM proxy_launches WHERE is_open AND confirmed_before > $1 ORDER BY started DESC",
        )
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        Ok(launches)
    }

    /// The rules of agents that are not deleted. Those for the calls of an app are left out:
    /// nothing that needs every rule of agents needs them, so a damaged one stops none of it. Those
    /// for the calls of `warden launch` are apart if they cannot be read, for the same reason.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn listed_agent_rules(&self) -> Result<RuleList, RequestError> {
        let rows = sqlx::query(rules_where!(
            "state != 'deleted' AND launcher_app IS NULL ORDER BY agent, repository, extras"
        ));
        let mut rules = RuleList::default();
        for row in &rows.fetch_all(&self.pool).await? {
            if let Ok(rule) = Rule::from_row(row) {
                rules.readable.push(rule);
            } else if let Some(lost) = LostRule::of(row) {
                rules.lost.push(lost);
            } else {
                rules.unreadable.push(UnreadableRule::of(row));
            }
        }
        Ok(rules)
    }

    /// The rules for a decision that needs every one of agents. One for the calls of `warden launch`
    /// that cannot be read is put in review instead.
    ///
    /// # Errors
    /// Storage failures or another rule that cannot be read, unless its agent is revoked.
    pub(super) async fn automatic_rules(&self) -> Result<Vec<Rule>, RequestError> {
        let mut rules = self.listed_agent_rules().await?;
        for lost in std::mem::take(&mut rules.lost) {
            self.stop_lost_rule(lost).await?;
        }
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
