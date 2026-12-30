//! Rules for the calls of a trusted app. One covers one permission of one app, as far as the owner
//! chose. It gives no grant: each call that it covers is approved like one that the owner approves,
//! once, and never one that the app is not enrolled for.

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::{Digest, Principal};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id, SecretName, TargetName, UnixUser, Window};

use super::prepared::check_plan;
use super::{
    BoundKey, Replacement, Rule, RuleInput, RulePlan, RuleScope, RuleTarget, UnreadableRule,
    enrolled_key, refused,
};
use crate::launcher::enrolment::Enrolment;
use crate::launcher::words::SAVED_WITH_A_CALL;
use crate::operation::{is_launcher, principal};
use crate::requests::{DailyUse, RequestError, Requests, sha256_hex};

/// What a rule for the calls of a trusted app covers. It holds nothing of the call that it was made
/// from but the permission: no query, header, body, command or commit.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CallScope {
    /// An app that is removed and trusted again has another ID.
    pub app: Id,
    pub reach: CallReach,
    pub permission: CallPermission,
    /// The App, item, host or key, as the broker digests them. Another one needs a review.
    pub destination: Digest,
    /// Only of a rule within one repository: the newest
    /// [revision](crate::launcher::enrolment::Enrolled) that the app was enrolled for when the owner
    /// saved it. It is for no permission that came later, and one that was withdrawn and given again
    /// did. A wider rule is for wherever its permission is enrolled, also later. It is not part of the
    /// reach, by which a rule is found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_to: Option<i64>,
}

/// For which launches of the app a rule is, and for which repositories. The launch goes by what the
/// broker stored of it when it was registered, and never by a label.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum CallReach {
    Session {
        project: Id,
        repository: RepoName,
        /// GitHub's, for calls of GitHub: its name can come to mean another one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_id: Option<u64>,
        session: Id,
    },
    Repository {
        project: Id,
        repository: RepoName,
        /// As in [`Self::Session`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_id: Option<u64>,
    },
    Project {
        project: Id,
        /// Whose repositories it is for, for calls of GitHub: each account has an App of its own,
        /// and the destination of the rule is one of them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    AllSessions {
        /// As in [`Self::Project`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
}

/// What a rule is compared with: all that decides whether it covers a call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AskedCall<'a> {
    pub(crate) app: &'a Id,
    pub(crate) project: &'a Id,
    /// `None` if it is of no session yet. No rule for one session covers it then.
    pub(crate) session: Option<&'a Id>,
    pub(crate) repository: &'a RepoName,
    /// By the enrolment, as for [`CallAccess`].
    pub(crate) repository_id: Option<u64>,
    pub(crate) action: &'a CallAction,
}

impl<'a> From<&'a CallAccess> for AskedCall<'a> {
    fn from(call: &'a CallAccess) -> Self {
        Self {
            app: &call.app,
            project: &call.project,
            session: Some(&call.session),
            repository: &call.repository,
            repository_id: call.repository_id,
            action: &call.action,
        }
    }
}

/// Why the rule for a call is looked for. What is found is the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// The app asks for the call: a use of the rule is taken, and one that does not hold any more is
    /// stopped.
    Ask,
    /// The app only checks what asking would give: nothing is changed.
    Check,
}

/// The kinds of [`CallReach`], the narrowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReachKind {
    Session,
    Repository,
    Project,
    AllSessions,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum CallPermission {
    /// Calls of GitHub's API, each right at exactly its level.
    Github {
        rights: PermissionSet,
    },
    /// Fetching with git, and reading the list of branches before a push.
    Fetch {},
    /// Pushing to a branch that starts with one of `prefixes`, and the list before it. They are the
    /// ones that were enrolled when the owner saved the rule.
    Push {
        prefixes: Vec<String>,
    },
    /// Exactly this path, whatever the query, the headers and the body are.
    Api {
        service: SecretName,
        method: String,
        path: String,
    },
    /// Any command.
    Ssh {
        target: TargetName,
        user: UnixUser,
    },
    Commit {},
}

/// How far a rule made of `call` can reach. A push changes a repository, so its rule stays in the
/// one whose branches the owner sees.
pub(crate) const fn offered(call: &CallAccess) -> &'static [ReachKind] {
    match &call.action {
        CallAction::Push { .. } | CallAction::PushRefs {} => {
            &[ReachKind::Session, ReachKind::Repository]
        }
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::Api { .. }
        | CallAction::Ssh { .. }
        | CallAction::Commit {} => &[
            ReachKind::Session,
            ReachKind::Repository,
            ReachKind::Project,
            ReachKind::AllSessions,
        ],
    }
}

impl CallReach {
    /// `None` for the session of a call that is of none.
    fn of(call: AskedCall<'_>, kind: ReachKind) -> Option<Self> {
        let project = call.project.clone();
        Some(match kind {
            ReachKind::Session => Self::Session {
                project,
                repository: call.repository.clone(),
                repository_id: call.repository_id,
                session: call.session?.clone(),
            },
            ReachKind::Repository => Self::Repository {
                project,
                repository: call.repository.clone(),
                repository_id: call.repository_id,
            },
            ReachKind::Project => Self::Project {
                project,
                account: account_of(call),
            },
            ReachKind::AllSessions => Self::AllSessions {
                account: account_of(call),
            },
        })
    }

    pub(crate) const fn kind(&self) -> ReachKind {
        match self {
            Self::Session { .. } => ReachKind::Session,
            Self::Repository { .. } => ReachKind::Repository,
            Self::Project { .. } => ReachKind::Project,
            Self::AllSessions { .. } => ReachKind::AllSessions,
        }
    }
}

/// The account on GitHub that `call` goes to, by whose App. `None` if it is no call of GitHub.
fn account_of(call: AskedCall<'_>) -> Option<String> {
    match call.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => Some(call.repository.owner().to_ascii_lowercase()),
        CallAction::Api { .. } | CallAction::Ssh { .. } | CallAction::Commit {} => None,
    }
}

impl ReachKind {
    /// Its name in the address of the review and in what the owner's browser sends.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Repository => "repository",
            Self::Project => "project",
            Self::AllSessions => "all_sessions",
        }
    }

    /// Whether it is within one repository of one project. Such a rule is for what that was enrolled
    /// for when the owner saved it, and a wider one for wherever its permission is enrolled.
    const fn is_in_one_repository(self) -> bool {
        match self {
            Self::Session | Self::Repository => true,
            Self::Project | Self::AllSessions => false,
        }
    }
}

impl CallPermission {
    fn of(call: &CallAccess, enrolment: &Enrolment) -> Option<Self> {
        Some(match &call.action {
            CallAction::Github { right, .. } => Self::Github {
                rights: PermissionSet::parse(right).ok()?,
            },
            CallAction::Fetch {} => Self::Fetch {},
            CallAction::PushRefs {} | CallAction::Push { .. } => {
                let prefixes = enrolment.push_prefixes(&call.repository);
                if prefixes.is_empty() {
                    return None;
                }
                Self::Push { prefixes }
            }
            CallAction::Api {
                service,
                method,
                path,
            } => Self::Api {
                service: service.clone(),
                method: method.clone(),
                path: path.clone(),
            },
            CallAction::Ssh { target, user } => Self::Ssh {
                target: target.clone(),
                user: user.clone(),
            },
            CallAction::Commit {} => Self::Commit {},
        })
    }

    /// What has to be enrolled for a rule to cover `action`: that itself, but for the list of branches
    /// before a push, which a rule for fetching covers as a fetch.
    const fn relies_on<'a>(&self, action: &'a CallAction) -> &'a CallAction {
        match self {
            Self::Fetch {} => &CallAction::Fetch {},
            Self::Github { .. }
            | Self::Push { .. }
            | Self::Api { .. }
            | Self::Ssh { .. }
            | Self::Commit {} => action,
        }
    }

    fn covers(&self, action: &CallAction) -> bool {
        match (self, action) {
            (Self::Github { rights }, CallAction::Github { right, .. }) => has_each(rights, right),
            (Self::Fetch {}, CallAction::Fetch {} | CallAction::PushRefs {})
            | (Self::Push { .. }, CallAction::PushRefs {})
            | (Self::Commit {}, CallAction::Commit {}) => true,
            // A prefix ends in `/`, so it is of whole segments.
            (Self::Push { prefixes }, CallAction::Push { branch }) => {
                prefixes.iter().any(|prefix| branch.starts_with(prefix))
            }
            (
                Self::Api {
                    service,
                    method,
                    path,
                },
                CallAction::Api {
                    service: called,
                    method: by,
                    path: at,
                },
            ) => (service, method, path) == (called, by, at),
            (
                Self::Ssh { target, user },
                CallAction::Ssh {
                    target: on,
                    user: login,
                },
            ) => (target, user) == (on, login),
            (
                Self::Github { .. }
                | Self::Fetch {}
                | Self::Push { .. }
                | Self::Api { .. }
                | Self::Ssh { .. }
                | Self::Commit {},
                _,
            ) => false,
        }
    }
}

/// Whether `rights` has each right that a call needs, at exactly its level: a rule for `write` is not
/// one for `read`. Every set has `metadata:read`, so a call that needs only that is covered only by a
/// rule that is for only that.
fn has_each(rights: &PermissionSet, needed: &str) -> bool {
    let Ok(needed) = PermissionSet::parse(needed) else {
        return false;
    };
    needed.is_only_metadata() == rights.is_only_metadata()
        && needed
            .iter()
            .all(|right| rights.iter().any(|has| has == right))
}

impl CallScope {
    /// What saving `call` with this reach would cover, by what its project is enrolled for and
    /// `enrolled_to`, which was read before that. `None` if it is not on offer for the call.
    pub(crate) fn of(
        call: &CallAccess,
        reach: ReachKind,
        (enrolment, enrolled_to): (&Enrolment, i64),
        destination: Digest,
    ) -> Option<Self> {
        if !offered(call).contains(&reach) {
            return None;
        }
        Some(Self {
            app: call.app.clone(),
            reach: CallReach::of(call.into(), reach)?,
            permission: CallPermission::of(call, enrolment)?,
            destination,
            enrolled_to: reach.is_in_one_repository().then_some(enrolled_to),
        })
    }

    /// Whether the rule is for `call`. What that is enrolled by, and where it goes, is compared once
    /// it is read.
    pub(crate) fn covers(&self, call: AskedCall<'_>) -> bool {
        self.app == *call.app
            && CallReach::of(call, self.reach.kind()).is_some_and(|reach| self.reach == reach)
            && self.permission.covers(call.action)
    }

    /// Whether what the rule needs to cover `call` is in `enrolment`. For a rule within one repository
    /// it also has to have been there all the time since the owner saved the rule.
    pub(crate) fn is_enrolled(&self, enrolment: &Enrolment, call: AskedCall<'_>) -> bool {
        let needed = self.permission.relies_on(call.action);
        let row = enrolment.covers(call.repository, needed);
        row.is_ok_and(|row| {
            // Every row gets a revision above all earlier ones.
            !self.reach.kind().is_in_one_repository()
                || self.enrolled_to.is_some_and(|to| row.revision <= to)
        })
    }

    /// Where the rule is found: a digest of what it covers. The destination and the enrolment are
    /// compared after that, as a change of one needs a review. A repository with the name of an
    /// earlier one, and another account, have a slot of their own, so that saving a rule there
    /// replaces none that it is no version of.
    pub(super) fn slot(&self) -> Result<String, RequestError> {
        let matched = serde_json::to_string(&(&self.app, &self.reach, &self.permission))?;
        Ok(format!("launch:{}", sha256_hex(&matched)))
    }
}

/// Whether a rule of the app that was stopped, and not removed, would cover `call` at `now` if it
/// were on. While there is one, an approver device saves no rule for such a call, however far that
/// would reach: it would approve again what was stopped. Where the call goes is not compared, as a
/// rule that was stopped for a change of that holds the earlier one. A stopped rule that cannot be
/// read may cover it.
///
/// # Errors
/// Storage failures.
pub(in crate::requests) async fn stopped_rule_covers(
    conn: &mut PgConnection,
    call: &CallAccess,
    now: i64,
) -> Result<bool, RequestError> {
    let stopped = rules_where!("launcher_app = $1 AND state NOT IN ('enabled', 'deleted')");
    let rows = sqlx::query(stopped)
        .bind(call.app.as_str())
        .fetch_all(conn)
        .await?;
    let may_cover = |row| {
        let Ok(rule) = Rule::from_row(row) else {
            tracing::warn!("a stopped rule of an app cannot be read, so a device saves no rule");
            return true;
        };
        match &rule.scope.target {
            RuleTarget::Call(scope) => {
                scope.app != call.app || (scope.covers(call.into()) && !rule.ended(now))
            }
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Operation(_) => true,
        }
    };
    Ok(rows.iter().any(may_cover))
}

impl Rule {
    /// Refuse to change the rule, or to enable it again, by a form. Those are for the rules of
    /// agents. One for the calls of an app is saved only with the approval of such a call, which
    /// checks the call, its enrolment and its destination.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] for the rule of an app.
    pub(crate) fn check_has_form(&self) -> Result<(), RequestError> {
        match self.scope.app() {
            Some(_) => Err(refused(SAVED_WITH_A_CALL)),
            None => Ok(()),
        }
    }
}

impl RuleScope {
    /// The trusted app whose calls the rule is for, if it is not for an agent.
    pub(super) fn app(&self) -> Option<&Id> {
        match &self.target {
            RuleTarget::Call(scope) => Some(&scope.app),
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Operation(_) => None,
        }
    }

    /// Whose rule the database says it is, in the column `agent`: the name of an agent, or what no
    /// agent can be called.
    pub(super) fn holder(&self) -> String {
        self.app().map_or_else(
            || self.agent.to_string(),
            |app| principal(&Principal::Launcher(app.clone())),
        )
    }

    /// The identity that whoever the rule is for has now. `None` once the agent is revoked, or the
    /// app is removed: one that is trusted later by the same name is another.
    pub(super) async fn current_key(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Option<String>, RequestError> {
        let Some(app) = self.app() else {
            return enrolled_key(conn, &self.agent).await;
        };
        Ok(sqlx::query_scalar(
            "SELECT key_fingerprint FROM trusted_apps WHERE id = $1 AND removed_at IS NULL",
        )
        .bind(app.as_str())
        .fetch_optional(conn)
        .await?)
    }

    /// As [`Self::current_key`], and `None` for an app that is no launcher at `now`.
    pub(super) async fn standing_key(
        &self,
        conn: &mut PgConnection,
        now: i64,
    ) -> Result<Option<String>, RequestError> {
        if let Some(app) = self.app() {
            let is_launcher: bool =
                sqlx::query_scalar(concat!("SELECT ", is_launcher!("$1", "$2")))
                    .bind(app.as_str())
                    .bind(now)
                    .fetch_one(&mut *conn)
                    .await?;
            if !is_launcher {
                return Ok(None);
            }
        }
        self.current_key(conn).await
    }
}

impl Requests {
    /// The identity of the agent that the rule which `input` asks for is bound to.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if there is none any more; storage failures.
    pub(super) async fn key_for(&self, input: &RuleInput) -> Result<String, RequestError> {
        if input.reach.is_some() {
            // The plan of a rule that reaches so far is made of the call itself.
            return Err(refused(
                "choose how far a rule reaches only for the call of a trusted app",
            ));
        }
        let mut conn = self.pool.acquire().await?;
        let key = enrolled_key(&mut conn, &input.agent).await?;
        key.ok_or_else(|| refused("choose an agent that is not revoked"))
    }

    /// The rules of the app that no one stopped, by their IDs. One that cannot be read, or is not what
    /// its index says, approves nothing: it is left out, so that the owner is asked, and the log
    /// names it.
    ///
    /// # Errors
    /// Storage failures.
    pub(in crate::requests) async fn enabled_rules_of_app(
        &self,
        app: &Id,
    ) -> Result<Vec<Rule>, RequestError> {
        let enabled = rules_where!("launcher_app = $1 AND state = 'enabled' ORDER BY id");
        let rows = sqlx::query(enabled)
            .bind(app.as_str())
            .fetch_all(&self.pool)
            .await?;
        let read = |row| {
            let rule = Rule::from_row(row)?;
            let index = (row.try_get("repository")?, row.try_get("extras")?);
            let is_its_own = rule.scope.app() == Some(app) && rule.scope.target.slot()? == index;
            Ok::<_, RequestError>(is_its_own.then_some(rule))
        };
        let readable = rows.iter().filter_map(|row| {
            let rule = read(row).ok().flatten();
            if rule.is_none() {
                // Without the error, which can quote the rule.
                let rule = UnreadableRule::of(row).id;
                let rule = rule.as_ref().map(Id::as_str);
                tracing::warn!(
                    rule,
                    "a rule of an app cannot be read, so it approves nothing"
                );
            }
            rule
        });
        Ok(readable.collect())
    }

    /// The plan that saves a rule for `covered`, of the app with the name `name`. It is a new version
    /// of the one that covers the same, whatever its state is.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the app is removed, or `expires_at` has passed; storage
    /// failures.
    pub(in crate::requests) async fn plan_for_app(
        &self,
        covered: CallScope,
        name: AgentName,
        expires_at: Option<i64>,
        now: i64,
    ) -> Result<RulePlan, RequestError> {
        let mut scope = RuleScope {
            agent: name,
            key_fingerprint: String::new(),
            target: RuleTarget::Call(Box::new(covered)),
            // A call gets no grant, so nothing of its rule depends on this.
            cap: Window::M15,
            expires_at,
        };
        let mut conn = self.pool.acquire().await?;
        let key = scope.current_key(&mut conn).await?;
        scope.key_fingerprint = key.ok_or_else(|| refused("this app is not trusted any more"))?;
        let (slot, extras) = scope.target.slot()?;
        let row = sqlx::query(rules_where!(
            "launcher_app = $1 AND repository = $2 AND extras = $3 AND state != 'deleted'"
        ))
        .bind(scope.app().map(Id::as_str))
        .bind(slot)
        .bind(extras)
        .fetch_optional(&mut *conn)
        .await?;
        let existing = row.as_ref().map(Rule::from_row).transpose()?;
        let plan = RulePlan {
            scopes: vec![scope],
            replacement: existing.map(Replacement::from),
            current: None,
        };
        check_plan(&mut conn, &plan, now).await?;
        Ok(plan)
    }

    /// Stop `rule` for review if it was saved for another destination than `now`, where the call
    /// that it covers goes. Returns the rule if not.
    ///
    /// # Errors
    /// Storage failures, and a rule that is for no such call, which is left as it is.
    pub(in crate::requests) async fn rule_going_to(
        &self,
        rule: Rule,
        now: &Digest,
        purpose: Purpose,
    ) -> Result<Option<Rule>, RequestError> {
        let is_same = match &rule.scope.target {
            RuleTarget::Call(saved) => saved.destination == *now,
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Operation(_) => {
                return Err(RequestError::Internal("a rule for no call of an app"));
            }
        };
        if is_same {
            return Ok(Some(rule));
        }
        self.stop_for_review(rule, purpose).await?;
        Ok(None)
    }

    /// Stop `rule`, which does not hold any more as the owner saved it, unless this is only a check.
    async fn stop_for_review(&self, rule: Rule, purpose: Purpose) -> Result<(), RequestError> {
        match purpose {
            Purpose::Ask => self.mark_rule_for_review(rule).await,
            Purpose::Check => Ok(()),
        }
    }

    /// The rule that covers `call`, of the [enabled ones](Self::enabled_rules_of_app) of its app: of
    /// several the one with the narrowest reach, and then with the first ID.
    /// It does not read the backend, and does not say whether the app may ask for the call.
    ///
    /// A rule for one repository is stopped for review if what it needs in `enrolment`, which is that
    /// of the call's project, was withdrawn since the owner saved it, also if it was given again. A
    /// wider rule is only not found for this call while that is not enrolled. It holds wherever it is,
    /// for repositories and projects that are enrolled later too.
    ///
    /// # Errors
    /// Storage failures.
    pub(in crate::requests) async fn rule_for_launch_call(
        &self,
        enabled: &[Rule],
        call: AskedCall<'_>,
        enrolment: &Enrolment,
        purpose: Purpose,
    ) -> Result<Option<Rule>, RequestError> {
        let now = self.clock.now();
        let mut covering: Vec<_> = enabled
            .iter()
            .filter_map(|rule| {
                let (reach, is_enrolled) = match &rule.scope.target {
                    RuleTarget::Call(scope) if scope.covers(call) => {
                        let is_enrolled = scope.is_enrolled(enrolment, call);
                        (scope.reach.kind(), is_enrolled)
                    }
                    RuleTarget::Call(_)
                    | RuleTarget::Installation { .. }
                    | RuleTarget::Github(_)
                    | RuleTarget::Exact(_)
                    | RuleTarget::Operation(_) => return None,
                };
                let is_live = rule.key == BoundKey::Live && !rule.ended(now);
                is_live.then_some((reach, is_enrolled, rule))
            })
            .collect();
        // Those that reach as far stay in the order of their IDs, so that it is always the same one
        // that is taken, charged and stopped.
        covering.sort_by_key(|(reach, ..)| *reach);
        for (reach, is_enrolled, rule) in covering {
            if is_enrolled {
                return Ok(Some(rule.clone()));
            }
            if reach.is_in_one_repository() {
                self.stop_for_review(rule.clone(), purpose).await?;
            }
        }
        Ok(None)
    }

    /// Take one of the uses that `rule` has today for a call of its app. If none is left, the owner
    /// is told so, once a day, and the call is one without a rule. A check only looks whether one is
    /// left: it takes none and tells nobody.
    ///
    /// The use is committed before the call's destination is read and before the transaction that
    /// approves. It stays taken if either fails, or the rule then approves nothing: it is what allows
    /// the call to read the backend without a place among those that wait for the owner.
    ///
    /// # Errors
    /// Storage failures.
    pub(in crate::requests) async fn take_call_of(
        &self,
        rule: &Rule,
        purpose: Purpose,
    ) -> Result<bool, RequestError> {
        let kind = DailyUse::AppCall;
        match purpose {
            Purpose::Ask => {}
            Purpose::Check => return self.has_daily_use(&rule.id, &kind).await,
        }
        if self.take_daily_use(&rule.id, &kind).await? {
            return Ok(true);
        }
        self.daily_limit_reached(&rule.scope.agent, &rule.id, &kind)
            .await;
        Ok(false)
    }
}
