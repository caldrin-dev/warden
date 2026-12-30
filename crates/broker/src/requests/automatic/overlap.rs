//! Whether two rules for the calls of an app have a call in common. An approver device saves no rule
//! that has one in common with a stopped rule: it would approve again what was stopped. The call that
//! the rule is saved with does not matter, as the app chooses that.

use sqlx::PgConnection;
use warden_broker_proto::Id;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::release::RepoName;

use super::{CallPermission, CallReach, CallScope, Rule, RulePlan, RuleTarget};
use crate::requests::RequestError;

/// The rules of an app that are paused or need a review, by what each would cover if it were on.
/// `None` is one that may cover any call, as that cannot be told.
pub(in crate::requests) struct StoppedRules(Vec<Option<CallScope>>);

impl StoppedRules {
    /// Those of `app`, also when their end date has passed: waiting for that is no way around what the
    /// owner stopped. One that was removed is none of them.
    ///
    /// # Errors
    /// Storage failures.
    pub(in crate::requests) async fn of(
        conn: &mut PgConnection,
        app: &Id,
    ) -> Result<Self, RequestError> {
        let stopped = rules_where!("launcher_app = $1 AND state NOT IN ('enabled', 'deleted')");
        let rows = sqlx::query(stopped)
            .bind(app.as_str())
            .fetch_all(conn)
            .await?;
        let mut rules = Vec::new();
        for row in &rows {
            let Ok(rule) = Rule::from_row(row) else {
                tracing::warn!("a stopped rule of an app cannot be read, so a device saves none");
                rules.push(None);
                continue;
            };
            rules.push(match rule.scope.target {
                RuleTarget::Call(scope) => (scope.app == *app).then_some(*scope),
                RuleTarget::Installation { .. }
                | RuleTarget::Github(_)
                | RuleTarget::Exact(_)
                | RuleTarget::Releases(_)
                | RuleTarget::Operation(_) => None,
            });
        }
        Ok(Self(rules))
    }

    /// Whether a rule that `plan` saves for this app could approve a call that one of these is for.
    pub(in crate::requests) fn overlap(&self, plan: &RulePlan) -> bool {
        let is_brought_back = |saved: &CallScope| {
            let mut stopped = self.0.iter();
            stopped.any(|stopped| {
                stopped
                    .as_ref()
                    .is_none_or(|stopped| stopped.overlaps(saved))
            })
        };
        plan.scopes.iter().any(|scope| match &scope.target {
            RuleTarget::Call(saved) => is_brought_back(saved),
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Releases(_)
            | RuleTarget::Operation(_) => !self.0.is_empty(),
        })
    }
}

impl CallScope {
    /// Whether there may be a call that both this and `other` cover. Where the calls go is not
    /// compared: a rule that was stopped for a change of that holds the earlier destination.
    fn overlaps(&self, other: &Self) -> bool {
        self.app == other.app
            && self.reach.overlaps(&other.reach)
            && self.permission.overlaps(&other.permission)
    }
}

/// What a reach is limited to. `None` is any.
struct Limits<'a> {
    project: Option<&'a Id>,
    /// With the ID that GitHub has for it.
    repository: Option<(&'a RepoName, Option<u64>)>,
    session: Option<&'a Id>,
}

/// Whether two limits have something in common: unless both are there and are `apart`.
fn meet<T: Copy>(one: Option<T>, other: Option<T>, apart: impl FnOnce(T, T) -> bool) -> bool {
    !one.zip(other).is_some_and(|(one, other)| apart(one, other))
}

impl CallReach {
    /// The account of a wide reach is left out. Two reaches with different ones count as having calls
    /// in common, which is stricter than they are.
    const fn limits(&self) -> Limits<'_> {
        match self {
            Self::Session {
                project,
                repository,
                repository_id,
                session,
            } => Limits {
                project: Some(project),
                repository: Some((repository, *repository_id)),
                session: Some(session),
            },
            Self::Repository {
                project,
                repository,
                repository_id,
            } => Limits {
                project: Some(project),
                repository: Some((repository, *repository_id)),
                session: None,
            },
            Self::Project {
                project,
                account: _,
            } => Limits {
                project: Some(project),
                repository: None,
                session: None,
            },
            Self::AllSessions { account: _ } => Limits {
                project: None,
                repository: None,
                session: None,
            },
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        let (one, other) = (self.limits(), other.limits());
        meet(one.project, other.project, |one, other| one != other)
            && meet(one.session, other.session, |one, other| one != other)
            && meet(one.repository, other.repository, |one, other| {
                // One that was renamed keeps its ID, and a name can come to mean another one.
                !one.0.matches(other.0) && (one.1.is_none() || one.1 != other.1)
            })
    }
}

impl CallPermission {
    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Github { rights }, Self::Github { rights: others }) => {
                share_a_right(rights, others)
            }
            // Each of these is also for the list of branches that a push begins with.
            (Self::Fetch {} | Self::Push { .. }, Self::Fetch {} | Self::Push { .. })
            | (Self::Commit {}, Self::Commit {}) => true,
            (
                Self::Api {
                    service,
                    method,
                    path,
                },
                Self::Api {
                    service: other,
                    method: by,
                    path: at,
                },
            ) => (service, method, path) == (other, by, at),
            (
                Self::Ssh { target, user },
                Self::Ssh {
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

/// Whether some call needs only rights that both have. A rule with only `metadata:read` is for the
/// calls that need nothing else, and every other set has that right too without being for them.
fn share_a_right(one: &PermissionSet, other: &PermissionSet) -> bool {
    if one.is_only_metadata() || other.is_only_metadata() {
        return one.is_only_metadata() && other.is_only_metadata();
    }
    one.iter()
        .filter(|right| right.name() != "metadata")
        .any(|right| other.iter().any(|has| has == right))
}

#[cfg(test)]
mod tests;
