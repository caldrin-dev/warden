//! File changes may cut an approved scope. Only the passkey path may reset it.
use super::{
    AgentName, AuditEvent, AuditOutcome, InstallationPermissions, PermissionSet, RepoName,
    RequestError, Requests, Rule, RuleInput, RuleScope, RuleTarget, StoredEntries, Window, begin,
    commit_ending, detached, end_access, end_rule_grants, refused,
};
use crate::audit::{GithubRuleReduced, Log};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt as _;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    github: Vec<FileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileEntry {
    pub agent: AgentName,
    pub owner: String,
    mode: Mode,
    permissions: Option<PermissionSet>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Off,
    Selected,
    All,
}

impl FileEntry {
    pub(crate) fn input(&self) -> RuleInput {
        RuleInput {
            installation: Some(self.owner.clone()),
            scheduled: None,
            agent: self.agent.clone(),
            repositories: Vec::new(),
            extras: self.permissions.clone(),
            cap: Window::M15,
            expires_at: None,
            replace: None,
            reach: None,
            releases: None,
        }
    }

    pub(crate) fn matches(&self, scope: &RuleScope) -> bool {
        self.agent == scope.agent
            && matches!(&scope.target, RuleTarget::Installation {
            file_owner: Some(owner), .. } if *owner == self.owner)
    }

    /// Whether `scope`, of an enabled rule, is all that this entry proposes. The file is no
    /// approval: a rule that keeps its earlier reach still needs the owner's.
    pub(crate) fn is_saved_as(&self, scope: &RuleScope) -> bool {
        self.matches(scope)
            && !scope.target.has_earlier_reach()
            && matches!(&scope.target, RuleTarget::Installation { permissions, .. }
                if *permissions == self.desired())
    }

    fn desired(&self) -> InstallationPermissions {
        self.permissions.clone().map_or(
            InstallationPermissions::All,
            InstallationPermissions::Selected,
        )
    }
}

/// A rule that was stopped or reduced, which ended its grants.
struct Cut {
    /// What was done, as the owner is told.
    what: String,
    /// Its audit entries.
    entries: StoredEntries,
}

async fn read(path: &Path) -> Option<Vec<FileEntry>> {
    const MAX: u64 = 64 * 1024;
    if !path.is_absolute() || !tokio::fs::symlink_metadata(path).await.ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    tokio::fs::File::open(path)
        .await
        .ok()?
        .take(MAX + 1)
        .read_to_string(&mut text)
        .await
        .ok()?;
    if text.len() as u64 > MAX {
        return None;
    }
    let mut config: Config = toml::from_str(&text).ok()?;
    let mut seen = std::collections::HashSet::new();
    for entry in &mut config.github {
        entry.owner.make_ascii_lowercase();
        format!("{}/example", entry.owner)
            .parse::<RepoName>()
            .ok()?;
        if !seen.insert((entry.agent.to_string(), entry.owner.clone()))
            || (entry.mode == Mode::Selected) != entry.permissions.is_some()
            || entry
                .permissions
                .as_ref()
                .is_some_and(PermissionSet::is_only_metadata)
        {
            return None;
        }
    }
    config.github.retain(|entry| entry.mode != Mode::Off);
    Some(config.github)
}

fn intersect(
    current: &InstallationPermissions,
    requested: &InstallationPermissions,
) -> InstallationPermissions {
    use InstallationPermissions::{All, Selected};
    match (current, requested) {
        (All, other) | (other, All) => other.clone(),
        (Selected(a), Selected(b)) => Selected(a.intersection(b)),
    }
}

pub(super) fn initial_limit(scope: &RuleScope) -> Result<Option<String>, RequestError> {
    match &scope.target {
        RuleTarget::Installation {
            file_owner: Some(_),
            permissions,
            ..
        } => Ok(Some(serde_json::to_string(permissions)?)),
        _ => Ok(None),
    }
}

pub(super) fn apply_limit(
    scope: &mut RuleScope,
    limit: Option<String>,
) -> Result<(), RequestError> {
    if let RuleTarget::Installation {
        file_owner: Some(_),
        permissions,
        ..
    } = &mut scope.target
    {
        let raw = limit
            .ok_or_else(|| RequestError::Corrupt("missing GitHub permission limit".to_owned()))?;
        let ceiling = serde_json::from_str(&raw)?;
        if intersect(permissions, &ceiling) != ceiling {
            return Err(RequestError::Corrupt(
                "invalid GitHub permission limit".to_owned(),
            ));
        }
        *permissions = ceiling;
    }
    Ok(())
}

impl Requests {
    /// Bind a broker-local permission file once, before accepting requests.
    ///
    /// # Errors
    /// Returns an error on duplicate configuration or failed reconciliation.
    pub async fn configure_github_file(&self, path: Option<PathBuf>) -> Result<(), RequestError> {
        if let Some(path) = path {
            self.github_rules
                .set(path)
                .map_err(|_| refused("GitHub file already configured"))?;
            self.sync_github_file().await?;
        } else {
            for rule in self.automatic_rules().await? {
                if matches!(
                    rule.scope.target,
                    RuleTarget::Installation {
                        file_owner: Some(_),
                        ..
                    }
                ) && rule.state == "enabled"
                {
                    self.mark_rule_for_review(rule.id, rule.generation).await?;
                }
            }
        }
        Ok(())
    }

    /// The entries of the permission file, or `None` without one, once every rule that
    /// gives more than they do is reduced or stopped.
    ///
    /// This only ends access, so it takes no `recorded_change`, which is held while the
    /// log is written. A caller that gives access on the strength of the entries holds
    /// that lock itself.
    pub(crate) async fn github_entries(&self) -> Result<Option<Vec<FileEntry>>, RequestError> {
        let Some(path) = self.github_rules.get().cloned() else {
            return Ok(None);
        };
        let this = self.clone();
        detached(&self.background, async move {
            this.reconcile_file(&path).await.map(Some)
        })
        .await
    }

    async fn reconcile_file(&self, path: &Path) -> Result<Vec<FileEntry>, RequestError> {
        let mut cuts = Vec::new();
        let pass = self.cut_rules(path, &mut cuts).await;
        // Only now, so that the log delays neither the next rule nor the next pass, and
        // before a failed pass returns: the rules it cut stay cut.
        let stored = StoredEntries::all(cuts.iter().map(|cut| cut.entries.clone()));
        if !cuts.is_empty() && self.settle_entries(&stored).await == AuditOutcome::Missing {
            for Cut { what, entries } in cuts {
                // The log may have taken the entries of some of them.
                let outcome = self.outcome_of(&entries).await;
                self.moved();
                if outcome == AuditOutcome::Missing {
                    self.tell_owner_unaudited(what);
                }
            }
        }
        let entries = pass?;
        if entries.is_none() {
            tracing::error!(
                "GitHub permission file missing or invalid. Installation rules disabled"
            );
        }
        Ok(entries.unwrap_or_default())
    }

    /// Cut the enabled rules to what the file at `path` allows. Returns the file's
    /// entries, or `None` if it is missing or invalid. One rule that cannot be read or cut
    /// does not keep the others: the first error is returned at the end. Adds what it cut to
    /// `cuts`, whose entries the caller settles even after an error.
    async fn cut_rules(
        &self,
        path: &Path,
        cuts: &mut Vec<Cut>,
    ) -> Result<Option<Vec<FileEntry>>, RequestError> {
        let _pass = self.file_pass.lock().await;
        // The rules first: one approved from a newer file than the one read here
        // then has another generation, and is left alone.
        let rules = self.listed_agent_rules().await?;
        let entries = read(path).await;
        // What one that cannot be read allows cannot be compared with the file.
        let mut failed = rules.failure();
        for rule in &rules.lost {
            let stopped = self.end_lost_rule(rule).await;
            // Whatever came of it, as below.
            self.moved();
            match stopped {
                Ok(Some(entries)) => cuts.push(Cut {
                    what: rule.stopping(),
                    entries,
                }),
                Ok(None) => {}
                Err(error) => {
                    tracing::error!(%error, "could not stop a rule that cannot be read");
                    failed.get_or_insert(error);
                }
            }
        }
        for rule in rules.readable {
            let RuleTarget::Installation { permissions, .. } = &rule.scope.target else {
                continue;
            };
            if rule.state != "enabled" {
                continue;
            }
            let reduced = entries
                .iter()
                .flatten()
                .find(|entry| entry.matches(&rule.scope))
                .map(|entry| intersect(permissions, &entry.desired()))
                .filter(|reduced| {
                    !matches!(reduced, InstallationPermissions::Selected(set)
                        if set.is_only_metadata())
                });
            let (how, cut) = match reduced {
                Some(reduced) if reduced == *permissions => continue,
                Some(reduced) => ("Reducing", self.reduce_rule(&rule, &reduced).await),
                None => {
                    let stopped = self
                        .stop_rule(&rule.id, super::NEEDS_REVIEW, Some(rule.generation), None)
                        .await;
                    let stopped = match stopped {
                        Err(RequestError::NotFound) => Ok(None),
                        stopped => stopped.map(Some),
                    };
                    ("Stopping", stopped)
                }
            };
            // Whatever came of it: a try that fails can take as long as one that works.
            self.moved();
            match cut {
                Ok(Some(entries)) => {
                    cuts.push(Cut {
                        what: format!("{how} automatic approval rule {}", rule.id),
                        entries,
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::error!(rule = %rule.id, %error, "could not cut a rule to the GitHub permission file");
                    failed.get_or_insert(error);
                }
            }
        }
        failed.map_or(Ok(entries), Err)
    }

    pub(crate) async fn sync_github_file(&self) -> Result<(), RequestError> {
        self.github_entries().await.map(drop)
    }

    /// Whether the file still proposes what `plan` enables. The caller holds
    /// `recorded_change`.
    pub(super) async fn check_file_plan(&self, plan: &super::RulePlan) -> Result<(), RequestError> {
        for scope in &plan.scopes {
            if let RuleTarget::Installation {
                file_owner: Some(_),
                permissions,
                ..
            } = &scope.target
            {
                let Some(entries) = self.github_entries().await? else {
                    return Err(refused("GitHub file disabled"));
                };
                if !entries
                    .iter()
                    .any(|entry| entry.matches(scope) && entry.desired() == *permissions)
                {
                    return Err(refused("GitHub file changed during review"));
                }
            }
        }
        Ok(())
    }

    /// Reduce `rule` to `limit` and end its grants. Returns the stored audit entries, or
    /// `None` if the rule has changed since it was read.
    async fn reduce_rule(
        &self,
        rule: &Rule,
        limit: &InstallationPermissions,
    ) -> Result<Option<StoredEntries>, RequestError> {
        end_access(&self.audit, |log| self.reduce_rule_once(log, rule, limit)).await
    }

    async fn reduce_rule_once(
        &self,
        log: Log,
        rule: &Rule,
        limit: &InstallationPermissions,
    ) -> Result<Option<StoredEntries>, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let raw = serde_json::to_string(limit)?;
        let changed = sqlx::query("UPDATE automatic_rules SET file_limit = $1, generation = generation + 1 WHERE id = $2 AND generation = $3 AND state = 'enabled'")
                .bind(&raw).bind(rule.id.as_str()).bind(rule.generation).execute(&mut *tx).await?;
        // The caller holds `file_pass`, so no other pass reduced it meanwhile. It was
        // stopped since it was read, and there is nothing left to reduce, or the owner
        // approved it again, which checks the file itself.
        if changed.rows_affected() != 1 {
            return Ok(None);
        }
        let mut events = vec![AuditEvent::GithubRuleReduced(GithubRuleReduced {
            rule_id: rule.id.clone(),
            revision: rule.revision,
            permissions: raw,
        })];
        let affected = end_rule_grants(&mut tx, &rule.id, now, &mut events).await?;
        let entries = commit_ending(&log, tx, events, now).await?;
        self.end_rule_activity(affected);
        Ok(Some(entries))
    }

    pub(super) async fn installation_target(
        &self,
        input: &RuleInput,
        owner: &str,
        existing: &mut Option<Rule>,
        now: i64,
    ) -> Result<RuleTarget, RequestError> {
        let file_owner = self.file_target(input, owner, existing).await?;
        let sample = format!("{owner}/example")
            .parse::<RepoName>()
            .map_err(|_| refused("invalid GitHub owner"))?;
        let app = self.backend.github_app(sample.owner()).await?;
        super::require_installation(
            self,
            &app,
            input
                .extras
                .as_ref()
                .unwrap_or(&PermissionSet::metadata_only()),
            now,
        )
        .await?;
        Ok(RuleTarget::Installation {
            file_owner,
            app_digest: app.policy().destination_digest(),
            installation_id: app.installation_id(),
            permissions: input.extras.clone().map_or(
                InstallationPermissions::All,
                InstallationPermissions::Selected,
            ),
            full_reach: true,
        })
    }

    async fn file_target(
        &self,
        input: &RuleInput,
        owner: &str,
        existing: &mut Option<Rule>,
    ) -> Result<Option<String>, RequestError> {
        let Some(entries) = self.github_entries().await? else {
            return Ok(None);
        };
        let entry = entries
            .iter()
            .find(|e| e.input() == *input)
            .ok_or_else(|| refused("review the current GitHub file"))?;
        *existing = self
            .automatic_rules()
            .await?
            .into_iter()
            .find(|r| entry.matches(&r.scope));
        Ok(Some(owner.to_owned()))
    }
}
