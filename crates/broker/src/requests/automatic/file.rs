//! File changes may cut an approved scope. Only the passkey path may reset it.
use super::{
    AgentName, AuditEvent, InstallationPermissions, PermissionSet, RepoName, RequestError,
    Requests, Rule, RuleInput, RuleScope, RuleTarget, Window, begin, commit_with_entries,
    end_rule_grants, refused,
};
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
        }
    }

    pub(crate) fn matches(&self, scope: &RuleScope) -> bool {
        self.agent == scope.agent
            && matches!(&scope.target, RuleTarget::Installation {
            file_owner: Some(owner), .. } if *owner == self.owner)
    }

    pub(crate) fn desired(&self) -> InstallationPermissions {
        self.permissions.clone().map_or(
            InstallationPermissions::All,
            InstallationPermissions::Selected,
        )
    }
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
                    self.mark_rule_for_review(rule).await?;
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn github_entries(&self) -> Result<Option<Vec<FileEntry>>, RequestError> {
        let _change = self.recorded_change.lock().await;
        self.reconcile_locked().await
    }

    pub(super) async fn reconcile_locked(&self) -> Result<Option<Vec<FileEntry>>, RequestError> {
        let Some(path) = self.github_rules.get() else {
            return Ok(None);
        };
        let entries = read(path).await;
        for rule in self.automatic_rules().await? {
            let RuleTarget::Installation { permissions, .. } = &rule.scope.target else {
                continue;
            };
            if rule.state != "enabled" {
                continue;
            }
            let Some(entry) = entries
                .iter()
                .flatten()
                .find(|entry| entry.matches(&rule.scope))
            else {
                self.mark_rule_for_review(rule).await?;
                continue;
            };
            let reduced = intersect(permissions, &entry.desired());
            if &reduced != permissions {
                if let InstallationPermissions::Selected(set) = &reduced
                    && set.is_only_metadata()
                {
                    self.mark_rule_for_review(rule).await?;
                } else {
                    self.reduce_rule(&rule, &reduced).await?;
                }
            }
        }
        if entries.is_none() {
            tracing::error!(
                "GitHub permission file missing or invalid. Installation rules disabled"
            );
        }
        Ok(Some(entries.unwrap_or_default()))
    }

    pub(crate) async fn sync_github_file(&self) -> Result<(), RequestError> {
        if self.github_rules.get().is_none() {
            return Ok(());
        }
        self.github_entries().await.map(drop)
    }

    pub(super) async fn check_file_plan(&self, plan: &super::RulePlan) -> Result<(), RequestError> {
        for scope in &plan.scopes {
            if let RuleTarget::Installation {
                file_owner: Some(_),
                permissions,
                ..
            } = &scope.target
            {
                let Some(entries) = self.reconcile_locked().await? else {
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

    async fn reduce_rule(
        &self,
        rule: &Rule,
        limit: &InstallationPermissions,
    ) -> Result<(), RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let raw = serde_json::to_string(limit)?;
        let changed = sqlx::query("UPDATE automatic_rules SET file_limit = ?, generation = generation + 1 WHERE id = ? AND generation = ? AND state = 'enabled'")
            .bind(&raw).bind(rule.id.as_str()).bind(rule.generation).execute(&mut *tx).await?;
        // The caller holds `recorded_change`, so no rule is enabled or reduced meanwhile:
        // this one was stopped since it was read, and there is nothing left to reduce.
        if changed.rows_affected() != 1 {
            return Ok(());
        }
        let mut events = vec![AuditEvent::GithubRuleReduced {
            rule_id: rule.id.clone(),
            revision: rule.revision,
            permissions: raw,
        }];
        let affected = end_rule_grants(&mut tx, &rule.id, now, &mut events).await?;
        let entries = commit_with_entries(tx, events, now).await?;
        self.end_rule_activity(affected);
        self.settle_entries(&entries).await;
        Ok(())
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
