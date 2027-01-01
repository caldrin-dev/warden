//! Stable rule identities. The SQL index selects a candidate, never authorizes
//! it. Issuance compares the approved destination to a fresh policy snapshot.

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::release::{ReleaseSteps, RepoName};
use warden_broker_proto::{Access, AgentName, ApiGrant, CommitSigningGrant, GrantAccess, Window};

use super::{
    CallScope, ENABLED, NEEDS_REVIEW, OperationScope, PAUSED, ReleasesScope, Rule, RuleScope,
    extras_slot, refused,
};
use crate::policy::{GithubPermissionPolicy, SshMode};
use crate::requests::{Destination, ReleaseFacts, RequestError, Requests, sha256_hex};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InstallationPermissions {
    All,
    Selected(PermissionSet),
}

impl InstallationPermissions {
    pub(super) fn permits(&self, wanted: &PermissionSet) -> bool {
        match self {
            Self::All => true,
            Self::Selected(set) => set.covers_all(wanted),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RuleTarget {
    Installation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_owner: Option<String>,
        app_digest: String,
        installation_id: u64,
        permissions: InstallationPermissions,
        /// Whether the owner saved it with all that it can reach now. A rule saved while an
        /// item without `extra_permissions` allowed no extras has no such field, and keeps
        /// [that reach](crate::policy::GithubPermissionPolicy::permits_earlier): the owner
        /// has not seen the wider one. Only a passkey for a new version sets it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        full_reach: bool,
    },
    Github(GithubScope),
    Exact(ExactScope),
    /// Calls through `warden launch`.
    Operation(Box<OperationScope>),
    /// The calls of a trusted app.
    Call(Box<CallScope>),
    /// The next releases of a repository, up to a number.
    Releases(ReleasesScope),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GithubScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled: Option<warden_broker_proto::github_token::ReadProfile>,
    pub repositories: Vec<GrantRepository>,
    pub app_digest: String,
    pub permissions: PermissionSet,
    pub extras: Option<PermissionSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExactScope {
    pub access: Access,
    pub destination_digest: String,
    pub details: ExactDetails,
    /// Keep the original ceiling even when an edit only changes the limits
    /// and the operator has since removed or changed the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_limit: Option<Window>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExactDetails {
    Ssh {
        relay: bool,
        host: String,
        port: u16,
    },
    Api(ApiGrant),
    CommitSigning(CommitSigningGrant),
    Release {
        facts_digest: String,
        manifest: Option<String>,
        publish: bool,
        tag_in_place: bool,
        /// Also in `facts_digest`; kept for the rule's page to warn.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        off_default_branch: bool,
    },
}

impl ExactScope {
    pub(crate) fn new(
        access: &Access,
        destination: &Destination,
        release: Option<&ReleaseFacts>,
    ) -> Result<Self, RequestError> {
        let details = match (access, destination, release) {
            (Access::Ssh { target, user, .. }, Destination::Ssh(policy), None)
                if target == &policy.name && policy.users.contains(user) =>
            {
                ExactDetails::Ssh {
                    relay: policy.mode == SshMode::Relay,
                    host: policy.host.clone(),
                    port: policy.port,
                }
            }
            (
                Access::Api {
                    secret,
                    methods,
                    path_prefix,
                },
                Destination::Api(policy),
                None,
            ) if secret == &policy.name => {
                let scope = policy
                    .scope(methods.as_deref(), path_prefix.as_deref())
                    .map_err(RequestError::Rejected)?;
                ExactDetails::Api(policy.grant_for(&scope))
            }
            (Access::CommitSigning {}, Destination::CommitSigning(policy), None) => {
                ExactDetails::CommitSigning(policy.grant())
            }
            (Access::Release { repository, .. }, Destination::Release(policy), Some(facts))
                if repository.matches(&policy.repository) =>
            {
                ExactDetails::Release {
                    facts_digest: sha256_hex(&serde_json::to_string(facts)?),
                    manifest: policy.manifest.clone(),
                    publish: policy.publish,
                    tag_in_place: facts.tag_in_place,
                    off_default_branch: !facts.on_default_branch,
                }
            }
            _ => {
                return Err(refused(
                    "the requested access no longer matches its destination",
                ));
            }
        };
        Ok(Self {
            access: normalized(access),
            destination_digest: destination.digest(),
            provider_limit: match destination {
                Destination::Api(policy) => policy.provider_max,
                _ => None,
            },
            details,
        })
    }

    /// Whether `held`, a grant for commit signing or a release, is what a new one for this
    /// would be.
    pub(super) fn is_same_as(&self, held: &GrantAccess) -> bool {
        match (&self.details, &self.access, held) {
            (ExactDetails::CommitSigning(grant), _, GrantAccess::CommitSigning(held)) => {
                grant == held
            }
            (
                ExactDetails::Release {
                    manifest,
                    publish,
                    tag_in_place,
                    off_default_branch,
                    ..
                },
                Access::Release {
                    repository,
                    tag,
                    commit,
                },
                GrantAccess::Release(held),
            ) => {
                let steps = ReleaseSteps {
                    tag: !tag_in_place,
                    manifest: manifest.clone(),
                    publish: *publish,
                };
                // The digest is of the key too.
                (&held.repository, &held.tag, &held.commit) == (repository, tag, commit)
                    && held.off_default_branch == *off_default_branch
                    && held.steps == steps
                    && held.digest == self.destination_digest
            }
            _ => false,
        }
    }
}

// The ephemeral SSH public key belongs to one grant, never the standing
// approval. API methods form a set. Keep absent values distinct from explicit
// constraints even if the policy currently resolves them to the same scope.
fn normalized(access: &Access) -> Access {
    let mut answer = access.clone();
    match &mut answer {
        Access::Ssh { public_key, .. } => public_key.clear(),
        Access::Api {
            methods: Some(methods),
            ..
        } => {
            methods.sort_unstable();
            methods.dedup();
        }
        _ => {}
    }
    answer
}

// Keep the existing unique (agent, repository, extras) index. A single
// repository still matches its original spelling under NOCASE. A colon cannot
// occur in a repository name, so other scopes have a disjoint namespace.
fn github_slot<'a>(
    names: impl Iterator<Item = &'a RepoName>,
    extras: Option<&PermissionSet>,
) -> (String, String) {
    let mut names = names
        .map(|name| name.as_str().to_ascii_lowercase())
        .collect::<Vec<_>>();
    names.sort_unstable();
    let key = match names.as_slice() {
        [one] => one.clone(),
        _ => format!("github:{}", names.join(":")),
    };
    (key, extras_slot(extras))
}

fn slot(access: &Access) -> Result<(String, String), RequestError> {
    if let Access::GithubToken(token) = access {
        return Ok(github_slot(
            token.repositories.iter(),
            token.extra_permissions.as_ref(),
        ));
    }
    let digest = sha256_hex(&serde_json::to_string(&normalized(access))?);
    Ok((format!("access:{digest}"), extras_slot(None)))
}

impl RuleTarget {
    /// Whether it keeps the reach that installation rules had before
    /// (see `full_reach` of [`Self::Installation`]).
    pub(crate) fn has_earlier_reach(&self) -> bool {
        matches!(
            self,
            Self::Installation {
                full_reach: false,
                ..
            }
        )
    }

    /// Whether this is an installation rule that covers all of `wanted`, for an App whose
    /// item says `policy`. The item's own limit on a request is checked apart.
    pub(super) fn reaches(&self, wanted: &PermissionSet, policy: &GithubPermissionPolicy) -> bool {
        matches!(
            self,
            Self::Installation { permissions, full_reach, .. }
                if permissions.permits(wanted) && (*full_reach || policy.permits_earlier(wanted))
        )
    }

    /// This target in the plan of a new version, whose review shows its full reach.
    pub(super) fn reviewed(mut self) -> Self {
        if let Self::Installation { full_reach, .. } = &mut self {
            *full_reach = true;
        }
        self
    }

    pub(super) fn slot(&self) -> Result<(String, String), RequestError> {
        match self {
            Self::Installation {
                file_owner: Some(owner),
                ..
            } => Ok((format!("installation:file:{owner}"), "managed".to_owned())),
            Self::Installation {
                app_digest,
                permissions,
                ..
            } => Ok((
                format!("installation:{app_digest}"),
                match permissions {
                    InstallationPermissions::All => "all",
                    InstallationPermissions::Selected(_) => "selected",
                }
                .to_owned(),
            )),
            Self::Github(github) if github.scheduled.is_some() => {
                let [repo] = github.repositories.as_slice() else {
                    return Err(refused("scheduled rule must cover one repository"));
                };
                Ok(read_slot(&repo.name, &github.permissions))
            }
            Self::Github(github) => Ok(github_slot(
                github.repositories.iter().map(|repo| &repo.name),
                github.extras.as_ref(),
            )),
            Self::Exact(exact) => slot(&exact.access),
            Self::Operation(scope) => Ok((scope.slot()?, extras_slot(None))),
            Self::Call(scope) => Ok((scope.slot()?, extras_slot(None))),
            Self::Releases(scope) => Ok(scope.slot()),
        }
    }

    /// Whether the rule approves single calls, each once. It gives no grant then, so a longest one
    /// means nothing.
    pub(crate) const fn is_for_calls(&self) -> bool {
        match self {
            Self::Operation(_) | Self::Call(_) => true,
            Self::Installation { .. } | Self::Github(_) | Self::Exact(_) | Self::Releases(_) => {
                false
            }
        }
    }

    /// Whether only the passkey can save a rule for this, whatever an approver device was shown.
    /// What stores a rule asks this by itself.
    pub(super) const fn keeps_passkey(&self) -> bool {
        match self {
            Self::Releases(_) => true,
            Self::Installation { .. }
            | Self::Github(_)
            | Self::Exact(_)
            | Self::Operation(_)
            | Self::Call(_) => false,
        }
    }

    /// Whether the rule itself limits how long each grant lasts. Not for calls, which get none,
    /// nor for releases, where the request says it.
    pub(crate) const fn limits_each_grant(&self) -> bool {
        match self {
            Self::Installation { .. } | Self::Github(_) | Self::Exact(_) => true,
            Self::Operation(_) | Self::Call(_) | Self::Releases(_) => false,
        }
    }
}

fn read_slot(repo: &RepoName, permissions: &PermissionSet) -> (String, String) {
    (
        format!("read:{}", repo.as_str().to_ascii_lowercase()),
        permissions.to_string(),
    )
}

impl Requests {
    /// Whether `agent` has an enabled installation rule, for any owner. Reads storage only.
    pub(super) async fn has_installation_rule(
        &self,
        agent: &AgentName,
    ) -> Result<bool, RequestError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM automatic_rules WHERE agent = $1 AND state = 'enabled' AND repository LIKE 'installation:%')")
            .bind(agent.as_str()).fetch_one(&self.pool).await?)
    }

    /// The installation rule of `agent` for `owner` that covers `wanted`; one from the
    /// configuration file is the only one, whatever it covers. Can read the owner's App, so
    /// the caller holds a [`Place`](crate::requests::limits::Place).
    pub(super) async fn installation_rule(
        &self,
        agent: &AgentName,
        key: &str,
        owner: &str,
        wanted: &PermissionSet,
    ) -> Result<Option<Rule>, RequestError> {
        if self.github_rules.get().is_some() {
            self.sync_github_file().await?;
            return self
                .rule_in_slot(
                    agent,
                    (
                        format!("installation:file:{}", owner.to_ascii_lowercase()),
                        "managed".to_owned(),
                    ),
                )
                .await;
        }
        if !self.has_installation_rule(agent).await? {
            return Ok(None);
        }
        let app = self.backend.github_app(owner).await?;
        let digest = app.policy().destination_digest();
        // An Allow all rule with its earlier reach can cover less than a newer Selected one.
        for mode in ["all", "selected"] {
            if let Some(rule) = self
                .rule_in_slot(agent, (format!("installation:{digest}"), mode.to_owned()))
                .await?
                && rule.scope.is_usable(key, self.clock.now())
                && rule.scope.target.reaches(wanted, app.permissions())
            {
                return Ok(Some(rule));
            }
        }
        Ok(None)
    }

    pub(super) async fn matching_rule(
        &self,
        agent: &AgentName,
        access: &Access,
    ) -> Result<Option<Rule>, RequestError> {
        self.rule_in_slot(agent, slot(access)?).await
    }

    pub(super) async fn scheduled_rule(
        &self,
        agent: &AgentName,
        repo: &RepoName,
        permissions: &PermissionSet,
    ) -> Result<Option<Rule>, RequestError> {
        self.rule_in_slot(agent, read_slot(repo, permissions)).await
    }

    pub(super) async fn rule_in_slot(
        &self,
        agent: &AgentName,
        index: (String, String),
    ) -> Result<Option<Rule>, RequestError> {
        self.rule_in_state(agent, index, &[ENABLED]).await
    }

    /// The rule of `agent` that needs review in the slot of `target`, which a new version
    /// for `target` replaces.
    pub(super) async fn rule_to_review(
        &self,
        agent: &AgentName,
        target: &RuleTarget,
    ) -> Result<Option<Rule>, RequestError> {
        self.rule_in_state(agent, target.slot()?, &[NEEDS_REVIEW])
            .await
    }

    /// The rule of `agent` for calls of the type in `scope`, in whatever state it is.
    pub(super) async fn rule_for_slot_of(
        &self,
        agent: &AgentName,
        scope: &OperationScope,
    ) -> Result<Option<Rule>, RequestError> {
        let index = (scope.slot()?, extras_slot(None));
        self.rule_in_state(agent, index, &[ENABLED, NEEDS_REVIEW, PAUSED])
            .await
    }

    pub(super) async fn rule_in_state(
        &self,
        agent: &AgentName,
        index: (String, String),
        states: &[&'static str],
    ) -> Result<Option<Rule>, RequestError> {
        let row = self.row_in_state(agent, &index, states).await?;
        row.map(|row| Rule::in_slot(&row, agent, &index))
            .transpose()
    }

    /// The row of [`Self::rule_in_state`], which [`Rule::in_slot`] reads.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn row_in_state(
        &self,
        agent: &AgentName,
        index: &(String, String),
        states: &[&'static str],
    ) -> Result<Option<PgRow>, RequestError> {
        let row = sqlx::query(rules_where!(
            "agent = $1 AND repository = $2 AND extras = $3 AND state = ANY($4)"
        ))
        .bind(agent.as_str())
        .bind(&index.0)
        .bind(&index.1)
        .bind(states)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }
}

impl Rule {
    /// The rule of `row`, which was found for `agent` in the slot `index`.
    ///
    /// # Errors
    /// It cannot be read, or belongs in another slot.
    pub(super) fn in_slot(
        row: &PgRow,
        agent: &AgentName,
        index: &(String, String),
    ) -> Result<Self, RequestError> {
        let rule = Self::from_row(row)?;
        if &rule.scope.agent != agent || rule.scope.target.slot()? != *index {
            return Err(RequestError::Corrupt(
                "automatic rule does not match its index".to_owned(),
            ));
        }
        Ok(rule)
    }
}

// Older immutable versions stored their single GitHub repository directly
// alongside the limits. Never rewrite these records or their audit events.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyScope {
    agent: AgentName,
    key_fingerprint: String,
    repository: GrantRepository,
    app_digest: String,
    permissions: PermissionSet,
    extras: Option<PermissionSet>,
    cap: Window,
    expires_at: Option<i64>,
}

impl RuleScope {
    pub(in crate::requests) fn decode(stored: &str) -> Result<Self, RequestError> {
        if let Ok(scope) = serde_json::from_str::<Self>(stored) {
            // Saving refuses it, so what is stored is damaged, and must not approve without an end.
            if matches!(scope.target, RuleTarget::Releases(_)) && scope.expires_at.is_none() {
                return Err(RequestError::Corrupt(
                    "a rule for releases has no end date".to_owned(),
                ));
            }
            return Ok(scope);
        }
        let old: LegacyScope = serde_json::from_str(stored)?;
        Ok(Self {
            agent: old.agent,
            key_fingerprint: old.key_fingerprint,
            target: RuleTarget::Github(GithubScope {
                scheduled: None,
                repositories: vec![old.repository],
                app_digest: old.app_digest,
                permissions: old.permissions,
                extras: old.extras,
            }),
            cap: old.cap,
            expires_at: old.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requests::ReleasePolicy;

    #[test]
    fn incomplete_installation_rule_never_means_allow_all() {
        let mut row =
            serde_json::to_value(crate::requests::automatic::page_fixture().0.scope).unwrap();
        row["target"] =
            serde_json::json!({"installation":{"app_digest":"example","installation_id":123}});
        assert!(RuleScope::decode(&row.to_string()).is_err());
        row["target"]["installation"]["permissions"] = serde_json::Value::Null;
        assert!(RuleScope::decode(&row.to_string()).is_err());
    }

    #[test]
    fn older_versions_retain_the_same_single_repository_and_permissions() {
        let expected = crate::requests::automatic::page_fixture().0.scope;
        let RuleTarget::Github(github) = &expected.target else {
            panic!("expected the GitHub fixture");
        };
        let old = serde_json::json!({
            "agent": expected.agent, "key_fingerprint": expected.key_fingerprint,
            "repository": github.repositories[0], "app_digest": github.app_digest,
            "permissions": github.permissions, "extras": github.extras,
            "cap": expected.cap, "expires_at": expected.expires_at,
        });
        assert_eq!(RuleScope::decode(&old.to_string()).unwrap(), expected);
        let mut ambiguous = old;
        ambiguous["target"] = serde_json::to_value(&expected.target).unwrap();
        assert!(RuleScope::decode(&ambiguous.to_string()).is_err());
        assert_eq!(
            RuleScope::decode(&serde_json::to_string(&expected).unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn ssh_index_ignores_only_the_ephemeral_key() {
        let ssh = |target: &str, user: &str, key: &str| {
            slot(&Access::Ssh {
                target: target.parse().unwrap(),
                user: user.parse().unwrap(),
                public_key: key.into(),
            })
            .unwrap()
        };
        let approved = ssh("web", "deploy", "first");
        assert_eq!(approved, ssh("web", "deploy", "second"));
        assert_ne!(approved, ssh("web", "admin", "first"));
        assert_ne!(approved, ssh("app", "deploy", "first"));
    }

    #[test]
    fn api_index_keeps_method_set_prefix_and_secret_name() {
        let api = |name: &str, methods: &[&str], prefix: &str| {
            slot(&Access::Api {
                secret: name.parse().unwrap(),
                methods: Some(methods.iter().map(|s| (*s).to_owned()).collect()),
                path_prefix: Some(prefix.into()),
            })
            .unwrap()
        };
        let approved = api("home", &["GET", "POST"], "/v1");
        assert_eq!(approved, api("home", &["POST", "GET"], "/v1"));
        assert_ne!(approved, api("home", &["POST", "GET", "PUT"], "/v1"));
        assert_ne!(approved, api("home", &["POST", "GET"], "/"));
        assert_ne!(approved, api("work", &["POST", "GET"], "/v1"));
    }

    #[test]
    fn release_binds_repository_tag_commit_policy_and_reviewed_facts() {
        let repository: RepoName = "example-owner/example-repo".parse().unwrap();
        let release = |tag: &str, digit: &str| Access::Release {
            repository: repository.clone(),
            tag: tag.parse().unwrap(),
            commit: digit.repeat(40).parse().unwrap(),
        };
        let access = release("v1.2.3", "1");
        assert_ne!(
            slot(&access).unwrap(),
            slot(&release("v1.2.4", "1")).unwrap()
        );
        assert_ne!(
            slot(&access).unwrap(),
            slot(&release("v1.2.3", "2")).unwrap()
        );
        let policy = ReleasePolicy {
            repository,
            key_fingerprint: "SHA256:example".into(),
            manifest: Some("SHA256SUMS".into()),
            publish: true,
            key_digest: "a".repeat(64),
            app_digest: "b".repeat(64),
            settings: crate::requests::ReleaseSettings {
                tagger_name: "Release Bot".into(),
                tagger_email: "release@example.com".into(),
                manifest: None,
                app_id: "987654".into(),
            },
        };
        let dest = Destination::Release(policy.clone());
        let mut facts = ReleaseFacts {
            commit_title: "Release v1.2.3".into(),
            commit_date: "2026-01-01T00:00:00Z".into(),
            on_default_branch: true,
            changelog: None,
            changelog_cut: false,
            tag_in_place: false,
            previous_tag: None,
        };
        let approved = ExactScope::new(&access, &dest, Some(&facts)).unwrap();
        let changed = Destination::Release(ReleasePolicy {
            publish: false,
            ..policy
        });
        assert_ne!(
            approved,
            ExactScope::new(&access, &changed, Some(&facts)).unwrap()
        );
        facts.tag_in_place = true;
        assert_ne!(
            approved,
            ExactScope::new(&access, &dest, Some(&facts)).unwrap()
        );
        facts.tag_in_place = false;
        facts.changelog = Some("Updated".into());
        assert_ne!(
            approved,
            ExactScope::new(&access, &dest, Some(&facts)).unwrap()
        );
        facts.changelog = None;
        facts.on_default_branch = false;
        assert_ne!(
            approved,
            ExactScope::new(&access, &dest, Some(&facts)).unwrap()
        );
        assert!(ExactScope::new(&access, &dest, None).is_err());
    }
}
