//! Turning what the owner filled in into the plan of the rules they review.

use warden_broker_proto::Access;
use warden_broker_proto::github_token::{GrantRepository, MAX_REPOSITORIES};

use super::{
    ExactScope, GithubScope, Replacement, RuleInput, RulePlan, RuleScope, RuleTarget, check_plan,
    enrolled_key, refused, require_installation,
};
use crate::github_app;
use crate::requests::github_permissions::{check_extras, full_set, not_allowed_text};
use crate::requests::github_scope::{self, Resolution, resolution_of};
use crate::requests::{PendingView, RequestError, Requests};

impl Requests {
    async fn provider_target(
        &self,
        name: &warden_broker_proto::SecretName,
        input: &RuleInput,
        pending: bool,
    ) -> Result<RuleTarget, RequestError> {
        if pending
            || input.replace.is_some()
            || input.installation.is_some()
            || input.scheduled.is_some()
            || input.extras.is_some()
            || !input.repositories.is_empty()
        {
            return Err(refused("review a single provider operation"));
        }
        let policy = self
            .backend
            .api_secret(name)
            .await
            .map_err(RequestError::from_secret_lookup)?;
        if !policy.is_provider() || input.cap > policy.max_window {
            return Err(refused(
                "choose a filtered provider operation within its grant limit",
            ));
        }
        let access = Access::Api {
            secret: name.clone(),
            methods: None,
            path_prefix: None,
        };
        Ok(RuleTarget::Exact(ExactScope::new(
            &access,
            &crate::requests::Destination::Api(policy),
            None,
        )?))
    }

    pub(crate) async fn prepare_rule(
        &self,
        input: &RuleInput,
        pending: Option<&PendingView>,
        provider: Option<&warden_broker_proto::SecretName>,
    ) -> Result<RulePlan, RequestError> {
        let now = self.clock.now();
        let mut existing = if let Some(id) = &input.replace {
            if pending.is_some() || input.repositories.len() > 1 {
                return Err(refused("edit one rule at a time"));
            }
            Some(self.automatic_rule(id).await?)
        } else {
            None
        };
        let key_fingerprint = enrolled_key(&mut *self.pool.acquire().await?, &input.agent)
            .await?
            .ok_or_else(|| refused("choose an active key-signed agent or enrolled device"))?;
        if pending.is_some_and(|view| view.agent != input.agent) {
            return Err(refused("the requesting agent changed"));
        }
        if input.scheduled.is_some()
            && (input.extras.is_some()
                || pending.is_some()
                || existing.is_some()
                || input.repositories.is_empty())
        {
            return Err(refused(
                "scheduled reads require a separate repository rule without extras",
            ));
        }
        let targets = if let Some(name) = provider {
            vec![self.provider_target(name, input, pending.is_some()).await?]
        } else if let Some(owner) = &input.installation {
            if pending.is_some()
                || input.scheduled.is_some()
                || !input.repositories.is_empty()
                || existing.is_some()
            {
                return Err(refused("choose a separate installation rule"));
            }
            vec![
                self.installation_target(input, owner, &mut existing, now)
                    .await?,
            ]
        } else if !input.repositories.is_empty() {
            self.github_targets(input, pending, now).await?
        } else if input.extras.is_some() {
            return Err(refused("choose at least one GitHub repository"));
        } else if let Some(view) = pending {
            vec![RuleTarget::Exact(ExactScope::new(
                &view.request.access,
                &view.destination,
                view.release.as_ref(),
            )?)]
        } else if let Some(rule) = &existing {
            if matches!(
                rule.scope.target,
                RuleTarget::Installation {
                    file_owner: Some(_),
                    ..
                }
            ) || (self.github_rules.get().is_some()
                && matches!(rule.scope.target, RuleTarget::Installation { .. }))
            {
                return Err(refused("review the GitHub configuration file instead"));
            }
            // Limit-only edits preserve the exact destination. Issuance
            // still checks current policy and marks drift for review.
            if rule.scope.agent != input.agent {
                return Err(refused("the requesting agent changed"));
            }
            vec![rule.scope.target.clone()]
        } else {
            return Err(refused("choose one to ten GitHub repositories"));
        };
        if let Some(view) = pending
            && let crate::requests::Destination::Api(policy) = &view.destination
            && policy.is_provider()
            && input.cap > policy.max_window
        {
            return Err(refused("grant cap exceeds the provider limit"));
        }
        let plan = RulePlan {
            scopes: targets
                .into_iter()
                .map(|target| RuleScope {
                    agent: input.agent.clone(),
                    key_fingerprint: key_fingerprint.clone(),
                    target,
                    cap: input.cap,
                    expires_at: input.expires_at,
                })
                .collect(),
            replacement: existing.map(|rule| Replacement {
                id: rule.id,
                generation: rule.generation,
                revision: rule.revision,
            }),
        };
        let mut conn = self.pool.acquire().await?;
        check_plan(&mut conn, &plan, now).await?;
        Ok(plan)
    }

    async fn github_targets(
        &self,
        input: &RuleInput,
        pending: Option<&PendingView>,
        now: i64,
    ) -> Result<Vec<RuleTarget>, RequestError> {
        if input.repositories.len() > MAX_REPOSITORIES {
            return Err(refused("choose one to ten GitHub repositories"));
        }
        let app = self
            .backend
            .github_app(github_scope::owner(&input.repositories)?)
            .await?;
        let extras = input.extras.clone().filter(|set| !set.is_only_metadata());
        if let Some(extras) = &extras {
            check_extras(extras, app.permissions())
                .map_err(|extra| refused(&not_allowed_text(&extra, app.permissions())))?;
        }
        let permissions = if let Some(profile) = input.scheduled {
            let reads = profile
                .permissions()
                .map_err(|_| refused("unknown scheduled permissions"))?;
            if !app
                .permissions()
                .default
                .union(&app.permissions().allowed_extras)
                .covers_all(&reads)
            {
                return Err(refused(
                    "GitHub policy does not cover these scheduled reads",
                ));
            }
            reads
        } else {
            full_set(&app.permissions().default, extras.as_ref())?.full
        };
        let app_digest = app.policy().destination_digest();
        let resolution = resolution_of(
            github_app::resolve(&self.github, &app, &input.repositories, now).await,
            None,
        )?;
        let Resolution::Resolved(repositories) = resolution else {
            return Err(refused(
                "the GitHub App cannot reach every repository selected",
            ));
        };
        let mut repositories = repositories
            .into_iter()
            .map(|repo| GrantRepository {
                id: repo.id,
                name: repo.name,
            })
            .collect::<Vec<_>>();
        if warden_broker_proto::github_token::GrantScope::repositories(repositories.clone())
            .is_none()
        {
            return Err(refused("select each repository once"));
        }
        require_installation(self, &app, &permissions, now).await?;
        let target = |repositories| {
            RuleTarget::Github(GithubScope {
                scheduled: input.scheduled,
                repositories,
                app_digest: app_digest.clone(),
                permissions: permissions.clone(),
                extras: extras.clone(),
            })
        };
        // A request for several repositories approves that exact set only.
        // The separate settings form creates one rule per repository as before.
        if let Some(view) = pending {
            let Some(github) = &view.github else {
                return Err(refused("the GitHub request changed"));
            };
            if !matches!(&view.request.access, Access::GithubToken(token)
                if token.repositories == input.repositories && token.extra_permissions == extras)
                || view.destination.digest() != app_digest
                || github.permissions.full != permissions
                || !github
                    .resolution
                    .scope()
                    .is_some_and(|scope| scope.list() == repositories)
            {
                return Err(refused("the GitHub request changed"));
            }
            repositories.sort_by_key(|repo| repo.name.as_str().to_ascii_lowercase());
            Ok(vec![target(repositories)])
        } else {
            Ok(repositories
                .into_iter()
                .map(|repo| target(vec![repo]))
                .collect())
        }
    }
}
