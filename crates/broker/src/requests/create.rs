//! Creating a request: the repeat and policy checks, and the owner's
//! notification. Storing it is in [`insert`](super::insert).

use sqlx::Row as _;
use url::Url;
use warden_broker_proto::operation::Provider;
use warden_broker_proto::{
    Access, AgentName, CreateRequest, CreatedResponse, GithubTokenAccess, Id, fingerprint,
};

use super::automatic::{permission_slot, release_permission_slot};
use super::github_permissions::{self, StoredPermissions};
use super::insert::{Attached, check_key_unbound, existing_request};
use super::limits::Place;
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{
    MAX_PENDING_SECS, RELAY_NOT_CONFIGURED, ReleaseFacts, RequestError, Requests, Scope,
    approval_token, begin, check_ed25519, github_scope, release, trusted_app,
};
use crate::audit::Log;
use crate::audit::{AuditEvent, bounded_text};
use crate::notify::{Doorbell, doorbell};
use crate::operation::permission::{Permission, summary_ahead};
use crate::policy::SshMode;

mod sets;

/// What checking a request against policy found.
#[derive(Clone)]
pub(super) struct Checked {
    read: Option<warden_broker_proto::ApiGrant>,
    /// The slot an agent's pending request for the same thing holds.
    pub(super) dedupe_key: String,
    /// What the request asks for, in the owner's notification.
    pub(super) subject: String,
    /// What GitHub said about a release, to store with the request.
    pub(super) release: Option<ReleaseFacts>,
    /// A GitHub token request's permissions, to store with it.
    pub(super) permissions: Option<StoredPermissions>,
    /// The place it holds in the agent's window until it is stored, once it has one.
    pub(super) place: Option<Place>,
    /// Why the owner's rule for releases of the repository did not approve it, for the agent.
    pub(super) rule_note: Option<String>,
}

/// What is known of a request before the backend is read for it.
enum Admission {
    /// The access it asks for is there or waiting already.
    Answered(CreatedResponse),
    /// It is new, and holds this place in its agent's window.
    New(Place),
}

/// Attempts to claim the pending slot when racing other creates.
const INSERT_ATTEMPTS: usize = 3;

fn github_slot(agent: &AgentName, request: &GithubTokenAccess) -> String {
    format!(
        "{agent}|github_token|{}|{}",
        request.slot(),
        github_permissions::extras_slot(request.extra_permissions.as_ref())
    )
}

/// The refusal of a request for one call.
fn made_by_launch() -> RequestError {
    RequestError::Rejected("an operation is created by `warden launch`".to_owned())
}

/// The refusal of a request for one call of a trusted app, also to the app itself.
fn made_by_app() -> RequestError {
    RequestError::Rejected("a call is asked for by a trusted app, for its launch".to_owned())
}

/// The slot that a pending request of `agent` for `access` holds, or `None` for an API
/// secret, whose slot depends on the methods and the path its policy allows, for a call, which
/// is not requested here, and for a permission that no call can need.
fn known_slot(agent: &AgentName, access: &Access) -> Option<String> {
    match access {
        Access::Ssh { target, .. } => Some(format!("{agent}|ssh|{target}")),
        Access::Api { .. } | Access::Operation(_) | Access::Call(_) => None,
        Access::Permission(wanted) => permission_slot(agent, wanted),
        Access::CommitSigning {} => Some(format!("{agent}|commit_signing")),
        // One pending request per repositories and extra permissions, as approving
        // compares them: the owner's default is not part of it.
        Access::GithubToken(github) => Some(github_slot(agent, github)),
        Access::Release {
            repository, tag, ..
        } => Some(release::slot(agent, repository, tag)),
        // Whatever their number: there is one rule for them.
        Access::ReleasePermission { repository, .. } => {
            Some(release_permission_slot(agent, repository))
        }
        Access::TrustedApp(asked) => Some(trusted_app::slot(agent, asked)),
    }
}

/// Refuse an access that no policy could allow.
pub(super) fn check_form(access: &Access) -> Result<(), RequestError> {
    match access {
        Access::Ssh { public_key, .. } => check_ed25519(public_key),
        Access::GithubToken(github) => github_scope::owner(&github.repositories).map(drop),
        // Whether whoever asks has the key of an app takes the database: see `repeated`.
        Access::Api { .. }
        | Access::CommitSigning {}
        | Access::Release { .. }
        | Access::ReleasePermission { .. }
        | Access::TrustedApp(_) => Ok(()),
        Access::Permission(wanted) => Permission::asked(wanted).map(drop).map_err(|reason| {
            let reason = reason.into_owned();
            if matches!(wanted.provider, Provider::Aws { .. }) {
                RequestError::Misnamed(reason)
            } else {
                RequestError::Rejected(reason)
            }
        }),
        Access::Operation(_) => Err(made_by_launch()),
        Access::Call(_) => Err(made_by_app()),
    }
}

/// Whether `key` authenticated the enrolled device `agent`.
pub(super) fn is_device(agent: &AgentName, key: Option<&str>) -> bool {
    key.is_some_and(|key| key == format!("device:{agent}"))
}

impl Requests {
    pub(super) fn narrow_token_check(
        agent: &AgentName,
        github: &GithubTokenAccess,
        wanted: &warden_broker_proto::github_permissions::PermissionSet,
    ) -> Checked {
        Checked {
            read: None,
            dedupe_key: format!("{agent}|installation|{}|{wanted}", github.slot()),
            subject: format!("GitHub token for {}", github.slot()),
            release: None,
            place: None,
            rule_note: None,
            permissions: Some(StoredPermissions {
                full: wanted.clone(),
                beyond_default: wanted.iter().filter(|p| p.name() != "metadata").collect(),
                left_out_before: Vec::new(),
            }),
        }
    }

    pub(super) fn scheduled_check(
        agent: &AgentName,
        github: &GithubTokenAccess,
        permissions: warden_broker_proto::github_permissions::PermissionSet,
    ) -> Checked {
        Checked {
            read: None,
            dedupe_key: format!("{agent}|scheduled|{}|{permissions}", github.slot()),
            subject: format!("Scheduled GitHub read for {}", github.slot()),
            release: None,
            place: None,
            rule_note: None,
            permissions: Some(StoredPermissions {
                full: permissions,
                beyond_default: Vec::new(),
                left_out_before: Vec::new(),
            }),
        }
    }

    /// Validate `req` against policy, store it and notify the owner in the
    /// background. A duplicate of the agent's pending request for the same
    /// target (or secret) and kind returns that request instead, whatever
    /// the agent's limits.
    ///
    /// # Errors
    /// [`RequestError::Limited`] if the agent is over its [`RequestLimits`](crate::requests::RequestLimits),
    /// [`RequestError::Rejected`] for policy violations, or a link to a host
    /// that is not in [`LinkHosts`](crate::requests::LinkHosts),
    /// [`RequestError::KeyInUse`] if the SSH public key backs another live
    /// request or grant, the target or secret errors from the backend,
    /// [`RequestError::AgentRevoked`], or storage failures. No row is stored
    /// and nobody is notified on error.
    pub async fn create(
        &self,
        agent: &AgentName,
        req: CreateRequest,
    ) -> Result<CreatedResponse, RequestError> {
        self.create_authenticated(agent, req, None, false).await
    }

    /// As [`Self::create`], for the agent that signed with `key`. `accepts_partial` says
    /// that the client can use a GitHub token grant with fewer repositories. It is no part
    /// of the request, which a client that does not say so makes in the same words; one
    /// that joins a pending request changes nothing about it.
    pub(crate) async fn create_authenticated(
        &self,
        agent: &AgentName,
        mut req: CreateRequest,
        key: Option<&str>,
        accepts_partial: bool,
    ) -> Result<CreatedResponse, RequestError> {
        self.link_hosts.check(req.link.as_ref())?;
        // The agent knows the request by what it sent.
        let sent = fingerprint(agent, &req);
        req.access = self.with_role(agent, key, req.access).await?;
        let place = match self.admit(agent, &req.access, key).await? {
            Admission::Answered(existing) => return Ok(existing),
            Admission::New(place) => place,
        };
        let checked = self.check_against_policy(agent, &req, place).await;
        if let Err(e @ RequestError::Rejected(_)) = &checked {
            self.remember_failed_request(agent, &req, Some(place), e)
                .await;
        }
        let mut checked = checked?;
        if let Some(created) = self.try_automatic(agent, &req, key, &mut checked).await? {
            return Ok(created);
        }
        let Checked {
            dedupe_key,
            subject,
            release,
            permissions,
            rule_note,
            ..
        } = checked;
        for _ in 0..INSERT_ATTEMPTS {
            // A stale pending row past its expiry must not hold the slot.
            self.expire_due(Scope::Dedupe(dedupe_key.clone())).await?;
            let change = self.recorded_change.lock().await;
            // Checked here so a request that stores nothing writes nothing; the
            // transaction that stores one checks again.
            self.check_ssh_key(agent, &req.access).await?;
            if let Some(existing) = self.pending_in_slot(&dedupe_key).await? {
                return Ok(existing);
            }
            let token = approval_token()?;
            let link = self.approval_link(&token)?;
            // Insert and ring as one detached unit: a caller dropped while the
            // insert commits must not leave a pending row nobody was told about.
            let inserted = {
                let (this, agent, req, sent, key, subject, release, permissions) = (
                    self.clone(),
                    agent.clone(),
                    req.clone(),
                    sent.clone(),
                    dedupe_key.clone(),
                    subject.clone(),
                    release.clone(),
                    permissions.clone(),
                );
                detached(&self.background, async move {
                    let created = this
                        .insert(
                            &agent,
                            &req,
                            &subject,
                            &key,
                            &token,
                            Attached {
                                release: release.as_ref(),
                                resolution: None,
                                permissions: permissions.as_ref(),
                                place: Some(place),
                                by_owner: false,
                                app: None,
                                accepts_partial,
                                call: None,
                                sent: Some(&sent),
                            },
                        )
                        .await;
                    drop(change);
                    if let Err(RequestError::Limited(refusal)) = &created {
                        this.record_refusal(&agent, *refusal).await;
                    }
                    let created = created?;
                    let mut notice = doorbell(&agent, &subject, &req, link);
                    if let Some(permissions) = &permissions {
                        notice = notice.naming_sensitive(&permissions.full);
                    }
                    this.spawn_notify(vec![created.id.clone()], notice);
                    Ok(created)
                })
                .await
            };
            match inserted {
                Ok(created) => {
                    return Ok(CreatedResponse {
                        rule_note,
                        ..created
                    });
                }
                Err(RequestError::Db(sqlx::Error::Database(e))) if e.is_unique_violation() => {
                    if let Some(existing) = self.pending_in_slot(&dedupe_key).await? {
                        return Ok(existing);
                    }
                    // The other request was decided meanwhile; try again.
                }
                Err(e) => return Err(e),
            }
        }
        Err(RequestError::Contended)
    }

    /// Answer a request for `access` that repeats what `agent` has from the database, or
    /// take a place for it in the agent's window, before anything reads the backend or
    /// asks GitHub.
    ///
    /// # Errors
    /// [`RequestError::Limited`], [`RequestError::Rejected`] for an access no policy
    /// could allow, [`RequestError::KeyInUse`], or storage failures.
    async fn admit(
        &self,
        agent: &AgentName,
        access: &Access,
        key: Option<&str>,
    ) -> Result<Admission, RequestError> {
        Ok(match self.repeated(agent, access, key).await? {
            Some(existing) => Admission::Answered(existing),
            None => Admission::New(self.take_place(agent).await?),
        })
    }

    /// What `agent` has already, from the database, that a request for `access` repeats.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] for an access no policy could allow,
    /// [`RequestError::KeyInUse`], or storage failures.
    async fn repeated(
        &self,
        agent: &AgentName,
        access: &Access,
        key: Option<&str>,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        check_form(access)?;
        if let Access::TrustedApp(asked) = access {
            self.check_trusted_app(asked).await?;
        }
        if let Some(slot) = known_slot(agent, access) {
            // A stale pending row past its expiry must not hold the slot.
            self.expire_due(Scope::Dedupe(slot)).await?;
        }
        let existing = match self.pending_like(agent, access).await? {
            None if matches!(access, Access::Api { .. }) && is_device(agent, key) => {
                self.live_device_read(agent, access).await?
            }
            pending => pending,
        };
        if existing.is_some()
            && let Access::Ssh {
                target, public_key, ..
            } = access
        {
            let mut conn = self.pool.acquire().await?;
            check_key_unbound(&mut conn, agent, target, public_key, self.clock.now()).await?;
        }
        Ok(existing)
    }

    /// Refuse the SSH key that `access` names, if it names one that another live request or grant has.
    async fn check_ssh_key(&self, agent: &AgentName, access: &Access) -> Result<(), RequestError> {
        let Access::Ssh {
            target, public_key, ..
        } = access
        else {
            return Ok(());
        };
        let mut conn = self.pool.acquire().await?;
        check_key_unbound(&mut conn, agent, target, public_key, self.clock.now()).await
    }

    /// The pending request of `agent` that a new one for `access` would join. A read.
    pub(super) async fn pending_like(
        &self,
        agent: &AgentName,
        access: &Access,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        match known_slot(agent, access) {
            Some(slot) => self.pending_in_slot(&slot).await,
            None => self.pending_for(agent, access).await,
        }
    }

    /// The pending request of `agent` that asks for exactly `access`, in the same words.
    async fn pending_for(
        &self,
        agent: &AgentName,
        access: &Access,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let now = self.clock.now();
        let rows = sqlx::query(
            "SELECT id, fingerprint, body, expires_at FROM requests \
                         WHERE agent = $1 AND created_at > $2 AND status = 'pending' AND expires_at > $3",
        )
        .bind(agent.as_str())
        .bind(now - i64::from(MAX_PENDING_SECS))
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        for row in &rows {
            let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
            if request.access == *access {
                return Ok(Some(existing_request(row)?));
            }
        }
        Ok(None)
    }

    async fn try_automatic(
        &self,
        agent: &AgentName,
        req: &CreateRequest,
        key: Option<&str>,
        checked: &mut Checked,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        // Its check found that no rule allows it for long enough, and a rule approves calls or
        // releases, never another rule. Only the passkey makes an app trusted.
        if req.access.asks_ahead() || matches!(req.access, Access::TrustedApp(_)) {
            return Ok(None);
        }
        // An operator-enrolled GET always keeps its exact URL and request
        // restrictions. Only a miss can fall through to a separate owner rule.
        if is_device(agent, key)
            && let Some(scope) = checked.read.take()
            && let Some(created) = self.device_read(agent, req, scope, checked).await?
        {
            return Ok(Some(created));
        }
        let Some(key) = key else { return Ok(None) };
        self.expire_due(Scope::Dedupe(checked.dedupe_key.clone()))
            .await?;
        let mut decision = Box::pin(self.automatic_request(agent, key, req, checked)).await;
        if let (Ok(None), Some(facts)) = (&decision, &checked.release) {
            match self.release_rule_note(agent, key, &req.access, facts).await {
                Ok(note) => checked.rule_note = note,
                Err(error) => decision = Err(error),
            }
        }
        if let Err(error) = &decision {
            self.record_rule_failure(agent, req, checked.place, error)
                .await;
        }
        decision
    }

    async fn record_rule_failure(
        &self,
        agent: &AgentName,
        req: &CreateRequest,
        place: Option<Place>,
        error: &RequestError,
    ) {
        if let RequestError::Limited(refusal) = error {
            self.record_refusal(agent, *refusal).await;
        } else if matches!(req.access, Access::GithubToken(_)) {
            self.remember_failed_request(agent, req, place, error).await;
        } else {
            // A corrupt rule or failed policy read must leave evidence,
            // without quoting any stored data or backend error.
            let event = AuditEvent::Error {
                context: "automatic approval".to_owned(),
                message: format!("rule check failed for {agent}"),
            };
            self.automatic_refusals
                .record(&self.audit, agent, self.clock.now(), 1, event)
                .await;
        }
    }

    async fn remember_failed_request(
        &self,
        agent: &AgentName,
        req: &CreateRequest,
        place: Option<Place>,
        why: &RequestError,
    ) {
        let Access::GithubToken(access) = &req.access else {
            return;
        };
        let reason = match why {
            RequestError::Rejected(reason) => reason,
            RequestError::GithubUnavailable | RequestError::Unavailable(_) => {
                "GitHub policy or scope could not be verified"
            }
            RequestError::Corrupt(_)
            | RequestError::UnreadableGrant(_)
            | RequestError::Encoding { .. }
            | RequestError::Db(_) => {
                self.record_github_token_refusal(
                    agent,
                    None,
                    "GitHub approval state could not be verified".to_owned(),
                )
                .await;
                return;
            }
            _ => return,
        };
        match self
            .remember_github_refusal(agent, req, &github_slot(agent, access), place, reason)
            .await
        {
            Ok(()) => {}
            Err(RequestError::Limited(limit)) => self.record_refusal(agent, limit).await,
            Err(e) => tracing::error!(error = %e, "could not store GitHub request refusal"),
        }
    }

    /// Check `req` of `agent`, which holds `place`, against the policy as it is now.
    /// Returns its dedupe slot, what it asks for in the owner's notification and, for a
    /// release, what GitHub said about it.
    async fn check_against_policy(
        &self,
        agent: &AgentName,
        req: &CreateRequest,
        place: Place,
    ) -> Result<Checked, RequestError> {
        let mut read = None;
        let mut api_slot = None;
        let mut release = None;
        let mut permissions = None;
        let subject = match &req.access {
            Access::Ssh { target, user, .. } => {
                let policy = self.ssh_policy(target).await?;
                if !policy.users.contains(user) {
                    return Err(RequestError::Rejected(format!(
                        "user {user} not allowed for target {target}"
                    )));
                }
                if policy.mode == SshMode::Relay && self.relay.is_none() {
                    return Err(RequestError::Rejected(format!(
                        "target {target}: {RELAY_NOT_CONFIGURED}"
                    )));
                }
                format!("ssh {user}@{target}")
            }
            Access::Api {
                secret,
                methods,
                path_prefix,
            } => {
                let policy = self
                    .api_policy(secret)
                    .await
                    .map_err(RequestError::from_secret_lookup)?;
                if policy.provider_max.is_some_and(|max| req.window > max) {
                    return Err(RequestError::Rejected(
                        "requested window exceeds provider limit".into(),
                    ));
                }
                let scope = policy
                    .scope(methods.as_deref(), path_prefix.as_deref())
                    .map_err(RequestError::Rejected)?;
                if !policy.is_provider()
                    && scope.methods() == [http::Method::GET]
                    && path_prefix.is_some()
                {
                    read = Some(policy.grant_for(&scope));
                }
                let methods: Vec<&str> = scope.methods().iter().map(http::Method::as_str).collect();
                api_slot = Some(format!(
                    "{agent}|api|{secret}|{}|{}",
                    methods.join(","),
                    scope.path_prefix()
                ));
                scope.subject(secret)
            }
            Access::CommitSigning {} => {
                // Does not read the key: any enrolled agent can get this far.
                if !self.backend.has_commit_signing_key().await? {
                    return Err(RequestError::Rejected(
                        warden_broker_proto::commit_signing::NOT_CONFIGURED.to_owned(),
                    ));
                }
                "commit signing".to_owned()
            }
            Access::GithubToken(github) => {
                // Any enrolled agent can get this far. Extras on an item without a limit read
                // the App's key, sign a JWT and ask GitHub what the installation holds: the
                // agent's `place` bounds how often. Anything else does not read the key. No
                // App is refused as not configured, an unusable one as unavailable.
                // The refusals of a request for more than the owner allows are audited:
                // an agent that probes for permissions it was not offered is what the
                // owner reads the log for. They hold fixed texts and known permission
                // names only.
                let owner = github_scope::owner(&github.repositories)?;
                permissions = Some(
                    self.new_github_permissions(owner, github.extra_permissions.as_ref())
                        .await?,
                );
                github.summary()
            }
            Access::Release {
                repository, tag, ..
            } => {
                let candidate = self.release_candidate(&req.access).await?;
                release = Some(self.check_release(&candidate).await?);
                format!("release {repository} {tag}")
            }
            Access::ReleasePermission { repository, count } => {
                self.check_release_permission(agent, repository, *count, req.window)
                    .await?;
                count.next_of(repository)
            }
            Access::Permission(wanted) => {
                let terms = self.check_permission(agent, wanted, req.window).await?;
                summary_ahead(wanted, Some((&terms.scope.permission, &terms.scope.place)))
            }
            // `repeated` checked it, and the transaction that approves it does so again.
            Access::TrustedApp(asked) => asked.summary(),
            Access::Operation(_) => return Err(made_by_launch()),
            Access::Call(_) => return Err(made_by_app()),
        };
        let dedupe_key = known_slot(agent, &req.access)
            .or(api_slot)
            .ok_or(RequestError::Internal("a request without a slot"))?;
        Ok(Checked {
            read,
            dedupe_key,
            subject,
            release,
            permissions,
            place: Some(place),
            rule_note: None,
        })
    }

    pub(super) fn approval_link(&self, token: &str) -> Result<Url, RequestError> {
        self.owner_link("approve", token)
    }

    /// The link to the owner's page of the kind `page` that `token` opens.
    pub(super) fn owner_link(&self, page: &str, token: &str) -> Result<Url, RequestError> {
        let mut url = self.public_url.clone();
        url.path_segments_mut()
            .map_err(|()| RequestError::Internal("public URL cannot be a base"))?
            .pop_if_empty()
            .extend([page, token]);
        Ok(url)
    }

    /// Tell the owner once of the requests `ids`, in the background.
    pub(super) fn spawn_notify(&self, ids: Vec<Id>, bell: Doorbell) {
        let this = self.clone();
        self.background.spawn(async move {
            if let Err(e) = this.notify(&ids, &bell).await {
                tracing::error!(requests = ?ids, error = %e, "recording notification outcome failed");
            }
        });
    }

    /// Ring the owner; on failure end the requests in `error`.
    async fn notify(&self, ids: &[Id], bell: &Doorbell) -> Result<(), RequestError> {
        let result = match self.notifier.ring(bell).await {
            Ok(channel) => {
                for id in ids {
                    let notified = AuditEvent::Notified {
                        id: id.clone(),
                        channel: channel.to_owned(),
                    };
                    self.audit.append_late(notified).await;
                }
                Ok(())
            }
            Err(e) => {
                tracing::warn!(requests = ?ids, error = %e, "owner notification failed");
                let reason = e.to_string();
                end_access(&self.audit, |log| self.fail_notification(log, ids, &reason)).await
            }
        };
        for id in ids {
            self.bus.publish(id);
        }
        result
    }

    async fn fail_notification(
        &self,
        log: Log,
        ids: &[Id],
        reason: &str,
    ) -> Result<(), RequestError> {
        let now = self.clock.now();
        let mut tx = begin(&self.pool).await?;
        let mut ended = Vec::with_capacity(ids.len());
        let mut failed = Vec::with_capacity(ids.len());
        for id in ids {
            let one = sqlx::query(
                "UPDATE requests SET status = 'error', ended_by = 'not notified', error = $1, decided_at = $2 \
                             WHERE id = $3 AND status = 'pending'",
            )
            .bind(format!("could not notify the owner: {reason}"))
            .bind(now)
            .bind(id.as_str())
            .execute(&mut *tx)
            .await?;
            if one.rows_affected() > 0 {
                ended.push(id);
            }
            failed.push(AuditEvent::NotifyFailed {
                id: id.clone(),
                channel: self.notifier.name().to_owned(),
                reason: bounded_text(reason.to_owned()),
            });
        }
        let entries = commit_ending(&log, tx, failed, now).await?;
        // One that the owner found and approved all the same is still needed.
        for id in ended {
            self.reviews.end(id);
        }
        self.settle_entries(&entries).await;
        Ok(())
    }
}
