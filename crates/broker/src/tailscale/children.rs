//! The child identity of each approved call: made for the call, and deleted when that is over.
//!
//! A child lives on a task of its own, so that a call that is dropped, at a revocation or because
//! its launcher went away, never leaves one behind. What is left all the same, by a broker that
//! died or as Tailscale refused the deletion, is deleted by [`Children::sweep`].

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::oneshot;
use warden_broker_proto::{Id, TargetName};

use super::{Api, Ceilings, Child, Refusal, Token};
use crate::audit::{AuditEvent, AuditLog, Log};
use crate::background::Background;
use crate::issuer::Issuer;
use crate::policy::{SecretBackend, TailscaleTarget};
use crate::requests::revocation::{commit_ending, end_access};
use crate::requests::{Clock, RequestError, begin, commit_recorded};

/// How long after it is noted the token of a child can still work, in seconds: its own hour, and
/// at most a minute for the steps before warden has it.
pub(crate) const STAYS_SECS: i64 = 3600 + 60;

/// The age from which the sweep deletes a child, in seconds. No call lasts this long.
pub(crate) const LEFT_SECS: i64 = 600;

/// How often in a row warden tries to delete a child before it leaves it to the sweep.
const TRIES: usize = 2;

/// The child to make for an approved call.
pub(crate) struct Asked {
    /// The approved request.
    pub(crate) request: Id,
    /// The name of the target.
    pub(crate) name: TargetName,
    pub(crate) target: TailscaleTarget,
    pub(crate) issuer: Issuer,
    pub(crate) scopes: Vec<String>,
    pub(crate) tags: Vec<String>,
}

impl Asked {
    fn child(&self) -> Child<'_> {
        Child {
            request: &self.request,
            scopes: &self.scopes,
            tags: &self.tags,
        }
    }
}

/// The token of a child, which is deleted once this is dropped.
pub(crate) struct Held {
    token: Token,
    _over: oneshot::Sender<()>,
}

impl Held {
    pub(crate) const fn token(&self) -> &Token {
        &self.token
    }
}

/// What there is at Tailscale of a child that was asked for.
enum Left {
    Nothing,
    /// Tailscale may have made one, and did not say so.
    Unsure,
    Made(String),
}

/// Makes and deletes the children of the broker's calls. Clones share everything.
#[derive(Clone)]
pub(crate) struct Children {
    pub(crate) pool: PgPool,
    pub(crate) audit: Arc<AuditLog>,
    pub(crate) backend: Arc<dyn SecretBackend>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) background: Background,
    pub(crate) ceilings: Arc<Ceilings>,
}

impl Children {
    /// Make the child `asked`, and get its token. Dropping this future also ends the child.
    ///
    /// # Errors
    /// The [`Refusal`] of the step that failed. There is then no token.
    pub(crate) async fn make(&self, asked: Asked) -> Result<Held, Refusal> {
        const LOST: Refusal = Refusal(None, None);
        let (give, given) = oneshot::channel();
        let (over, ended) = oneshot::channel();
        let this = self.clone();
        self.background.spawn(async move {
            this.live(&asked, give, ended).await;
        });
        let token = given.await.map_err(|_| LOST)??;
        Ok(Held { token, _over: over })
    }

    /// The whole life of a child: `give` gets its token, and it is deleted after `ended`.
    async fn live(
        &self,
        asked: &Asked,
        give: oneshot::Sender<Result<Token, Refusal>>,
        ended: oneshot::Receiver<()>,
    ) {
        let api = Api::new(&asked.target, &asked.issuer, self.clock.as_ref());
        let (token, left) = self.born(&api, asked, &give).await;
        let refusal = token.as_ref().err().cloned();
        if give.send(token).is_ok() && refusal.is_none() {
            // It is an error in any case: nothing is ever sent.
            let _ = ended.await;
        }
        self.end(&api, asked, left).await;
        // The parent can give less than warden knew. What it says now is for the next call.
        if let Some(Refusal(_, Some(_))) = refusal {
            let (backend, clock) = (self.backend.as_ref(), self.clock.as_ref());
            self.ceilings.refresh(backend, clock).await;
        }
    }

    /// Make a child and get its token, unless nobody waits for `give` any more. Also what is
    /// left of it at Tailscale.
    async fn born(
        &self,
        api: &Api<'_>,
        asked: &Asked,
        give: &oneshot::Sender<Result<Token, Refusal>>,
    ) -> (Result<Token, Refusal>, Left) {
        const FAILED: Refusal = Refusal(None, None);
        if let Err(e) = self.note(asked).await {
            tracing::error!(error = %e, "the identity of a call could not be noted, so none is made");
            return (Err(FAILED), Left::Nothing);
        }
        let parent = match api.parent().await {
            Ok(parent) if !give.is_closed() => parent,
            Ok(_) => return (Err(FAILED), Left::Nothing),
            Err(refusal) => return (Err(refusal), Left::Nothing),
        };
        let child = asked.child();
        let id = match api.create(&parent, &child).await {
            Ok(id) => id,
            Err(refusal) => {
                // An error of Tailscale's own does not say how far it got.
                let left = match refusal.0 {
                    Some(400..=499) => Left::Nothing,
                    _ => Left::Unsure,
                };
                if let Some(missing) = &refusal.1 {
                    self.record_missing(asked, missing).await;
                }
                return (Err(refusal), left);
            }
        };
        // From the next step on there may be a token, so this has to be on record.
        if let Err(e) = self.made(asked, &id).await {
            tracing::error!(error = %e, "the identity of a call could not be recorded, so it is not used");
            return (Err(FAILED), Left::Made(id));
        }
        if give.is_closed() {
            return (Err(FAILED), Left::Made(id));
        }
        (api.child(&id, &child).await, Left::Made(id))
    }

    /// Delete what is `left` of the child `asked`, with a new token of the parent.
    async fn end(&self, api: &Api<'_>, asked: &Asked, left: Left) {
        let request = &asked.request;
        let ids = match left {
            Left::Nothing => Vec::new(),
            Left::Made(id) if self.delete(api, &id).await => vec![id],
            Left::Made(id) => {
                tracing::error!(
                    %request,
                    child = id,
                    "the identity of a call could not be deleted: its token can work until its \
                     hour is over, or the sweep deletes it"
                );
                return;
            }
            Left::Unsure => {
                let Some(ids) = self.find_and_delete(api, asked).await else {
                    tracing::warn!(
                        %request,
                        "Tailscale may have made an identity for a call without saying so: the \
                         sweep deletes it. Warden got no token of it"
                    );
                    return;
                };
                ids
            }
        };
        self.deleted(request, "deleted", ids).await;
    }

    /// Whether `id` is deleted.
    async fn delete(&self, api: &Api<'_>, id: &str) -> bool {
        for _ in 0..TRIES {
            if let Ok(parent) = api.parent().await
                && api.delete(&parent, id).await.is_ok()
            {
                return true;
            }
        }
        false
    }

    /// Delete the children of the request of `asked`, which Tailscale may have made. `None` if
    /// there may still be one.
    async fn find_and_delete(&self, api: &Api<'_>, asked: &Asked) -> Option<Vec<String>> {
        let parent = api.parent().await.ok()?;
        let found = api.children(&parent).await.ok()?;
        let mut ids = Vec::new();
        for child in found.children {
            if child.request == asked.request {
                api.delete(&parent, &child.id).await.ok()?;
                ids.push(child.id);
            }
        }
        // Tailscale can still be about to make it, which the next sweep sees.
        (!ids.is_empty()).then_some(ids)
    }

    /// Delete every child of warden's that no call can still use. A child whose deletion fails
    /// is left to the next sweep. Returns how many were deleted.
    pub(crate) async fn sweep(&self) -> usize {
        // As for the ceilings: no pass would be valid.
        let Some(now) = self.clock.usable_now() else {
            return 0;
        };
        let targets = match self.backend.list_tailscale().await {
            Ok(targets) if targets.is_empty() => return 0,
            Ok(targets) => targets,
            Err(e) => {
                tracing::warn!(error = %e, "the Tailscale targets could not be read");
                return 0;
            }
        };
        let Ok(issuer) = self.backend.issuer().await else {
            // The ceilings, which are read first, say so.
            return 0;
        };
        let mut swept = 0;
        for (name, target) in &targets {
            let api = Api::new(target, &issuer, self.clock.as_ref());
            let Ok(parent) = api.parent().await else {
                continue;
            };
            let Ok(found) = api.children(&parent).await else {
                continue;
            };
            for child in found.children {
                if now.saturating_sub(child.created) < LEFT_SECS {
                    continue;
                }
                if api.delete(&parent, &child.id).await.is_err() {
                    tracing::warn!(target_name = %name, child = %child.id, "the identity of a call that was left at Tailscale could not be deleted: the next sweep tries again");
                    continue;
                }
                tracing::warn!(target_name = %name, child = %child.id, "deleted the identity of a call that was left at Tailscale");
                self.deleted(&child.request, "swept", vec![child.id]).await;
                swept += 1;
            }
        }
        swept
    }

    /// Note that a child is about to be made for a call.
    async fn note(&self, asked: &Asked) -> Result<(), RequestError> {
        sqlx::query(
            "INSERT INTO tailscale_children (request_id,target,noted_at) VALUES ($1,$2,$3)",
        )
        .bind(asked.request.as_str())
        .bind(asked.name.as_str())
        .bind(self.clock.now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record that the call of `request` to `name` was not sent, as warden may not give
    /// `missing`, before anything was asked of Tailscale.
    pub(crate) async fn refused(&self, request: &Id, name: &TargetName, missing: &str) {
        let stored = sqlx::query(
            "INSERT INTO tailscale_children (request_id,target,missing,noted_at,deleted_at)
             VALUES ($1,$2,$3,$4,$4)",
        )
        .bind(request.as_str())
        .bind(name.as_str())
        .bind(missing)
        .bind(self.clock.now())
        .execute(&self.pool)
        .await;
        unnamed(stored);
    }

    async fn record_missing(&self, asked: &Asked, missing: &str) {
        let stored = sqlx::query("UPDATE tailscale_children SET missing=$1 WHERE request_id=$2")
            .bind(missing)
            .bind(asked.request.as_str())
            .execute(&self.pool)
            .await;
        unnamed(stored);
    }

    /// Record the child `id`, before there is a token of it.
    async fn made(&self, asked: &Asked, id: &str) -> Result<(), RequestError> {
        let mut tx = begin(&self.pool).await?;
        let stored = sqlx::query("UPDATE tailscale_children SET child_id=$1 WHERE request_id=$2")
            .bind(id)
            .bind(asked.request.as_str())
            .execute(&mut *tx)
            .await?;
        if stored.rows_affected() != 1 {
            return Err(RequestError::Internal(
                "the identity of a call was not noted",
            ));
        }
        let event = entry("created", &asked.request, id.to_owned());
        commit_recorded(&self.audit, tx, vec![event]).await?;
        Ok(())
    }

    /// Record that no child of `request` is left, as `outcome` says of the `ids` that there were.
    async fn deleted(&self, request: &Id, outcome: &str, ids: Vec<String>) {
        let now = self.clock.now();
        let events = ids.into_iter().map(|id| entry(outcome, request, id));
        let events: Vec<AuditEvent> = events.collect();
        let stored = end_access(&self.audit, |log| {
            self.store_deleted(log, request, events.clone(), now)
        });
        if let Err(e) = stored.await {
            tracing::error!(error = %e, request = %request, outcome, "the end of the identity of a call could not be recorded");
        }
    }

    async fn store_deleted(
        &self,
        log: Log,
        request: &Id,
        events: Vec<AuditEvent>,
        now: i64,
    ) -> Result<(), RequestError> {
        let mut tx = begin(&self.pool).await?;
        // One that is not of this database has no row here.
        sqlx::query(
            "UPDATE tailscale_children SET deleted_at=$1
             WHERE request_id=$2 AND deleted_at IS NULL",
        )
        .bind(now)
        .bind(request.as_str())
        .execute(&mut *tx)
        .await?;
        commit_ending(&log, tx, events, now).await?;
        Ok(())
    }
}

/// Without this, History says that the call was not sent, and not which scope it lacked.
fn unnamed<T>(stored: Result<T, sqlx::Error>) {
    if let Err(e) = stored {
        tracing::error!(error = %e, "what a call to Tailscale lacked could not be recorded");
    }
}

fn entry(outcome: &str, request: &Id, child: String) -> AuditEvent {
    AuditEvent::TailscaleChild {
        outcome: outcome.to_owned(),
        request_id: request.clone(),
        child,
    }
}
