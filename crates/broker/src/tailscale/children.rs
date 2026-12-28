//! The child identity of each approved call: made for the call, and deleted when that is over.
//!
//! A child lives on a task of its own, so that a call that is dropped, at a revocation or because
//! its launcher went away, never leaves one behind. What is left all the same, by a broker that
//! died or as Tailscale refused the deletion, is deleted by [`Children::sweep`].

use std::collections::BTreeMap;
use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::oneshot;
use warden_broker_proto::{Id, TargetName};

use super::api::NO_ANSWER;
use super::{Api, Ceilings, Child, Refusal, Token};
use crate::audit::{AuditEvent, AuditLog, Log};
use crate::background::Background;
use crate::issuer::Issuer;
use crate::policy::{SecretBackend, TailscaleTarget};
use crate::requests::revocation::{commit_ending, end_access};
use crate::requests::{Clock, RequestError, begin, commit_recorded};

/// How long after its child is recorded a token can still work, in seconds: its own hour, and at
/// most a minute until Tailscale gives it.
const STAYS_SECS: i64 = 3600 + 60;

/// The age from which the sweep deletes a child, in seconds. No call lasts this long. Also the
/// longest that a deletion waits, whatever Tailscale asks for.
pub(crate) const LEFT_SECS: i64 = 600;

/// How long after a deletion or a list that failed the sweep tries again, in seconds, unless
/// Tailscale asks for longer. Each sweep first reads the targets and what their parents hold.
const AGAIN_SECS: i64 = 60;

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
        let (give, given) = oneshot::channel();
        let (over, ended) = oneshot::channel();
        let this = self.clone();
        self.background.spawn(async move {
            this.live(&asked, give, ended).await;
        });
        let token = given.await.map_err(|_| NO_ANSWER)??;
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
        if refusal.is_some_and(|refusal| refusal.missing.is_some()) {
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
        if let Err(e) = self.note(asked).await {
            tracing::error!(error = %e, "the identity of a call could not be noted, so none is made");
            return (Err(NO_ANSWER), Left::Nothing);
        }
        let parent = match api.parent().await {
            Ok(parent) if !give.is_closed() => parent,
            Ok(_) => return (Err(NO_ANSWER), Left::Nothing),
            Err(refusal) => return (Err(refusal), Left::Nothing),
        };
        let child = asked.child();
        let id = match api.create(&parent, &child).await {
            Ok(id) => id,
            Err(refusal) => {
                let left = if refusal.is_clear() {
                    Left::Nothing
                } else {
                    Left::Unsure
                };
                if let Some(missing) = &refusal.missing {
                    self.record_missing(asked, missing).await;
                }
                return (Err(refusal), left);
            }
        };
        // From the next step on there may be a token, so this has to be on record.
        let is_wanted = match self.made(asked, &id).await {
            Ok(()) => !give.is_closed(),
            Err(e) => {
                tracing::error!(error = %e, "the identity of a call could not be recorded, so it is not used");
                false
            }
        };
        let token = if is_wanted {
            api.child(&id, &child).await
        } else {
            Err(NO_ANSWER)
        };
        // Before anyone is told of the refusal: what they are told says if a token may work.
        if !is_wanted || token.as_ref().is_err_and(Refusal::is_clear) {
            self.no_token(asked).await;
        }
        (token, Left::Made(id))
    }

    /// Delete what is `left` of the child `asked`, with a new token of the parent.
    async fn end(&self, api: &Api<'_>, asked: &Asked, left: Left) {
        let request = &asked.request;
        match left {
            Left::Nothing => self.deleted(request, "deleted", Vec::new()).await,
            Left::Made(id) => match delete(api, &id).await {
                Ok(()) => self.deleted(request, "deleted", vec![id]).await,
                Err(refusal) => {
                    tracing::error!(
                        %request,
                        child = id,
                        "the identity of a call could not be deleted: a token of it can work until \
                         its hour is over, or the sweep deletes it"
                    );
                    self.try_later(request, &refusal).await;
                }
            },
            Left::Unsure => {
                if self.find_and_delete(api, request).await.is_none() {
                    tracing::warn!(
                        %request,
                        "Tailscale may have an identity for a call that it did not say it made: the \
                         sweep deletes one that it finds. Warden got no token of it"
                    );
                }
            }
        }
    }

    /// Delete the children of `request`, which Tailscale may have made. `None` if there may
    /// still be one.
    async fn find_and_delete(&self, api: &Api<'_>, request: &Id) -> Option<()> {
        let parent = api.parent().await.ok()?;
        let mut found = api.children(&parent).await.ok()?.children;
        found.retain(|child| child.request == *request);
        // Tailscale can still be about to make it, which the next sweep sees.
        let last = found.pop()?;
        for child in found {
            api.delete(&parent, &child.id).await.ok()?;
            self.record(request, "deleted", vec![child.id], false).await;
        }
        api.delete(&parent, &last.id).await.ok()?;
        self.deleted(request, "deleted", vec![last.id]).await;
        Some(())
    }

    /// Leave the child of `request`, whose call is over, to the sweep, as its deletion was
    /// refused. A try at once would be refused too, so that comes once Tailscale takes calls
    /// again, or in a minute if it does not say when.
    async fn try_later(&self, request: &Id, refusal: &Refusal) {
        let at = self.next_try(refusal);
        let stored = sqlx::query(
            "UPDATE tailscale_children SET delete_after=$1
             WHERE request_id=$2 AND deleted_at IS NULL",
        )
        .bind(at)
        .bind(request.as_str())
        .execute(&self.pool)
        .await;
        if let Err(e) = stored {
            tracing::error!(error = %e, %request, "that the identity of a call can be deleted could not be recorded: the sweep deletes it once it is ten minutes old");
        }
        self.ceilings.sweep_at(at);
    }

    /// When to try again what got `refusal`.
    fn next_try(&self, refusal: &Refusal) -> i64 {
        let wait = refusal.retry_after.unwrap_or(AGAIN_SECS);
        let wait = wait.clamp(AGAIN_SECS, LEFT_SECS);
        self.clock.now().saturating_add(wait)
    }

    /// From when on the child of each call that is known to be over can be deleted.
    async fn over(&self) -> BTreeMap<String, i64> {
        let rows = sqlx::query_as(
            "SELECT request_id,delete_after FROM tailscale_children
             WHERE deleted_at IS NULL AND delete_after IS NOT NULL",
        );
        let rows: Vec<(String, i64)> = rows.fetch_all(&self.pool).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "which calls to Tailscale are over could not be read: only identities older than ten minutes are deleted");
            Vec::new()
        });
        rows.into_iter().collect()
    }

    /// Delete every child of warden's that no call can still use: that of a call that is known
    /// to be over, and any that is ten minutes old. What fails is left to the next sweep, which
    /// then comes sooner. Returns how many were deleted.
    pub(crate) async fn sweep(&self) -> usize {
        let _alone = self.ceilings.sweeping.lock().await;
        // As for the ceilings: no pass would be valid.
        if self.clock.usable_now().is_none() {
            return 0;
        }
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
            let listed = async {
                let parent = api.parent().await?;
                let found = api.children(&parent).await?;
                Ok::<_, Refusal>((parent, found))
            };
            let (parent, found) = match listed.await {
                Ok(listed) => listed,
                Err(refusal) => {
                    self.ceilings.sweep_at(self.next_try(&refusal));
                    continue;
                }
            };
            let over = self.over().await;
            // Not before: this sweep itself can have left a child for later, at another target.
            let now = self.clock.now();
            for child in found.children {
                let after = over.get(child.request.as_str()).copied();
                // The clock may have been set back since.
                if let Some(at) = after.filter(|at| (now + 1..=now + LEFT_SECS).contains(at)) {
                    self.ceilings.sweep_at(at);
                    continue;
                }
                if after.is_none() && now.saturating_sub(child.created) < LEFT_SECS {
                    continue;
                }
                if let Err(refusal) = api.delete(&parent, &child.id).await {
                    tracing::warn!(target_name = %name, child = %child.id, "the identity of a call that was left at Tailscale could not be deleted: a later sweep tries again");
                    self.try_later(&child.request, &refusal).await;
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

    /// Record that Tailscale gave no token of the child `asked`.
    async fn no_token(&self, asked: &Asked) {
        let stored =
            sqlx::query("UPDATE tailscale_children SET token_until=NULL WHERE request_id=$1")
                .bind(asked.request.as_str())
                .execute(&self.pool)
                .await;
        if let Err(e) = stored {
            tracing::error!(error = %e, "that a call to Tailscale got no token could not be recorded: History can say that one may still work");
        }
    }

    /// Record the child `id`, before there is a token of it.
    async fn made(&self, asked: &Asked, id: &str) -> Result<(), RequestError> {
        let mut tx = begin(&self.pool).await?;
        let stored = sqlx::query(
            "UPDATE tailscale_children SET child_id=$1,token_until=$2 WHERE request_id=$3",
        )
        .bind(id)
        .bind(self.clock.now().saturating_add(STAYS_SECS))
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
        self.record(request, outcome, ids, true).await;
    }

    /// Record the `outcome` of the children `ids` of `request`, and whether they were all.
    async fn record(&self, request: &Id, outcome: &str, ids: Vec<String>, are_all: bool) {
        let now = self.clock.now();
        let events = ids.into_iter().map(|id| entry(outcome, request, id));
        let events: Vec<AuditEvent> = events.collect();
        let stored = end_access(&self.audit, |log| {
            self.store_deleted(log, request, events.clone(), are_all, now)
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
        are_all: bool,
        now: i64,
    ) -> Result<(), RequestError> {
        let mut tx = begin(&self.pool).await?;
        // One that is not of this database has no row here.
        sqlx::query(
            "UPDATE tailscale_children SET deleted_at=$1
             WHERE request_id=$2 AND deleted_at IS NULL AND $3",
        )
        .bind(now)
        .bind(request.as_str())
        .bind(are_all)
        .execute(&mut *tx)
        .await?;
        commit_ending(&log, tx, events, now).await?;
        Ok(())
    }
}

/// Delete the child `id`, with a new token of the parent.
async fn delete(api: &Api<'_>, id: &str) -> Result<(), Refusal> {
    let parent = api.parent().await?;
    api.delete(&parent, id).await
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
