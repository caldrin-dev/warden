//! Requests to trust an app for a role. Approving one gives no grant: it stores the app and its
//! role, with an end. Only the owner's passkey can do that, on the page of the one request: no
//! rule, no set and no other proof leads here.

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::approver::UnixSeconds;
use warden_broker_proto::operation::Principal;
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{
    Access, AgentName, AppName, AppRole, CreateRequest, ENROLMENT_NAMESPACE, Id, RequestStatus,
    TrustedAppAccess, Window, enrolment_message,
};

use super::approve::approve_row;
use super::launches::{Retired, close_launches_of};
use super::transition::detached;
use super::{
    LinkHash, RequestError, Requests, WriteTx, commit_recorded, is_unusable, parse, sha256_hex,
};
use crate::agents::{AgentPublicKey, is_agent_key, is_agent_name};
use crate::approval::passkeys::Assertion;
use crate::audit::AuditEvent;
use crate::audit::TrustedAppEnabled;
use crate::signed;

mod removal;

pub use self::removal::remove_app;

/// Why several requests at once cannot have one for a trusted app among them.
pub(super) const ON_ITS_OWN: &str = "ask for a trusted app on its own";

/// Why an approval was refused, when what the owner was shown no longer holds.
const CHANGED: &str = "what warden knows of this app changed, so nothing was approved; reload \
                       the page";

/// What approving a request to trust an app gives, as the owner is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAppTerms {
    /// The name of the app.
    pub app: AppName,
    /// The role that it gets.
    pub role: AppRole,
    /// The `SHA256:…` fingerprint of its key.
    pub key_fingerprint: String,
    /// The app that has this name and key already, and until when it holds the role, or held it
    /// if that is over.
    pub existing: Option<(Id, Option<i64>)>,
    /// Until when that app holds the other role, or held it if that is over. `None` if it never had
    /// it, or if that was removed.
    pub other_role_until: Option<i64>,
}

impl TrustedAppTerms {
    /// Whether the app has both roles once this is approved at `now`. If that is no time to compare
    /// with, the other role counts as one that it has.
    #[must_use]
    pub fn gives_both(&self, now: i64) -> bool {
        self.other_role_until
            .is_some_and(|until| until > now || is_unusable(now))
    }

    /// Lowercase hex SHA-256 of its JSON, for the passkey to commit to.
    #[must_use]
    pub fn digest(&self) -> String {
        // Written out, as serializing to JSON can fail as far as the types say.
        let Self {
            app,
            role,
            key_fingerprint,
            existing,
            other_role_until,
        } = self;
        let existing = existing
            .as_ref()
            .map(|(id, until)| serde_json::json!([id.as_str(), until]));
        let json = serde_json::json!({
            "app": app.as_str(),
            "role": role.as_str(),
            "key_fingerprint": key_fingerprint,
            "existing": existing,
            "other_role_until": other_role_until,
        });
        sha256_hex(&json.to_string())
    }
}

/// SQL for the role that each approval gave, by `request_id`, and how it ends: at `ends_at`, or
/// before that at `revoked_at`, when a later approval replaced it, or the owner removed it or its
/// app. What happens to the row or the app once the role is over revokes nothing, so `revoked_at`
/// is NULL then. Whatever says how a role ended reads this, not the `removed_at` columns.
///
/// A removal by an unusable clock is at `FAR_FUTURE`, the number below. Whether the role was over
/// by then cannot be told, and it is over now, so it counts as revoked: to take it for a later
/// time would say that the app has the role until `ends_at`.
///
/// `is_current` says that no later approval of the role, and no removal of it or of its app, took
/// the place of this approval.
macro_rules! given_roles {
    () => {
        "(SELECT role.request_id, role.app_id, role.role, role.approved_at, role.ends_at,
               ended.removed_at IS NULL AS is_current,
               CASE WHEN ended.removed_at < role.ends_at OR ended.removed_at >= 253402300799
                    THEN ended.removed_at END AS revoked_at
        FROM trusted_app_roles role JOIN trusted_apps app ON app.id = role.app_id
        CROSS JOIN LATERAL (SELECT COALESCE(role.removed_at, app.removed_at) AS removed_at) ended)"
    };
}
pub(crate) use given_roles;

/// The slot of a pending request of `agent` for `asked`.
pub(super) fn slot(agent: &AgentName, asked: &TrustedAppAccess) -> String {
    format!("{agent}|trusted_app|{}|{}", asked.app, asked.role.as_str())
}

fn refused(reason: &str) -> RequestError {
    RequestError::Rejected(reason.to_owned())
}

/// The key that `asked` names, if it is one that may sign requests.
fn key_of(asked: &TrustedAppAccess) -> Result<AgentPublicKey, RequestError> {
    AgentPublicKey::parse(&asked.public_key).map_err(|e| RequestError::Rejected(e.to_string()))
}

/// What approving `asked`, whose key is `key`, gives by what is stored of its app. A read.
async fn terms(
    conn: &mut PgConnection,
    asked: &TrustedAppAccess,
    key: &AgentPublicKey,
) -> Result<TrustedAppTerms, RequestError> {
    let row = sqlx::query(
        "SELECT a.id, r.ends_at,
                (SELECT max(other.ends_at) FROM trusted_app_roles other
                 WHERE other.app_id = a.id AND other.role <> $3 AND other.removed_at IS NULL)
                    AS other_role_until
         FROM trusted_apps a
         LEFT JOIN trusted_app_roles r ON r.app_id = a.id AND r.role = $3 AND r.removed_at IS NULL
         WHERE a.name = $1 AND a.key_fingerprint = $2 AND a.removed_at IS NULL",
    )
    .bind(asked.app.as_str())
    .bind(key.fingerprint())
    .bind(asked.role.as_str())
    .fetch_optional(conn)
    .await?;
    let (existing, other_role_until) = match row {
        Some(row) => (
            Some((parse(&row, "id")?, row.try_get("ends_at")?)),
            row.try_get("other_role_until")?,
        ),
        None => (None, None),
    };
    Ok(TrustedAppTerms {
        app: asked.app.clone(),
        role: asked.role,
        key_fingerprint: key.fingerprint().to_owned(),
        existing,
        other_role_until,
    })
}

/// Check that whoever made `asked` has its key, and that neither the name nor the key is one of
/// an agent, of another app or of a removed key. Returns the key.
///
/// # Errors
/// [`RequestError::Rejected`] if not; storage failures.
async fn check(
    conn: &mut PgConnection,
    asked: &TrustedAppAccess,
) -> Result<AgentPublicKey, RequestError> {
    let key = key_of(asked)?;
    let audience: Option<String> = sqlx::query_scalar("SELECT audience FROM broker_identity")
        .fetch_one(&mut *conn)
        .await?;
    let audience = audience
        .and_then(|stored| Audience::try_from(stored).ok())
        .ok_or(RequestError::Internal("the broker has no audience"))?;
    let message = enrolment_message(&audience, &asked.app, asked.role, key.fingerprint());
    if !signed::proves(
        key.openssh(),
        ENROLMENT_NAMESPACE,
        message.as_bytes(),
        &asked.proof,
    ) {
        return Err(refused(
            "the proof is not a signature by this key for this broker, app and role",
        ));
    }
    if is_agent_name(conn, &asked.app.signer()).await? {
        return Err(refused(
            "an agent has this name, also if it was revoked: choose another name for the app",
        ));
    }
    if is_agent_key(conn, &key).await? {
        return Err(refused(
            "this key is of an agent, also if it was revoked: make a new key for the app",
        ));
    }
    let holder: Option<(String, Option<i64>)> =
        sqlx::query_as("SELECT name, removed_at FROM trusted_apps WHERE key_fingerprint = $1")
            .bind(key.fingerprint())
            .fetch_optional(&mut *conn)
            .await?;
    match holder {
        Some((_, Some(_))) => {
            return Err(refused(
                "this key was of an app that was removed, and is never trusted again: make a new \
                 key",
            ));
        }
        Some((name, None)) if name != asked.app.as_str() => {
            return Err(refused("this key is of a trusted app with another name"));
        }
        Some((_, None)) => return Ok(key),
        None => {}
    }
    let is_taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM trusted_apps WHERE name = $1 AND removed_at IS NULL)",
    )
    .bind(asked.app.as_str())
    .fetch_one(conn)
    .await?;
    if is_taken {
        return Err(refused(
            "a trusted app has this name with another key: remove the app first",
        ));
    }
    Ok(key)
}

/// What the request `id` asks for, read in the transaction that approves it.
async fn asked_in(tx: &mut WriteTx, id: &Id) -> Result<TrustedAppAccess, RequestError> {
    let body: String = sqlx::query_scalar("SELECT body FROM requests WHERE id = $1")
        .bind(id.as_str())
        .fetch_one(&mut **tx)
        .await?;
    match serde_json::from_str::<CreateRequest>(&body)?.access {
        Access::TrustedApp(asked) => Ok(*asked),
        _ => Err(RequestError::Internal("a request for another kind")),
    }
}

/// An approval of `terms`, made at `now` until `ends_at`.
struct Enabling<'a> {
    id: &'a Id,
    terms: &'a TrustedAppTerms,
    now: i64,
    ends_at: i64,
    /// The time when the transaction had the write lock.
    stored_at: i64,
}

impl Enabling<'_> {
    /// End the launches of the app `who` if this gives it the role `launcher` again after a time
    /// without it, also if that is over only since the owner approved. Before [`Enabling::store`],
    /// which gives the role. A role that goes on ends none.
    ///
    /// Only a server approves, and none runs on a database without the table that this reads.
    async fn end_launches(
        &self,
        tx: &mut WriteTx,
        who: &Principal,
    ) -> Result<Vec<Retired>, RequestError> {
        let goes_on = |(_, until): &(Id, Option<i64>)| until.is_some_and(|at| at > self.stored_at);
        match self.terms.role {
            AppRole::Launcher if !self.terms.existing.as_ref().is_some_and(goes_on) => {
                close_launches_of(tx, who, self.stored_at).await
            }
            AppRole::Launcher | AppRole::ApprovalScreen => Ok(Vec::new()),
        }
    }

    /// Store the app with `key`, if it is new, and its role in place of the one it had. The caller
    /// holds the write lock and checked that nothing else has the name or the key.
    async fn store(
        &self,
        tx: &mut WriteTx,
        app_id: &Id,
        key: &AgentPublicKey,
        passkey_id: &str,
    ) -> Result<(), RequestError> {
        if self.terms.existing.is_none() {
            sqlx::query(
                "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(app_id.as_str())
            .bind(self.terms.app.as_str())
            .bind(key.openssh())
            .bind(key.fingerprint())
            .bind(self.now)
            .execute(&mut **tx)
            .await?;
        }
        sqlx::query(
            "UPDATE trusted_app_roles SET removed_at = $1
             WHERE app_id = $2 AND role = $3 AND removed_at IS NULL",
        )
        .bind(self.now)
        .bind(app_id.as_str())
        .bind(self.terms.role.as_str())
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO trusted_app_roles
                 (request_id, app_id, role, passkey_id, approved_at, ends_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(self.id.as_str())
        .bind(app_id.as_str())
        .bind(self.terms.role.as_str())
        .bind(passkey_id)
        .bind(self.now)
        .bind(self.ends_at)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

impl Requests {
    /// Check that the owner can be asked for `asked`, before the request takes a place in the
    /// limits. The transaction that approves it checks the same again.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if not; storage failures.
    pub(super) async fn check_trusted_app(
        &self,
        asked: &TrustedAppAccess,
    ) -> Result<(), RequestError> {
        let mut conn = self.pool.acquire().await?;
        check(&mut conn, asked).await.map(drop)
    }

    /// What approving `asked` gives now.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if its key cannot be one; storage failures.
    pub(super) async fn trusted_app_terms(
        &self,
        asked: &TrustedAppAccess,
    ) -> Result<TrustedAppTerms, RequestError> {
        let key = key_of(asked)?;
        let mut conn = self.pool.acquire().await?;
        terms(&mut conn, asked, &key).await
    }

    /// Trust the app of the pending request `id` behind `link`, as `terms` say, for `window`: the
    /// request, the app, its role and the audit entry are one commit, made only if the passkey of
    /// `assertion` is still enrolled. This takes an [`Assertion`], which only a passkey makes, so
    /// that nothing else can reach it. Returns when the role ends.
    ///
    /// # Errors
    /// Those of [`Requests::mark_approved`], and [`RequestError::Rejected`] if the request could
    /// not be made now or `terms` no longer hold. Nothing changes then.
    pub(crate) async fn approve_trusted_app(
        &self,
        link: &LinkHash,
        id: &Id,
        terms: &TrustedAppTerms,
        window: Window,
        assertion: Assertion,
    ) -> Result<UnixSeconds, RequestError> {
        let this = self.clone();
        let (link, id, terms) = (link.clone(), id.clone(), terms.clone());
        detached(&self.background, async move {
            let _change = this.recorded_change.lock().await;
            this.approve_trusted_app_now(&link, &id, &terms, window, assertion)
                .await
        })
        .await
    }

    /// The caller holds the lock on recorded changes.
    async fn approve_trusted_app_now(
        &self,
        link: &LinkHash,
        id: &Id,
        terms: &TrustedAppTerms,
        window: Window,
        assertion: Assertion,
    ) -> Result<UnixSeconds, RequestError> {
        let now = self.clock.now();
        // Checked here so an approval that cannot apply writes nothing.
        let (found, _) = self.approvable(link.as_str(), now).await?;
        if found != *id {
            return Err(RequestError::Internal("a token changed its request"));
        }
        let ends_at = i64::try_from(window.secs())
            .ok()
            .and_then(|secs| now.checked_add(secs))
            .ok_or(RequestError::Internal("window length out of range"))?;
        // Made before the commit, as nothing may fail after it.
        let ends = UnixSeconds::try_from(ends_at)
            .map_err(|_| RequestError::Internal("a role that ends before 1970"))?;
        let app_id = terms
            .existing
            .as_ref()
            .map_or_else(Id::random, |(app, _)| app.clone());
        let entry = |passkey_id: &str| {
            AuditEvent::TrustedAppEnabled(TrustedAppEnabled {
                id: id.clone(),
                app_id: app_id.clone(),
                app: terms.app.clone(),
                role: terms.role,
                key_fingerprint: terms.key_fingerprint.clone(),
                ends_at,
                passkey_id: passkey_id.to_owned(),
            })
        };
        let (mut tx, passkey, mut events) = assertion
            .begin_recorded(&self.audit, &self.pool, |passkey| vec![entry(passkey)])
            .await?;
        // The time again: waiting for the write lock may have taken long.
        let stored_at = self.clock.now();
        approve_row(&mut tx, id, link.as_str(), None, stored_at).await?;
        let asked = asked_in(&mut tx, id).await?;
        let key = check(&mut tx, &asked).await?;
        if self::terms(&mut tx, &asked, &key).await? != *terms {
            return Err(refused(CHANGED));
        }
        let enabling = Enabling {
            id,
            terms,
            now,
            ends_at,
            stored_at,
        };
        let who = Principal::Launcher(app_id.clone());
        let ended = enabling.end_launches(&mut tx, &who).await?;
        enabling.store(&mut tx, &app_id, &key, &passkey).await?;
        events.extend(ended.iter().flat_map(|launch| launch.events.clone()));
        commit_recorded(&self.audit, tx, events).await?;
        for launch in &ended {
            self.forget_launch(&who, &launch.generation, &launch.cancelled);
        }
        self.bus.publish(id);
        Ok(ends)
    }

    /// The state of the approved request `id` to trust an app, as its agent is told it: that of
    /// the role which the approval gave, as it is now.
    ///
    /// # Errors
    /// Storage failures, and [`RequestError::Corrupt`] if the approval gave no role.
    pub(super) async fn approved_app_role(&self, id: &Id) -> Result<RequestStatus, RequestError> {
        let role: Option<(i64, bool)> = sqlx::query_as(concat!(
            "SELECT given.ends_at, given.revoked_at IS NOT NULL FROM ",
            given_roles!(),
            " given WHERE given.request_id = $1"
        ))
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let (ends_at, is_revoked) = role.ok_or_else(|| {
            RequestError::Corrupt("an approved request to trust an app gave no role".to_owned())
        })?;
        Ok(if is_revoked {
            RequestStatus::Revoked
        } else if ends_at <= self.clock.now() {
            RequestStatus::Expired
        } else {
            RequestStatus::Allowed {
                until: Some(ends_at),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::requests::FAR_FUTURE;

    /// The macro can take only a literal, so this pins it to the constant.
    #[test]
    fn the_macro_reads_far_future_as_a_wrong_clock() {
        let far = FAR_FUTURE.to_string();
        assert!(given_roles!().split_whitespace().any(|word| word == far));
    }
}
