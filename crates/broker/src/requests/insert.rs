//! Storing a new request: the pending row, its limit check and its SSH key binding.

use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::{
    Access, AgentName, CreateRequest, CreatedResponse, Fingerprint, Id, TargetName, fingerprint,
};

use super::call::is_used;
use super::call_limits::Admitted;
use super::github_permissions::{self, StoredPermissions};
use super::github_scope::{Resolution, resolution_event};
use super::limits::{self, Asker, Place};
use super::{
    ActingApp, MAX_PENDING_SECS, ReleaseFacts, RequestError, Requests, begin_recorded,
    commit_recorded, parse, sha256_hex,
};
use crate::approver::asks;
use crate::audit::AuditEvent;
use crate::operation::{is_launcher, live_app_lease, principal};
use warden_broker_proto::operation::{Digest, Principal};

/// Recorded as `by` for a request the owner made for an agent.
const OWNER: &str = "owner";

/// What is recorded and stored with a new request.
#[derive(Default)]
pub(super) struct Attached<'a> {
    /// A release request's facts.
    pub release: Option<&'a ReleaseFacts>,
    /// What a renewal's repositories resolved to.
    pub resolution: Option<&'a Resolution>,
    /// A GitHub token request's permissions.
    pub permissions: Option<&'a StoredPermissions>,
    /// The place it holds in its agent's window, which storing it gives up.
    pub place: Option<Place>,
    /// Whether the owner makes the request for the agent, as in a renewal.
    pub by_owner: bool,
    /// Whether a GitHub token grant with fewer repositories can be used: the client said
    /// so, or the owner made the request and no client waits for it.
    pub accepts_partial: bool,
    /// The call that the request is for, through `warden launch` or of a trusted app.
    pub call: Option<Call<'a>>,
    /// The trusted app that asks for the call, if no agent does.
    pub app: Option<AskedBy<'a>>,
    /// The fingerprint of what the agent sent, if warden filled in what it left out.
    pub sent: Option<&'a Fingerprint>,
}

/// The trusted app that asks for a call, and how it names the call.
#[derive(Clone, Copy)]
pub(super) struct AskedBy<'a> {
    pub app: &'a ActingApp,
    /// Names the call for its app.
    pub nonce: &'a Id,
    /// The SHA-256 of its description, which tells whether a repeated nonce is for the same call.
    pub description: &'a Digest,
    /// What let it in, which must still hold. Only the test kit stores a call without.
    pub admitted: Option<&'a Admitted>,
}

/// What storing a request for a call depends on.
#[derive(Clone, Copy)]
pub(super) struct Call<'a> {
    /// The id for the request, under which its bytes are held already.
    pub request: &'a Id,
    /// The launch it belongs to.
    pub generation: &'a Id,
    /// The latest the request can wait: an approval after that would leave the call no time.
    pub waits_until: i64,
    /// Whether an approval screen reads the asks of its app, so that the broker does not ring yet.
    pub is_screened: bool,
}

impl Attached<'_> {
    const fn asker(&self) -> Asker {
        if self.by_owner {
            Asker::Owner
        } else {
            Asker::Agent(self.place)
        }
    }
}

/// A pending request to store, with what must never be missing from it.
pub(super) struct NewRow<'a> {
    pub id: &'a Id,
    pub fingerprint: &'a Fingerprint,
    pub request: &'a CreateRequest,
    pub dedupe_key: &'a str,
    /// The token in the link to its own page.
    pub token: &'a str,
    pub now: i64,
    pub expires_at: i64,
    pub accepts_partial: bool,
    pub release: Option<&'a ReleaseFacts>,
    pub resolution: Option<&'a Resolution>,
    pub permissions: Option<&'a StoredPermissions>,
    pub set: Option<InSet<'a>>,
    pub app: Option<AskedBy<'a>>,
}

impl NewRow<'_> {
    /// Refuse a call that is not of the app that asks, and anything else that an app asks for.
    fn check_asker(&self) -> Result<(), RequestError> {
        let is_right = match (&self.request.access, self.app) {
            (Access::Call(call), Some(by)) => call.app == by.app.id,
            (Access::Call(_), None) | (_, Some(_)) => false,
            (_, None) => true,
        };
        if !is_right {
            return Err(RequestError::Internal(
                "a request that is not of whoever asks for it",
            ));
        }
        Ok(())
    }
}

/// The place of a request in the set it was made in.
pub(super) struct InSet<'a> {
    pub id: &'a Id,
    pub position: i64,
    /// The hash of the token in the link to the page of the set.
    pub token_hash: &'a str,
}

/// The audit entry of a new request for `subject`, of `agent` or of the trusted `app`, whose name
/// `agent` is then.
pub(super) fn created_event(
    id: &Id,
    agent: &AgentName,
    app: Option<&ActingApp>,
    fingerprint: &Fingerprint,
    subject: &str,
    req: &CreateRequest,
    by_owner: bool,
) -> AuditEvent {
    let how_long = match req.access {
        // Its window has no meaning.
        Access::Operation(_) | Access::Call(_) => "once".to_owned(),
        _ => format!("for {}", req.window),
    };
    AuditEvent::RequestCreated {
        id: id.clone(),
        agent: agent.clone(),
        app_id: app.map(|app| app.id.clone()),
        fingerprint: fingerprint.clone(),
        summary: format!("{subject} {how_long}: {}", req.goal),
        session: req.session.as_ref().map(ToString::to_string),
        by: by_owner.then(|| OWNER.to_owned()),
    }
}

/// Store `row` as a pending request of `agent`, or of the trusted app that asks for it. The row of
/// an app names it by its ID alone: its name could be that of an agent once.
///
/// # Errors
/// [`RequestError::AgentRevoked`], [`RequestError::Rejected`] for an app that is no launcher, or
/// storage failures.
pub(super) async fn store_row(
    conn: &mut PgConnection,
    agent: &AgentName,
    row: &NewRow<'_>,
) -> Result<(), RequestError> {
    row.check_asker()?;
    let accepts_partial =
        row.accepts_partial && matches!(row.request.access, Access::GithubToken(_));
    let who = row.app.map_or_else(
        || agent.to_string(),
        |by| principal(&Principal::Launcher(by.app.id.clone())),
    );
    let inserted = sqlx::query(concat!(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
         approval_token_hash, status, created_at, expires_at, accepts_partial, \
         set_id, set_position, set_token_hash, launcher_app, call_nonce, call_description) \
         SELECT $1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9, $10, $11, $12, $13, $14, $15 \
         WHERE CASE WHEN $13::text IS NULL \
             THEN EXISTS (SELECT 1 FROM agents WHERE name = $2 AND revoked_at IS NULL) ELSE ",
        is_launcher!("$13", "$7"),
        " END",
    ))
    .bind(row.id.as_str())
    .bind(who)
    .bind(row.fingerprint.as_str())
    .bind(row.dedupe_key)
    .bind(serde_json::to_string(row.request)?)
    .bind(sha256_hex(row.token))
    .bind(row.now)
    .bind(row.expires_at)
    .bind(i64::from(accepts_partial))
    .bind(row.set.as_ref().map(|set| set.id.as_str()))
    .bind(row.set.as_ref().map(|set| set.position))
    .bind(row.set.as_ref().map(|set| set.token_hash))
    .bind(row.app.map(|by| by.app.id.as_str()))
    .bind(row.app.map(|by| by.nonce.as_str()))
    .bind(row.app.map(|by| by.description.as_str()))
    .execute(&mut *conn)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(if row.app.is_some() {
            RequestError::Rejected("the app is no launcher any more".to_owned())
        } else {
            RequestError::AgentRevoked
        });
    }
    if let Some(facts) = row.release {
        // With the request, so a release request never exists without
        // what the owner is shown.
        sqlx::query("INSERT INTO release_facts (request_id, facts) VALUES ($1, $2)")
            .bind(row.id.as_str())
            .bind(serde_json::to_string(facts)?)
            .execute(&mut *conn)
            .await?;
    }
    if let Some(resolution) = row.resolution {
        // With the request, so a page opened in between never resolves it
        // by name first.
        sqlx::query("INSERT INTO github_repositories (request_id, resolution) VALUES ($1, $2)")
            .bind(row.id.as_str())
            .bind(serde_json::to_string(resolution)?)
            .execute(&mut *conn)
            .await?;
    }
    if let Some(permissions) = row.permissions {
        // With the request, so it never exists without the set it grants.
        github_permissions::store(conn, row.id, permissions).await?;
    }
    Ok(())
}

impl Requests {
    /// Refuse a request of an agent that is unknown or revoked.
    pub(super) async fn require_active(&self, agent: &AgentName) -> Result<(), RequestError> {
        sqlx::query("SELECT 1 FROM agents WHERE name = $1 AND revoked_at IS NULL")
            .bind(agent.as_str())
            .fetch_optional(&self.pool)
            .await?
            .map(drop)
            .ok_or(RequestError::AgentRevoked)
    }

    pub(super) async fn insert(
        &self,
        agent: &AgentName,
        req: &CreateRequest,
        subject: &str,
        dedupe_key: &str,
        token: &str,
        attached: Attached<'_>,
    ) -> Result<CreatedResponse, RequestError> {
        let id = attached
            .call
            .map_or_else(Id::random, |call| call.request.clone());
        let fp = attached.sent.cloned();
        let fp = fp.unwrap_or_else(|| fingerprint(agent, req));
        let asker = attached.asker();
        let Attached {
            release,
            resolution,
            permissions,
            place,
            by_owner,
            accepts_partial,
            call,
            app,
            sent: _,
        } = attached;
        if app.is_none() {
            // Checked here so a refused request writes nothing; the transaction that
            // stores one checks again.
            self.require_active(agent).await?;
            let mut conn = self.pool.acquire().await?;
            let now = self.clock.now();
            limits::check(&mut conn, &self.limits, agent, asker, dedupe_key, now).await?;
        } else {
            // What an app says goes on the pages of the owner, so the rules for new text hold.
            req.check_new()
                .map_err(|refused| RequestError::Rejected(refused.to_string()))?;
        }
        let acting = app.map(|by| by.app);
        let created = created_event(&id, agent, acting, &fp, subject, req, by_owner);
        let mut events = vec![created];
        if let Some(resolution) = resolution {
            events.push(resolution_event(&id, resolution));
        }

        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        // Read after the write lock: a create that queued for it must see the
        // requests made meanwhile as earlier than itself, or the limits miss them.
        let now = self.clock.now();
        if let Access::Ssh {
            target, public_key, ..
        } = &req.access
        {
            // In the write transaction, so no concurrent create can bind the
            // key between this check and the insert.
            check_key_unbound(&mut tx, agent, target, public_key, now).await?;
        }
        if app.is_none() {
            // Also in the write transaction, so concurrent creates are counted.
            limits::check(&mut tx, &self.limits, agent, asker, dedupe_key, now).await?;
            limits::give_up(&mut tx, agent, place).await?;
        }
        let mut expires_at = self.pending_until(now);
        if let Some(call) = call {
            // In the write transaction: a launch that is closed cancels the requests it
            // finds, and none may come after.
            let is_open = match app {
                None => is_launch_open(&mut tx, agent, call.generation).await?,
                Some(by) => live_app_lease(&mut tx, &by.app.id, call.generation, now)
                    .await?
                    .is_some(),
            };
            if !is_open {
                return Err(RequestError::Rejected("the launch ended".to_owned()));
            }
            if let (Some(admitted), Access::Call(of)) =
                (app.and_then(|by| by.admitted), &req.access)
            {
                admitted.check(&mut tx, of, now).await?;
            }
            expires_at = expires_at.min(call.waits_until);
        }
        if let Some(by) = app
            && is_used(&mut *tx, by.nonce).await?
        {
            // By a call that was approved since the app was answered that nobody had used it. That
            // approval ended the calls it found, and none may come after.
            return Err(RequestError::Rejected(
                "another call with its nonce was approved".to_owned(),
            ));
        }
        let row = NewRow {
            id: &id,
            fingerprint: &fp,
            request: req,
            dedupe_key,
            token,
            now,
            expires_at,
            accepts_partial,
            release,
            resolution,
            permissions,
            app,
            set: None,
        };
        store_row(&mut tx, agent, &row).await?;
        if let Some(by) = app {
            // With the request, so that the approval screen of its app is told of it.
            let is_screened = call.is_some_and(|call| call.is_screened);
            asks::store(&mut tx, &id, &by.app.id, now, is_screened).await?;
        }
        commit_recorded(&self.audit, tx, events).await?;

        Ok(CreatedResponse {
            id,
            fingerprint: fp,
            created: Some(true),
            automatic: None,
            expires_at: Some(expires_at),
            rule_note: None,
        })
    }

    pub(super) async fn pending_in_slot(
        &self,
        dedupe_key: &str,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let row = sqlx::query(
            "SELECT id, fingerprint, expires_at FROM requests \
             WHERE dedupe_key = $1 AND status = 'pending'",
        )
        .bind(dedupe_key)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(existing_request).transpose()
    }
}

/// Whether `agent` did not close the launch `generation`.
async fn is_launch_open(
    conn: &mut PgConnection,
    agent: &AgentName,
    generation: &Id,
) -> Result<bool, sqlx::Error> {
    let closed = sqlx::query("SELECT 1 FROM proxy_closed WHERE principal = $1 AND generation = $2")
        .bind(format!("agent:{agent}"))
        .bind(generation.as_str())
        .fetch_optional(conn)
        .await?;
    Ok(closed.is_none())
}

/// The answer to a request that repeats the pending one in `row` (`id`, `fingerprint` and
/// `expires_at`).
pub(super) fn existing_request(row: &PgRow) -> Result<CreatedResponse, RequestError> {
    Ok(CreatedResponse {
        id: parse(row, "id")?,
        fingerprint: parse(row, "fingerprint")?,
        created: Some(false),
        automatic: None,
        expires_at: Some(row.try_get("expires_at")?),
        rule_note: None,
    })
}

/// The bound key of every live SSH access: pending requests not past their
/// deadline (`pending` = 1), and requests whose grant is neither revoked nor
/// expired (`pending` = 0). `$1` is now, `$2` now minus [`MAX_PENDING_SECS`]. Both
/// halves read through an index (no pending request is older than that; grants are
/// found by `not_after`), so the check never scans the whole history.
pub(super) const LIVE_SSH_KEYS: &str = concat!(
    "SELECT r.id, r.agent, r.body, true AS pending FROM requests r \
         WHERE r.created_at > $2 AND r.status = 'pending' AND r.expires_at > $1 AND ",
    super::grants::access_field!("r.body", "kind"),
    " = 'ssh' UNION ALL \
         SELECT r.id, r.agent, r.body, false AS pending FROM grants g JOIN requests r ON r.id = g.request_id \
         WHERE g.not_after > $1 AND g.revoked_at IS NULL AND ",
    super::grants::access_field!("r.body", "kind"),
    " = 'ssh'"
);

/// The target and key of the SSH request in `row`, or `None` if it cannot be read.
fn bound_key(row: &PgRow) -> Option<(TargetName, ssh_key::PublicKey)> {
    let request: CreateRequest = serde_json::from_str(row.try_get("body").ok()?).ok()?;
    let Access::Ssh {
        target, public_key, ..
    } = request.access
    else {
        return None;
    };
    let key = ssh_key::PublicKey::from_openssh(&public_key).ok()?;
    Some((target, key))
}

/// Refuse `public_key` for `agent`'s request on `target` if it is bound to
/// a live SSH access (see [`LIVE_SSH_KEYS`]) other than the agent's own
/// pending request for the same target, which is the dedupe path and is
/// left to it: each ephemeral key backs exactly one live access, so the
/// relay can attribute a key to one grant. A live grant holds its key even
/// for its own agent and target. Keys are compared by key data, so comments
/// do not matter. A stored request that cannot be read holds no key: the relay
/// admits nobody by it.
///
/// # Errors
/// [`RequestError::KeyInUse`]; storage failures; [`RequestError::Corrupt`]
/// if whose the same key is cannot be read.
pub(super) async fn check_key_unbound(
    conn: &mut PgConnection,
    agent: &AgentName,
    target: &TargetName,
    public_key: &str,
    now: i64,
) -> Result<(), RequestError> {
    let offered = ssh_key::PublicKey::from_openssh(public_key).map_err(|_| {
        RequestError::Rejected("public_key must be an OpenSSH ssh-ed25519 public key".to_owned())
    })?;
    let rows = sqlx::query(LIVE_SSH_KEYS)
        .bind(now)
        .bind(now - i64::from(MAX_PENDING_SECS))
        .fetch_all(&mut *conn)
        .await?;
    for row in &rows {
        let Some((bound_target, bound_key)) = bound_key(row) else {
            let id = parse::<Id>(row, "id").ok();
            let id = id.as_ref().map(Id::as_str);
            tracing::warn!(
                id,
                "a stored SSH request cannot be read, so it holds no key"
            );
            continue;
        };
        if bound_key.key_data() != offered.key_data() {
            continue;
        }
        let bound_agent: AgentName = parse(row, "agent")?;
        let pending: bool = row.try_get("pending")?;
        // Only the agent's own pending request for the same target may
        // share the key: that is the dedupe path, which returns it.
        if !pending || bound_agent != *agent || bound_target != *target {
            return Err(RequestError::KeyInUse);
        }
    }
    Ok(())
}
