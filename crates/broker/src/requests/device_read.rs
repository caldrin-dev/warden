//! Standing GETs are enrolled on the broker host. Only explicit named paths
//! qualify. The proxy separately enforces exact URLs on every use.

use super::{
    RequestError, Requests, Scope, begin_recorded, commit_recorded,
    create::Checked,
    limits::{self, Asker, Place},
    parse, stored_view,
    transition::detached,
};
use crate::audit::AuditEvent;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use url::Url;
use warden_broker_proto::{
    Access, AgentName, ApiGrant, AutomaticApproval, CreateRequest, CreatedResponse, GrantAccess,
    GrantView, Id, Window, fingerprint,
};

struct Read {
    agent: AgentName,
    scope: ApiGrant,
    request: CreateRequest,
    slot: String,
    /// The place this request holds in the agent's window.
    place: Option<Place>,
}

impl Read {
    fn url(&self) -> String {
        url(&self.scope)
    }

    async fn allowed(&self, conn: &mut PgConnection) -> Result<bool, RequestError> {
        allowed(conn, &self.agent, &self.scope, &self.slot).await
    }

    async fn live(
        &self,
        conn: &mut PgConnection,
        now: i64,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let row = sqlx::query(
            "SELECT r.id, r.fingerprint, g.view FROM grants g JOIN requests r ON r.id=g.request_id
                        WHERE r.dedupe_key=$1 AND r.device_read=1 AND g.agent=$2 AND g.revoked_at IS NULL AND g.not_after>$3"
        )
        .bind(&self.slot)
        .bind(self.agent.as_str())
        .bind(now)
        .fetch_optional(conn)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let view = stored_view(row.try_get("view")?)?;
        if view.access != GrantAccess::Api(self.scope.clone()) || now < view.not_before {
            return Err(RequestError::Rejected(
                "device GET policy changed; revoke the old grant".into(),
            ));
        }
        Ok(Some(reused(&row)?))
    }
}

fn url(scope: &ApiGrant) -> String {
    format!("{}{}", scope.origin, scope.path_prefix)
}

/// The reads `d` that are enrolled for the device `$1` with the secret `$2`.
macro_rules! enrolled_reads {
    () => {
        " FROM device_reads d JOIN agent_identities a ON a.name=d.agent
          WHERE a.auth_kind='device' AND a.revoked_at IS NULL AND d.agent=$1 AND d.secret=$2"
    };
}

/// Whether the read `scope` is enrolled for the device `agent`, with no request pending
/// in its `slot`.
async fn allowed(
    conn: &mut PgConnection,
    agent: &AgentName,
    scope: &ApiGrant,
    slot: &str,
) -> Result<bool, RequestError> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT EXISTS(SELECT 1",
        enrolled_reads!(),
        " AND d.url=$3)
                 AND NOT EXISTS(SELECT 1 FROM requests WHERE dedupe_key=$4 AND status='pending')"
    ))
    .bind(agent.as_str())
    .bind(scope.secret.as_str())
    .bind(url(scope))
    .bind(slot)
    .fetch_one(conn)
    .await?)
}

/// The answer that gives the live read whose request is in `row` (`id` and
/// `fingerprint`).
fn reused(row: &PgRow) -> Result<CreatedResponse, RequestError> {
    Ok(CreatedResponse {
        id: parse(row, "id")?,
        fingerprint: parse(row, "fingerprint")?,
        created: Some(false),
        automatic: Some(AutomaticApproval::Reused),
        expires_at: None,
        rule_note: None,
    })
}

impl Requests {
    /// The live read of the device `agent` that was asked for as exactly `access`, in the
    /// same words, while its URL is still enrolled. The backend is not read: this
    /// gives nothing the device does not hold, and each use of the grant checks the
    /// policy. If that has changed, the refusal there says to revoke the grant, as until
    /// then this keeps answering with it.
    pub(super) async fn live_device_read(
        &self,
        agent: &AgentName,
        access: &Access,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let now = self.clock.now();
        let mut conn = self.pool.acquire().await?;
        let rows = sqlx::query(
            "SELECT r.id, r.fingerprint, r.dedupe_key, r.body, g.view
                        FROM grants g JOIN requests r ON r.id=g.request_id
                        WHERE g.agent=$1 AND r.device_read=1 AND g.revoked_at IS NULL
                        AND g.not_before<=$2 AND g.not_after>$3",
        )
        .bind(agent.as_str())
        .bind(now)
        .bind(now)
        .fetch_all(&mut *conn)
        .await?;
        for row in &rows {
            let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
            if request.access != *access {
                continue;
            }
            let GrantAccess::Api(scope) = stored_view(row.try_get("view")?)?.access else {
                return Err(RequestError::Corrupt(
                    "device read without api access".to_owned(),
                ));
            };
            if allowed(&mut conn, agent, &scope, row.try_get("dedupe_key")?).await? {
                return Ok(Some(reused(row)?));
            }
        }
        Ok(None)
    }

    /// Whether `access` is a read that is enrolled for the device `agent`, which it then gets
    /// whenever it asks. The backend is not read, so the origin is the one that was enrolled.
    pub(super) async fn is_enrolled_read(
        &self,
        agent: &AgentName,
        access: &Access,
    ) -> Result<bool, RequestError> {
        let Access::Api {
            secret,
            methods: Some(methods),
            path_prefix: Some(path),
        } = access
        else {
            return Ok(false);
        };
        if methods != &["GET"] {
            return Ok(false);
        }
        let urls: Vec<String> = sqlx::query_scalar(concat!("SELECT d.url", enrolled_reads!()))
            .bind(agent.as_str())
            .bind(secret.as_str())
            .fetch_all(&self.pool)
            .await?;
        Ok(urls.iter().any(|url| {
            url.strip_suffix(path.as_str()).is_some_and(|origin| {
                Url::parse(origin).is_ok_and(|url| url.origin().ascii_serialization() == origin)
            })
        }))
    }

    pub(super) async fn device_read(
        &self,
        agent: &AgentName,
        request: &CreateRequest,
        scope: ApiGrant,
        checked: &Checked,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        if scope.methods != ["GET"] {
            return Ok(None);
        }
        let slot = &checked.dedupe_key;
        self.expire_due(Scope::Dedupe(slot.clone())).await?;
        let this = self.clone();
        let read = Read {
            agent: agent.clone(),
            scope,
            request: request.clone(),
            slot: slot.clone(),
            place: checked.place,
        };
        let result = detached(
            &self.background,
            async move { this.issue_read(&read).await },
        )
        .await;
        if let Err(RequestError::Limited(refusal)) = &result {
            self.record_refusal(agent, *refusal).await;
        }
        result
    }

    async fn issue_read(&self, read: &Read) -> Result<Option<CreatedResponse>, RequestError> {
        let _guard = self.recorded_change.lock().await;
        let at = self.clock.now();
        {
            let mut conn = self.pool.acquire().await?;
            if !read.allowed(&mut conn).await? {
                return Ok(None);
            }
            if let Some(existing) = read.live(&mut conn, at).await? {
                return Ok(Some(existing));
            }
            let asker = Asker::Agent(read.place);
            limits::check(&mut conn, &self.limits, &read.agent, asker, &read.slot, at).await?;
        }
        let id = Id::random();
        let fp = fingerprint(&read.agent, &read.request);
        let window = read.request.window.min(Window::M15);
        let duration = i64::try_from(window.secs())
            .map_err(|_| RequestError::Internal("invalid read duration"))?;
        let grant = GrantView {
            grant_id: Id::random(),
            not_before: at,
            not_after: at
                .checked_add(duration)
                .ok_or(RequestError::Internal("invalid read expiry"))?,
            access: GrantAccess::Api(read.scope.clone()),
            withheld: None,
        };

        let events = vec![
            AuditEvent::RequestCreated {
                id: id.clone(),
                agent: read.agent.clone(),
                app_id: None,
                fingerprint: fp.clone(),
                summary: format!(
                    "GET {} for {}: {}",
                    read.scope.secret, read.request.window, read.request.goal
                ),
                session: read.request.session.as_ref().map(ToString::to_string),
                by: None,
            },
            AuditEvent::DeviceReadApproved {
                id: id.clone(),
                grant_id: grant.grant_id.clone(),
                agent: read.agent.clone(),
                url: read.url(),
                granted_secs: window.secs(),
            },
        ];
        let response = CreatedResponse {
            id,
            fingerprint: fp,
            created: Some(true),
            automatic: Some(AutomaticApproval::Granted),
            expires_at: None,
            rule_note: None,
        };
        self.store_read(read, &response, &grant, duration, events)
            .await?;
        Ok(Some(response))
    }

    async fn store_read(
        &self,
        read: &Read,
        response: &CreatedResponse,
        grant: &GrantView,
        duration: i64,
        events: Vec<AuditEvent>,
    ) -> Result<(), RequestError> {
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        let now = self.clock.now();
        if now < grant.not_before
            || now >= grant.not_after
            || !read.allowed(&mut tx).await?
            || read.live(&mut tx, now).await?.is_some()
        {
            return Err(RequestError::Contended);
        }
        let asker = Asker::Agent(read.place);
        limits::check(&mut tx, &self.limits, &read.agent, asker, &read.slot, now).await?;
        limits::give_up(&mut tx, &read.agent, read.place).await?;
        sqlx::query(
            "INSERT INTO requests (id,agent,fingerprint,dedupe_key,body,approval_token_hash,
                         status,created_at,expires_at,decided_at,device_read,counted_by_set)
                         VALUES ($1,$2,$3,$4,$5,$6,'approved',$7,$8,$9,1,$10)",
        )
        .bind(response.id.as_str())
        .bind(read.agent.as_str())
        .bind(response.fingerprint.as_str())
        .bind(&read.slot)
        .bind(serde_json::to_string(&read.request)?)
        .bind(format!("device:{}", response.id.as_str()))
        .bind(now)
        .bind(grant.not_after)
        .bind(now)
        .bind(Place::counts_by_set(read.place))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
                         VALUES($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(grant.grant_id.as_str())
        .bind(response.id.as_str())
        .bind(read.agent.as_str())
        .bind(duration)
        .bind(grant.not_before)
        .bind(grant.not_after)
        .bind(serde_json::to_string(grant)?)
        .execute(&mut *tx)
        .await?;
        commit_recorded(&self.audit, tx, events).await?;
        Ok(())
    }
}
