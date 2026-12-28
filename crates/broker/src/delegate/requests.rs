//! Native one-shot authorizations. No operation creates a bearer or an
//! ordinary agent grant. The broker serializes state changes with revocation.
use super::{
    Failure,
    intent::{Intent, Provider, uuid},
    limit,
    profile::Budget,
};
use crate::{
    AppState,
    audit::{AuditEvent, Log, NativeClosed, NativeOperation},
    requests::{
        Clock, RequestError, StoredEntries, begin, commit_recorded,
        revocation::{commit_ending, end_access},
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{Row as _, postgres::PgRow};
use warden_broker_proto::DelegateName;

type Tx = crate::requests::WriteTx;

#[derive(Serialize)]
pub(crate) struct Entry {
    pub intent: Intent,
    pub fingerprint: String,
    pub state: String,
    #[serde(skip)]
    pub revision: i64,
    #[serde(skip)]
    pub destination: String,
    #[serde(skip)]
    pub deadline: tokio::time::Instant,
}

#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum Choice {
    Approve,
    Deny,
    Cancel,
    Revoke,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    pub fingerprint: String,
    pub choice: Choice,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Intent {
    fn encoded(&self) -> Result<String, Failure> {
        serde_json::to_string(self).map_err(|_| Failure::Unavailable)
    }

    pub(super) fn event(&self, delegate: &DelegateName, outcome: &str) -> AuditEvent {
        AuditEvent::NativeOperation(NativeOperation {
            delegate: delegate.clone(),
            session: self.session.clone(),
            generation: self.generation.clone(),
            nonce: self.nonce.clone(),
            repository: self.repository.to_string(),
            resource: self.action.resource(),
            outcome: outcome.into(),
        })
    }
}

impl Entry {
    fn from_row(row: &PgRow, now: i64) -> Result<Self, Failure> {
        let raw: String = row.try_get("envelope")?;
        let intent = Intent::parse(raw.as_bytes()).ok_or(Failure::Unavailable)?;
        let fingerprint: String = row.try_get("fingerprint")?;
        if digest(raw.as_bytes()) != fingerprint
            || intent.nonce != row.try_get::<String, _>("nonce")?
            || intent.generation != row.try_get::<String, _>("generation")?
            || intent.expires != row.try_get::<i64, _>("expires")?
        {
            return Err(Failure::Unavailable);
        }
        let mut state: String = row.try_get("state")?;
        if matches!(state.as_str(), "pending" | "approved") && !intent.live(now) {
            state = "expired".into();
        }
        let remaining = u64::try_from(intent.expires.saturating_sub(now).clamp(0, 300))
            .map_err(|_| Failure::Invalid)?;
        Ok(Self {
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(remaining),
            intent,
            fingerprint,
            state,
            revision: row.try_get("revision")?,
            destination: row.try_get("destination")?,
        })
    }

    pub(super) async fn verify(
        &self,
        state: &AppState,
        delegate: &DelegateName,
    ) -> Result<(), Failure> {
        if !self.intent.live(state.clock.now()) {
            return Err(Failure::Expired);
        }
        if limit::check(state, delegate, &self.intent).await? != self.revision
            || limit::destination(state, &self.intent).await? != self.destination
        {
            return Err(Failure::Denied);
        }
        Ok(())
    }
}

pub(super) async fn get(state: &AppState, name: &DelegateName, id: &str) -> Result<Entry, Failure> {
    if !uuid(id) {
        return Err(Failure::Invalid);
    }
    let row = sqlx::query("SELECT * FROM native_requests WHERE delegate=$1 AND nonce=$2")
        .bind(name.as_str())
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(Failure::Missing)?;
    let now = state.clock.now();
    let entry = Entry::from_row(&row, now)?;
    // Persist the first observed expiry. A backward clock step or restart
    // cannot restore this decision, including while a sweep is delayed. An
    // unusable clock says nothing about when it expires, so that is not kept.
    if entry.state == "expired"
        && row.try_get::<String, _>("state")? != "expired"
        && state.clock.usable_now().is_some()
    {
        sqlx::query(
            "UPDATE native_requests SET state='expired',changed=$1
                        WHERE delegate=$2 AND nonce=$3 AND state IN ('pending','approved')",
        )
        .bind(now)
        .bind(name.as_str())
        .bind(id)
        .execute(&state.pool)
        .await?;
    }
    Ok(entry)
}

/// Expire every operation past its end, unless the clock is unusable.
pub(crate) async fn expire(pool: &sqlx::PgPool, clock: &dyn Clock) -> Result<(), sqlx::Error> {
    let Some(now) = clock.usable_now() else {
        return Ok(());
    };
    sqlx::query("UPDATE native_requests SET state='expired',changed=$1 WHERE expires<=$2 AND state IN ('pending','approved')")
        .bind(now).bind(now).execute(pool).await?;
    Ok(())
}

pub(super) async fn pending(state: &AppState, name: &DelegateName) -> Result<Vec<Entry>, Failure> {
    let now = state.clock.now();
    expire(&state.pool, state.clock.as_ref()).await?;
    sqlx::query("SELECT * FROM native_requests WHERE delegate=$1 AND state='pending' AND expires>$2 ORDER BY expires,nonce LIMIT 128")
        .bind(name.as_str()).bind(now).fetch_all(&state.pool).await?.iter().map(|r|Entry::from_row(r,now)).collect()
}

async fn active(
    tx: &mut Tx,
    name: &DelegateName,
    request: &Intent,
    revision: i64,
    now: i64,
) -> Result<(), Failure> {
    if !request.live(now) {
        return Err(Failure::Expired);
    }
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM delegates d JOIN delegate_limits l ON l.delegate=d.name
                WHERE d.name=$1 AND d.revoked IS NULL AND l.revision=$2 AND NOT EXISTS
                (SELECT 1 FROM native_closed c WHERE c.delegate=d.name AND c.generation=$3))",
    )
    .bind(name.as_str())
    .bind(revision)
    .bind(&request.generation)
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        return Err(Failure::Denied);
    }
    Ok(())
}

async fn bind_launch(tx: &mut Tx, name: &DelegateName, i: &Intent) -> Result<(), Failure> {
    let provider = match i.provider {
        Provider::Claude => "claude",
        Provider::Codex => "codex",
    };
    let result=sqlx::query("INSERT INTO native_launches(delegate,generation,session,project,provider) VALUES($1,$2,$3,$4,$5)
            ON CONFLICT(delegate,generation) DO UPDATE SET generation=excluded.generation
            WHERE native_launches.session=excluded.session AND native_launches.project=excluded.project AND native_launches.provider=excluded.provider")
        .bind(name.as_str()).bind(&i.generation).bind(&i.session).bind(&i.project).bind(provider).execute(&mut **tx).await?;
    if result.rows_affected() != 1 {
        return Err(Failure::Conflict);
    }
    Ok(())
}

pub(super) async fn create(
    state: &AppState,
    name: &DelegateName,
    i: &Intent,
) -> Result<Entry, Failure> {
    if !i.live(state.clock.now()) {
        return Err(Failure::Expired);
    }
    let raw = i.encoded()?;
    let fingerprint = digest(raw.as_bytes());
    match get(state, name, &i.nonce).await {
        Ok(v) if v.intent == *i => return Ok(v),
        Ok(_) => return Err(Failure::Conflict),
        Err(Failure::Missing) => {}
        Err(e) => return Err(e),
    }
    let revision = limit::check(state, name, i).await?;
    let destination = limit::destination(state, i).await?;
    let mut tx = begin(&state.pool).await?;
    let now = state.clock.now();
    active(&mut tx, name, i, revision, now).await?;
    bind_launch(&mut tx, name, i).await?;
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM native_requests WHERE delegate=$1 AND state IN ('pending','approved') AND expires>$2")
        .bind(name.as_str()).bind(now).fetch_one(&mut *tx).await?;
    if count >= 128 {
        return Err(Failure::Busy);
    }
    let recent: i64 =
        sqlx::query_scalar("SELECT count(*) FROM native_requests WHERE delegate=$1 AND created>$2")
            .bind(name.as_str())
            .bind(now.saturating_sub(60))
            .fetch_one(&mut *tx)
            .await?;
    if recent >= 128 {
        return Err(Failure::Busy);
    }
    let created=sqlx::query("INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,destination,expires,state,changed,created)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10) ON CONFLICT(delegate,nonce) DO NOTHING")
        .bind(name.as_str()).bind(&i.nonce).bind(&i.generation).bind(revision).bind(raw).bind(&fingerprint)
        .bind(destination).bind(i.expires).bind(now).bind(now).execute(&mut *tx).await?;
    if created.rows_affected() == 1 {
        commit_recorded(&state.audit, tx, vec![i.event(name, "request")]).await?;
    } else {
        tx.rollback().await?;
    }
    let entry = get(state, name, &i.nonce).await?;
    if entry.intent != *i {
        return Err(Failure::Conflict);
    }
    Ok(entry)
}

pub(super) async fn decide(
    state: &AppState,
    name: &DelegateName,
    id: &str,
    d: Decision,
) -> Result<Entry, Failure> {
    let entry = get(state, name, id).await?;
    if d.fingerprint != entry.fingerprint {
        return Err(Failure::Conflict);
    }
    let target = match d.choice {
        Choice::Approve => "approved",
        Choice::Deny => "denied",
        Choice::Revoke => "revoked",
        Choice::Cancel => "canceled",
    };
    if entry.state == target {
        return Ok(entry);
    }
    // By an unusable clock everything has expired, but only until it is repaired. So
    // a denial goes on, and the update below finds out whether it was pending.
    let clock_wrong = state.clock.usable_now().is_none();
    if clock_wrong && d.choice == Choice::Approve {
        return Err(Failure::ClockWrong);
    }
    let may_be_pending = entry.state == "pending" || (clock_wrong && entry.state == "expired");
    if matches!(d.choice, Choice::Deny | Choice::Approve) && !may_be_pending {
        return Err(Failure::Conflict);
    }
    if d.choice == Choice::Approve {
        entry.verify(state, name).await?;
    }
    if d.choice == Choice::Approve {
        let mut tx = begin(&state.pool).await?;
        let now = state.clock.now();
        active(&mut tx, name, &entry.intent, entry.revision, now).await?;
        if set_state(&mut tx, name, id, &entry, target, now).await? {
            let events =
                ["approve_attempt", target].map(|outcome| entry.intent.event(name, outcome));
            commit_recorded(&state.audit, tx, events.into()).await?;
        } else {
            tx.rollback().await?;
        }
    } else {
        let ended = end_access(&state.audit, |log| {
            end_once(log, state, name, id, &entry, target)
        });
        state.requests.settle_entries(&ended.await?).await;
    }

    let after = get(state, name, id).await?;
    if after.state != target
        && !(matches!(d.choice, Choice::Cancel | Choice::Revoke)
            && matches!(
                after.state.as_str(),
                "revoked" | "denied" | "canceled" | "expired"
            ))
    {
        return Err(Failure::Conflict);
    }
    Ok(after)
}

pub(super) async fn close(
    state: &AppState,
    name: &DelegateName,
    generation: &str,
) -> Result<(), Failure> {
    if !uuid(generation) {
        return Err(Failure::Invalid);
    }
    let closed = end_access(&state.audit, |log| close_once(log, state, name, generation));
    state.requests.settle_entries(&closed.await?).await;
    Ok(())
}

async fn close_once(
    log: Log,
    state: &AppState,
    name: &DelegateName,
    generation: &str,
) -> Result<StoredEntries, RequestError> {
    let mut tx = begin(&state.pool).await?;
    let now = state.clock.now();
    let result=sqlx::query("INSERT INTO native_closed(delegate,generation,closed) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(name.as_str()).bind(generation).bind(now).execute(&mut *tx).await?;
    if result.rows_affected() == 0 {
        return Ok(StoredEntries::default());
    }
    sqlx::query("UPDATE native_requests SET state='revoked',changed=$1 WHERE delegate=$2 AND generation=$3 AND state IN ('pending','approved','consumed')")
        .bind(now).bind(name.as_str()).bind(generation).execute(&mut *tx).await?;
    let event = AuditEvent::NativeClosed(NativeClosed {
        delegate: name.clone(),
        generation: generation.into(),
    });
    commit_ending(&log, tx, vec![event], now).await
}

/// Make the request `id` of `name`, which is `entry`, `target`, if it can still be. Whether
/// it was.
async fn set_state(
    tx: &mut Tx,
    name: &DelegateName,
    id: &str,
    entry: &Entry,
    target: &str,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let changed=sqlx::query("UPDATE native_requests SET state=$1,changed=$2 WHERE delegate=$3 AND nonce=$4 AND fingerprint=$5 AND
            (state='pending' OR ($6 IN ('revoked','canceled') AND state IN ('approved','consumed')))")
        .bind(target).bind(now).bind(name.as_str()).bind(id).bind(&entry.fingerprint).bind(target).execute(&mut **tx).await?;
    Ok(changed.rows_affected() == 1)
}

/// End `entry` as `target`. Returns its entry if that waits for the log.
async fn end_once(
    log: Log,
    state: &AppState,
    name: &DelegateName,
    id: &str,
    entry: &Entry,
    target: &str,
) -> Result<StoredEntries, RequestError> {
    let mut tx = begin(&state.pool).await?;
    let now = state.clock.now();
    if !set_state(&mut tx, name, id, entry, target, now).await? {
        tx.rollback().await?;
        return Ok(StoredEntries::default());
    }
    commit_ending(&log, tx, vec![entry.intent.event(name, target)], now).await
}

/// Consume before dispatch. Loss of the response can never send the
/// operation again. A cancellation can still fence the ongoing use.
pub(super) async fn consume(
    state: &AppState,
    name: &DelegateName,
    e: &Entry,
) -> Result<(), Failure> {
    e.verify(state, name).await?;
    let mut tx = begin(&state.pool).await?;
    let now = state.clock.now();
    active(&mut tx, name, &e.intent, e.revision, now).await?;
    let (signatures, mints, calls, sessions) = state.requests.controller_limits();
    let (budget, cap, interval) = match e.intent.action.profile().budget {
        Budget::Api => ("api", calls, 86400),
        Budget::Ssh => ("ssh", sessions, 86400),
        Budget::Commit => ("commit", signatures, 86400),
        Budget::Github => ("github", mints, 3600),
    };
    let used: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM native_requests WHERE delegate=$1 AND budget=$2 AND used>$3",
    )
    .bind(name.as_str())
    .bind(budget)
    .bind(now.saturating_sub(interval))
    .fetch_one(&mut *tx)
    .await?;
    if used >= i64::from(cap) {
        return Err(Failure::Busy);
    }
    let changed = sqlx::query(
        "UPDATE native_requests SET state='consumed',used=$1,changed=$2,budget=$3
                WHERE delegate=$4 AND nonce=$5 AND fingerprint=$6 AND state='approved' AND revision=$7",
    )
    .bind(now)
    .bind(now)
    .bind(budget)
    .bind(name.as_str())
    .bind(&e.intent.nonce)
    .bind(&e.fingerprint)
    .bind(e.revision)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(Failure::Conflict);
    }
    // On record before the dispatch, whose end gets an entry of its own.
    let events = ["consumed", "use_attempt"].map(|outcome| e.intent.event(name, outcome));
    commit_recorded(&state.audit, tx, events.into()).await?;
    Ok(())
}

pub(super) async fn live(state: &AppState, name: &DelegateName, e: &Entry) -> Result<(), Failure> {
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM native_requests r JOIN delegates d ON d.name=r.delegate
            JOIN delegate_limits l ON l.delegate=d.name WHERE d.name=$1 AND d.revoked IS NULL AND r.state='consumed'
            AND r.nonce=$2 AND r.fingerprint=$3 AND r.revision=$4 AND l.revision=r.revision AND r.destination=$5)")
        .bind(name.as_str()).bind(&e.intent.nonce).bind(&e.fingerprint).bind(e.revision)
        .bind(&e.destination).fetch_one(&state.pool).await?;
    if !valid || !e.intent.live(state.clock.now()) {
        return Err(Failure::Expired);
    }
    Ok(())
}
