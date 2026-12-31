//! The end of a launch, and with it of everything it asked for: its waiting requests are
//! cancelled and its approved calls revoked, in the transaction that retires its generation.
//! Its launcher ends it, or the sweep does once its lease is over, or once its trusted app is no
//! launcher any more.

use std::collections::HashSet;

use sqlx::{PgConnection, Row as _, postgres::PgRow};
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AgentName, Id};

use super::operation::is_operation;
use super::passes::{Passes, end_passes};
use super::revocation::{commit_ending, end_access};
use super::transition::detached;
use super::{RequestError, Requests, WriteTx, begin, over_by, parse};
use crate::audit::{AuditEvent, Log};
use crate::operation::{EndedBy, is_closed, is_launcher, lease_over, principal, stop_launch};

/// How a launch ends.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ending {
    /// Its launcher closed it.
    Closed,
    /// Its launcher did not renew its lease, so nobody waits for its requests.
    Lapsed,
}

impl Ending {
    /// What ended the requests of the launch and its approved calls.
    const fn ended_by(self) -> EndedBy {
        match self {
            Self::Closed => EndedBy::LaunchClosed,
            Self::Lapsed => EndedBy::LaunchNotRenewed,
        }
    }
}

/// SQL for the launches `l` whose lease is over at `$1`, that were not ended, and of which
/// something waits, may be sent or is being sent.
pub(super) const LAPSED: &str = concat!(
    "SELECT l.agent, l.launcher_app, l.generation FROM proxy_launches l \
     WHERE l.confirmed_before <= $1 AND NOT ",
    is_closed!("l"),
    " AND (l.principal, l.generation) IN ( \
         SELECT CASE WHEN launcher_app IS NULL THEN 'agent:' || agent ELSE agent END, ",
    super::grants::access_field!("body", "generation"),
    " FROM requests WHERE status = 'pending' AND ",
    is_operation!(),
    " UNION SELECT principal, generation FROM proxy_operations \
         WHERE phase IN ('approved','consumed') AND NOT stopped AND live_until > $1)"
);

/// SQL for the launches `l` of apps whose lease is over at `$1` and that were not ended, also those
/// of which nothing waits. The oldest 64: ending each takes the write lock, and the next sweep goes
/// on with the others.
///
/// Only the launches of apps are ever `is_open`, and those that ended are not: [`retire`] sees to
/// that. An index has just these, so what looks for them reads none of all that the apps ever had.
/// Whether a launch may do something is never read from there but from `proxy_closed`.
pub(super) const IDLE: &str = "SELECT l.agent, l.launcher_app, l.generation FROM proxy_launches l \
     WHERE l.is_open AND l.confirmed_before <= $1 ORDER BY l.confirmed_before LIMIT 64";

/// As [`IDLE`], for the launches of agents that have a credential. Those are never `is_open`, so this
/// reads every one that there is, and `proxy_closed` for those whose lease is over.
pub(super) const IDLE_OF_AGENTS: &str = concat!(
    "SELECT l.agent, l.launcher_app, l.generation FROM proxy_launches l \
     WHERE l.launcher_app IS NULL AND l.credential_hash IS NOT NULL AND l.confirmed_before <= $1 \
         AND NOT ",
    is_closed!("l"),
    " ORDER BY l.confirmed_before LIMIT 64"
);

/// SQL for the launches `l` whose lease is not over at `$1`, that were not ended, and whose app is
/// no launcher any more. Also those of which nothing waits, so that the end of each is on record
/// before the owner may give the role again.
pub(super) const WITHOUT_ROLE: &str = concat!(
    "SELECT l.agent, l.launcher_app, l.generation \
     FROM trusted_apps t JOIN proxy_launches l ON l.principal = 'launcher:' || t.id \
     WHERE l.is_open AND l.confirmed_before > $1 AND NOT ",
    is_launcher!("t.id", "$1"),
);

/// SQL for how many launches of the app `$1` were not ended, for how many of those the lease goes on
/// at `$2`, and how many the app registered after `$3` until then. One that a clock that ran ahead
/// registered has not begun, and goes on all the same.
pub(super) const TAKEN: &str = "SELECT count(*) AS open, count(*) FILTER (WHERE l.confirmed_before > $2) AS live, \
         (SELECT count(*) FROM proxy_launches r \
          WHERE r.principal = $1 AND r.started > $3 AND r.started <= $2) AS recent \
     FROM proxy_launches l WHERE l.is_open AND l.principal = $1";

/// What the launches of an app take of its limits.
pub(crate) struct Taken {
    /// Those that were not ended. Every one that is live is among them.
    pub(crate) open: i64,
    /// Those whose lease goes on, also if they have not begun.
    pub(crate) live: i64,
    /// Those registered lately, also if they ended.
    pub(crate) recent: i64,
}

/// What the launches of `app` take at `now`. Only the write lock keeps it so. The recent ones are
/// those registered after `since`.
///
/// # Errors
/// Storage failures.
pub(crate) async fn taken(
    conn: &mut PgConnection,
    app: &Principal,
    now: i64,
    since: i64,
) -> Result<Taken, sqlx::Error> {
    let row = sqlx::query(TAKEN)
        .bind(principal(app))
        .bind(now)
        .bind(since)
        .fetch_one(conn)
        .await?;
    Ok(Taken {
        open: row.try_get("open")?,
        live: row.try_get("live")?,
        recent: row.try_get("recent")?,
    })
}

/// Whose launch `row` of `proxy_launches` is, and its generation.
pub(super) fn launch(row: &PgRow) -> Result<(Principal, Id), RequestError> {
    let is_app = row.try_get::<Option<&str>, _>("launcher_app")?.is_some();
    let who = if is_app {
        Principal::Launcher(parse(row, "launcher_app")?)
    } else {
        Principal::Agent(parse(row, "agent")?)
    };
    Ok((who, parse(row, "generation")?))
}

impl Requests {
    /// Retire `who`'s launch `generation` permanently: cancel its waiting requests, revoke
    /// what was approved, and refuse whatever races this. Does nothing to one that ended.
    /// Returns whether it is over: one said to have [`Ending::Lapsed`] is not if its launcher
    /// renewed it in the meantime.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn end_launch(
        &self,
        who: &Principal,
        generation: &Id,
        ending: Ending,
    ) -> Result<bool, RequestError> {
        let change = |log| self.end_launch_once(log, who, generation, ending);
        let Some(cancelled) = end_access(&self.audit, change).await? else {
            return Ok(false);
        };
        self.forget_launch(who, generation, &cancelled);
        Ok(true)
    }

    /// Forget the calls of `who`'s launch `generation`, whose end is committed, and tell whoever
    /// waits for the requests that it `cancelled`.
    pub(super) fn forget_launch(&self, who: &Principal, generation: &Id, cancelled: &[Id]) {
        self.reviews.end_launch(who, generation);
        for request in cancelled {
            self.bus.publish(request);
        }
    }

    /// Returns the requests that this cancelled, or `None` if the launch goes on.
    async fn end_launch_once(
        &self,
        log: Log,
        who: &Principal,
        generation: &Id,
        ending: Ending,
    ) -> Result<Option<Vec<Id>>, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let actor = principal(who);
        if matches!(ending, Ending::Lapsed) && !self.is_lapsed(&mut tx, &actor, generation).await? {
            return Ok(None);
        }
        let Some(retired) = retire(&mut tx, who, generation, ending, now).await? else {
            return Ok(Some(Vec::new()));
        };
        let entries = commit_ending(&log, tx, retired.events, now).await?;
        self.settle_entries(&entries).await;
        Ok(Some(retired.cancelled))
    }

    /// Whether the lease of `actor`'s launch `generation` is over in `tx`, whose write lock
    /// keeps it from being renewed. It is not while the clock is unusable.
    async fn is_lapsed(
        &self,
        tx: &mut WriteTx,
        actor: &str,
        generation: &Id,
    ) -> Result<bool, RequestError> {
        let Some(now) = self.clock.usable_now() else {
            return Ok(false);
        };
        let is_over = sqlx::query_scalar(concat!("SELECT ", lease_over!("$1", "$2", "$3")))
            .bind(actor)
            .bind(generation.as_str())
            .bind(now)
            .fetch_one(&mut **tx)
            .await?;
        Ok(is_over)
    }

    /// End the launches whose lease is over while something of theirs waits, may be sent or
    /// is being sent, and those of trusted apps that are no launchers any more, and forget the
    /// calls of agents that another process revoked, or whose launch it ended. Returns how many
    /// launches. Nothing of any could be sent any more: this ends what the owner would review for
    /// nothing, and gives up the bytes. Does nothing while the clock is unusable, as every lease would
    /// be over.
    ///
    /// Then it ends up to 64 launches of trusted apps whose lease is over and by which nothing goes,
    /// so that few are left to end when an app gets the role again, and as many of agents that have a
    /// credential, which would work again if the clock was set back. Without one the agent has to
    /// sign, and the launch stays as it is.
    ///
    /// A launch of an app without the role ends for good, also if the owner gives the role again:
    /// if that comes before this, the approval of the role ends the launch.
    ///
    /// A launch that cannot be ended, or whose record is damaged, is logged and holds up no
    /// other. The next call tries it again. Nothing of it can be sent meanwhile.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn sweep_launches(&self) -> Result<usize, RequestError> {
        self.forget_revoked_agents().await?;
        self.forget_closed_launches().await?;
        self.forget_ended_calls().await;
        self.note_approvals().await?;
        let Some(now) = self.clock.usable_now() else {
            return Ok(0);
        };
        let lapsed = self.lapsed_launches(now).await?;
        let closed = self.launches_without_role(now).await?;
        let mut ended = self.end_each(lapsed, Ending::Lapsed).await;
        ended += self.end_each(closed, Ending::Closed).await;
        // Only now, so that it finds none of those.
        for idle in [IDLE, IDLE_OF_AGENTS] {
            let idle = self.launches(idle, now).await?;
            ended += self.end_each(idle, Ending::Lapsed).await;
        }
        Ok(ended)
    }

    /// End each of `launches`. Returns how many are over. One that cannot be ended is logged.
    async fn end_each(&self, launches: Vec<(Principal, Id)>, how: Ending) -> usize {
        let mut ended = 0;
        for (who, generation) in launches {
            let (this, id) = (self.clone(), generation.clone());
            let ending = detached(&self.background, async move {
                this.end_launch(&who, &id, how).await
            });
            match ending.await {
                Ok(is_over) => ended += usize::from(is_over),
                Err(e) => {
                    tracing::error!(generation = %generation, error = %e, "a launch that is over was not ended");
                }
            }
        }
        ended
    }

    /// The launches whose lease is over at `now` and that something still goes by, without those
    /// whose record is damaged.
    async fn lapsed_launches(&self, now: i64) -> Result<Vec<(Principal, Id)>, RequestError> {
        self.launches(LAPSED, now).await
    }

    /// The launches of apps that are no launchers at `now`, without those whose lease is over too
    /// and those whose record is damaged.
    async fn launches_without_role(&self, now: i64) -> Result<Vec<(Principal, Id)>, RequestError> {
        self.launches(WITHOUT_ROLE, now).await
    }

    async fn launches(
        &self,
        sql: &'static str,
        now: i64,
    ) -> Result<Vec<(Principal, Id)>, RequestError> {
        let rows = sqlx::query(sql).bind(now).fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                launch(row)
                    .inspect_err(|e| {
                        tracing::error!(error = %e, "a launch that is over has a damaged record, so it was not ended");
                    })
                    .ok()
            })
            .collect())
    }

    /// Have the calls held for approved requests end when their approval does. The approval
    /// says so itself, unless the database did not confirm it.
    async fn note_approvals(&self) -> Result<(), RequestError> {
        let held = self.reviews.with_whole_time();
        if held.is_empty() {
            return Ok(());
        }
        let ids: Vec<&str> = held.keys().map(Id::as_str).collect();
        let approved = sqlx::query(
            "SELECT request_id, live_until FROM proxy_operations WHERE request_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        for row in &approved {
            if let Some(review) = held.get(&parse(row, "request_id")?) {
                review.approved_until(row.try_get("live_until")?);
            }
        }
        Ok(())
    }

    /// Forget the calls of apps whose launch another process ended, such as the one that removes an
    /// app: this one still holds them. So it does with those whose request does not wait any more:
    /// another process ended it, or the database did not confirm to this one that it was decided.
    /// Whoever waits for one of them is told. If this fails, it is logged and holds up nothing else,
    /// and the next call tries it again.
    async fn forget_ended_calls(&self) {
        let held = self.reviews.app_launches();
        if held.is_empty() {
            return;
        }
        let closed = self.closed_of(held.keys()).await;
        let decided = self.decided_of(held.values().flatten()).await;
        match (closed, decided) {
            (Ok(closed), Ok(decided)) => held
                .iter()
                .flat_map(|(launch, requests)| requests.iter().map(move |id| (launch, id)))
                .filter(|(launch, id)| closed.contains(*launch) || decided.contains(id.as_str()))
                .for_each(|(_, id)| self.publish_ended(id)),
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!(error = %e, "calls that ended may still be held");
            }
        }
    }

    /// Those of `requests` that are stored and do not wait.
    async fn decided_of(
        &self,
        requests: impl Iterator<Item = &Id>,
    ) -> Result<HashSet<String>, RequestError> {
        let ids: Vec<&str> = requests.map(Id::as_str).collect();
        let decided = sqlx::query_scalar(
            "SELECT id FROM requests WHERE id = ANY($1) AND status <> 'pending'",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(decided.into_iter().collect())
    }

    /// Those of `launches` that were ended, each the ID of an app and a generation.
    async fn closed_of(
        &self,
        launches: impl Iterator<Item = &(Id, Id)>,
    ) -> Result<HashSet<(Id, Id)>, RequestError> {
        let (apps, generations): (Vec<&str>, Vec<&str>) = launches
            .map(|(app, generation)| (app.as_str(), generation.as_str()))
            .unzip();
        let closed = sqlx::query(
            "SELECT held.app, held.generation
             FROM unnest($1::text[], $2::text[]) AS held (app, generation)
             JOIN proxy_closed c
               ON c.principal = 'launcher:' || held.app AND c.generation = held.generation",
        )
        .bind(apps)
        .bind(generations)
        .fetch_all(&self.pool)
        .await?;
        closed
            .iter()
            .map(|row| Ok((parse(row, "app")?, parse(row, "generation")?)))
            .collect()
    }

    /// Forget the calls of agents whose launch another process ended, such as the one that gives an
    /// agent another key, and tell whoever waits for them.
    async fn forget_closed_launches(&self) -> Result<(), RequestError> {
        let held = self.reviews.agent_launches();
        if held.is_empty() {
            return Ok(());
        }
        let (agents, generations): (Vec<&str>, Vec<&str>) = held
            .keys()
            .map(|(agent, generation)| (agent.as_str(), generation.as_str()))
            .unzip();
        let closed = sqlx::query(
            "SELECT held.agent, held.generation
             FROM unnest($1::text[], $2::text[]) AS held (agent, generation)
             JOIN proxy_closed c
               ON c.principal = 'agent:' || held.agent AND c.generation = held.generation",
        )
        .bind(agents)
        .bind(generations)
        .fetch_all(&self.pool)
        .await?;
        for row in &closed {
            let launch = (parse(row, "agent")?, parse(row, "generation")?);
            let calls = held.get(&launch).into_iter().flatten();
            calls.for_each(|id| self.publish_ended(id));
        }
        Ok(())
    }

    async fn forget_revoked_agents(&self) -> Result<(), RequestError> {
        let held = self.reviews.agents();
        if held.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = held.iter().map(AgentName::as_str).collect();
        let revoked: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM agents WHERE name = ANY($1) AND revoked_at IS NOT NULL",
        )
        .bind(names)
        .fetch_all(&self.pool)
        .await?;
        for agent in &held {
            if revoked.iter().any(|name| name == agent.as_str()) {
                self.reviews.end_agent(agent);
            }
        }
        Ok(())
    }
}

/// What the end of the launch `generation` did in a transaction that is not committed yet.
pub(super) struct Retired {
    pub(super) generation: Id,
    /// Its requests that waited.
    pub(super) cancelled: Vec<Id>,
    /// The audit entries for all of it.
    pub(super) events: Vec<AuditEvent>,
}

/// What the end of all launches of an app did in a transaction that is not committed yet.
#[derive(Default)]
pub(super) struct OfApp {
    pub(super) launches: Vec<Retired>,
    /// The other calls that waited: nothing readable says which launch they are of.
    pub(super) cancelled: Vec<Id>,
    /// The audit entries for all of it.
    pub(super) events: Vec<AuditEvent>,
}

/// Requests for calls that were cancelled while they waited, in a transaction that is not committed
/// yet.
#[derive(Default)]
pub(super) struct Cancelled {
    /// Those that can be named. Nobody waits for a request whose ID is damaged.
    pub(super) requests: Vec<Id>,
    /// An audit entry for each, also for those that cannot be named.
    pub(super) events: Vec<AuditEvent>,
}

impl Cancelled {
    /// Of `rows`, which have the `id` of each request that `by` ended, in `context`.
    pub(super) fn read(rows: &[PgRow], by: &str, context: &str) -> Self {
        let mut cancelled = Self::default();
        for row in rows {
            let event = if let Ok(id) = parse::<Id>(row, "id") {
                cancelled.requests.push(id.clone());
                AuditEvent::RequestEnded {
                    id,
                    by: by.to_owned(),
                }
            } else {
                AuditEvent::Error {
                    context: context.to_owned(),
                    message: "a request for a call was cancelled, but its id is damaged".to_owned(),
                }
            };
            cancelled.events.push(event);
        }
        cancelled
    }
}

/// Retire `who`'s launch `generation` in `tx` at `now`, as [`Requests::end_launch`] says. `None`
/// if it ended before.
async fn retire(
    tx: &mut WriteTx,
    who: &Principal,
    generation: &Id,
    ending: Ending,
    now: i64,
) -> Result<Option<Retired>, RequestError> {
    let inserted = sqlx::query(
        "INSERT INTO proxy_closed (principal,generation) VALUES ($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(principal(who))
    .bind(generation.as_str())
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Ok(None);
    }
    let by = ending.ended_by().as_str();
    let cancelled = match who {
        Principal::Agent(agent) => {
            cancel_requests(tx, agent.as_str(), Some(generation), by, now).await?
        }
        // It has no requests: a row of `requests` is of an agent or of a trusted app.
        Principal::Delegate(_) => Cancelled::default(),
        Principal::Launcher(_) => {
            sqlx::query(
                "UPDATE proxy_launches SET is_open = false
                 WHERE principal = $1 AND generation = $2",
            )
            .bind(principal(who))
            .bind(generation.as_str())
            .execute(&mut **tx)
            .await?;
            // The rows of an app name it as the ledger does. This finds none before migration
            // 0020 is applied, which lets an app have some, and needs nothing that it adds.
            cancel_requests(tx, &principal(who), Some(generation), by, now).await?
        }
    };
    let mut events = cancelled.events;
    events.extend(stop_launch(tx, who, generation, ending.ended_by(), now).await?);
    if let Principal::Launcher(app) = who {
        let passes = Passes::OfLaunch(app, generation);
        events.extend(end_passes(tx, passes, ending.ended_by(), now).await?);
    }
    events.push(AuditEvent::ProxyLaunchClosed {
        principal: who.clone(),
        generation: generation.clone(),
    });
    Ok(Some(Retired {
        generation: generation.clone(),
        cancelled: cancelled.requests,
        events,
    }))
}

/// Close in `tx`, at `now`, every launch of the trusted app `app` that was not ended. The app gets
/// the role `launcher` again after a time without it, in which they were not live, and the new role
/// must not revive them. Also one whose lease is over: it goes on again if `now` is of a clock that
/// runs ahead and is corrected later.
///
/// They are few: the sweep ends those whose lease is over, and with 512 that were not ended an app
/// can register no other ([`Taken::open`]).
///
/// The caller commits the entries of each, and then calls [`Requests::forget_launch`].
///
/// # Errors
/// Storage failures, and a stored launch that cannot be read. The caller must not commit `tx` then.
pub(super) async fn close_launches_of(
    tx: &mut WriteTx,
    app: &Principal,
    now: i64,
) -> Result<Vec<Retired>, RequestError> {
    let open = open_launches_of(tx, app, now).await?;
    let open = open.into_iter().collect::<Result<Vec<_>, _>>()?;
    retire_each(tx, app, &open, now).await
}

/// End in `tx`, at `now`, every open launch of the trusted app `app`, with its calls, and every other
/// call of it that waits. The app, or its role `launcher`, is removed in `tx`.
///
/// A launch whose record is damaged is logged and holds up no removal: no call finds it, and with
/// [`close_launches_of`] the app does not get the role again before it is repaired.
///
/// The caller commits the entries, and then calls [`Requests::forget_launch`] for each launch and
/// tells whoever waits for the other calls.
///
/// # Errors
/// Storage failures. The caller must not commit `tx` then.
pub(super) async fn end_launches_of_app(
    tx: &mut WriteTx,
    app: &Principal,
    now: i64,
) -> Result<OfApp, RequestError> {
    // An app can be removed before migration 0019 is applied, which brings the launches of apps.
    if !has_app_launches(tx).await? {
        return Ok(OfApp::default());
    }
    let open = open_launches_of(tx, app, now).await?;
    let open: Vec<_> = open.into_iter().filter_map(Result::ok).collect();
    let launches = retire_each(tx, app, &open, now).await?;
    let by = EndedBy::LaunchClosed.as_str();
    let cancelled = cancel_requests(tx, &principal(app), None, by, now).await?;
    let mut events: Vec<_> = launches
        .iter()
        .flat_map(|launch| launch.events.clone())
        .collect();
    events.extend(cancelled.events);
    if let Principal::Launcher(app) = app {
        // Also those of a launch whose record is damaged.
        let passes = Passes::OfApp(app);
        events.extend(end_passes(tx, passes, EndedBy::LaunchClosed, now).await?);
    }
    Ok(OfApp {
        launches,
        cancelled: cancelled.requests,
        events,
    })
}

/// Whether the database can hold launches of apps.
async fn has_app_launches(tx: &mut WriteTx) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attname = 'is_open' AND NOT attisdropped
             AND attrelid = to_regclass(quote_ident(current_schema()) || '.proxy_launches'))",
    )
    .fetch_one(&mut **tx)
    .await
}

/// The launches of `app` that were not ended, each with the cause that the sweep would store at
/// `now`, or why its record cannot be read, which is logged.
async fn open_launches_of(
    tx: &mut WriteTx,
    app: &Principal,
    now: i64,
) -> Result<Vec<Result<(Id, Ending), RequestError>>, sqlx::Error> {
    let open = sqlx::query(
        "SELECT generation, confirmed_before <= $2 AS is_lapsed FROM proxy_launches
         WHERE is_open AND principal = $1",
    )
    .bind(principal(app))
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;
    Ok(read_open(&open, app))
}

/// Each of `rows`, launches of `launcher` that were not ended with whether the lease `is_lapsed`, as
/// [`open_launches_of`] says.
fn read_open(rows: &[PgRow], launcher: &Principal) -> Vec<Result<(Id, Ending), RequestError>> {
    let read = |row: &PgRow| {
        let ending = if row.try_get("is_lapsed")? {
            Ending::Lapsed
        } else {
            Ending::Closed
        };
        Ok((parse(row, "generation")?, ending))
    };
    let read_or_log = |row: &PgRow| {
        read(row).inspect_err(|e: &RequestError| {
            tracing::error!(
                launcher = %principal(launcher),
                // As it is stored, as it may not be the ID that it should be.
                generation = ?row.try_get::<&str, _>("generation").unwrap_or_default(),
                error = %e,
                "a launch has a damaged record, so it was not ended"
            );
        })
    };
    rows.iter().map(read_or_log).collect()
}

/// End in `tx`, at `now`, every launch of `agent` with a credential that another key than the one with
/// the `fingerprint` registered, which the agent gets in `tx`. Without this the credential would work
/// again if the agent got its earlier key back.
///
/// A launch whose record is damaged is logged and holds up no new key: no call finds it. Returns the
/// audit entries, which the caller commits. A running broker forgets the calls of those launches with
/// its next sweep.
///
/// # Errors
/// Storage failures. The caller must not commit `tx` then.
pub(crate) async fn end_launches_of_earlier_keys(
    tx: &mut WriteTx,
    agent: &AgentName,
    fingerprint: &str,
    now: i64,
) -> Result<Vec<AuditEvent>, RequestError> {
    let who = Principal::Agent(agent.clone());
    let open = sqlx::query(concat!(
        "SELECT l.generation, l.confirmed_before <= $2 AS is_lapsed FROM proxy_launches l
         WHERE l.principal = $1 AND l.credential_hash IS NOT NULL AND l.key_fingerprint <> $3
             AND NOT ",
        is_closed!("l")
    ))
    .bind(principal(&who))
    .bind(now)
    .bind(fingerprint)
    .fetch_all(&mut **tx)
    .await?;
    let open: Vec<_> = read_open(&open, &who)
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    let retired = retire_each(tx, &who, &open, now).await?;
    Ok(retired
        .into_iter()
        .flat_map(|launch| launch.events)
        .collect())
}

/// [`retire`] each of `launches` of `app`.
async fn retire_each(
    tx: &mut WriteTx,
    app: &Principal,
    launches: &[(Id, Ending)],
    now: i64,
) -> Result<Vec<Retired>, RequestError> {
    let mut retired = Vec::with_capacity(launches.len());
    for (generation, ending) in launches {
        retired.extend(retire(tx, app, generation, *ending, now).await?);
    }
    Ok(retired)
}

/// Cancel in `tx` the pending requests of `asker` for calls of the launch `generation`, or of any,
/// which `by` ended. One whose time is over is left to expire.
///
/// `asker` is what the column `agent` holds: the name of the agent, or for an app its ID behind
/// `launcher:`, which a constraint keeps equal to `launcher_app`. So another app that is trusted under
/// the same name later is another asker. The column `launcher_app` itself is not read, as an app can be
/// removed before migration 0020 is applied, which adds it.
async fn cancel_requests(
    tx: &mut WriteTx,
    asker: &str,
    generation: Option<&Id>,
    by: &str,
    now: i64,
) -> Result<Cancelled, RequestError> {
    let rows = sqlx::query(concat!(
        "UPDATE requests SET status = 'cancelled', ended_by = $1, decided_at = $2 \
         WHERE agent = $3 AND status = 'pending' AND ",
        is_operation!(),
        " AND ($4::text IS NULL OR ",
        super::grants::access_field!("body", "generation"),
        " = $4) AND expires_at > $5 RETURNING id"
    ))
    .bind(by)
    .bind(now)
    .bind(asker)
    .bind(generation.map(Id::as_str))
    .bind(over_by(now))
    .fetch_all(&mut **tx)
    .await?;
    Ok(Cancelled::read(&rows, by, "launch"))
}
