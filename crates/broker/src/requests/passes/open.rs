//! The passes that no call used yet, for the owner to see on Access and end there, and what History
//! says of each pass.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::launch::call::{CallAccess, CallPass};
use warden_broker_proto::operation::Operation;
use warden_broker_proto::{Access, AgentName, CreateRequest, Fingerprint, Goal, Id};

use super::super::app_call::asker;
use super::super::call_approval::still_lets;
use super::super::{
    ActiveOperations, LISTED_BY_WRONG_CLOCK, OperationState, RequestError, Requests,
    UnreadableOperation, over_by, parse,
};
use crate::AppState;
use crate::launcher::call::destination::{NoDestination, Sent, destination_to_ask};
use crate::operation::live_app_lease;

/// An approval that covers the next same call of a session, as the command of the call that the
/// owner answered stopped waiting.
#[derive(Debug, Clone)]
pub struct OpenPass {
    /// The id of the answered request.
    pub request: Id,
    /// The trusted app that asked for it, by its name.
    pub agent: AgentName,
    /// Fingerprint of the answered request.
    pub fingerprint: Fingerprint,
    /// What the launcher calls its session.
    pub goal: Goal,
    /// What is stored of the call.
    pub access: Box<CallAccess>,
    /// When it ends by itself, Unix seconds.
    pub ends_at: i64,
    /// Whether what let the app ask, and where the call goes, is as it was when the owner answered.
    /// It covers nothing while this is not so.
    pub(crate) stands: bool,
}

/// What became of the approval of a call whose command stopped waiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PassUse {
    /// Nothing used it yet, and something can until then.
    Open { until: i64 },
    /// The call of this request.
    By(Id),
    /// Nothing did, and nothing can any more.
    Unused,
}

/// What a request had to do with an answer that the owner gave to another command.
#[derive(Debug, Clone, Default)]
pub(crate) struct Carried {
    /// Whether the command behind it stopped waiting.
    pub(crate) is_left: bool,
    /// What the approval of it became, if that was a pass.
    pub(crate) pass: Option<PassUse>,
    /// The request whose answer let this one through.
    pub(crate) answered: Option<Id>,
}

impl Carried {
    /// Of the request in `row` of History, at `now`.
    pub(crate) fn read(row: &PgRow, now: i64) -> Result<Self, RequestError> {
        let named = |column: &str| -> Result<Option<Id>, RequestError> {
            let id: Option<String> = row.try_get(column)?;
            id.map(|_| parse(row, column)).transpose()
        };
        let pass = match (
            named("pass_used_by")?,
            row.try_get::<Option<i64>, _>("pass_until")?,
        ) {
            (Some(by), _) => Some(PassUse::By(by)),
            (None, Some(until)) if until > now => Some(PassUse::Open { until }),
            (None, Some(_)) => Some(PassUse::Unused),
            (None, None) => None,
        };
        Ok(Self {
            is_left: pass.is_some() || row.try_get("is_left")?,
            pass,
            answered: named("pass_of")?,
        })
    }
}

/// The pass in `row`, which is taken to stand.
fn read(row: &PgRow) -> Result<(OpenPass, Operation), RequestError> {
    let request: CreateRequest = serde_json::from_str(row.try_get("body")?)?;
    let Access::Call(access) = request.access else {
        return Err(RequestError::Corrupt("not the call of an app".to_owned()));
    };
    let answered = Operation::decode(row.try_get("envelope")?)
        .map_err(|_| RequestError::Corrupt("a call's record is damaged".to_owned()))?;
    let pass = OpenPass {
        request: parse(row, "id")?,
        agent: parse(row, "agent")?,
        fingerprint: parse(row, "fingerprint")?,
        goal: request.goal,
        access,
        ends_at: row.try_get("ends_at")?,
        stands: true,
    };
    Ok((pass, answered))
}

impl Requests {
    /// What `app` is told of the pass that the approval of its request `answered` became: until when it
    /// is open, or which call used it. `None` if there is none, or if it is over and nothing used it. The
    /// call that used it is one of the same app and session.
    ///
    /// Whether an open one [stands](OpenPass::stands) is not looked at: that reads the secret backend,
    /// and a status is not counted with the lookups of the app.
    ///
    /// # Errors
    /// Storage failures, and [`RequestError::Corrupt`].
    pub(crate) async fn pass_told_app(
        &self,
        app: &Id,
        answered: &Id,
    ) -> Result<Option<CallPass>, RequestError> {
        let now = self.clock.now();
        let mut conn = self.pool.acquire().await?;
        let row = sqlx::query(concat!(
            "SELECT p.generation, p.ends_at, p.used_by FROM launch_passes p
             WHERE p.request_id = $1 AND p.launcher_app = $2
                 AND (p.used_by IS NOT NULL
                      OR (p.revoked_at IS NULL AND p.ends_at > $3 AND ",
            approver_stands!(),
            "))"
        ))
        .bind(answered.as_str())
        .bind(app.as_str())
        .bind(now)
        .fetch_optional(&mut *conn)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let ends_at = row.try_get("ends_at")?;
        if row.try_get::<Option<&str>, _>("used_by")?.is_some() {
            let used_by = Some(parse(&row, "used_by")?);
            return Ok(Some(CallPass { ends_at, used_by }));
        }
        let generation = parse(&row, "generation")?;
        let lease = live_app_lease(&mut conn, app, &generation, now).await?;
        Ok(lease.map(|_| CallPass {
            ends_at,
            used_by: None,
        }))
    }

    /// The approved calls and the open passes that the owner can end, each kind the first to end
    /// first. A pass that cannot be read is listed with the calls that cannot. That of a launch that
    /// is over is left out. Nothing that gives access goes by this list.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn calls_and_passes(
        &self,
        state: &AppState,
    ) -> Result<ActiveOperations, RequestError> {
        let mut calls = self.active_operations().await?;
        let now = self.clock.now();
        let rows = sqlx::query(concat!(
            "SELECT r.id, ",
            asker!("r"),
            " AS agent, r.fingerprint, r.body, p.launcher_app, p.generation, p.ends_at, o.envelope
             FROM launch_passes p JOIN requests r ON r.id = p.request_id
             JOIN proxy_operations o ON o.request_id = p.request_id
             WHERE p.used_by IS NULL AND p.revoked_at IS NULL AND p.ends_at > $1 AND ",
            approver_stands!(),
            " ORDER BY p.ends_at DESC, p.request_id DESC LIMIT $2"
        ))
        .bind(over_by(now))
        .bind(i64::from(LISTED_BY_WRONG_CLOCK))
        .fetch_all(&self.pool)
        .await?;
        for row in rows.iter().rev() {
            let launch = parse::<Id>(row, "launcher_app").and_then(|app| {
                let generation = parse::<Id>(row, "generation")?;
                Ok((app, generation))
            });
            if let Ok((app, generation)) = launch {
                let mut conn = self.pool.acquire().await?;
                let lease = live_app_lease(&mut conn, &app, &generation, now).await?;
                if lease.is_none() {
                    continue;
                }
            }
            match read(row) {
                Ok((mut pass, answered)) => {
                    pass.stands = self.stands(state, &pass, &answered, now).await?;
                    calls.passes.push(pass);
                }
                Err(_) => calls.unreadable.push(UnreadableOperation {
                    request: parse(row, "id").ok(),
                    agent: parse(row, "agent").ok(),
                    is_app: true,
                    state: OperationState::Ready,
                    live_until: row.try_get("ends_at")?,
                }),
            }
        }
        Ok(calls)
    }

    /// Whether a call that does the same as that of `pass`, which the owner `answered`, would rest on
    /// the same now. It is taken to if the backend cannot tell, as it may be back for the next call.
    async fn stands(
        &self,
        state: &AppState,
        pass: &OpenPass,
        answered: &Operation,
        now: i64,
    ) -> Result<bool, RequestError> {
        let (repository, action) = (&pass.access.repository, &pass.access.action);
        let destination = match destination_to_ask(state, repository, action, Sent::default()).await
        {
            Ok(destination) => destination.digest,
            Err(NoDestination::Failed(_)) => return Ok(true),
            Err(
                NoDestination::NoApp
                | NoDestination::NoService
                | NoDestination::NoTarget
                | NoDestination::NoKey
                | NoDestination::Refused(_),
            ) => return Ok(false),
        };
        let mut conn = self.pool.acquire().await?;
        let of = (answered, &*pass.access);
        match still_lets(&mut conn, of, &destination, now).await {
            Ok(_) => Ok(true),
            Err(RequestError::Rejected(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }
}
