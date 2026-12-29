//! What ended a request that gave nothing, in the words that the owner and the agent read.

use std::collections::HashMap;

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::{self as proto, AgentName, Id};

use super::{RequestError, Requests, parse, sha256_hex};
use crate::launcher::words::{UNANSWERED_CALL, unanswered};
use crate::operation::{EndedBy, ending_of};

/// What ended a request while it waited for the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ended {
    pub by: EndedBy,
    /// How long the owner had to answer, in seconds.
    pub answer_secs: i64,
    /// Whether a trusted app asked for it, and no agent.
    pub of_app: bool,
}

/// `secs` as people say it, and exactly: `30 minutes`, `90 seconds`, `14 minutes and 59 seconds`.
fn span(secs: i64) -> String {
    let said = |count: i64, unit: &str| {
        let s = if count == 1 { "" } else { "s" };
        format!("{count} {unit}{s}")
    };
    match secs {
        3600.. if secs % 3600 == 0 => said(secs / 3600, "hour"),
        60.. if secs % 60 == 0 => said(secs / 60, "minute"),
        120.. => format!(
            "{} and {}",
            said(secs / 60, "minute"),
            said(secs % 60, "second")
        ),
        _ => said(secs.max(0), "second"),
    }
}

impl Ended {
    /// Read from a row with the columns `ended_by`, `created_at` and `expires_at` of a request, and
    /// in `of_app` whether it has an app. `None` if nothing ended it while it waited.
    pub(super) fn read(row: &PgRow) -> Result<Option<Self>, RequestError> {
        let Some(by) = row.try_get::<Option<&str>, _>("ended_by")? else {
            return Ok(None);
        };
        Self::by(EndedBy::of(by)?, row).map(Some)
    }

    fn by(by: EndedBy, row: &PgRow) -> Result<Self, RequestError> {
        let (made, expires): (i64, i64) = (row.try_get("created_at")?, row.try_get("expires_at")?);
        Ok(Self {
            by,
            answer_secs: expires.saturating_sub(made),
            of_app: row.try_get("of_app")?,
        })
    }

    /// The outcome in one or two words, for a chip.
    pub(crate) const fn title(self) -> &'static str {
        match self.by {
            EndedBy::Owner => "Denied",
            EndedBy::CallerTimeout => "Caller timeout",
            EndedBy::Agent
            | EndedBy::LaunchClosed
            | EndedBy::LaunchNotRenewed
            | EndedBy::BrokerRestarted
            | EndedBy::NonceUsed => "Cancelled",
            EndedBy::AgentRevoked => "Revoked",
            EndedBy::NoAnswer | EndedBy::NoRepositories => "Expired",
            EndedBy::NotNotified => "Failed",
            // As in `told_owner`.
            EndedBy::Rule
            | EndedBy::KeyChanged
            | EndedBy::NotSent
            | EndedBy::LoginRefused
            | EndedBy::NotPrepared
            | EndedBy::ApproverRemoved => "Ended",
        }
    }

    /// What happened, for the owner. This is of a request that waited, whoever asked. What ends an
    /// approved call instead, History has from the record of the call, in the words of its kind.
    pub(crate) fn told_owner(self) -> String {
        let said = match self.by {
            EndedBy::Owner => "You denied it.",
            EndedBy::Agent if self.of_app => "Cancelled by the launcher.",
            EndedBy::Agent => "Cancelled by the agent.",
            // The broker can only tell that it no longer heard the launcher or the command wait.
            EndedBy::CallerTimeout if self.of_app => {
                "The launcher stopped waiting, or lost contact with warden, before you answered."
            }
            EndedBy::CallerTimeout => {
                "The command stopped waiting, or lost contact with warden, before you answered."
            }
            EndedBy::LaunchClosed => "Its launch ended before you answered.",
            EndedBy::LaunchNotRenewed => {
                "Its launch was not renewed, so it ended before you answered."
            }
            EndedBy::BrokerRestarted => "The broker restarted before you answered.",
            EndedBy::NonceUsed => {
                "Another call with its nonce was approved, so this one could not be."
            }
            EndedBy::AgentRevoked => "Its agent was revoked before you answered.",
            EndedBy::NoAnswer => {
                return format!("You did not answer within {}.", span(self.answer_secs));
            }
            EndedBy::NotNotified => "warden could not notify you of it.",
            EndedBy::NoRepositories => "It named no repositories, which warden no longer accepts.",
            // These end approved calls only. No request has one of them: the database refuses that
            // (`requests_ended_by_check`), for a call of an agent and of an app alike.
            EndedBy::Rule
            | EndedBy::KeyChanged
            | EndedBy::NotSent
            | EndedBy::LoginRefused
            | EndedBy::NotPrepared
            | EndedBy::ApproverRemoved => "It is over.",
        };
        said.to_owned()
    }

    /// What happened, for whoever asked: the agent, or the app.
    fn told_asker(self) -> proto::Ended {
        let reason = match self.by {
            EndedBy::Owner => "the owner denied it".to_owned(),
            EndedBy::NoAnswer => {
                format!("the owner did not answer within {}", span(self.answer_secs))
            }
            EndedBy::NotNotified => "the owner could not be notified".to_owned(),
            EndedBy::NoRepositories => "it named no repositories".to_owned(),
            EndedBy::NotSent => UNANSWERED_CALL.lapsed.to_owned(),
            EndedBy::Agent
            | EndedBy::Rule
            | EndedBy::KeyChanged
            | EndedBy::NonceUsed
            | EndedBy::LoginRefused
            | EndedBy::NotPrepared
            | EndedBy::ApproverRemoved => happened(self.by, self.of_app).to_owned(),
            by => format!("{} before the owner decided", happened(by, self.of_app)),
        };
        proto::Ended {
            by: self.by.as_str().to_owned(),
            reason,
        }
    }
}

/// The clause for what can end a request that waits as well as an approved call, of an app if
/// `of_app`.
const fn happened(by: EndedBy, of_app: bool) -> &'static str {
    match by {
        EndedBy::CallerTimeout if of_app => {
            "the launcher stopped waiting, or lost contact with warden,"
        }
        EndedBy::Agent if of_app => "the launcher withdrew it",
        EndedBy::CallerTimeout => "the command stopped waiting, or lost contact with warden,",
        EndedBy::LaunchClosed => "its launch ended",
        EndedBy::LaunchNotRenewed => "its launch was not renewed, so it ended",
        EndedBy::BrokerRestarted => "the broker restarted",
        EndedBy::NonceUsed => "another call with its nonce was approved",
        EndedBy::AgentRevoked => "this agent was revoked",
        EndedBy::Owner => "the owner revoked the approval",
        EndedBy::Agent => "the agent withdrew it",
        EndedBy::Rule => "the automatic approval rule behind it was stopped",
        EndedBy::KeyChanged => {
            "this agent got a new key, which stopped the automatic approval rule behind it"
        }
        EndedBy::LoginRefused => "warden could not log in to the provider",
        EndedBy::NotPrepared => {
            "one of warden's checks refused the call, or warden could not prepare it"
        }
        EndedBy::ApproverRemoved => "the device or passkey that approved it was removed",
        // These end a request that waits, or come from the time alone.
        EndedBy::NoAnswer | EndedBy::NotNotified | EndedBy::NoRepositories | EndedBy::NotSent => {
            "it is over"
        }
    }
}

/// What an agent, or an app if `of_app`, is told of an approval, of the owner or of a rule, that
/// `by` ended before the call was sent, or before the last step of a deployment. If only its time
/// did, that is `lapsed`.
fn approval_ended(by: EndedBy, of_app: bool, lapsed: &str) -> proto::Ended {
    let reason = match by {
        EndedBy::NotSent => lapsed.to_owned(),
        EndedBy::Owner
        | EndedBy::Rule
        | EndedBy::KeyChanged
        | EndedBy::LoginRefused
        | EndedBy::NotPrepared
        | EndedBy::ApproverRemoved => happened(by, of_app).to_owned(),
        by => format!("{} after it was approved", happened(by, of_app)),
    };
    proto::Ended {
        by: by.as_str().to_owned(),
        reason,
    }
}

/// Why an approval link leads to no pending request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotPending {
    /// No request holds the link's token: it never existed or was replaced.
    Unknown,
    /// It ended without the owner.
    Ended(Ended),
    /// The owner decided it, or a rule did.
    Decided(Decided),
}

/// What became of a request that was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decided {
    Denied,
    Approved,
    /// What it gave was revoked since.
    ApprovedThenRevoked,
    /// It gave nothing, for a reason that History has.
    Failed,
    /// The requests of a set, which did not all end the same way.
    Separately,
}

/// What to say of the requests of a set, each of which ended as one of `whys` says.
fn together(whys: &[NotPending]) -> NotPending {
    match whys {
        [] => NotPending::Unknown,
        [first, others @ ..] if others.iter().all(|why| why == first) => *first,
        _ => NotPending::Decided(Decided::Separately),
    }
}

impl NotPending {
    /// The title, and the whole line, for a page that was open when the request ended. The line
    /// has the title too, unless its sentence says that already.
    pub(crate) fn told_page(self) -> (&'static str, String) {
        match self {
            Self::Ended(how) => {
                let (title, text) = (how.title(), how.told_owner());
                match how.by {
                    EndedBy::Owner | EndedBy::Agent | EndedBy::AgentRevoked => (title, text),
                    _ => (title, format!("{title}. {text}")),
                }
            }
            Self::Decided(what) => {
                let (title, text) = match what {
                    Decided::Denied => ("Denied", "You denied it."),
                    Decided::Approved => ("Approved", "It was approved."),
                    Decided::ApprovedThenRevoked => {
                        ("Revoked", "It was approved, and then revoked.")
                    }
                    Decided::Failed => ("Failed", "It failed, and History says why."),
                    Decided::Separately => {
                        ("Decided", "History says what became of each permission.")
                    }
                };
                (title, text.to_owned())
            }
            Self::Unknown => ("Ended", "It no longer waits for you.".to_owned()),
        }
    }
}

/// Why the request in `row`, read with `select_ended`, cannot be decided any more.
fn reason_in(row: &PgRow) -> Result<NotPending, RequestError> {
    let status: &str = row.try_get("status")?;
    if status == "pending" {
        let by = if row.try_get("agent_active")? {
            // Past its expiry, and not swept yet.
            EndedBy::NoAnswer
        } else {
            EndedBy::AgentRevoked
        };
        return Ok(NotPending::Ended(Ended::by(by, row)?));
    }
    if let Some(ended) = Ended::read(row)?
        && ended.by != EndedBy::Owner
    {
        return Ok(NotPending::Ended(ended));
    }
    Ok(NotPending::Decided(match status {
        "denied" => Decided::Denied,
        "approved" => Decided::Approved,
        "revoked" => Decided::ApprovedThenRevoked,
        "error" => Decided::Failed,
        _ => {
            return Err(RequestError::Corrupt(
                "unknown state of a request".to_owned(),
            ));
        }
    }))
}

macro_rules! select_ended {
    ($which:literal) => {
        concat!(
            "SELECT id, set_id, status, ended_by, created_at, expires_at, \
                    launcher_app IS NOT NULL AS of_app, \
                    launcher_app IS NOT NULL \
                        OR EXISTS (SELECT 1 FROM agents WHERE name = requests.agent \
                                   AND revoked_at IS NULL) AS agent_active \
             FROM requests WHERE ",
            $which
        )
    };
}

/// SQL for what ended the request `$1`, or the approval of its call. The condition that says whose
/// it is follows.
macro_rules! select_told {
    () => {
        "SELECT r.ended_by, r.created_at, r.expires_at, r.launcher_app IS NOT NULL AS of_app, \
                o.operation \
         FROM requests r LEFT JOIN proxy_operations o ON o.request_id = r.id \
         WHERE r.id = $1 AND "
    };
}

impl Requests {
    /// Why the token hashed as `hash` matched no pending request.
    pub(super) async fn not_pending_reason(&self, hash: &str) -> Result<NotPending, RequestError> {
        let row = sqlx::query(select_ended!("approval_token_hash = $1"))
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;
        row.map_or(Ok(NotPending::Unknown), |row| reason_in(&row))
    }

    /// Why nothing can be decided behind the link of a set with `token`: `None` if one of its
    /// requests still waits.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn why_set_over(
        &self,
        token: &str,
    ) -> Result<Option<NotPending>, RequestError> {
        let rows = sqlx::query(select_ended!("set_token_hash = $1"))
            .bind(sha256_hex(token))
            .fetch_all(&self.pool)
            .await?;
        let now = self.clock.now();
        let mut whys = Vec::with_capacity(rows.len());
        for row in &rows {
            if row.try_get::<&str, _>("status")? == "pending"
                && row.try_get::<i64, _>("expires_at")? > now
                && row.try_get("agent_active")?
            {
                return Ok(None);
            }
            whys.push(reason_in(row)?);
        }
        Ok(Some(together(&whys)))
    }

    /// Why each request or set of `ids`, none of which is pending, is not, in the order of
    /// `ids`. One whose cause cannot be read is [`NotPending::Unknown`], so that it does not
    /// hide the others.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn why_ended(
        &self,
        ids: Vec<Id>,
    ) -> Result<Vec<(Id, NotPending)>, RequestError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let asked: Vec<&str> = ids.iter().map(Id::as_str).collect();
        let rows = sqlx::query(select_ended!("id = ANY($1) OR set_id = ANY($1)"))
            .bind(asked)
            .fetch_all(&self.pool)
            .await?;
        let mut found: HashMap<String, Vec<NotPending>> = HashMap::new();
        for row in &rows {
            let id: String = row.try_get("id")?;
            let why = reason_in(row).unwrap_or_else(|_| {
                // Without the parser's error, which can quote the record.
                tracing::warn!(id, "what ended a request cannot be read");
                NotPending::Unknown
            });
            if let Some(set) = row.try_get("set_id")? {
                found.entry(set).or_default().push(why);
            }
            found.entry(id).or_default().push(why);
        }
        Ok(ids
            .into_iter()
            .map(|id| {
                let why = found.get(id.as_str());
                (id, why.map_or(NotPending::Unknown, |whys| together(whys)))
            })
            .collect())
    }

    /// What ended `agent`'s request `id`, or the approval of its call, as the agent is told it.
    /// `None` if neither ended, or if only the grant that it gave did.
    ///
    /// # Errors
    /// Storage failures.
    pub(crate) async fn ending_told(
        &self,
        agent: &AgentName,
        id: &Id,
    ) -> Result<Option<proto::Ended>, RequestError> {
        let row = sqlx::query(concat!(select_told!(), "r.agent = $2"))
            .bind(id.as_str())
            .bind(agent.as_str())
            .fetch_optional(&self.pool)
            .await?;
        self.told_in(id, row).await
    }

    /// As [`Self::ending_told`], for the call of the trusted app `app` that is the request `id`.
    ///
    /// # Errors
    /// Storage failures.
    pub(super) async fn ending_told_app(
        &self,
        app: &Id,
        id: &Id,
    ) -> Result<Option<proto::Ended>, RequestError> {
        let row = sqlx::query(concat!(select_told!(), "r.launcher_app = $2"))
            .bind(id.as_str())
            .bind(app.as_str())
            .fetch_optional(&self.pool)
            .await?;
        self.told_in(id, row).await
    }

    /// What `row` of the request `id`, read with `select_told`, says.
    async fn told_in(
        &self,
        id: &Id,
        row: Option<PgRow>,
    ) -> Result<Option<proto::Ended>, RequestError> {
        let Some(row) = row else { return Ok(None) };
        if let Some(ended) = Ended::read(&row)? {
            return Ok(Some(ended.told_asker()));
        }
        if row.try_get::<Option<&str>, _>("operation")?.is_none() {
            return Ok(None);
        }
        let operation = parse(&row, "operation")?;
        let by = ending_of(&self.pool, &operation, self.clock.now()).await?;
        let of_app = row.try_get("of_app")?;
        // Only an app asks for what is not sent, such as a signature.
        let of_kind = if of_app && by == Some(EndedBy::NotSent) {
            self.app_call_access(id).await
        } else {
            None
        };
        let words = of_kind.map_or(&UNANSWERED_CALL, |access| unanswered(&access.action));
        Ok(by.map(|by| approval_ended(by, of_app, words.lapsed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_said_exactly() {
        for (secs, said) in [
            (1800, "30 minutes"),
            (60, "1 minute"),
            (3600, "1 hour"),
            (5400, "90 minutes"),
            (86_400, "24 hours"),
            (45, "45 seconds"),
            (90, "90 seconds"),
            (900, "15 minutes"),
            (899, "14 minutes and 59 seconds"),
            (121, "2 minutes and 1 second"),
            (3601, "60 minutes and 1 second"),
            (-1, "0 seconds"),
        ] {
            assert_eq!(span(secs), said);
        }
    }

    /// What the owner and the agent read of each cause, and that none is left without words.
    #[test]
    fn each_cause_is_named() {
        for by in EndedBy::ALL {
            assert_eq!(EndedBy::of(by.as_str()).unwrap(), by);
            for of_app in [false, true] {
                let ended = Ended {
                    by,
                    answer_secs: 1800,
                    of_app,
                };
                assert!(ended.told_owner().ends_with('.'), "{by:?}");
                assert!(!ended.told_asker().reason.contains("it is over"), "{by:?}");
                let told = approval_ended(by, of_app, UNANSWERED_CALL.lapsed);
                assert_eq!(told.by, by.as_str());
            }
        }
        assert!(EndedBy::of("nobody").is_err());
    }

    /// The database takes for a request each cause that can end one while it waits, and no other.
    #[test]
    fn the_database_knows_the_same_causes() {
        let migration = include_str!("../../postgres/0021_launch_call_uses.sql");
        let (_, check) = migration
            .split_once("ADD CONSTRAINT requests_ended_by_check CHECK")
            .unwrap();
        let (check, _) = check.split_once(';').unwrap();
        let statuses = ["denied", "cancelled", "expired", "revoked", "error"];
        let mut taken: Vec<&str> = check.split('\'').skip(1).step_by(2).collect();
        taken.retain(|word| !statuses.contains(word));
        taken.sort_unstable();
        let mut known: Vec<&str> = EndedBy::ALL.map(EndedBy::as_str).to_vec();
        // These end approved calls only.
        let of_calls = [
            EndedBy::NotSent,
            EndedBy::Rule,
            EndedBy::KeyChanged,
            EndedBy::LoginRefused,
            EndedBy::NotPrepared,
            EndedBy::ApproverRemoved,
        ]
        .map(EndedBy::as_str);
        known.retain(|word| !of_calls.contains(word));
        known.sort_unstable();
        assert_eq!(taken, known);
    }

    /// And it takes for an approved call each cause that can end one, and no other.
    #[test]
    fn the_database_knows_the_same_causes_of_calls() {
        let migration = include_str!("../../postgres/0021_launch_call_uses.sql");
        let (_, check) = migration
            .split_once("ADD CONSTRAINT proxy_operations_ended_by_check")
            .unwrap();
        let (check, _) = check.split_once("DROP CONSTRAINT").unwrap();
        let mut taken: Vec<&str> = check.split('\'').skip(1).step_by(2).collect();
        taken.sort_unstable();
        let mut known: Vec<&str> = EndedBy::ALL.map(EndedBy::as_str).to_vec();
        // These end requests that wait only, and the time of a call is in its own column.
        let of_requests = [
            EndedBy::NonceUsed,
            EndedBy::NoAnswer,
            EndedBy::NotNotified,
            EndedBy::NoRepositories,
            EndedBy::NotSent,
        ]
        .map(EndedBy::as_str);
        known.retain(|word| !of_requests.contains(word));
        known.sort_unstable();
        assert_eq!(taken, known);
    }
}
