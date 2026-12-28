//! What became of an approved call of `warden launch`, in the words that History shows and its
//! agent is told.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::launch::not_sent;
use warden_broker_proto::operation::OperationAccess;

use super::RequestError;
use crate::operation::EndedBy;
use crate::tailscale::STAYS_SECS;

/// What became of an approved call.
#[derive(Debug, Clone)]
pub(crate) struct CallOutcome {
    pub sent: Sent,
    /// Whether nothing more can happen to it.
    pub over: bool,
    /// Whether a restart of the broker ended it.
    pub restarted: bool,
    /// The registration of a deployment. The call itself is the plan before it.
    pub registration: Sent,
    /// The reads of a deployment that were answered after its registration.
    pub reads: i64,
    /// The scope or the tag that warden could not give the token of the call, so that it was
    /// not sent.
    pub missing: Option<String>,
    /// Until when the token of the call can still work, as the identity it is of is not known
    /// to be deleted.
    pub token_until: Option<i64>,
}

/// How far one call to the provider went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    No,
    /// Its approval was used, which comes just before the call is sent. No answer is on
    /// record, so it may or may not have been sent and have taken effect.
    Unanswered,
    /// Its approval was used, and warden could not log in to the provider, which gave this HTTP
    /// status if it gave one.
    Refused(Option<u16>),
    /// The provider answered with this HTTP status.
    Answered(u16),
}

impl Sent {
    /// How far a call in `phase` went. `status` is the one that the provider answered, and
    /// `ended_by` and `login` say whether warden's login was refused.
    fn of(
        phase: &str,
        status: Option<i64>,
        ended_by: Option<&str>,
        login: Option<i64>,
    ) -> Result<Self, RequestError> {
        let http = |status: i64| {
            u16::try_from(status)
                .map_err(|_| RequestError::Internal("the HTTP status of a call is no status"))
        };
        match (status, phase) {
            (Some(status), _) => http(status).map(Self::Answered),
            (None, "revoked") if ended_by == Some(EndedBy::LoginRefused.as_str()) => {
                login.map(http).transpose().map(Self::Refused)
            }
            (None, "approved" | "revoked") => Ok(Self::No),
            (None, "consumed") => Ok(Self::Unanswered),
            _ => Err(RequestError::Internal("unknown phase of a call")),
        }
    }
}

/// What `provider` answered with `status`, unless it carried out the call. An error of its
/// own says nothing about how far it got.
fn refusal(provider: &str, status: u16) -> Option<String> {
    match status {
        ..300 => None,
        300..400 => Some(format!(
            "{provider} answered with a redirect ({status}), which warden does not follow"
        )),
        400..500 => Some(format!("{provider} refused it ({status})")),
        500.. => Some(format!("{provider} answered with an error ({status})")),
    }
}

/// What to add to [`refusal`] for a call that can change something.
const fn doubt(status: u16) -> &'static str {
    if status < 500 {
        ""
    } else {
        ": it may have been carried out"
    }
}

impl CallOutcome {
    /// Read from a row of History, as it is `now`. `None` if no call was approved.
    pub(super) fn read(row: &PgRow, now: i64) -> Result<Option<Self>, RequestError> {
        let Some(phase) = row.try_get::<Option<&str>, _>("call_phase")? else {
            return Ok(None);
        };
        // The first step of a deployment is its registration, and the ledger takes another
        // only once that one was answered with 200.
        let steps: i64 = row.try_get("steps")?;
        let registration = match row.try_get::<Option<&str>, _>("last_step")? {
            None => Sent::No,
            Some(phase) if steps == 1 => Sent::of(
                phase,
                row.try_get("step_status")?,
                row.try_get("step_ended_by")?,
                row.try_get("step_login_status")?,
            )?,
            Some(_) => Sent::Answered(200),
        };
        let answered: i64 = row.try_get("steps_answered")?;
        let noted: Option<i64> = row.try_get("child_noted_at")?;
        Ok(Some(Self {
            missing: row.try_get("missing")?,
            token_until: noted
                .map(|noted| noted.saturating_add(STAYS_SECS))
                .filter(|until| *until > now),
            sent: Sent::of(
                phase,
                row.try_get("http_status")?,
                row.try_get("call_ended_by")?,
                row.try_get("login_status")?,
            )?,
            over: row.try_get("call_over")?,
            restarted: row.try_get("restarted")?,
            registration,
            reads: (answered - 1).max(0),
        }))
    }

    /// What became of `call`. Unanswered means that nobody knows whether it took effect once
    /// nothing more can happen to it. For a deployment this says which step it was. A token of
    /// the call that can still work is told too.
    pub(crate) fn words(&self, call: &OperationAccess) -> String {
        let became = self.became(call);
        let Some(until) = self.token_until else {
            return became;
        };
        let secs = until.rem_euclid(86_400);
        let (hour, minute) = (secs / 3600, secs % 3600 / 60);
        let became = became.trim_end_matches('.');
        format!("{became}. Its token may still work until {hour:02}:{minute:02} UTC.")
    }

    fn became(&self, call: &OperationAccess) -> String {
        let provider = call.provider.name();
        let unanswered = |what: &str| match (self.over, self.restarted) {
            (false, _) => format!("{what} started, no answer yet"),
            (true, false) => format!("{what} outcome unknown: it may have been carried out"),
            (true, true) => format!(
                "{what} outcome unknown, and the broker restarted: it may have been carried out"
            ),
        };
        match (self.sent, self.registration) {
            (Sent::Refused(status), _) => match &self.missing {
                Some(missing) => format!(
                    "Not sent: warden may not give {missing} in {provider}. Nothing was changed, \
                     and you can ask again."
                ),
                None => not_sent(provider, status),
            },
            (_, Sent::Refused(status)) => format!("Registration: {}", not_sent(provider, status)),
            (_, Sent::Unanswered) => unanswered("Registration"),
            (_, Sent::Answered(status)) => match (refusal(provider, status), self.reads) {
                (Some(refused), _) => format!("Registration: {refused}{}", doubt(status)),
                (None, 1) => "Registration completed, then 1 read".to_owned(),
                (None, reads) => format!("Registration completed, then {reads} reads"),
            },
            (Sent::No, _) if self.over => "Never sent".to_owned(),
            (Sent::No, _) => "Not sent yet".to_owned(),
            // Only an answered plan allows the registration. A plan itself changes nothing.
            (Sent::Unanswered, _) if call.deployment && self.over => {
                let restarted = if self.restarted {
                    ", the broker restarted"
                } else {
                    ""
                };
                format!("Plan outcome unknown{restarted}, job never registered")
            }
            (Sent::Unanswered, _) if call.deployment => unanswered("Plan"),
            (Sent::Unanswered, _) => unanswered("Call"),
            (Sent::Answered(status), _) => match refusal(provider, status) {
                Some(refused) if call.deployment => {
                    format!("Plan: {refused}, job never registered")
                }
                Some(refused) => format!("{refused}{}", doubt(status)),
                None if call.deployment && self.over => "Planned, job never registered".to_owned(),
                None if call.deployment => "Planned, not registered yet".to_owned(),
                None => "Completed".to_owned(),
            },
        }
    }
}
