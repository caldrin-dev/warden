//! What became of an approved call of `warden launch`, in the words that History shows and its
//! agent is told.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::Access;
use warden_broker_proto::launch::{not_sent, not_sent_call};
use warden_broker_proto::operation::{OperationAccess, Provider};

use super::RequestError;
use crate::launcher::words::{self, CALL_NOT_PREPARED, UNANSWERED_CALL, Unanswered, answered};
use crate::operation::EndedBy;

/// What is said of a call that was answered with success, if the answer means that it was done.
pub(crate) const COMPLETED: &str = "Completed";

/// What is said of a call to AWS whose login has no status: any other failure is
/// [`CALL_NOT_PREPARED`].
const NO_LOGIN_ANSWER: &str = "Not sent: AWS could not be reached, or did not answer warden's own \
                               login. Nothing was changed, and you can ask again.";

/// What the words about an outcome say of the call.
struct Called<'a> {
    provider: &'a str,
    deployment: bool,
    /// What an answer with success means.
    answered: &'static str,
    /// That warden's own login failed, with the HTTP status that the provider gave if it did.
    not_sent: &'a dyn Fn(Option<u16>) -> String,
    /// That it was never sent for another reason.
    not_prepared: &'static str,
    /// What is said without an answer.
    unanswered: &'static Unanswered,
}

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
    /// Its approval was used, and one of warden's checks refused the call, or warden could not
    /// prepare it.
    NotPrepared,
    /// The provider answered with this HTTP status.
    Answered(u16),
    /// It is a command, which ended with this exit status.
    Exited(i64),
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
            (None, "revoked") if ended_by == Some(EndedBy::NotPrepared.as_str()) => {
                Ok(Self::NotPrepared)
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
        let token_until: Option<i64> = row.try_get("token_until")?;
        Ok(Some(Self {
            missing: row.try_get("missing")?,
            token_until: token_until.filter(|until| *until > now),
            sent: match row.try_get("exit_status")? {
                Some(status) => Sent::Exited(status),
                None => Sent::of(
                    phase,
                    row.try_get("http_status")?,
                    row.try_get("call_ended_by")?,
                    row.try_get("login_status")?,
                )?,
            },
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
        let became = self.became(&Called {
            provider: call.provider.name(),
            deployment: call.deployment,
            answered: COMPLETED,
            not_sent: &|status| match (&call.provider, status) {
                (Provider::Aws { .. }, None) => NO_LOGIN_ANSWER.to_owned(),
                (provider, _) => not_sent_call(provider, &call.path, status),
            },
            not_prepared: CALL_NOT_PREPARED,
            unanswered: &UNANSWERED_CALL,
        });
        let until = self.token_until.map(jiff::Timestamp::from_second);
        let Some(Ok(until)) = until else {
            return became;
        };
        let became = became.trim_end_matches('.');
        let until = until.strftime("%Y-%m-%d %H:%M");
        format!("{became}. Its token may still work until {until} UTC.")
    }

    /// What became of the call that a request for `access` asked for, whoever asked. `None` if it
    /// asked for none.
    pub(crate) fn words_of(&self, access: &Access) -> Option<String> {
        match access {
            Access::Operation(call) => Some(self.words(call)),
            Access::Call(call)
                if matches!(self.sent, Sent::Answered(_)) && !words::has_status(&call.action) =>
            {
                Some(answered(call).to_owned())
            }
            Access::Call(call) => Some(self.became(&Called {
                provider: call.action.provider_name(),
                deployment: false,
                answered: answered(call),
                not_sent: &|status| words::not_sent(&call.action, status),
                not_prepared: words::not_prepared(&call.action),
                unanswered: words::unanswered(&call.action),
            })),
            _ => None,
        }
    }

    fn became(&self, call: &Called<'_>) -> String {
        let provider = call.provider;
        let Unanswered {
            what,
            under_way,
            doubt: may_have,
            never,
            not_yet,
            // Access and whoever asked are told these.
            ready: _,
            lapsed: _,
        } = call.unanswered;
        let unanswered = |what: &str| match (self.over, self.restarted) {
            (false, _) => format!("{what} {under_way}"),
            (true, false) => format!("{what} outcome unknown: {may_have}"),
            (true, true) => {
                format!("{what} outcome unknown, and the broker restarted: {may_have}")
            }
        };
        match (self.sent, self.registration) {
            (Sent::Refused(status), _) => match &self.missing {
                Some(missing) => format!(
                    "Not sent: warden may not give {missing} in {provider}. Nothing was changed. You \
                     can ask again once warden's parent identity there has it."
                ),
                None => (call.not_sent)(status),
            },
            // No step of a deployment is a command.
            (Sent::Exited(status), _) | (_, Sent::Exited(status)) => {
                format!("The command ended with exit code {status}")
            }
            // No step of a deployment ends so.
            (Sent::NotPrepared, _) | (_, Sent::NotPrepared) => call.not_prepared.to_owned(),
            (_, Sent::Refused(status)) => format!("Registration: {}", not_sent(provider, status)),
            (_, Sent::Unanswered) => unanswered("Registration"),
            (_, Sent::Answered(status)) => match (refusal(provider, status), self.reads) {
                (Some(refused), _) => format!("Registration: {refused}{}", doubt(status)),
                (None, 1) => "Registration completed, then 1 read".to_owned(),
                (None, reads) => format!("Registration completed, then {reads} reads"),
            },
            (Sent::No, _) if self.over => (*never).to_owned(),
            (Sent::No, _) => (*not_yet).to_owned(),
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
            (Sent::Unanswered, _) => unanswered(what),
            (Sent::Answered(status), _) => match refusal(provider, status) {
                Some(refused) if call.deployment => {
                    format!("Plan: {refused}, job never registered")
                }
                Some(refused) => format!("{refused}{}", doubt(status)),
                None if call.deployment && self.over => "Planned, job never registered".to_owned(),
                None if call.deployment => "Planned, not registered yet".to_owned(),
                None => call.answered.to_owned(),
            },
        }
    }
}
