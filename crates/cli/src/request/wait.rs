//! Waiting for the owner's decision: how long, what ends the wait, and what
//! becomes of a request that is left pending.

use std::time::{Duration, Instant};

use warden_broker_proto::output::eprintln;
use warden_broker_proto::{CreatedResponse, StatusAnswer};

use super::terminal_exit_code;
use crate::client::CallError;
use crate::{EXIT_ERROR, EXIT_EXPIRED, Exit, local_time};

/// How long a broker that sends no expiry keeps a request pending, in seconds.
pub(crate) const OLD_BROKER_PENDING_SECS: i64 = 600;

/// How long past a request's expiry `warden request` still waits, so that it sees
/// the broker say that it expired.
const EXPIRY_MARGIN_SECS: i64 = 60;

/// The longest a broker can be set to keep a request pending, in seconds.
const MAX_PENDING_SECS: i64 = 86_400;

/// Longest pause between retries.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(15);

/// What becomes of a request that stays pending and that nothing has waited for.
pub(super) const EXPIRES_UNANSWERED: &str = "it expires unanswered on the broker";

/// How long to wait for a decision on a request made at `now` that expires at
/// `expires_at`: until a little past then. A broker that sends no expiry is an
/// older one.
///
/// `now` is this machine's clock and `expires_at` the broker's, so a clock that
/// runs ahead makes the expiry look near: the wait is never shorter than for an
/// older broker. The broker's own answer that the request ended stops it sooner.
pub(super) fn decision_timeout(expires_at: Option<i64>, now: i64) -> Duration {
    let left = expires_at.map_or(OLD_BROKER_PENDING_SECS, |at| at.saturating_sub(now));
    let secs = left
        .clamp(OLD_BROKER_PENDING_SECS, MAX_PENDING_SECS)
        .saturating_add(EXPIRY_MARGIN_SECS);
    Duration::from_secs(secs.unsigned_abs())
}

/// What a broker that sends an expiry does with a request this command leaves
/// pending. Any command waiting on it keeps it alive, and the broker only ends one
/// that a wait has reached, which this command cannot know of its own.
const ENDS_UNATTENDED: &str = "the broker cancels it about two minutes after the last wait on it \
                               ends, or, if none reached the broker, keeps it until it expires";

/// What becomes of `created` if this command leaves it pending.
pub(super) fn if_left_pending(created: &CreatedResponse) -> &'static str {
    if created.expires_at.is_some() {
        ENDS_UNATTENDED
    } else {
        EXPIRES_UNANSWERED
    }
}

/// What Ctrl-C says about `created`, made elsewhere, which it leaves alone. An
/// older broker ends no request early, so there is nothing to add for it.
pub(super) fn left_pending(created: &CreatedResponse) -> String {
    let message = format!(
        "interrupted; request {} was made elsewhere and is left pending",
        created.id
    );
    if created.expires_at.is_some() {
        format!("{message}; {ENDS_UNATTENDED}")
    } else {
        message
    }
}

/// The exit for giving up on `created`, made at `created_at`, without a decision.
pub(super) fn gave_up_exit(gave_up: &GaveUp, created: &CreatedResponse, created_at: i64) -> Exit {
    let expiry = created.expires_at.map_or_else(
        || {
            let at = created_at.saturating_add(OLD_BROKER_PENDING_SECS);
            format!("where it expires unanswered at about {}", local_time(at))
        },
        |at| {
            format!(
                "and expires at {} at the latest: {}",
                local_time(at),
                if_left_pending(created)
            )
        },
    );
    let message = format!(
        "{gave_up}; request {} may still be pending on the broker, {expiry}",
        created.id
    );
    Exit::new(gave_up.exit_code(), message)
}

/// Why the wait for a decision ended without one.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum GaveUp {
    /// The time ran out, and the broker last said the request was pending.
    NoDecision,
    /// The time ran out while the broker could not be reached, for this reason:
    /// the owner may have decided.
    Unreachable(String),
    /// The broker refused to say, with this message.
    Refused(String),
}

impl GaveUp {
    /// Only an owner who did not answer is "no decision in time"; the rest is an
    /// error to look into.
    pub(super) const fn exit_code(&self) -> u8 {
        match self {
            Self::NoDecision => EXIT_EXPIRED,
            Self::Unreachable(_) | Self::Refused(_) => EXIT_ERROR,
        }
    }
}

impl std::fmt::Display for GaveUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDecision => f.write_str("no decision before warden stopped waiting"),
            Self::Unreachable(message) => {
                write!(
                    f,
                    "no decision seen before warden stopped waiting ({message})"
                )
            }
            Self::Refused(message) => f.write_str(message),
        }
    }
}

/// Long-poll until the request reaches a terminal status. Transport errors,
/// 5xx answers and the 429 for too many waits are retried with exponential
/// backoff (from `first_delay`,
/// doubling, at most [`MAX_RETRY_DELAY`]) until `deadline`, with one note on
/// stderr per failure. Returns why it gave up: a refusal (4xx) or the
/// deadline.
pub(super) async fn wait_for_decision<F, Fut>(
    mut poll: F,
    deadline: Instant,
    first_delay: Duration,
) -> Result<StatusAnswer, GaveUp>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<StatusAnswer, CallError>>,
{
    let mut delay = first_delay;
    // Why the last poll failed, if it did.
    let mut unreachable = None;
    loop {
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(unreachable.map_or(GaveUp::NoDecision, GaveUp::Unreachable));
        };
        match poll().await {
            Ok(answer) if terminal_exit_code(&answer.status).is_some() => return Ok(answer),
            Ok(_) => {
                delay = first_delay;
                unreachable = None;
            }
            Err(
                CallError::Refused(message)
                | CallError::Revoked(message)
                | CallError::Expired(message)
                | CallError::CallStopped(message),
            ) => return Err(GaveUp::Refused(message)),
            Err(CallError::Unavailable(message)) => {
                let pause = delay.min(left);
                eprintln!("warden: {message}; retrying in {} ms", pause.as_millis());
                tokio::time::sleep(pause).await;
                delay = next_retry_delay(delay);
                unreachable = Some(message);
            }
        }
    }
}

/// The delay after `delay`: doubled, at most [`MAX_RETRY_DELAY`].
pub(super) fn next_retry_delay(delay: Duration) -> Duration {
    delay.saturating_mul(2).min(MAX_RETRY_DELAY)
}
