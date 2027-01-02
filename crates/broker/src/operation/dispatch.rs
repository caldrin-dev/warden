//! A durable spend followed by at most one in-process send.

use super::{EndedBy, Error, Ledger};
use futures_util::future::BoxFuture;
use std::time::Duration;
use tokio::time::{Instant, sleep, timeout};
use warden_broker_proto::Id;
use warden_broker_proto::launch::{MAY_BE_SENT, WAS_SENT};
use warden_broker_proto::operation::{Digest, Operation, Request, Scope};
use zeroize::Zeroizing;

use crate::limit::Limit;

/// How long a call that is under way goes on before it is checked again. What ended meanwhile, such
/// as its approval, stops it then.
pub(crate) static RECHECK_MS: Limit = Limit::new(200);

/// Available only within a supervised dispatch. An adapter uses this to
/// check the target and credential policy before exchanging credentials.
pub struct Guard<'a> {
    ledger: Ledger<'a>,
    op: &'a Operation,
    live_until: i64,
    live: &'a (dyn Fn() -> BoxFuture<'a, Option<Scope>> + Sync),
}

impl<'a> Guard<'a> {
    #[must_use]
    pub fn scope(&self) -> &Scope {
        self.op.scope()
    }

    #[must_use]
    pub fn digest(&self) -> Digest {
        self.op.digest()
    }

    /// When the call is over. Nothing for it may outlive this.
    #[must_use]
    pub const fn live_until(&self) -> i64 {
        self.live_until
    }

    /// The request that the owner, or a rule, approved for this call. `None` also if it cannot be
    /// read.
    pub(crate) async fn request(&self) -> Option<Id> {
        let found: Option<String> =
            sqlx::query_scalar("SELECT request_id FROM proxy_operations WHERE operation=$1")
                .bind(self.scope().operation.as_str())
                .fetch_optional(&self.ledger.0.pool)
                .await
                .ok()?;
        found?.parse().ok()
    }

    /// Recheck after credential exchange, immediately before sending.
    ///
    /// # Errors
    /// A closed generation, revoked principal, expired dispatch window or
    /// unavailable broker state prevents sending.
    pub async fn before_send(self) -> Result<(), Error> {
        self.check_live().await
    }

    pub(crate) fn state(&self) -> &'a crate::AppState {
        self.ledger.0
    }

    pub(crate) async fn check_live(&self) -> Result<(), Error> {
        self.check_before(self.scope().dispatch_before).await
    }

    pub(crate) async fn check_active(&self) -> Result<(), Error> {
        self.check_before(self.live_until).await
    }

    async fn check_before(&self, deadline: i64) -> Result<(), Error> {
        let current = timeout(Duration::from_secs(1), (self.live)())
            .await
            .map_err(|_| Error::Unavailable)?;
        if current.as_ref() != Some(self.scope()) {
            return Err(Error::Refused);
        }
        // The owner can revoke while the launch callback is pending.
        // Keep the broker check last, with no further await before send.
        let mut db = self.ledger.0.pool.acquire().await?;
        self.ledger.check(&mut db, self.op, "consumed").await?;
        let now = self.ledger.now()?;
        if now < self.scope().issued || now >= deadline {
            return Err(Error::Refused);
        }
        Ok(())
    }
}

/// What an adapter returns once the provider answered.
pub trait Answer {
    /// The HTTP status of the provider's answer, which the ledger keeps.
    fn http_status(&self) -> u16;

    /// The exit status of the command that was run, if it was one.
    fn exit_status(&self) -> Option<u32> {
        None
    }

    /// Whether warden made the answer itself, by signing. It then has no status of anybody, and its
    /// `http_status` is on no record that a person reads.
    fn is_signature(&self) -> bool {
        false
    }
}

/// What the ledger keeps of an answer, and whether its entry in the audit log has a status.
#[derive(Clone, Copy)]
pub(super) struct Answered {
    pub(super) http: u16,
    pub(super) exit: Option<u32>,
    pub(super) is_signature: bool,
}

impl Answered {
    fn of(answer: &impl Answer) -> Self {
        Self {
            http: answer.http_status(),
            exit: answer.exit_status(),
            is_signature: answer.is_signature(),
        }
    }
}

/// Only what an adapter discloses of an answer ever leaves the broker.
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// It can hold a new secret, such as an auth key.
    pub body: Zeroizing<Vec<u8>>,
}

impl Answer for Reply {
    fn http_status(&self) -> u16 {
        self.status
    }
}

/// The answer of a stream, whose content was passed on already.
impl Answer for u16 {
    fn http_status(&self) -> u16 {
        *self
    }
}

/// What an adapter knows when it returns.
pub enum Sent<T> {
    /// The provider answered the call itself.
    Answered(T),
    /// Nomad answered a single-job read with HTTP 200, but the job cannot be disclosed.
    JobWithheld,
    /// The call was never sent: warden's own login or setup failed. The status is that of the
    /// provider's refusal, if it gave one.
    Never(Option<u16>),
    /// The call of a trusted app, or one to AWS, was never sent, and the provider did not refuse
    /// warden's own login: one of warden's checks refused the call, or warden could not prepare it.
    NotPrepared,
    /// The call may have been sent.
    Unknown,
    /// As [`Self::Unknown`], and the adapter knows why there is no answer to pass on.
    NoAnswer(NoAnswer),
}

/// Why a call that was sent, or may have been, has no answer for its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnswer {
    // Before any answer. Warden does not know how much of the call left.
    Unreachable,
    TimedOut,
    Lost,
    /// The connection ended within the answer.
    Cut,
    /// The call or its launch ended meanwhile, or its record could not be written.
    Over,
    // Those that arrived, and that are withheld.
    /// Longer than this many bytes.
    TooLong(usize),
    Encoded,
    NotText,
    RepeatsCredential,
}

impl NoAnswer {
    /// Whether the provider answered, and warden has all that it would pass on.
    pub(super) const fn is_withheld(self) -> bool {
        !matches!(
            self,
            Self::Unreachable | Self::TimedOut | Self::Lost | Self::Cut | Self::Over
        )
    }

    /// The cause in a few words.
    pub(super) fn why(self) -> String {
        match self {
            Self::Unreachable => "warden could not connect".to_owned(),
            Self::TimedOut => "no answer came in time".to_owned(),
            Self::Lost => "the connection was lost before an answer came".to_owned(),
            Self::Cut => "the connection was lost before the answer was complete".to_owned(),
            Self::Over => {
                "the launch or its time ended, or warden could not record the result".to_owned()
            }
            Self::TooLong(limit) => format!("the answer is larger than {}", size(limit)),
            Self::Encoded => "the answer is encoded".to_owned(),
            Self::NotText => "a header of the answer is not UTF-8".to_owned(),
            Self::RepeatsCredential => "the answer repeats the credential of the call".to_owned(),
        }
    }

    /// For the session whose call to `provider` this is about: how far the call got, why there is no
    /// answer, and what to do next. Warden does not say whether the call only reads.
    pub(crate) fn words(self, provider: &str) -> String {
        let (sent, became) = match self {
            Self::Unreachable | Self::TimedOut | Self::Lost | Self::Over => {
                (MAY_BE_SENT, "its outcome is unknown")
            }
            Self::Cut => (WAS_SENT, "its outcome is unknown"),
            _ => (WAS_SENT, "its answer was withheld"),
        };
        let read = match self {
            Self::TooLong(_) => "ask for less, such as a smaller page",
            Self::Encoded | Self::NotText | Self::RepeatsCredential => {
                "ask for something else, as the same answer would be withheld again"
            }
            _ => "run it again",
        };
        format!(
            "{sent} to {provider}, and {became}: {}. If it only reads, {read}. If it can change \
             something, check the state before you repeat it",
            self.why()
        )
    }
}

/// `bytes`, in MiB if that is a whole number.
fn size(bytes: usize) -> String {
    const MIB: usize = 1024 * 1024;
    if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Why an adapter has no call ready to be sent. Nothing was sent either way.
pub(super) enum Unready {
    /// Warden's own login or setup failed, with the provider's status if it refused.
    Refused(Option<u16>),
    /// As [`Sent::NotPrepared`].
    NotPrepared,
    /// The call or its launch is over, or warden could not tell whether it is. The call is then
    /// recorded as one that may have been sent, as any other that ends under way.
    Over,
}

impl<T> From<Unready> for Sent<T> {
    fn from(why: Unready) -> Self {
        match why {
            Unready::Refused(status) => Self::Never(status),
            Unready::NotPrepared => Self::NotPrepared,
            Unready::Over => Self::Unknown,
        }
    }
}

/// A single use. Dropping it cannot make another dispatch possible.
#[must_use]
pub struct Dispatch<'a> {
    pub(super) ledger: Ledger<'a>,
    pub(super) op: Operation,
    pub(super) live_until: i64,
}

impl<'a> Ledger<'a> {
    /// Atomically spend the exact owner's approval before sending. Rebuild
    /// scope and request from the live launch and provider configuration.
    ///
    /// # Errors
    /// Mismatches, inactive launches, concurrent spends and audit failures.
    /// Never infer that it is safe to resend from a storage failure.
    pub async fn consume(
        self,
        op: &Operation,
        live: &Scope,
        request: Request<'_>,
    ) -> Result<Dispatch<'a>, Error> {
        op.verify(live, request, self.now()?)
            .map_err(|_| Error::Refused)?;
        Ok(Dispatch {
            live_until: self.spend(op).await?,
            ledger: self,
            op: op.clone(),
        })
    }
}

impl Dispatch<'_> {
    async fn check<F: Future<Output = Option<Scope>>>(&self, current: F) -> Result<(), Error> {
        let scope = self.op.scope();
        if current.await.as_ref() != Some(scope) {
            return Err(Error::Refused);
        }
        let mut db = self.ledger.0.pool.acquire().await?;
        self.ledger.check(&mut db, &self.op, "consumed").await?;
        Ok(())
    }

    /// Send once and supervise the entire exchange. The adapter supplies
    /// current trusted launch and policy state (None on disconnect), limits
    /// the credential lifetime, and disables retries and redirects. It must
    /// keep any response stream inside `send` and return [`Sent::Answered`]
    /// only for a known outcome. Dropping this future cancels both futures.
    ///
    /// # Errors
    /// Refuses stale authorization before send. Once a send may have begun,
    /// cancellation, lost replies and storage errors all leave an uncertain
    /// result. Reconcile with a separate read, never by repeating the write.
    /// [`Error::NeverSent`] once the record says that nothing was sent.
    pub async fn run<T: Answer, F>(
        self,
        live: impl Fn() -> F + Sync,
        send: impl AsyncFnOnce(Guard<'_>) -> Sent<T>,
    ) -> Result<T, Error>
    where
        F: Future<Output = Option<Scope>> + Send,
    {
        let scope = self.op.scope();
        timeout(Duration::from_secs(1), self.check(live()))
            .await
            .map_err(|_| Error::Unavailable)??;
        let now = self.ledger.now()?;
        if now < scope.issued || now >= scope.dispatch_before {
            return Err(Error::Refused);
        }
        let seconds = u64::try_from(self.live_until - now).map_err(|_| Error::Refused)?;
        let end = Instant::now()
            .checked_add(Duration::from_secs(seconds))
            .ok_or(Error::Refused)?;
        let watch = async {
            loop {
                sleep(Duration::from_millis(RECHECK_MS.get())).await;
                if !matches!(
                    timeout(Duration::from_secs(1), self.check(live())).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        };
        let recheck = || -> BoxFuture<'_, Option<Scope>> { Box::pin(live()) };
        let value = tokio::select! {
            biased;
            () = tokio::time::sleep_until(end) => return Err(Error::Uncertain),
            () = watch => return Err(Error::Uncertain),
            result = send(Guard { ledger: self.ledger, op: &self.op, live_until: self.live_until, live: &recheck }) => result,
        };
        let (answered, result) = match value {
            Sent::Answered(value) => (Answered::of(&value), Ok(value)),
            Sent::JobWithheld => (Answered::of(&200_u16), Err(Error::JobWithheld)),
            // Without the record, the call still reads as one that may have been sent.
            Sent::Never(status) => {
                let recorded = self
                    .ledger
                    .never_sent(&self.op, EndedBy::LoginRefused, status);
                recorded.await.map_err(|_| Error::Uncertain)?;
                return Err(Error::NeverSent(status));
            }
            Sent::NotPrepared => {
                let recorded = self.ledger.never_sent(&self.op, EndedBy::NotPrepared, None);
                recorded.await.map_err(|_| Error::Uncertain)?;
                return Err(Error::NotPrepared);
            }
            Sent::Unknown => return Err(Error::Uncertain),
            Sent::NoAnswer(why) => return Err(Error::NoAnswer(why)),
        };
        timeout(Duration::from_secs(1), self.check(live()))
            .await
            .map_err(|_| Error::Uncertain)?
            .map_err(|_| Error::Uncertain)?;
        self.ledger
            .complete(&self.op, answered)
            .await
            .map_err(|_| Error::Uncertain)?;
        result
    }
}
