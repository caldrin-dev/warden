//! The limits on how often a delegate or a trusted app uses what the owner approved. They are the
//! ones for agents, and each of them all counts its own uses.

use super::{Error, Tx, Unspent};
use crate::requests::Requests;

/// The limit that one use counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    Github,
    Api,
    Ssh,
    Commit,
}

impl Budget {
    /// Its name in the database, how many uses it allows, and in how many seconds.
    pub(crate) const fn limit(self, requests: &Requests) -> (&'static str, u32, i64) {
        const HOUR: i64 = 3_600;
        const DAY: i64 = 86_400;
        let (signatures, mints, calls, sessions) = requests.controller_limits();
        match self {
            Self::Github => ("github", mints, HOUR),
            Self::Api => ("api", calls, DAY),
            Self::Ssh => ("ssh", sessions, DAY),
            Self::Commit => ("commit", signatures, DAY),
        }
    }

    /// Refuse one more use of `principal` at `now` if it had all that this allows. Returns the name
    /// in the database, by which the use counts once `tx` stores it with its time.
    pub(super) async fn admit(
        self,
        tx: &mut Tx,
        requests: &Requests,
        principal: &str,
        now: i64,
    ) -> Result<&'static str, Error> {
        let (name, most, secs) = self.limit(requests);
        let used: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_operations
             WHERE principal = $1 AND budget = $2 AND used_at > $3",
        )
        .bind(principal)
        .bind(name)
        .bind(now.saturating_sub(secs))
        .fetch_one(&mut **tx)
        .await?;
        if used >= i64::from(most) {
            return Err(Unspent::Busy.into());
        }
        Ok(name)
    }
}
