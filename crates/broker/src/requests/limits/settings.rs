//! Per-agent request and automatic GitHub token policy. Read on the same
//! connection as admission, including the second check under the write lock.
use super::{RequestError, RequestLimits};
use sqlx::PgConnection;

/// Explicit operator settings from before the database policy was introduced.
/// Unset fields always follow the current database row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestOverrides {
    /// Pending requests per agent.
    pub(crate) max_pending: Option<u32>,
    /// Calls in each independent allowance.
    pub(crate) max_new: Option<u32>,
    /// Duration of each sliding window.
    pub(crate) window_secs: Option<u32>,
}

pub(in crate::requests) struct Policy {
    pub(in crate::requests) requests: RequestLimits,
    pub(super) mints: RequestLimits,
}

impl RequestOverrides {
    /// Verify the effective policy before serving and in doctor.
    ///
    /// # Errors
    /// Missing policy, storage failure or inconsistent overrides.
    pub async fn check(self, pool: &sqlx::PgPool) -> Result<(), RequestError> {
        let mut conn = pool.acquire().await?;
        self.read(&mut conn).await?;
        Ok(())
    }

    pub(in crate::requests) async fn read(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Policy, RequestError> {
        let (pending, new, window, mints, mint_window): (i32, i32, i32, i32, i32) = sqlx::query_as(
            "SELECT max_pending, max_new, window_secs, mint_max_new, mint_window_secs \
                 FROM request_limits WHERE singleton",
        )
        .fetch_one(conn)
        .await?;
        let invalid = || {
            RequestError::Corrupt(
                "invalid request limits or conflicting environment overrides".into(),
            )
        };
        let count = |n| u32::try_from(n).map_err(|_| invalid());
        let max_pending = self.max_pending.unwrap_or(count(pending)?);
        let limits = |n, secs| -> Result<_, RequestError> {
            let max_new = self.max_new.unwrap_or(count(n)?);
            let window_secs = self.window_secs.unwrap_or(count(secs)?);
            if !(1..=1024).contains(&max_new) || !(60..=3600).contains(&window_secs) {
                return Err(invalid());
            }
            Ok(RequestLimits {
                max_pending,
                max_new,
                window_secs,
            })
        };
        let requests = limits(new, window)?;
        // A pair of explicit settings is checked when parsing the environment.
        // If either value comes from the row, check the pair on each read.
        if !(1..=256).contains(&max_pending)
            || ((self.max_pending.is_none() || self.max_new.is_none())
                && max_pending > requests.max_new)
        {
            return Err(invalid());
        }
        Ok(Policy {
            requests,
            mints: limits(mints, mint_window)?,
        })
    }
}
