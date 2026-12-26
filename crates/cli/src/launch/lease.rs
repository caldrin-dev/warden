//! The lease of a launch. The broker ends a launch that is not renewed, so the supervisor
//! renews it for as long as the tool runs.

use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::time::{sleep, timeout};
use warden_broker_proto::launch::Registered;

/// How often the lease is renewed.
#[derive(Debug, Clone, Copy)]
pub(super) struct Periods {
    pub(super) renew: Duration,
    /// After a renewal that failed.
    pub(super) retry: Duration,
}

impl Default for Periods {
    fn default() -> Self {
        Self {
            renew: Duration::from_mins(5),
            retry: Duration::from_secs(15),
        }
    }
}

/// Do `work`, renewing meanwhile the lease that ends at `end` by the clock `now`.
///
/// # Errors
/// Those of `work`, which is dropped when the lease that the broker last confirmed is over.
pub(super) async fn hold<T>(
    end: i64,
    periods: Periods,
    now: impl Fn() -> i64,
    renew: impl AsyncFn() -> Result<Registered>,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        lost = keep(end, periods, now, renew) => Err(lost),
        done = work => done,
    }
}

/// Renew the lease until it is over. Returns why it was lost.
async fn keep(
    mut end: i64,
    periods: Periods,
    now: impl Fn() -> i64,
    renew: impl AsyncFn() -> Result<Registered>,
) -> anyhow::Error {
    let left = |end: i64| {
        let seconds = u64::try_from(end.saturating_sub(now())).unwrap_or(0);
        (seconds > 0).then(|| Duration::from_secs(seconds))
    };
    let mut wait = periods.renew;
    let mut failure = None;
    while let Some(rest) = left(end) {
        sleep(wait.min(rest)).await;
        // The computer may have slept too.
        let Some(rest) = left(end) else { break };
        match timeout(rest, renew()).await {
            Ok(Ok(renewed)) => {
                end = renewed.end_before;
                wait = periods.renew;
                failure = None;
            }
            Ok(Err(e)) => {
                wait = periods.retry;
                failure = Some(e);
            }
            Err(_) => break,
        }
    }
    let lost = "launch expired: its lease could not be renewed";
    failure.map_or_else(|| anyhow!(lost), |e| e.context(lost))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use tokio::time::Instant;

    use super::*;

    const LEASE: i64 = 900;

    /// Hold a lease for `minutes` of work on the paused clock. `renews` says which renewals
    /// the broker confirms, by their number. Returns how many were sent, how long all took
    /// and the outcome.
    async fn held(minutes: u64, renews: fn(u32) -> bool) -> (u32, Duration, Result<()>) {
        let start = Instant::now();
        let now = || i64::try_from(start.elapsed().as_secs()).unwrap();
        let sent = Cell::new(0);
        let renew = async || {
            sent.set(sent.get() + 1);
            anyhow::ensure!(renews(sent.get()), "no route");
            Ok(Registered {
                origin: "https://cluster.invalid".to_owned(),
                end_before: now() + LEASE,
            })
        };
        let work = async {
            sleep(Duration::from_mins(minutes)).await;
            Ok(())
        };
        let done = hold(LEASE, Periods::default(), now, renew, work).await;
        (sent.get(), start.elapsed(), done)
    }

    #[tokio::test(start_paused = true)]
    async fn renews_until_the_tool_exits() {
        let (sent, _, done) = held(62, |_| true).await;
        done.unwrap();
        assert_eq!(sent, 12);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_renewal_is_tried_again() {
        let (sent, _, done) = held(16, |n| n > 3).await;
        done.unwrap();
        // At 300, 315, 330 and 345 seconds, then at 645 and 945.
        assert_eq!(sent, 6);
    }

    #[tokio::test(start_paused = true)]
    async fn the_launch_ends_with_the_lease_that_was_confirmed_last() {
        let (_, took, done) = held(60, |n| n == 1).await;
        assert!(format!("{:#}", done.unwrap_err()).contains("no route"));
        // Renewed once, after five minutes, for fifteen.
        assert_eq!(took, Duration::from_mins(20));
    }
}
