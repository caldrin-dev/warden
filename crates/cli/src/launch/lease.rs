//! The lease of a launch. The broker ends a launch that is not renewed, so the supervisor
//! renews it for as long as the tool runs.

use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::time::{Instant, sleep, timeout};
use warden_broker_proto::launch::Registered;

/// How often the lease is renewed.
#[derive(Debug, Clone, Copy)]
pub(super) struct Periods {
    pub(super) renew: Duration,
    /// After a renewal that failed.
    pub(super) retry: Duration,
    /// How often the clock is read, so that a computer that slept renews soon after it wakes.
    pub(super) look: Duration,
}

impl Default for Periods {
    fn default() -> Self {
        Self {
            renew: Duration::from_mins(5),
            retry: Duration::from_secs(15),
            look: Duration::from_secs(5),
        }
    }
}

/// Said when the lease is over. The cause follows it, if one is known.
const LOST: &str = "the launch ended because its lease could not be renewed. A call that was sent \
                    may have taken effect, and nothing else that it asked for can be sent. Check \
                    that the broker answers, then run the command again";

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
    let until = |at: i64| Duration::from_secs(u64::try_from(at.saturating_sub(now())).unwrap_or(0));
    let mut wait = periods.renew;
    let mut asked = (now(), Instant::now());
    let mut failure = None;
    loop {
        let rest = until(end);
        if rest.is_zero() {
            break;
        }
        // Timers stop while a computer sleeps, and its clock can be set back. Whichever says
        // that more time has passed is right.
        let slept = Duration::from_secs(u64::try_from(now().saturating_sub(asked.0)).unwrap_or(0));
        let due = wait.saturating_sub(asked.1.elapsed().max(slept));
        if !due.is_zero() {
            sleep(due.min(rest).min(periods.look)).await;
            continue;
        }
        let answer = timeout(rest, renew()).await;
        asked = (now(), Instant::now());
        match answer {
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
    failure.map_or_else(|| anyhow!(LOST), |e| e.context(LOST))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const LEASE: i64 = 900;

    /// Hold a lease for `minutes` of work on the paused clock. `renews` says which renewals
    /// the broker confirms, by their number. Returns how many were sent, how long all took
    /// and the outcome.
    async fn held(minutes: u64, renews: fn(u32) -> bool) -> (u32, Duration, Result<()>) {
        held_across(0, minutes, renews).await
    }

    /// As [`held`], with a clock that jumps by `jump` seconds after the first minute, while
    /// no timer runs.
    async fn held_across(
        jump: i64,
        minutes: u64,
        renews: fn(u32) -> bool,
    ) -> (u32, Duration, Result<()>) {
        let start = Instant::now();
        let now = || {
            let awake = i64::try_from(start.elapsed().as_secs()).unwrap();
            awake + if awake >= 60 { jump } else { 0 }
        };
        let sent = Cell::new(0);
        let renew = async || {
            sent.set(sent.get() + 1);
            anyhow::ensure!(renews(sent.get()), "no route");
            Ok(Registered {
                cloudflare_account: None,
                origin: "https://cluster.invalid".to_owned(),
                end_before: now() + LEASE,
                tailnet: None,
                credential: None,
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
    async fn a_launch_outlives_the_sleep_of_its_computer_and_a_clock_set_back() {
        // Eleven minutes of sleep leave three of the lease: it renews at once, and then as
        // usual. An hour back does not put the next renewal off by an hour.
        for (jump, renewals) in [(660, 4), (-3600, 3)] {
            let (sent, _, done) = held_across(jump, 17, |_| true).await;
            done.unwrap();
            assert_eq!(sent, renewals, "{jump}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_launch_ends_with_the_lease_that_was_confirmed_last() {
        let (_, took, done) = held(60, |n| n == 1).await;
        assert!(format!("{:#}", done.unwrap_err()).contains("no route"));
        // Renewed once, after five minutes, for fifteen.
        assert_eq!(took, Duration::from_mins(20));
    }
}
