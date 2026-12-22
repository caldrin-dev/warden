//! How many times each agent may do something in a period of time, counted in memory:
//! for what costs the broker or GitHub work and stores nothing. A restart resets the
//! counts, which an agent cannot cause.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use warden_broker_proto::AgentName;

/// Counts what each agent takes in its current period, which begins with the first
/// thing it takes. An agent can so take up to twice the limit around the end of one.
#[derive(Debug)]
pub(crate) struct AgentPeriods {
    max: u32,
    secs: u32,
    /// Per agent, when its current period began and what it took in it.
    taken: Mutex<HashMap<AgentName, (i64, u32)>>,
}

impl AgentPeriods {
    /// At most `max` per agent in `secs` seconds.
    pub(crate) fn new(max: u32, secs: u32) -> Self {
        Self {
            max,
            secs,
            taken: Mutex::default(),
        }
    }

    /// Take one for `agent` at `now`.
    ///
    /// # Errors
    /// The seconds until its next period, if it has none left. Nothing is taken then.
    pub(crate) fn take(&self, agent: &AgentName, now: i64) -> Result<(), u32> {
        // No step leaves the map half-written, so a panic elsewhere while the lock was
        // held cannot have either.
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        // Periods that are over go, so that the map holds only agents active now. So do
        // those dated after now: the clock was set back.
        let secs = i64::from(self.secs);
        taken.retain(|_, (began, _)| (0..secs).contains(&now.saturating_sub(*began)));
        let (began, count) = taken.entry(agent.clone()).or_insert((now, 0));
        if *count >= self.max {
            let left = secs.saturating_sub(now.saturating_sub(*began));
            return Err(u32::try_from(left).unwrap_or(self.secs));
        }
        *count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn each_agent_has_its_own_period_and_is_told_when_the_next_begins() {
        let periods = AgentPeriods::new(2, 60);
        let agent = |name: &str| AgentName::try_from(name.to_owned()).unwrap();
        let (bot, other) = (agent("bot"), agent("other"));
        assert_eq!(periods.take(&bot, NOW), Ok(()));
        assert_eq!(periods.take(&bot, NOW + 10), Ok(()));
        assert_eq!(periods.take(&bot, NOW + 10), Err(50));
        assert_eq!(periods.take(&bot, NOW + 59), Err(1));
        assert_eq!(periods.take(&other, NOW + 59), Ok(()));
        // A refusal does not put the next period off, and one that is over leaves
        // nothing behind.
        assert_eq!(periods.take(&other, NOW + 60), Ok(()));
        assert_eq!(periods.taken.lock().unwrap().len(), 1);
        assert_eq!(periods.take(&bot, NOW + 60), Ok(()));
    }

    #[test]
    fn a_clock_set_back_does_not_prolong_a_period() {
        let periods = AgentPeriods::new(1, 60);
        let bot = AgentName::try_from("bot".to_owned()).unwrap();
        assert_eq!(periods.take(&bot, NOW), Ok(()));
        assert_eq!(periods.take(&bot, NOW - 3600), Ok(()));
        assert_eq!(periods.take(&bot, NOW - 3600), Err(60));
    }
}
