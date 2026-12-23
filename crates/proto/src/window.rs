//! The access window: how long a grant lasts.

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ParseError;

/// A grant duration in whole minutes, from 1 minute through 365 days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Window(u32);

impl Window {
    /// Shortest grant window.
    pub const MIN: Self = Self(1);
    /// Longest grant window.
    pub const MAX: Self = Self(365 * 24 * 60);

    /// 15 minutes.
    pub const M15: Self = Self(15);
    /// 30 minutes.
    pub const M30: Self = Self(30);
    /// 1 hour.
    pub const H1: Self = Self(60);
    /// 4 hours.
    pub const H4: Self = Self(4 * 60);
    /// 1 day.
    pub const D1: Self = Self(24 * 60);
    /// 7 days.
    pub const D7: Self = Self(7 * 24 * 60);
    /// 30 days.
    pub const D30: Self = Self(30 * 24 * 60);
    /// 90 days.
    pub const D90: Self = Self(90 * 24 * 60);

    /// Read a stored window in seconds, checking range and precision.
    ///
    /// # Errors
    /// The seconds are outside the supported range or contain a partial minute.
    pub fn from_secs(secs: i64) -> Result<Self, ParseError> {
        if secs < 60 || secs.unsigned_abs() > Self::MAX.secs() || secs % 60 != 0 {
            return Err(invalid());
        }
        u32::try_from(secs / 60).map(Self).map_err(|_| invalid())
    }

    /// Length of the window in seconds.
    #[must_use]
    pub const fn secs(self) -> u64 {
        self.0 as u64 * 60
    }
}

fn invalid() -> ParseError {
    ParseError::new(
        "window",
        "use whole minutes from 1m to 365d (for example 15m, 2h30m or 7d)",
    )
}

impl FromStr for Window {
    type Err = ParseError;

    fn from_str(mut s: &str) -> Result<Self, Self::Err> {
        let mut total = 0_u32;
        let mut previous_unit = u32::MAX;
        while !s.is_empty() {
            let digits = s.bytes().take_while(u8::is_ascii_digit).count();
            let (amount, rest) = s.split_at_checked(digits).ok_or_else(invalid)?;
            let amount = amount.parse::<u32>().map_err(|_| invalid())?;
            let mut rest = rest.chars();
            let unit = match rest.next() {
                Some('d') => 24 * 60,
                Some('h') => 60,
                Some('m') => 1,
                _ => return Err(invalid()),
            };
            if unit >= previous_unit {
                return Err(invalid());
            }
            let minutes = amount.checked_mul(unit).ok_or_else(invalid)?;
            total = total.checked_add(minutes).ok_or_else(invalid)?;
            previous_unit = unit;
            s = rest.as_str();
        }
        if !(Self::MIN.0..=Self::MAX.0).contains(&total) {
            return Err(invalid());
        }
        Ok(Self(total))
    }
}

impl Display for Window {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let days = self.0 / (24 * 60);
        let hours = self.0 / 60 % 24;
        let minutes = self.0 % 60;
        for (amount, unit) in [(days, 'd'), (hours, 'h'), (minutes, 'm')] {
            if amount != 0 {
                write!(f, "{amount}{unit}")?;
            }
        }
        Ok(())
    }
}

impl Serialize for Window {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Window {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
