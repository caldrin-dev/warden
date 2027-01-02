//! The launcher's own limit on open files. `lsof`, which inspects every connection of a tool,
//! first goes through each descriptor number below the limit that it inherits. That can be a
//! million, and takes longer than the inspection. So the launcher lowers its own limit, and
//! the tool gets back the one that the launcher was started with.

use std::{fmt, str::FromStr, sync::OnceLock};

use anyhow::{Context as _, Result, ensure};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

#[cfg(test)]
mod tests;

/// The most that the launcher keeps for itself. It serves a few connections at a time.
const OWN: u64 = 4096;

const UNLIMITED: &str = "unlimited";

/// A soft limit on open files. `None` is no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SoftLimit(Option<u64>);

impl SoftLimit {
    fn current() -> Self {
        Self(getrlimit(Resource::Nofile).current)
    }

    /// This limit, or that of the launcher if it is lower.
    fn lowered(self) -> Self {
        Self(Some(self.0.map_or(OWN, |limit| limit.min(OWN))))
    }

    /// Make this the soft limit of this process. The hard limit stays.
    ///
    /// # Errors
    /// If the system refuses it, or has another limit afterwards.
    pub(super) fn apply(self) -> Result<()> {
        let Rlimit { maximum, .. } = getrlimit(Resource::Nofile);
        let limit = Rlimit {
            current: self.0,
            maximum,
        };
        setrlimit(Resource::Nofile, limit).context("cannot set the limit on open files")?;
        ensure!(
            getrlimit(Resource::Nofile) == limit,
            "the system changed the limit on open files"
        );
        Ok(())
    }
}

/// Lower the limit of this process, and give the one that it was started with, also when it
/// was lowered before.
///
/// # Errors
/// If it cannot be lowered.
pub(super) fn lower() -> Result<SoftLimit> {
    static ORIGINAL: OnceLock<SoftLimit> = OnceLock::new();
    let original = *ORIGINAL.get_or_init(SoftLimit::current);
    original.lowered().apply()?;
    Ok(original)
}

impl fmt::Display for SoftLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(limit) => limit.fmt(f),
            None => f.write_str(UNLIMITED),
        }
    }
}

impl FromStr for SoftLimit {
    type Err = std::num::ParseIntError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == UNLIMITED {
            return Ok(Self(None));
        }
        text.parse().map(|limit| Self(Some(limit)))
    }
}
