//! `warden setup github --local`: the two git settings, in the current repository's
//! configuration only, which its worktrees share.
//!
//! Git's global configuration and `gh` are left alone, so other repositories keep
//! using the credentials they had. A `gh` wrapper on `PATH` would reach those as well,
//! so none is written: a `gh` here is given its token on the command.

use anyhow::Result;

use super::{settings, this_exe};
use crate::git_settings::{At, Scope, ensure_exists, say};

#[cfg(test)]
mod tests;

/// How to run `gh` without a wrapper. A failed `warden` stops it before `gh` runs, as
/// `gh` takes an empty `GH_TOKEN` for none and uses its own login.
pub(crate) const GH_WITH_TOKEN: &str =
    "token=$(warden github token) && GH_TOKEN=$token gh \u{2026}";

/// Set the current repository up.
///
/// # Errors
/// Outside a repository, or if this program cannot be located, nothing is changed. If
/// git refuses a value, the message says so; what was changed before stays changed. If
/// another entry of git's configuration keeps it from asking warden alone, everything is
/// written and the message names the entry.
pub(crate) fn run() -> Result<()> {
    let at = At::here(Scope::Local);
    ensure_exists(at)?;
    let (exe, notice) = this_exe()?;
    write(at, &exe, notice.as_deref())
}

/// Have the repository of `at` use the warden at `exe`, and say `notice` with the rest.
fn write(at: At<'_>, exe: &str, notice: Option<&str>) -> Result<()> {
    settings::write(at, exe)?;
    if let Some(notice) = notice {
        say!(at, "{notice}");
    }
    say!(
        at,
        "Changed only this repository's configuration, which its worktrees share. git's global \
         configuration and gh are as they were: run gh here as `{GH_WITH_TOKEN}`. To undo this: \
         warden setup github --local --undo"
    );
    settings::ensure_in_force(at)
}
