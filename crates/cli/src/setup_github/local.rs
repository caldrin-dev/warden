//! `warden setup github --local`: the two git settings, in the current repository's
//! configuration only, which its worktrees share.
//!
//! Git's global configuration and `gh` are left alone, so other repositories keep
//! using the credentials they had. A `gh` wrapper on `PATH` would reach those as well,
//! so none is written: a `gh` here is given its token on the command.
//!
//! Helpers the repository already had are kept, before the empty value that makes git
//! ignore them, so [`undo`] has only warden's to remove.

use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, ensure};

use super::{
    HELPER_KEY, Scope, USE_HTTP_PATH_KEY, check_git, git_config, helper_program, helper_value,
    replace_helpers, set_helper, set_use_http_path, this_exe, values,
};

/// How to run `gh` without a wrapper. A failed `warden` stops it before `gh` runs, as
/// `gh` takes an empty `GH_TOKEN` for none and uses its own login.
pub const GH_WITH_TOKEN: &str = "token=$(warden github token) && GH_TOKEN=$token gh \u{2026}";

/// Set the current repository up.
///
/// # Errors
/// Outside a repository, or if this program cannot be located, nothing is changed. If
/// git refuses a value, the message says so; what was changed before stays changed.
pub fn run() -> Result<()> {
    ensure_repository()?;
    let (exe, notice) = this_exe()?;
    let kept = without_warden(&values(Scope::Local, HELPER_KEY)?);
    set_helper(Scope::Local, kept, &helper_value(&exe))?;
    set_use_http_path(&|_| {}, Scope::Local)?;
    if let Some(notice) = notice {
        println!("{notice}");
    }
    println!(
        "Changed only this repository's configuration, which its worktrees share. git's global \
         configuration and gh are as they were: run gh here as `{GH_WITH_TOKEN}`. To undo this: \
         warden setup github --local --undo"
    );
    Ok(())
}

/// Remove from the current repository's configuration what [`run`] wrote, by this or
/// another version of warden. Without a helper of warden's there, nothing changes.
///
/// # Errors
/// Outside a repository nothing is changed. If git refuses a change, the message says
/// so; what was removed before stays removed, and its old value was printed.
pub fn undo() -> Result<()> {
    ensure_repository()?;
    let old = values(Scope::Local, HELPER_KEY)?;
    let kept = without_warden(&old);
    if kept == old {
        println!(
            "This repository's configuration has no warden credential helper: nothing to undo"
        );
        return Ok(());
    }
    // The helper goes last: it is how a second run knows that there is work left.
    if !values(Scope::Local, USE_HTTP_PATH_KEY)?.is_empty() {
        check_git(
            &git_config(Scope::Local, &["--unset-all", USE_HTTP_PATH_KEY])?,
            &format!("--unset-all {USE_HTTP_PATH_KEY}"),
        )?;
        println!("{USE_HTTP_PATH_KEY}: removed");
    }
    replace_helpers(Scope::Local, &old, &kept)?;
    println!(
        "{HELPER_KEY}: warden's was removed. This repository uses the credentials that git's \
         other configuration names again."
    );
    Ok(())
}

/// Refuse outside a git repository, before anything is read or written.
fn ensure_repository() -> Result<()> {
    let out = Command::new("git")
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .context("cannot run git")?;
    ensure!(
        out.status.success(),
        "not in a git repository that git can use, so nothing was changed. Run this in the \
         repository to set up: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// `helpers` without those that run a warden, whatever its path, each with the empty
/// value right before it.
fn without_warden(helpers: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for helper in helpers {
        let warden = helper_program(helper).is_some_and(|program| {
            Path::new(&program)
                .file_name()
                .is_some_and(|name| name == "warden")
        });
        if !warden {
            kept.push(helper.clone());
        } else if kept.last().is_some_and(String::is_empty) {
            kept.pop();
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::without_warden;

    #[test]
    fn only_wardens_helpers_and_their_empty_values_go() {
        let ours = "!'/opt/bin/warden' git-credential";
        let older = "!/opt/homebrew/Cellar/warden/0.11.0/bin/warden git-credential";
        for (before, after) in [
            (&[][..], &[][..]),
            (&["", ours], &[]),
            (&["", older, "", ours], &[]),
            (&[ours], &[]),
            (&["store", "", ours], &["store"]),
            (&["", ours, "store"], &["store"]),
            (&["", "store", ours], &["", "store"]),
            (
                &["", "!'/opt/bin/other' git-credential"],
                &["", "!'/opt/bin/other' git-credential"],
            ),
        ] {
            let before: Vec<String> = before.iter().map(|&v| v.to_owned()).collect();
            assert_eq!(without_warden(&before), after, "{before:?}");
        }
    }
}
