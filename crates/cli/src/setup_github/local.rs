//! `warden setup github --local`: the two git settings, in the current repository's
//! configuration only, which its worktrees share.
//!
//! Git's global configuration and `gh` are left alone, so other repositories keep
//! using the credentials they had. A `gh` wrapper on `PATH` would reach those as well,
//! so none is written: a `gh` here is given its token on the command.
//!
//! Helpers the repository already had are kept, before the empty value that makes git
//! ignore them, and so is its own `useHttpPath`, before warden's, which git goes by: so
//! [`undo`] has only warden's to remove.
//!
//! Git's configuration cannot take all that in one write. Warden's `useHttpPath` is
//! therefore written before the helper and removed after it: whenever a helper that setup
//! wrote is there, the last `true` is warden's, and removing it never takes the
//! repository's own. The limit is a command killed in between. It can leave warden's
//! `true`, or the empty helper value, without warden's helper: nothing tells them from the
//! repository's own, so a later setup keeps them and a later undo leaves them, saying so.
//! Killed while it moves both settings to the end of the file, or while it replaces several
//! values, it can also lose those it kept, which it prints before it removes them.

use std::path::Path;
use std::process::Command;
use warden_broker_proto::output::println;

use anyhow::{Context as _, Result, ensure};

use super::{
    HELPER_KEY, Scope, USE_HTTP_PATH_KEY, add_value, ensure_in_force, helper_program, helper_value,
    replace_values, set_helper, this_exe, use_http_path_values, values,
};

/// How to run `gh` without a wrapper. A failed `warden` stops it before `gh` runs, as
/// `gh` takes an empty `GH_TOKEN` for none and uses its own login.
pub const GH_WITH_TOKEN: &str = "token=$(warden github token) && GH_TOKEN=$token gh \u{2026}";

/// Set the current repository up.
///
/// # Errors
/// Outside a repository, or if this program cannot be located, nothing is changed. If
/// git refuses a value, the message says so; what was changed before stays changed. If
/// another entry of git's configuration keeps it from asking warden alone, everything is
/// written and the message names the entry.
pub fn run() -> Result<()> {
    ensure_repository()?;
    let (exe, notice) = this_exe()?;
    let old = values(Scope::Local, HELPER_KEY)?;
    let use_http_path =
        use_http_path_values(&|_| {}, Scope::Local).context("nothing was changed")?;
    let kept = without_warden(&old);
    let again = kept != old;
    // In this order, so that the helper is never there without warden's `useHttpPath`.
    add_use_http_path(&use_http_path, again)?;
    set_helper(Scope::Local, kept, &helper_value(&exe))?;
    if let Some(notice) = notice {
        println!("{notice}");
    }
    println!(
        "Changed only this repository's configuration, which its worktrees share. git's global \
         configuration and gh are as they were: run gh here as `{GH_WITH_TOKEN}`. To undo this: \
         warden setup github --local --undo"
    );
    ensure_in_force(Scope::Local)
}

/// Add warden's `true` after `old`, the repository's own values of [`USE_HTTP_PATH_KEY`]:
/// git goes by the last one, and [`undo`] leaves the others. `again` is whether warden was
/// set up here before, when a `true` in the last place is already its own.
fn add_use_http_path(old: &[String], again: bool) -> Result<()> {
    if again && old.last().is_some_and(|last| last == "true") {
        println!("{USE_HTTP_PATH_KEY}: already set");
        return Ok(());
    }
    add_value(Scope::Local, USE_HTTP_PATH_KEY, "true")?;
    match old.last() {
        Some(last) => println!(
            "{USE_HTTP_PATH_KEY} = true (it was {last} in this repository, which is kept before \
             it and which --undo puts back in force)"
        ),
        None => println!("{USE_HTTP_PATH_KEY} = true"),
    }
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
    let old_paths = use_http_path_values(&|_| {}, Scope::Local).context("nothing was changed")?;
    let kept = without_warden(&old);
    if kept == old {
        println!(
            "This repository's configuration has no warden credential helper: nothing to undo"
        );
        let mut unsure = Vec::new();
        if kept.last().is_some_and(String::is_empty) {
            unsure.push(format!("an empty {HELPER_KEY}"));
        }
        if old_paths.last().is_some_and(|last| last == "true") {
            unsure.push(format!("{USE_HTTP_PATH_KEY} = true"));
        }
        if !unsure.is_empty() {
            println!(
                "Left there, as it may be the repository's own: {}. A setup or an undo that was \
                 interrupted can leave warden's the same way",
                unsure.join(", ")
            );
        }
        return Ok(());
    }
    // The helper goes first: without it nothing is taken for warden's any more.
    replace_values(Scope::Local, HELPER_KEY, &old, &kept)?;
    println!(
        "{HELPER_KEY}: warden's was removed. This repository uses the credentials that git's \
         other configuration names again."
    );
    // Warden's is the last `true`; the others were the repository's own.
    if let Some(ours) = old_paths.iter().rposition(|value| value == "true") {
        let mut paths = old_paths.clone();
        paths.remove(ours);
        replace_values(Scope::Local, USE_HTTP_PATH_KEY, &old_paths, &paths)?;
        match paths.last() {
            Some(own) => println!("{USE_HTTP_PATH_KEY} = {own}, as before warden was set up"),
            None => println!("{USE_HTTP_PATH_KEY}: removed"),
        }
    }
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
