//! The two git settings of `warden setup github`, in the global configuration or the
//! current repository's: writing them, checking that git goes by them and removing them.
//!
//! Helpers that were already there are kept, before the empty value that makes git ignore
//! them, and so is `useHttpPath`, before warden's, which git goes by: so [`undo`] has only
//! warden's to remove.
//!
//! Git's configuration cannot take all that in one write. Warden's `useHttpPath` is
//! therefore written before the helper and removed after it: whenever a helper that setup
//! wrote is there, the last `true` is warden's, and removing it never takes anyone else's.
//! The limit is a command killed in between. It can leave warden's `true`, or the empty
//! helper value, without warden's helper: nothing tells them from someone's own, so a later
//! setup keeps them and a later undo leaves them, saying so. Killed while it moves both
//! settings to the end of the file, or while it replaces several values, it can also lose
//! those it kept, which it prints before it removes them.

use anyhow::{Context as _, Result, anyhow, ensure};

use super::{HELPER_KEY, USE_HTTP_PATH_KEY, helper_program, helper_value};
use crate::doctor::github::{Entry, in_the_way, is_in, leftover_action, places, wardens_helpers};
use crate::git_settings::{
    At, Scope, add_value, already_bools, bool_values, ensure_exists, ensure_readable, is_warden,
    left_elsewhere, matching, replace_values, say,
};

/// Have git ask the warden at `exe` alone, and send it the repository.
///
/// # Errors
/// If git cannot read the settings, nothing is changed. If it refuses a value, the message
/// says so; what was changed before stays changed.
pub(super) fn write(at: At<'_>, exe: &str) -> Result<()> {
    let (old, paths) = read(at).context("nothing was changed")?;
    let kept = without_warden(&old);
    let again = kept != old;
    // In this order, so that the helper is never there without warden's `useHttpPath`.
    add_use_http_path(at, &paths, again)?;
    set_helper(at, &old, kept, &helper_value(exe))
}

/// The values in `at` of [`HELPER_KEY`], and of [`USE_HTTP_PATH_KEY`] as booleans.
fn read(at: At<'_>) -> Result<(Vec<String>, Vec<String>)> {
    let entries = matching(
        at,
        r"^credential\.https://github\.com\.(helper|usehttppath)$",
    )?;
    let (helpers, paths): (Vec<_>, Vec<_>) =
        entries.into_iter().partition(|(key, _)| key == HELPER_KEY);
    let helpers = helpers.into_iter().map(|(_, value)| value).collect();
    let paths = match already_bools(paths.iter().map(|(_, value)| value.as_str())) {
        Some(paths) => paths,
        None => bool_values(at, USE_HTTP_PATH_KEY)?,
    };
    Ok((helpers, paths))
}

/// Add warden's `true` after `old`, the values of [`USE_HTTP_PATH_KEY`] in `at`: git
/// goes by the last one, and [`undo`] leaves the others. `again` is whether warden was set
/// up here before, when a `true` in the last place is already its own.
fn add_use_http_path(at: At<'_>, old: &[String], again: bool) -> Result<()> {
    if again && old.last().is_some_and(|last| last == "true") {
        say!(at, "{USE_HTTP_PATH_KEY}: already set");
        return Ok(());
    }
    add_value(at, USE_HTTP_PATH_KEY, "true")?;
    match old.last() {
        Some(last) => say!(
            at,
            "{USE_HTTP_PATH_KEY} = true (it was {last} there, which is kept before it and which \
             --undo puts back in force)"
        ),
        None => say!(at, "{USE_HTTP_PATH_KEY} = true"),
    }
    Ok(())
}

/// Make [`HELPER_KEY`] in `at`, now `old`, exactly `before`, then an empty value, then
/// `helper`, saying what changed. The empty value makes git ignore those of `before`.
fn set_helper(at: At<'_>, old: &[String], before: Vec<String>, helper: &str) -> Result<()> {
    let mut wanted = before;
    wanted.extend([String::new(), helper.to_owned()]);
    if old == wanted {
        say!(at, "{HELPER_KEY}: already set");
        return Ok(());
    }
    replace_values(at, HELPER_KEY, old, &wanted)?;
    say!(
        at,
        "{HELPER_KEY} = \"\" (git consults no helper configured before it for GitHub)"
    );
    say!(at, "{HELPER_KEY} = {helper}");
    Ok(())
}

/// Refuse to call a setup done that git does not follow, now that `at` is written. An
/// entry that git reads after warden's still has its say, and may serve other hosts, so
/// setup does not touch it: it moves its own settings after it where it can.
pub(super) fn ensure_in_force(at: At<'_>) -> Result<()> {
    let check = || {
        in_the_way(at)
            .map_err(|reason| anyhow!("the settings were written, but not checked: {reason}"))
    };
    let mut left = check()?;
    if left.iter().any(|entry| is_in(entry, at.scope)) {
        write_again_at_the_end(at)?;
        left = check()?;
        if !left.iter().any(|entry| is_in(entry, at.scope)) {
            say!(
                at,
                "{HELPER_KEY} and {USE_HTTP_PATH_KEY}: moved to the end of the file, as git goes \
                 by what it reads last"
            );
        }
    }
    ensure!(
        left.is_empty(),
        "the settings above were written, but git does not take its GitHub credential from this \
         warden alone. {}",
        leftover_action(&left, at.scope)
    );
    Ok(())
}

/// Remove both settings from `at` and add them again with the same values. Git drops a
/// section left empty and adds a new one at the end of the file, but keeps one that holds
/// another setting or a comment where it is. The helper is never there without
/// `useHttpPath`, as [`undo`] relies on.
fn write_again_at_the_end(at: At<'_>) -> Result<()> {
    let (helpers, paths) = read(at)?;
    for (key, values) in [(HELPER_KEY, &helpers), (USE_HTTP_PATH_KEY, &paths)] {
        replace_values(at, key, values, &[])?;
    }
    for (key, values) in [(USE_HTTP_PATH_KEY, &paths), (HELPER_KEY, &helpers)] {
        for value in values {
            add_value(at, key, value)?;
        }
    }
    Ok(())
}

/// Remove from `at` what setup wrote there, by this or another version of warden. Without
/// a helper of warden's there, nothing changes.
///
/// # Errors
/// Outside a repository when `at` is one's, or if git cannot read the settings, nothing
/// is changed. If git refuses a change, the message says so; what was removed before stays
/// removed, and its old value was printed.
pub(crate) fn undo(at: At<'_>) -> Result<()> {
    ensure_exists(at)?;
    ensure_readable(at)?;
    let (old, old_paths) = read(at).context("nothing was changed")?;
    let kept = without_warden(&old);
    let is_set_up = kept != old;
    if is_set_up {
        remove(at, &old, &kept, &old_paths)?;
    }
    let elsewhere = wardens_helpers(at).map_err(|reason| {
        let done = if is_set_up {
            "undone"
        } else {
            "nothing to undo"
        };
        anyhow!("{done}, but git's configuration was not checked: {reason}")
    })?;
    if !elsewhere.is_empty() {
        let elsewhere: Vec<&Entry> = elsewhere.iter().collect();
        say!(at, "{}", left_elsewhere(at.scope, &places(&elsewhere)));
    } else if !is_set_up {
        say!(
            at,
            "{} has no warden credential helper: nothing to undo",
            at.scope.name()
        );
    }
    if !is_set_up {
        say_unsure(at, &old, &old_paths);
    }
    Ok(())
}

/// Leave of the helpers `old` in `at` only `kept`, and of the values of `useHttpPath`,
/// `old_paths`, all but warden's.
fn remove(at: At<'_>, old: &[String], kept: &[String], old_paths: &[String]) -> Result<()> {
    // The helper goes first: without it nothing is taken for warden's any more.
    replace_values(at, HELPER_KEY, old, kept)?;
    say!(
        at,
        "{HELPER_KEY}: warden's was removed. Git uses the credentials that the rest of its \
         configuration names again."
    );
    // Warden's is the last `true`; the others were there before.
    let mut paths = old_paths.to_vec();
    if let Some(ours) = old_paths.iter().rposition(|value| value == "true") {
        paths.remove(ours);
        replace_values(at, USE_HTTP_PATH_KEY, old_paths, &paths)?;
        match paths.last() {
            Some(own) => say!(at, "{USE_HTTP_PATH_KEY} = {own}, as without warden"),
            None => say!(at, "{USE_HTTP_PATH_KEY}: removed"),
        }
    }
    // An older version replaced both. Someone's own `true` is no different from warden's.
    let gone: Vec<&str> = [(HELPER_KEY, kept), (USE_HTTP_PATH_KEY, &paths)]
        .into_iter()
        .filter_map(|(key, left)| left.is_empty().then_some(key))
        .collect();
    if at.scope == Scope::Global && !gone.is_empty() {
        say!(
            at,
            "If warden 0.27 or older was set up here first, what it found there was not recorded: \
             set your own {} again if you had one.",
            gone.join(" and ")
        );
    }
    Ok(())
}

/// Say which of `helpers` and `paths`, left where warden's helper is not, may be warden's.
fn say_unsure(at: At<'_>, helpers: &[String], paths: &[String]) {
    let mut unsure = Vec::new();
    if helpers.last().is_some_and(String::is_empty) {
        unsure.push(format!("an empty {HELPER_KEY}"));
    }
    if paths.last().is_some_and(|last| last == "true") {
        unsure.push(format!("{USE_HTTP_PATH_KEY} = true"));
    }
    if !unsure.is_empty() {
        say!(
            at,
            "Left there, as it may be your own: {}. A setup or an undo that was interrupted can \
             leave warden's the same way",
            unsure.join(", ")
        );
    }
}

/// `helpers` without those that run a warden, whatever its path, each with the empty
/// value right before it.
fn without_warden(helpers: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for helper in helpers {
        if !helper_program(helper).is_some_and(|program| is_warden(&program)) {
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
