//! `warden setup git --undo`.

use anyhow::Result;

use super::included::Included;
use super::state::{NAMES, SHARED, Setting, State};
use super::{FORMAT, PROGRAM, SIGN_COMMITS};
use crate::doctor::github::{Entry, is_in, places, signing_entries};
use crate::doctor::signing::{covers, in_force, is_wardens_program, signs_commits};
use crate::exe_path::stable_exe;
use crate::git_settings::{At, Scope, ensure_exists, ensure_readable, left_elsewhere, quoted, say};
use crate::setup_github::paste_quote;

/// Take out of the file of `at` what [`run`](super::run) wrote there, and put back what
/// it replaced, as it recorded. A setting changed since is left as it is. So are
/// `gpg.format` and `commit.gpgsign` where someone chose a signer of their own in that file
/// since the first setup, which would otherwise silently stop signing. No other file has a
/// say; those that this one includes are only named.
///
/// An older version of warden kept no record. It wrote all four settings, so those with
/// the only value it ever gave them go, but the key, which could be anyone's, stays. What
/// they replaced is lost, which the last line says.
///
/// # Errors
/// Outside a repository when `at` is one's, or if git cannot read that file, nothing is
/// changed. If git refuses a change, the message says so, and running this again does the
/// rest.
pub(crate) fn undo(at: At<'_>) -> Result<()> {
    let this = stable_exe().ok();
    undo_as(at, this.as_ref().and_then(|exe| exe.path.to_str()))
}

/// [`undo`], run by the program `this`, if its path is known.
pub(super) fn undo_as(at: At<'_>, this: Option<&str>) -> Result<()> {
    ensure_exists(at)?;
    ensure_readable(at)?;
    let mut state = State::open(at, this)?;
    // Only for what is said: a file that has no say here may be what cannot be read.
    let before = signing_entries(at.on, &[]);
    let is_set_up = state.is_set_up();
    let mut done = Done::default();
    if is_set_up {
        state.resume(at)?;
        state.adopt(at, None)?;
        let from_older = state.is_from_older();
        let chosen = state.chosen_since().join(" and ");
        for setting in &mut state.settings {
            undo_setting(at, setting, from_older, &chosen, &mut done)?;
        }
    }
    let read = before.and_then(|before| {
        // Without what this file includes.
        let own = signing_entries(at.on, &[at.scope.flag()])?;
        Ok((before, own, signing_entries(at.on, &[])?))
    });
    let is_elsewhere = match &read {
        Ok((before, own, found)) => say_what_is_elsewhere(at, before, own, found),
        Err(why) => {
            say!(at, "Could not check what git goes by now: {why}");
            false
        }
    };
    if !is_set_up {
        if !is_elsewhere {
            say!(
                at,
                "{} has no commit signing set up by warden: nothing to undo",
                at.scope.name()
            );
        }
        return Ok(());
    }
    let now = |name: &str| {
        let setting = state.settings.iter().find(|setting| setting.name == name);
        match setting {
            Some(setting) if !setting.values.is_empty() => quoted(&setting.values),
            _ => "unset".to_owned(),
        }
    };
    Included::look(at).say(at, &now(FORMAT), &now(SIGN_COMMITS));
    if !done.resets.is_empty() {
        let known = if done.is_part_unknown {
            ", as far as that was recorded"
        } else {
            ""
        };
        say!(
            at,
            "To reset what was left for that signer to what it was before warden{known}: {}",
            done.resets.join(" && ")
        );
    }
    let signs = read.map(|(before, _, found)| {
        if at.scope == Scope::Global {
            say_who_relied_on_global(at, &before, &found);
        }
        signs_commits(&covered(&found, at.scope))
    });
    say_what_signs(at, signs.ok(), &done);
    // Last, so that an undo killed before says all of this when it is run again.
    state.remove_records(at)
}

/// What an undo did, for the end of what it says.
#[derive(Default)]
struct Done {
    /// The commands that reset what was left for another signer.
    resets: Vec<String>,
    /// What an older version wrote over something it did not record.
    lost: Vec<String>,
    /// Whether that goes for one of the settings to reset.
    is_part_unknown: bool,
}

/// Undo one setting and say what became of it. `from_older` is whether an older version
/// wrote the settings at first, and `chosen` names those by which someone chose another
/// signer since, if any.
fn undo_setting(
    at: At<'_>,
    setting: &mut Setting,
    from_older: bool,
    chosen: &str,
    done: &mut Done,
) -> Result<()> {
    let name = setting.name;
    let replaced = &setting.record.replaced;
    let when = if replaced.since {
        "before setup ran again"
    } else {
        "before warden"
    };
    if setting.record.is_none() {
        if from_older && setting.record.is_gone() {
            say_left(
                at,
                setting,
                "as an older version of warden did not record whether it wrote it",
            );
        } else if setting.values != replaced.values {
            say_left(at, setting, "as no record says that warden wrote it");
            say_was(at, name, &replaced.values, when);
            if replaced.unknown {
                say!(
                    at,
                    "{name}: an older version of warden did not record what it was before"
                );
            }
        } else if replaced.unknown {
            // By an undo that was killed.
            done.lost.push(name.to_owned());
        }
        return Ok(());
    }
    let undone = setting.undone();
    // What someone set after the first setup is their own, also where setup ran over it.
    let is_kept = SHARED.contains(&name) && !chosen.is_empty() && !replaced.since;
    match undone {
        Some(undone) if is_kept && undone != setting.values => {
            say_left(
                at,
                setting,
                &format!(
                    "for the signer in {chosen}, which is not known to be warden's or from before \
                     it"
                ),
            );
            say_was(at, name, &replaced.values, when);
            done.is_part_unknown |= replaced.unknown;
            match reset_commands(at, name, &undone) {
                Some(commands) => done.resets.extend(commands),
                None => say!(
                    at,
                    "{name}: no command is given to reset it, as what it was is not safe to paste"
                ),
            }
            // The record stays, for an undo that finishes this one to say the same.
            return Ok(());
        }
        Some(undone) if undone == setting.values => {
            say_left(at, setting, &format!("as it was {when}"));
            if replaced.unknown {
                done.lost.push(name.to_owned());
            }
        }
        Some(undone) => {
            let old = std::mem::replace(&mut setting.values, undone);
            let record = &mut setting.record;
            record.put_back(at, name, &old, &setting.values)?;
            if setting.values.is_empty() {
                say!(at, "{name}: removed");
            } else {
                let values = quoted(&setting.values);
                say!(at, "{name}: warden's was removed, and it is {values} again");
            }
            if record.replaced.unknown {
                done.lost.push(format!("{name} {}", quoted(&old)));
            }
        }
        None => {
            say_left(at, setting, "as it was changed since warden was set up");
            say_was(at, name, &replaced.values, when);
        }
    }
    setting.record.set_undone(at, name)
}

/// Say that `setting` stays as it is, and `why`.
fn say_left(at: At<'_>, setting: &Setting, why: &str) {
    let name = setting.name;
    if setting.values.is_empty() {
        say!(at, "{name}: already gone");
    } else {
        say!(at, "{name}: left as {}, {why}", quoted(&setting.values));
    }
}

/// Say what `name` was at the time that `when` says, if it was anything.
fn say_was(at: At<'_>, name: &str, values: &[String], when: &str) {
    if !values.is_empty() {
        say!(at, "{name}: was {} {when}", quoted(values));
    }
}

/// The commands that make `wanted` the values of `name` in `at`, or `None` if one of them
/// is not safe to paste.
fn reset_commands(at: At<'_>, name: &str, wanted: &[String]) -> Option<Vec<String>> {
    let git = format!("git config {}", at.scope.flag());
    if wanted.is_empty() {
        return Some(vec![format!("{git} --unset-all {name}")]);
    }
    let commands = wanted.iter().enumerate().map(|(at, value)| {
        let action = if at == 0 { "--replace-all" } else { "--add" };
        Some(format!("{git} {action} {name} {}", paste_quote(value)?))
    });
    commands.collect()
}

/// Name warden's program where git still reads one from another file than that of `at`,
/// if it does. It read `before`, and now `found`, of which `own` is in the file of `at`:
/// what an undo leaves there is not warden's.
fn say_what_is_elsewhere(at: At<'_>, before: &[Entry], own: &[Entry], found: &[Entry]) -> bool {
    let elsewhere: Vec<&Entry> = found
        .iter()
        .filter(|entry| entry.key == PROGRAM && is_in(entry, at.scope))
        .filter(|entry| own.iter().all(|own| own.origin != entry.origin))
        // By the record that was there before: it is gone from this file.
        .filter(|entry| is_wardens_program(before, &entry.value))
        .collect();
    if elsewhere.is_empty() {
        return false;
    }
    say!(at, "{}", left_elsewhere(at.scope, &places(&elsewhere)));
    true
}

/// Say which repositories may have signed with a signer of their own by settings that a
/// global undo took away. Git read `before`, and now `after`.
fn say_who_relied_on_global(at: At<'_>, before: &[Entry], after: &[Entry]) {
    let own: Vec<&Entry> = [PROGRAM, FORMAT]
        .into_iter()
        .filter_map(|name| in_force(before, name))
        .filter(|entry| entry.source.is_repository())
        .filter(|entry| entry.value != "ssh" && !is_wardens_program(before, &entry.value))
        .collect();
    let value = |found, name| in_force(found, name).map(|entry: &Entry| entry.value.clone());
    let gone: Vec<&str> = SHARED
        .into_iter()
        .filter(|name| value(before, name) != value(after, name))
        .collect();
    if !own.is_empty() && !gone.is_empty() && signs_commits(before) {
        say!(
            at,
            "This repository names its own signer, {}, but relied on the global {}, which this \
             changed. Set what it needs in its own configuration, or git no longer signs every \
             commit here with it",
            places(&own),
            gone.join(" and ")
        );
    }
    let signed = |found: &[Entry]| signs_commits(&covered(found, Scope::Global));
    if signed(before) && !signed(after) {
        say!(
            at,
            "A repository whose own configuration names another signer, but not commit.gpgsign, no \
             longer signs every commit. To check, run `git config --get commit.gpgsign` there: \
             unless it says true, set gpg.format and commit.gpgsign in that repository"
        );
    }
}

/// Those of `found`, all that git reads here, that an undo of `scope` is about.
fn covered(found: &[Entry], scope: Scope) -> Vec<Entry> {
    let covered = found.iter().filter(|entry| covers(scope, entry));
    covered.cloned().collect()
}

/// End an undo of `at` with whether git still is to sign every commit, which `signs`
/// says if it is known, and with what an older version had set up and is now lost.
fn say_what_signs(at: At<'_>, signs: Option<bool>, done: &Done) {
    let (place, except) = match at.scope {
        Scope::Global => (
            "",
            ", except in a repository whose own configuration says otherwise",
        ),
        Scope::Local => (" here", ""),
    };
    match signs {
        Some(true) => say!(
            at,
            "{SIGN_COMMITS} is still on{place}: git signs every commit by the settings that are \
             left{except}, and commits fail where those cannot sign"
        ),
        Some(false) if done.lost.is_empty() => {
            say!(at, "Git no longer signs every commit{place}{except}");
        }
        _ => {}
    }
    if !done.lost.is_empty() {
        let unsigned = if signs == Some(false) {
            format!("Commits{place} are now unsigned{except}. ")
        } else {
            String::new()
        };
        say!(
            at,
            "An older version of warden set this up, and what it replaced was not recorded, so it \
             could not be put back. {unsigned}Removed: {}. If you signed commits over SSH before \
             warden, set all four again: {}.",
            done.lost.join(", "),
            NAMES.join(", ")
        );
    }
}
