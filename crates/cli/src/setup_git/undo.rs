//! `warden setup git --undo`.

use anyhow::Result;

use super::included::Included;
use super::state::{NAMES, SHARED, Setting, State};
use super::{FORMAT, PROGRAM, SIGN_COMMITS};
use crate::doctor::github::{Entry, is_in, places, signing_entries};
use crate::doctor::signing::{covers, in_force, is_wardens_program, signs_commits};
use crate::git_settings::{Scope, ensure_exists, ensure_readable, left_elsewhere, quoted};
use crate::setup_github::shell_quote;

/// Take out of the file of `scope` what [`run`](super::run) wrote there, and put back what
/// it replaced, as it recorded. A setting changed since is left as it is. So are
/// `gpg.format` and `commit.gpgsign` where someone chose a signer of their own in that file
/// since, which would otherwise silently stop signing. No other file has a say; those that
/// this one includes are only named.
///
/// An older version of warden kept no record. It wrote all four settings, so those with
/// the only value it ever gave them go, but the key, which could be anyone's, stays. What
/// they replaced is lost, which the last line says.
///
/// # Errors
/// Outside a repository when `scope` is one's, or if git cannot read that file, nothing is
/// changed. If git refuses a change, the message says so, and running this again does the
/// rest.
pub fn undo(scope: Scope) -> Result<()> {
    ensure_exists(scope)?;
    ensure_readable(scope)?;
    let mut state = State::read(scope)?;
    // Only for what is said: a file that has no say here may be what cannot be read.
    let before = signing_entries(&[]);
    let is_set_up = state.is_set_up();
    let mut done = Done::default();
    if is_set_up {
        state.resume(scope)?;
        let older = state.is_older();
        let chosen = state.chosen_since().join(" and ");
        for setting in &mut state.settings {
            undo_setting(scope, setting, older, &chosen, &mut done)?;
        }
        state.remove_records(scope)?;
    }
    let read = before.and_then(|before| Ok((before, signing_entries(&[])?)));
    let is_elsewhere = match &read {
        Ok((before, found)) => say_what_is_elsewhere(scope, before, found),
        Err(why) => {
            println!("Could not check what git goes by now: {why}");
            false
        }
    };
    if !is_set_up {
        if !is_elsewhere {
            println!(
                "{} has no commit signing set up by warden: nothing to undo",
                scope.name()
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
    Included::look(scope).say(scope, &now(FORMAT), &now(SIGN_COMMITS));
    if !done.resets.is_empty() {
        println!(
            "To reset what was left for that signer to what it was before warden: {}",
            done.resets.join(" && ")
        );
    }
    let signs = read.map(|(before, found)| {
        if scope == Scope::Global {
            say_who_relied_on_global(&before, &found);
        }
        signs_commits(&covered(&found, scope))
    });
    say_what_signs(scope, signs.ok(), &done);
    Ok(())
}

/// What an undo did, for the end of what it says.
#[derive(Default)]
struct Done {
    /// The commands that reset what was left for another signer.
    resets: Vec<String>,
    /// What an older version wrote over something it did not record.
    lost: Vec<String>,
}

/// Undo one setting and say what became of it. `chosen` names the settings by which someone
/// chose another signer since, if any.
fn undo_setting(
    scope: Scope,
    setting: &mut Setting,
    older: bool,
    chosen: &str,
    done: &mut Done,
) -> Result<()> {
    let name = setting.name;
    if setting.record.is_none() && !older {
        return Ok(());
    }
    let written = match name {
        FORMAT => Some("ssh"),
        SIGN_COMMITS => Some("true"),
        _ => None,
    };
    let undone = setting.undone(written.filter(|_| older));
    let replaced = &setting.record.replaced.values;
    let left = match undone {
        Some(undone)
            if undone != setting.values && !chosen.is_empty() && SHARED.contains(&name) =>
        {
            done.resets.extend(reset_commands(scope, name, &undone));
            format!("for the signer in {chosen}, which is neither warden's nor what setup recorded")
        }
        Some(undone) => {
            if undone == setting.values {
                if undone.is_empty() {
                    println!("{name}: already gone");
                } else {
                    let values = quoted(&undone);
                    println!("{name}: left as {values}, as it was before warden");
                }
            } else if undone.is_empty() {
                println!("{name}: removed");
            } else {
                println!(
                    "{name}: warden's was removed, and it is {} again",
                    quoted(&undone)
                );
            }
            if setting.is_unknown() && undone != setting.values {
                done.lost
                    .push(format!("{name} {}", quoted(&setting.values)));
            }
            setting
                .record
                .put_back(scope, name, &setting.values, &undone)?;
            setting.values = undone;
            return setting.record.set_undone(scope, name);
        }
        None if setting.record.is_none() => {
            "as an older version of warden did not record whether it wrote it".to_owned()
        }
        None => "as it was changed since warden was set up".to_owned(),
    };
    if setting.values.is_empty() {
        println!("{name}: already gone");
    } else {
        println!("{name}: left as {}, {left}", quoted(&setting.values));
    }
    if !replaced.is_empty() {
        println!("{name}: was {} before warden", quoted(replaced));
    }
    setting.record.set_undone(scope, name)
}

/// The commands that make `wanted` the values of `name` in `scope`.
fn reset_commands(scope: Scope, name: &str, wanted: &[String]) -> Vec<String> {
    let git = format!("git config {}", scope.flag());
    if wanted.is_empty() {
        return vec![format!("{git} --unset-all {name}")];
    }
    let commands = wanted.iter().enumerate().map(|(at, value)| {
        let action = if at == 0 { "--replace-all" } else { "--add" };
        // Escaped, as anything may be in the file. Git takes only plain words for these.
        let value = shell_quote(&value.escape_debug().to_string());
        format!("{git} {action} {name} {value}")
    });
    commands.collect()
}

/// Name warden's program where git still reads one from another file than that of `scope`,
/// if it does. It read `before`, and now `found`.
fn say_what_is_elsewhere(scope: Scope, before: &[Entry], found: &[Entry]) -> bool {
    let elsewhere: Vec<&Entry> = found
        .iter()
        .filter(|entry| entry.key == PROGRAM && is_in(entry, scope))
        // By the record that was there before: it is gone from this file.
        .filter(|entry| is_wardens_program(before, &entry.value))
        .collect();
    if elsewhere.is_empty() {
        return false;
    }
    println!("{}", left_elsewhere(scope, &places(&elsewhere)));
    true
}

/// Say which repositories may have signed with a signer of their own by settings that a
/// global undo took away. Git read `before`, and now `after`.
fn say_who_relied_on_global(before: &[Entry], after: &[Entry]) {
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
        println!(
            "This repository names its own signer, {}, but relied on the global {}, which this \
             changed. Set what it needs in its own configuration, or git no longer signs every \
             commit here with it",
            places(&own),
            gone.join(" and ")
        );
    }
    let signed = |found: &[Entry]| signs_commits(&covered(found, Scope::Global));
    if signed(before) && !signed(after) {
        println!(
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

/// End an undo of `scope` with whether git still is to sign every commit, which `signs`
/// says if it is known, and with what an older version had set up and is now lost.
fn say_what_signs(scope: Scope, signs: Option<bool>, done: &Done) {
    let (place, except) = match scope {
        Scope::Global => (
            "",
            ", except in a repository whose own configuration says otherwise",
        ),
        Scope::Local => (" here", ""),
    };
    match signs {
        Some(true) => println!(
            "{SIGN_COMMITS} is still on{place}: git signs every commit by the settings that are \
             left{except}, and commits fail where those cannot sign"
        ),
        Some(false) if done.lost.is_empty() => {
            println!("Git no longer signs every commit{place}{except}");
        }
        _ => {}
    }
    if !done.lost.is_empty() {
        let unsigned = if signs == Some(false) {
            format!("Commits{place} are now unsigned{except}. ")
        } else {
            String::new()
        };
        println!(
            "An older version of warden set this up, and what it replaced was not recorded, so it \
             could not be put back. {unsigned}Removed: {}. If you signed commits over SSH before \
             warden, set all four again: {}.",
            done.lost.join(", "),
            NAMES.join(", ")
        );
    }
}
