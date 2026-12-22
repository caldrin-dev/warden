//! `warden setup git`: make git sign commits through the broker.
//!
//! Sets four values in git's global configuration, or the repository's with
//! `--local`, and records there what it wrote and replaced, which [`undo`] goes by (see
//! [`record`]). It writes nothing else: no hook, no alias, no key.

mod reach;
mod record;
mod signers;

use std::process::Command;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use warden_broker_proto::commit_signing::NO_ACTIVE_GRANT;

use self::record::{Record, Replaced};
pub use self::record::{finished_key, wrote_key};
use self::signers::{Chosen, relied_on_global};
use crate::client::Client;
use crate::doctor::github::{Entry, is_in, places, signing_entries};
use crate::doctor::signing::{
    covers, is_wardens_program, later_action, not_in_force, own_choices, signs_commits,
};
pub use crate::git_settings::Scope;
use crate::git_settings::{
    bool_values, ensure_exists, ensure_readable, is_warden, left_elsewhere, matching, quoted,
    replace_values, set_values,
};

/// The setting for the kind of signature git makes.
pub const FORMAT: &str = "gpg.format";
/// The setting for the program git signs with.
pub const PROGRAM: &str = "gpg.ssh.program";
/// The setting for the key git signs with.
pub const KEY: &str = "user.signingkey";
/// The setting that has git sign every commit.
pub const SIGN_COMMITS: &str = "commit.gpgsign";

/// The settings, in the order they are written. The program is last, also when they are
/// undone: where it is a warden with a record, setup got to the end, so that a setting
/// without a record has been undone. Where it is one without a record, an older version
/// wrote all four.
const NAMES: [&str; 4] = [FORMAT, KEY, SIGN_COMMITS, PROGRAM];

/// What [`NAMES`] and their records match, in `git config --get-regexp`.
const PATTERN: &str = r"^(warden\..*|gpg\.format|user\.signingkey|gpg\.ssh\.program)$";

/// The values to set, as [`NAMES`]: what makes git call this program with the broker's
/// public key, for every commit.
fn settings(program: &str, public_key: &str) -> [(&'static str, String); 4] {
    [
        (FORMAT, "ssh".to_owned()),
        (KEY, format!("key::{public_key}")),
        (SIGN_COMMITS, "true".to_owned()),
        (PROGRAM, program.to_owned()),
    ]
}

/// One setting as it is in a configuration file.
struct Setting {
    name: &'static str,
    values: Vec<String>,
    record: Record,
}

impl Setting {
    /// Whether `value` is warden's. `older` is what an older version, which kept no
    /// record, is known to have written here.
    fn is_wardens(&self, value: &str, older: Option<&str>) -> bool {
        (self.name == PROGRAM && is_warden(value))
            || if self.record.is_none() {
                older == Some(value)
            } else {
                self.record.wrote.iter().any(|wrote| wrote == value)
            }
    }

    /// The values with what warden replaced in the place of its own, or `None` if none is
    /// warden's.
    fn undone(&self, older: Option<&str>) -> Option<Vec<String>> {
        let last = self
            .values
            .iter()
            .rposition(|value| self.is_wardens(value, older))?;
        // Recorded and not written yet, or someone's own that happens to fit.
        if self.values == self.record.replaced.values {
            return Some(self.values.clone());
        }
        let mut undone = Vec::new();
        for (at, value) in self.values.iter().enumerate() {
            if at == last {
                undone.extend(self.record.replaced.values.iter().cloned());
            } else if !self.is_wardens(value, older) {
                undone.push(value.clone());
            }
        }
        Some(undone)
    }

    /// Whether nothing says what was there before warden's value. Of a value of warden's
    /// without a record, only an older version can be the author.
    const fn is_unknown(&self) -> bool {
        self.record.is_none() || self.record.replaced.unknown
    }
}

/// The four settings in `scope`, read before any is changed.
fn read(scope: Scope) -> Result<Vec<Setting>> {
    let entries = matching(scope, PATTERN).context("nothing was changed")?;
    let mut sign_commits = Some(bool_values(scope, SIGN_COMMITS).context("nothing was changed")?);
    let settings = NAMES.into_iter().map(|name| Setting {
        name,
        values: if name == SIGN_COMMITS {
            sign_commits.take().unwrap_or_default()
        } else {
            let of_name = entries.iter().filter(|(key, _)| key == name);
            of_name.map(|(_, value)| value.clone()).collect()
        },
        record: Record::of(&entries, name),
    });
    Ok(settings.collect())
}

/// Whether an older version of warden, which kept no record, wrote `settings`.
fn is_older(settings: &[Setting]) -> bool {
    settings.iter().any(|setting| {
        setting.name == PROGRAM
            && setting.record.is_none()
            && setting.values.iter().any(|value| is_warden(value))
    })
}

/// Configure git for `client`'s broker, in `scope`.
///
/// # Errors
/// If the agent has no active grant or the broker no key, or git cannot read the settings,
/// nothing is changed. If git refuses a value, the message names it; what was set before
/// it stays set. If git goes by another value than one written here, all four are written
/// and the message names the other.
pub async fn run(client: &Client, scope: Scope) -> Result<()> {
    ensure_exists(scope)?;
    let key = match client.commit_signing_key().await {
        Ok(key) => key,
        Err(e) if e.to_string().contains(NO_ACTIVE_GRANT) => bail!(
            "this agent has no active commit signing grant, which this needs to read the \
             broker's key, so git was left as it was. Ask the owner for one first with: warden \
             request signing --goal \"<why this agent commits>\""
        ),
        Err(e) => {
            return Err(e)
                .context("cannot read the broker's commit signing key, so git was left as it was");
        }
    };
    let exe = crate::exe_path::stable_exe()?;
    let program = exe
        .path
        .to_str()
        .ok_or_else(|| anyhow!("the path of this program is not valid UTF-8"))?;
    let wanted = settings(program, &key.public_key);
    let mut current = read(scope)?;
    let older = is_older(&current);
    keep_for_undo(scope, &mut current, &wanted)?;
    for (setting, (name, value)) in current.into_iter().zip(&wanted) {
        write(scope, setting, value, older)?;
        println!("{name} = {value}");
    }
    if let Some(notice) = exe.notice() {
        println!("{notice}");
    }
    let undo = match scope {
        Scope::Global => "warden setup git --undo",
        Scope::Local => "warden setup git --local --undo",
    };
    println!("To undo this: {undo}");
    let found = signing_entries(&[])
        .map_err(|reason| anyhow!("the settings were written, but not checked: {reason}"))?;
    let left = not_in_force(&found, scope, &wanted);
    ensure!(
        left.is_empty(),
        "the settings above were written, but git goes by others, so it does not sign every \
         commit through this warden. {}",
        later_action(&left)
    );
    println!("{}", signed_now(&found, scope, &wanted, &key.fingerprint));
    println!(
        "A signature means warden signed the commit for this agent, not that anyone reviewed \
         the change."
    );
    if signs_tags()? {
        println!(
            "tag.gpgsign is on, but warden signs commits only, so creating a tag will fail until \
             it is off."
        );
    }
    Ok(())
}

/// Which commits the broker signs from now on, with the key `fingerprint`, now that git
/// goes by `wanted` in `scope` and `found` is all it reads here.
fn signed_now(
    found: &[Entry],
    scope: Scope,
    wanted: &[(&str, String)],
    fingerprint: &str,
) -> String {
    let register = "Register it as a signing key on the account that commits, or they show as \
                    unverified.";
    if scope == Scope::Local {
        return format!(
            "commits are now signed by the broker with key {fingerprint}, in this repository. \
             {register}"
        );
    }
    let other = "a repository whose own configuration sets any of these goes by that";
    let own = own_choices(found, wanted);
    if own.is_empty() {
        format!(
            "commits are now signed by the broker with key {fingerprint}, but {other}. {register}"
        )
    } else {
        format!(
            "This repository does not sign through warden: git goes by its own {} here. Elsewhere, \
             the broker now signs commits with key {fingerprint}, but {other}. {register}",
            places(&own)
        )
    }
}

/// Record the settings that someone's own signer in this file needs as they are, as what a
/// setup over it replaces: they serve that signer now, whoever wrote them. Done before
/// that signer is replaced, after which nothing tells it was there.
fn keep_for_undo(
    scope: Scope,
    settings: &mut [Setting],
    wanted: &[(&'static str, String)],
) -> Result<()> {
    let chosen = Chosen::in_file(settings);
    for (setting, (name, value)) in settings.iter_mut().zip(wanted) {
        if chosen.needs(name).is_some() {
            let replaced = Replaced {
                values: setting.values.clone(),
                unknown: false,
            };
            setting
                .record
                .before_writing(scope, name, value, replaced)?;
        } else if *name == PROGRAM && chosen.is_program() {
            setting.record.set_finished(scope, name, false)?;
        }
    }
    Ok(())
}

/// Whether git signs every tag.
fn signs_tags() -> Result<bool> {
    let out = Command::new("git")
        .args(["config", "--get", "tag.gpgsign"])
        .output()
        .context("cannot run git")?;
    Ok(out.status.success() && out.stdout.trim_ascii() == b"true")
}

/// Write `value` to `setting`, recording first what it replaces. `older` is whether an
/// older version, which kept no record, was set up here.
fn write(scope: Scope, setting: Setting, value: &str, older: bool) -> Result<()> {
    // Warden's own value is not what this replaces, but what warden replaced then is.
    let replaced = match setting.undone(older.then_some(value)) {
        Some(values) => Replaced {
            values,
            unknown: setting.is_unknown(),
        },
        None => Replaced {
            values: setting.values.clone(),
            unknown: false,
        },
    };
    let Setting {
        name,
        values,
        mut record,
    } = setting;
    record.before_writing(scope, name, value, replaced)?;
    let wanted = [value.to_owned()];
    if values != wanted {
        replace_values(scope, name, &values, &wanted)?;
    }
    record.written(scope, name, value)?;
    if name == PROGRAM {
        record.set_finished(scope, name, true)?;
    }
    Ok(())
}

/// Take out of `scope` what [`run`] wrote there, and put back what it replaced, as it
/// recorded. A setting changed since is left as it is. So are those that another signer may
/// need, as without them git would stop signing with it: one that any file undo can reach
/// chooses, whether or not git reads that file here (see [`reach`]). For a global undo, one
/// that the current repository chose does not count.
///
/// An older version of warden kept no record. It wrote all four settings, so those with
/// the only value it ever gave them go, but the key, which could be anyone's, stays. What
/// they replaced is lost, which the last line says.
///
/// # Errors
/// Outside a repository when `scope` is one's, or if git cannot read its configuration,
/// nothing is changed. If git refuses a change, the message says so, and running this again
/// does the rest.
pub fn undo(scope: Scope) -> Result<()> {
    ensure_exists(scope)?;
    ensure_readable(scope)?;
    let current = read(scope)?;
    let before =
        signing_entries(&[]).map_err(|reason| anyhow!("{reason}, so nothing was changed"))?;
    let older = is_older(&current);
    let is_set_up = older || current.iter().any(|setting| !setting.record.is_gone());
    let chosen = if is_set_up {
        Chosen::anywhere(scope, &current)?
    } else {
        Chosen::in_file(&current)
    };
    // `commit.gpgsign` goes first: whether it is still needed depends on the others, which
    // an undo that is run again after an interruption must find as they are now.
    let mut in_order: Vec<&Setting> = current.iter().collect();
    in_order.sort_by_key(|setting| setting.name != SIGN_COMMITS);
    let mut lost = Vec::new();
    for setting in in_order {
        if undo_setting(scope, setting, older, &chosen)? && setting.is_unknown() {
            lost.push(format!("{} {}", setting.name, quoted(&setting.values)));
        }
    }
    let found = signing_entries(&[]).map_err(|reason| {
        let done = if is_set_up {
            "undone"
        } else {
            "nothing to undo"
        };
        anyhow!("{done}, but git's configuration was not checked: {reason}")
    })?;
    // This file has none any more.
    let elsewhere: Vec<&Entry> = found
        .iter()
        .filter(|entry| entry.key == PROGRAM && is_in(entry, scope))
        // By the record that was there before: it is gone from this file.
        .filter(|entry| is_wardens_program(&before, &entry.value))
        .collect();
    if !elsewhere.is_empty() {
        println!("{}", left_elsewhere(scope, &places(&elsewhere)));
    } else if !is_set_up {
        println!(
            "{} has no commit signing set up by warden: nothing to undo",
            scope.name()
        );
    }
    if !is_set_up {
        return Ok(());
    }
    if scope == Scope::Global
        && let Some(relied) = relied_on_global(&before, &found)
    {
        println!("{relied}");
    }
    let signs = signs_commits(&covered(&found, scope));
    if scope == Scope::Global && !signs && signs_commits(&covered(&before, scope)) {
        println!(
            "A repository whose own configuration names another signer, but not commit.gpgsign, no \
             longer signs every commit. To check, run `git config --get commit.gpgsign` there: \
             unless it says true, set gpg.format and commit.gpgsign in that repository"
        );
    }
    say_what_signs(scope, signs, &lost);
    Ok(())
}

/// Those of `found`, all that git reads here, that an undo of `scope` is about.
fn covered(found: &[Entry], scope: Scope) -> Vec<Entry> {
    let covered = found.iter().filter(|entry| covers(scope, entry));
    covered.cloned().collect()
}

/// End an undo of `scope` with whether git still signs every commit, which `signs` says,
/// and with what an older version had set up and is now `lost`.
fn say_what_signs(scope: Scope, signs: bool, lost: &[String]) {
    let (place, except) = match scope {
        Scope::Global => (
            "",
            ", except in a repository whose own configuration says otherwise",
        ),
        Scope::Local => (" here", ""),
    };
    if signs {
        println!("Git still signs every commit{place} with the settings that are left{except}");
    } else if lost.is_empty() {
        println!("Git no longer signs every commit{place}{except}");
    }
    if !lost.is_empty() {
        let unsigned = if signs {
            String::new()
        } else {
            format!("Commits{place} are now unsigned{except}. ")
        };
        println!(
            "An older version of warden set this up, and what it replaced was not recorded, so it \
             could not be put back. {unsigned}Removed: {}. If you signed commits over SSH before \
             warden, set all four again: {}.",
            lost.join(", "),
            NAMES.join(", ")
        );
    }
}

/// Undo one setting and say what became of it. Whether warden's value was removed, which
/// it is not where a signer that is `chosen` may need it.
fn undo_setting(scope: Scope, setting: &Setting, older: bool, chosen: &Chosen) -> Result<bool> {
    let Setting {
        name,
        values,
        record,
    } = setting;
    if record.is_none() && !older {
        record.remove(scope, name)?;
        return Ok(false);
    }
    let written = match *name {
        FORMAT => Some("ssh"),
        SIGN_COMMITS => Some("true"),
        _ => None,
    };
    let undone = setting.undone(written.filter(|_| older));
    // Where what was replaced is the same, it is put back whoever needs it.
    let changes = undone.as_ref().is_some_and(|undone| undone != values);
    let needed = chosen.needs(name).filter(|_| changes);
    let undone = undone.filter(|_| needed.is_none());
    if let Some(undone) = &undone {
        set_values(scope, name, values, undone)?;
        if undone.is_empty() {
            println!("{name}: removed");
        } else {
            println!(
                "{name}: warden's was removed, and it is {} again",
                quoted(undone)
            );
        }
    } else {
        if values.is_empty() {
            println!("{name}: already gone");
        } else {
            let why = if let Some(needed) = &needed {
                needed
            } else if record.is_none() {
                "as an older version of warden did not record whether it wrote it"
            } else {
                "as it was changed since warden was set up"
            };
            println!("{name}: left as {}, {why}", quoted(values));
        }
        let replaced = &record.replaced.values;
        if !replaced.is_empty() {
            println!("{name}: was {} before warden", quoted(replaced));
        }
    }
    record.remove(scope, name)?;
    Ok(undone.is_some())
}

#[cfg(test)]
mod tests {
    use super::{FORMAT, KEY, NAMES, PROGRAM, Record, Replaced, SIGN_COMMITS, Setting, settings};

    #[test]
    fn git_is_told_to_sign_every_commit_with_the_brokers_key() {
        let values = settings("/opt/bin/warden", "ssh-ed25519 AAAA");
        let got: Vec<(&str, &str)> = values.iter().map(|(n, v)| (*n, v.as_str())).collect();
        assert_eq!(
            got,
            [
                ("gpg.format", "ssh"),
                ("user.signingkey", "key::ssh-ed25519 AAAA"),
                ("commit.gpgsign", "true"),
                ("gpg.ssh.program", "/opt/bin/warden"),
            ]
        );
        assert_eq!(values.map(|(name, _)| name), NAMES);
    }

    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|&value| value.to_owned()).collect()
    }

    #[test]
    fn only_wardens_values_are_undone() {
        for (name, values, wrote, replaced, older, undone) in [
            // What was replaced comes back in place of warden's.
            (
                FORMAT,
                &["ssh"][..],
                &["ssh"][..],
                &["openpgp"][..],
                None,
                Some(&["openpgp"][..]),
            ),
            (FORMAT, &["ssh"], &["ssh"], &["ssh"], None, Some(&["ssh"])),
            (
                KEY,
                &["key::a"],
                &["key::a", "key::b"],
                &[],
                None,
                Some(&[]),
            ),
            // Added since: it stays, and stays in force.
            (
                KEY,
                &["key::a", "mine"],
                &["key::a"],
                &["old"],
                None,
                Some(&["old", "mine"]),
            ),
            // Changed or removed since.
            (KEY, &["mine"], &["key::a"], &["old"], None, None),
            // Killed after the record and before the setting: nothing is doubled.
            (
                SIGN_COMMITS,
                &["false", "true"],
                &["true"],
                &["false", "true"],
                None,
                Some(&["false", "true"]),
            ),
            (KEY, &[], &["key::a"], &["old"], None, None),
            // An older version's, and what may not be.
            (FORMAT, &["ssh"], &[], &[], Some("ssh"), Some(&[])),
            (FORMAT, &["openpgp"], &[], &[], Some("ssh"), None),
            (KEY, &["key::a"], &[], &[], None, None),
            // A record counts for more than what an older version is known to write.
            (
                SIGN_COMMITS,
                &["true"],
                &["true"],
                &["false"],
                Some("true"),
                Some(&["false"]),
            ),
            // Any warden is warden's, whatever its path.
            (
                PROGRAM,
                &["/opt/new/warden"],
                &["/opt/old/warden"],
                &["/opt/bin/other-signer"],
                None,
                Some(&["/opt/bin/other-signer"]),
            ),
        ] {
            let setting = Setting {
                name,
                values: owned(values),
                record: Record {
                    wrote: owned(wrote),
                    replaced: Replaced {
                        values: owned(replaced),
                        unknown: false,
                    },
                    finished: true,
                },
            };
            assert_eq!(
                setting.undone(older),
                undone.map(owned),
                "{name}: {values:?}"
            );
        }
    }
}
