//! What one of git's configuration files holds of commit signing, beside what `warden setup
//! git` recorded there, and what each setting would be without warden. Setup and undo decide
//! by this alone, and by no other file.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result};

use super::record::{
    BEFORE_SIGNERS, FOUND, Finished, Found, KEY_PREFIX, Record, Replaced, Signers, UNDONE,
    unrecorded_refusal,
};
use super::{FORMAT, KEY, PROGRAM, SIGN_COMMITS};
use crate::git_settings::{
    At, add_value, already_bools, bool_values, is_warden, matching, quoted, say, set_values,
};

/// The settings warden writes, in the order they are recorded, written and undone. The
/// program is last: where it is a warden with a record, setup got to the end, so that a
/// setting without a record has been undone. Where it is one without a record, an older
/// version wrote all four.
pub(super) const NAMES: [&str; 4] = [FORMAT, SIGN_COMMITS, KEY, PROGRAM];

/// The settings that another signer needs as warden does.
pub(super) const SHARED: [&str; 2] = [FORMAT, SIGN_COMMITS];

/// The other settings that choose a signer. Warden does not write them.
const OTHER_SIGNERS: [&str; 4] = [
    "gpg.program",
    "gpg.openpgp.program",
    "gpg.x509.program",
    "gpg.ssh.defaultkeycommand",
];

/// What [`NAMES`], [`OTHER_SIGNERS`] and the records match, in `git config --get-regexp`.
const PATTERN: &str = r"^(warden\..*|gpg\.format|user\.signingkey|commit\.gpgsign|gpg\.((ssh|openpgp|x509)\.)?program|gpg\.ssh\.defaultkeycommand)$";

/// One setting as it is in a configuration file.
pub(super) struct Setting {
    pub(super) name: &'static str,
    pub(super) values: Vec<String>,
    pub(super) record: Record,
    /// Whether any program called warden is warden's. Once that was undone, one that is there
    /// is someone's own.
    goes_by_name: bool,
}

impl Setting {
    /// Whether `value` is warden's.
    fn is_wardens(&self, value: &String) -> bool {
        (self.goes_by_name && is_warden(value)) || self.record.wrote.contains(value)
    }

    /// The values with what warden replaced in the place of its own, or `None` if none is
    /// warden's.
    pub(super) fn undone(&self) -> Option<Vec<String>> {
        let replaced = &self.record.replaced.values;
        // Recorded and not written yet, put back already, or someone's own that happens to
        // fit.
        if !self.record.is_none() && self.values == *replaced {
            return Some(self.values.clone());
        }
        let last = self
            .values
            .iter()
            .rposition(|value| self.is_wardens(value))?;
        let (before, after) = self.values.split_at(last);
        let others = |values: &[String]| -> Vec<String> {
            let others = values.iter().filter(|value| !self.is_wardens(value));
            others.cloned().collect()
        };
        let (before, after) = (others(before), others(after));
        // Those beside warden's are in the record already where a setup was killed before it
        // wrote its own over them.
        if replaced.len() >= before.len() + after.len()
            && replaced.starts_with(&before)
            && replaced.ends_with(&after)
        {
            return Some(replaced.clone());
        }
        Some([before, replaced.clone(), after].concat())
    }

    /// The programs of which one may be what setup wrote, where a finished one is recorded, but
    /// not what it wrote: someone removed that record. Those from before are none.
    fn candidates(&self) -> BTreeSet<&String> {
        let record = &self.record;
        let is_lost = record.is_none() && record.finished == Some(Finished::Setup);
        self.values
            .iter()
            .filter(|_| self.name == PROGRAM && is_lost)
            .filter(|value| !value.is_empty() && !record.replaced.values.contains(value))
            .collect()
    }

    /// What an undo leaves there where it makes no exception.
    fn left(&self) -> Vec<String> {
        self.undone().unwrap_or_else(|| self.values.clone())
    }
}

/// All of it.
pub(super) struct State {
    /// Those of [`NAMES`].
    pub(super) settings: Vec<Setting>,
    /// Those of [`OTHER_SIGNERS`], with their values.
    others: Vec<(&'static str, Vec<String>)>,
    /// What [`FOUND`] says, if it is there.
    found: Option<Found>,
    /// What a development version recorded, which nothing goes by.
    leftover: Vec<String>,
}

impl State {
    /// Read the file of `at`, before anything is changed but the rest of an undo that was
    /// killed at its very end, which this removes. A record that is damaged is refused before
    /// that, and so is a program that may be warden's where nothing says so. `this` is the
    /// program that runs, as setup writes it, if that is known.
    pub(super) fn open(at: At<'_>, this: Option<&str>) -> Result<Self> {
        let mut state = Self::read(at)?;
        if matches!(state.found, Some(Found::Undone)) {
            state.remove_records(at)?;
            state = Self::read(at)?;
            // What that undo left is not the setup of an older version.
            for setting in &mut state.settings {
                setting.goes_by_name = false;
            }
        }
        for setting in &state.settings {
            let candidates = setting.candidates();
            let is_known = |program: &&String| is_warden(program) || Some(program.as_str()) == this;
            if candidates.len() > 1 || !candidates.iter().all(is_known) {
                return Err(unrecorded_refusal(at, &setting.values, &candidates));
            }
        }
        Ok(state)
    }

    fn read(at: At<'_>) -> Result<Self> {
        let entries = matching(at, PATTERN).context("nothing was changed")?;
        let values = |name: &str| -> Vec<String> {
            let of_name = entries.iter().filter(|(key, _)| key == name);
            of_name.map(|(_, value)| value.clone()).collect()
        };
        let sign_commits = values(SIGN_COMMITS);
        let sign_commits = match already_bools(sign_commits.iter().map(String::as_str)) {
            Some(values) => values,
            None => bool_values(at, SIGN_COMMITS).context("nothing was changed")?,
        };
        let settings = NAMES.into_iter().map(|name| {
            let record = Record::of(&entries, name).map_err(|damaged| damaged.refusal(at))?;
            Ok(Setting {
                name,
                goes_by_name: name == PROGRAM && record.finished != Some(Finished::Undone),
                values: if name == SIGN_COMMITS {
                    sign_commits.clone()
                } else {
                    values(name)
                },
                record,
            })
        });
        Ok(Self {
            settings: settings.collect::<Result<_>>()?,
            others: OTHER_SIGNERS.map(|name| (name, values(name))).to_vec(),
            found: Found::of(&entries).map_err(|damaged| damaged.refusal(at))?,
            leftover: values(BEFORE_SIGNERS),
        })
    }

    /// Whether an older version of warden, which kept no record, wrote the settings.
    fn is_older(&self) -> bool {
        self.settings.iter().any(|setting| {
            setting.goes_by_name
                && setting.record.is_none()
                && setting.record.finished.is_none()
                && setting.values.iter().any(|value| is_warden(value))
        })
    }

    /// Whether an older version wrote the settings at first, as [`adopt`](Self::adopt)
    /// recorded.
    pub(super) fn is_from_older(&self) -> bool {
        let mut settings = self.settings.iter();
        settings.any(|setting| setting.name == PROGRAM && setting.record.replaced.unknown)
    }

    /// Whether there is a setup to undo, or the rest of one.
    pub(super) fn is_set_up(&self) -> bool {
        self.is_older()
            || self.found.is_some()
            || !self.leftover.is_empty()
            || self
                .settings
                .iter()
                .any(|setting| !setting.record.is_gone())
    }

    /// The settings that choose a signer, but for those that are [`SHARED`].
    fn signers(&self) -> impl Iterator<Item = &Setting> {
        let settings = self.settings.iter();
        settings.filter(|setting| !SHARED.contains(&setting.name))
    }

    /// The settings by which someone chose a signer of their own in this file since the first
    /// setup, and which an undo leaves: one that was not found then. What was there before an
    /// older version's setup is not known, so there any other counts.
    pub(super) fn chosen_since(&self) -> Vec<&'static str> {
        let found = match &self.found {
            Some(Found::Signers(found)) => Some(found),
            Some(Found::Undone) | None => None,
        };
        let own = self
            .signers()
            .map(|setting| (setting.name, setting.left()))
            .chain(self.others.iter().cloned());
        let is_known = |name: &str, value: &String| {
            let known = found.and_then(|found| found.get(name));
            known.is_some_and(|all| all.contains(value))
        };
        own.filter(|(name, values)| !values.iter().all(|value| is_known(name, value)))
            .map(|(name, _)| name)
            .collect()
    }

    /// Finish putting back a setting with several values, where an undo was killed between
    /// two of them. One that somebody changed since is left to them.
    pub(super) fn resume(&mut self, at: At<'_>) -> Result<()> {
        for setting in &mut self.settings {
            let Setting {
                name,
                values,
                record,
                ..
            } = setting;
            if let Some(wanted) = &record.undoing
                && !record.is_none()
                && !values.is_empty()
                && wanted.starts_with(values)
            {
                for value in wanted.iter().skip(values.len()) {
                    add_value(at, name, value)?;
                }
                values.clone_from(wanted);
                say!(at, "{name}: it is {} again", quoted(values));
                record.set_undone(at, name)?;
            }
            record.clear_undoing(at, name)?;
        }
        Ok(())
    }

    /// Record the signers found, unless a setup before did, and the settings of an older
    /// version as this one would have. That one wrote all four, so those with the only value
    /// it ever gave them are warden's. The key is only if it is `key`: any other could be
    /// anyone's.
    ///
    /// Where the record of the program was removed, it is recorded again: [`open`](Self::open)
    /// let only one pass that is known.
    pub(super) fn adopt(&mut self, at: At<'_>, key: Option<&str>) -> Result<()> {
        let is_older = self.is_older();
        if self.found.is_none() {
            let found = self.found_now(is_older);
            set_values(at, FOUND, &[], &[serde_json::to_string(&found)?])?;
            self.found = Some(Found::Signers(found));
        }
        for setting in &mut self.settings {
            if let Some(program) = setting.candidates().first().map(|&one| one.clone()) {
                let replaced = setting.record.replaced.clone();
                let record = &mut setting.record;
                record.before_writing(at, setting.name, &program, replaced)?;
            }
        }
        if !is_older {
            return Ok(());
        }
        for setting in &mut self.settings {
            let wardens = |value: &&String| match setting.name {
                FORMAT => *value == "ssh",
                SIGN_COMMITS => *value == "true",
                PROGRAM => is_warden(value),
                _ => Some(value.as_str()) == key,
            };
            let wrote = setting.values.iter().rfind(wardens).cloned();
            if let Some(wrote) = wrote.filter(|_| setting.record.is_none()) {
                let record = &mut setting.record;
                // It is there where someone removed the rest of the record of a newer version.
                let replaced = if record.replaced == Replaced::default() {
                    Replaced {
                        unknown: true,
                        ..Replaced::default()
                    }
                } else {
                    record.replaced.clone()
                };
                record.before_writing(at, setting.name, &wrote, replaced)?;
            }
        }
        Ok(())
    }

    /// The signers to record as there before warden, where no setup did.
    fn found_now(&self, is_older: bool) -> Signers {
        let is_set_up = self.is_set_up();
        let own = self.signers().map(|setting| {
            let values = if is_older {
                // It may be warden's.
                let is_key = |value: &&String| setting.name == KEY && value.starts_with(KEY_PREFIX);
                setting.values.iter().filter(is_key).cloned().collect()
            } else if is_set_up {
                setting.record.replaced.values.clone()
            } else {
                setting.values.clone()
            };
            (setting.name, values)
        });
        // Whether these were there before is not known where there is a setup.
        let others = self.others.iter().filter(|_| !is_set_up).cloned();
        own.chain(others)
            .filter(|(_, values)| !values.is_empty())
            .map(|(name, values)| (name.to_owned(), values))
            .collect()
    }

    /// Record what writing `wanted` replaces, for all settings before any is written. A
    /// setting that nobody changed since a setup before keeps its record.
    pub(super) fn record(&mut self, at: At<'_>, wanted: &[(&'static str, String)]) -> Result<()> {
        let is_from_older = self.is_from_older();
        let is_chosen = !self.chosen_since().is_empty();
        for (setting, (name, value)) in self.settings.iter_mut().zip(wanted) {
            let values = setting.left();
            let is_wardens = setting.values.iter().any(|value| setting.is_wardens(value));
            // The signer goes by this value, also where it is the one from before warden.
            let is_for_signer = is_chosen && !is_wardens;
            let record = &mut setting.record;
            let since = !record.is_gone() || is_from_older || is_for_signer;
            let is_changed = values != record.replaced.values || is_for_signer;
            let replaced = if is_changed {
                Replaced {
                    values,
                    unknown: is_wardens && record.replaced.unknown,
                    since,
                }
            } else {
                record.replaced.clone()
            };
            record.before_writing(at, name, value, replaced)?;
        }
        Ok(())
    }

    /// Remove all records, now that everything is undone and said.
    pub(super) fn remove_records(&mut self, at: At<'_>) -> Result<()> {
        // From here on they say nothing any more, wherever this is killed.
        if !matches!(self.found, Some(Found::Undone)) {
            set_values(at, FOUND, &[], &[UNDONE.to_owned()])?;
            self.found = Some(Found::Undone);
        }
        for setting in &mut self.settings {
            setting.record.remove(at, setting.name)?;
        }
        set_values(at, BEFORE_SIGNERS, &self.leftover, &[])?;
        set_values(at, FOUND, &[UNDONE.to_owned()], &[])
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::{Finished, Record, Replaced};
    use super::{FORMAT, KEY, PROGRAM, SIGN_COMMITS, Setting};

    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|&value| value.to_owned()).collect()
    }

    #[test]
    fn only_wardens_values_are_undone() {
        for (name, values, wrote, replaced, undone) in [
            // What was replaced comes back in place of warden's.
            (
                FORMAT,
                &["ssh"][..],
                &["ssh"][..],
                &["openpgp"][..],
                Some(&["openpgp"][..]),
            ),
            (FORMAT, &["ssh"], &["ssh"], &["ssh"], Some(&["ssh"])),
            (KEY, &["key::a"], &["key::a", "key::b"], &[], Some(&[])),
            (
                SIGN_COMMITS,
                &["true"],
                &["true"],
                &["false"],
                Some(&["false"]),
            ),
            // Added since: it stays, and stays in force.
            (
                KEY,
                &["key::a", "mine"],
                &["key::a"],
                &["old"],
                Some(&["old", "mine"]),
            ),
            // The same, recorded by a setup that was killed: nothing is doubled.
            (
                KEY,
                &["key::a", "mine"],
                &["key::a"],
                &["old", "mine"],
                Some(&["old", "mine"]),
            ),
            (
                KEY,
                &["above", "key::a", "below"],
                &["key::a"],
                &["above", "old", "below"],
                Some(&["above", "old", "below"]),
            ),
            // One value recorded is not two beside warden's.
            (
                KEY,
                &["mine", "key::a", "mine"],
                &["key::a"],
                &["mine"],
                Some(&["mine", "mine", "mine"]),
            ),
            // Changed or removed since.
            (KEY, &["mine"], &["key::a"], &["old"], None),
            (KEY, &[], &["key::a"], &["old"], None),
            // Killed after the record and before the setting: nothing is doubled.
            (
                SIGN_COMMITS,
                &["false", "true"],
                &["true"],
                &["false", "true"],
                Some(&["false", "true"]),
            ),
            // Not recorded as warden's.
            (FORMAT, &["ssh"], &[], &[], None),
            (KEY, &["key::a"], &[], &[], None),
            // Any warden is warden's, whatever its path, also beside the one recorded.
            (
                PROGRAM,
                &["/opt/mine/warden", "/opt/bin/warden-cli"],
                &["/opt/bin/warden-cli"],
                &[],
                Some(&[]),
            ),
            (
                PROGRAM,
                &["/opt/new/warden"],
                &["/opt/old/warden"],
                &["/opt/bin/other-signer"],
                Some(&["/opt/bin/other-signer"]),
            ),
        ] {
            let setting = Setting {
                name,
                goes_by_name: name == PROGRAM,
                values: owned(values),
                record: Record {
                    wrote: owned(wrote),
                    replaced: Replaced {
                        values: owned(replaced),
                        ..Replaced::default()
                    },
                    finished: Some(Finished::Setup),
                    undoing: None,
                },
            };
            assert_eq!(setting.undone(), undone.map(owned), "{name}: {values:?}");
        }
    }
}
