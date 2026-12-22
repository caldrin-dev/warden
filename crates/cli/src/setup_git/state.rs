//! What one of git's configuration files holds of commit signing, beside what `warden setup
//! git` recorded there, and what each setting would be without warden. Setup and undo decide
//! by this alone, and by no other file.

use anyhow::{Context as _, Result};

use super::record::{BEFORE_SIGNERS, Record, before_key};
use super::{FORMAT, KEY, PROGRAM, SIGN_COMMITS};
use crate::git_settings::{Scope, add_value, bool_values, is_warden, matching, quoted, set_values};

/// The settings warden writes, in the order they are recorded, written and undone. The
/// program is last: where it is a warden with a record, setup got to the end, so that a
/// setting without a record has been undone. Where it is one without a record, an older
/// version wrote all four. [`SHARED`] are before the signers: once a second setup has
/// recorded a signer chosen since the first, nothing tells it was chosen since.
pub(super) const NAMES: [&str; 4] = [FORMAT, SIGN_COMMITS, KEY, PROGRAM];

/// The settings that another signer needs as warden does.
pub(super) const SHARED: [&str; 2] = [FORMAT, SIGN_COMMITS];

/// The other settings that choose a signer. Warden does not write them.
const OTHER_SIGNERS: [&str; 2] = ["gpg.program", "gpg.ssh.defaultkeycommand"];

/// What [`NAMES`], [`OTHER_SIGNERS`] and the records match, in `git config --get-regexp`.
const PATTERN: &str = r"^(warden\..*|gpg\.format|user\.signingkey|gpg\.ssh\.program|gpg\.program|gpg\.ssh\.defaultkeycommand)$";

/// The start of every key warden ever wrote.
const KEY_PREFIX: &str = "key::";

/// One setting as it is in a configuration file.
pub(super) struct Setting {
    pub(super) name: &'static str,
    pub(super) values: Vec<String>,
    pub(super) record: Record,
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
    pub(super) fn undone(&self, older: Option<&str>) -> Option<Vec<String>> {
        let replaced = &self.record.replaced.values;
        // Recorded and not written yet, put back already, or someone's own that happens to
        // fit.
        if !self.record.is_none() && self.values == *replaced {
            return Some(self.values.clone());
        }
        let last = self
            .values
            .iter()
            .rposition(|value| self.is_wardens(value, older))?;
        let mut undone = Vec::new();
        for (at, value) in self.values.iter().enumerate() {
            if at == last {
                undone.extend(replaced.iter().cloned());
            } else if !self.is_wardens(value, older) {
                undone.push(value.clone());
            }
        }
        Some(undone)
    }

    /// Whether nothing says what was there before warden's value. Of a value of warden's
    /// without a record, only an older version can be the author.
    pub(super) const fn is_unknown(&self) -> bool {
        self.record.is_none() || self.record.replaced.unknown
    }

    /// Whether someone set a value here since setup that is another than it replaced.
    fn is_chosen_since(&self, older: bool) -> bool {
        // A key of an older version's may be warden's.
        let is_older_key = |value: &str| older && self.name == KEY && value.starts_with(KEY_PREFIX);
        let is_known = |value: &String| {
            self.is_wardens(value, None)
                || self.record.replaced.values.contains(value)
                || is_older_key(value)
        };
        !self.values.iter().all(is_known)
    }
}

/// One of [`OTHER_SIGNERS`].
struct OtherSigner {
    name: &'static str,
    values: Vec<String>,
    /// What setup found there.
    before: Vec<String>,
}

/// All of it.
pub(super) struct State {
    /// Those of [`NAMES`].
    pub(super) settings: Vec<Setting>,
    others: Vec<OtherSigner>,
    /// What a development version recorded, which nothing goes by.
    leftover: Vec<String>,
}

impl State {
    /// Read the file of `scope`, before anything is changed.
    pub(super) fn read(scope: Scope) -> Result<Self> {
        let entries = matching(scope, PATTERN).context("nothing was changed")?;
        let sign_commits = bool_values(scope, SIGN_COMMITS).context("nothing was changed")?;
        let values = |name: &str| -> Vec<String> {
            let of_name = entries.iter().filter(|(key, _)| key == name);
            of_name.map(|(_, value)| value.clone()).collect()
        };
        let settings = NAMES.into_iter().map(|name| Setting {
            name,
            values: if name == SIGN_COMMITS {
                sign_commits.clone()
            } else {
                values(name)
            },
            record: Record::of(&entries, name),
        });
        let others = OTHER_SIGNERS.into_iter().map(|name| OtherSigner {
            name,
            values: values(name),
            before: values(&before_key(name)),
        });
        Ok(Self {
            settings: settings.collect(),
            others: others.collect(),
            leftover: values(BEFORE_SIGNERS),
        })
    }

    /// Whether an older version of warden, which kept no record, wrote the settings.
    pub(super) fn is_older(&self) -> bool {
        self.settings.iter().any(|setting| {
            setting.name == PROGRAM
                && setting.record.is_none()
                && !setting.record.finished
                && setting.values.iter().any(|value| is_warden(value))
        })
    }

    /// Whether there is a setup to undo, or the rest of one.
    pub(super) fn is_set_up(&self) -> bool {
        self.is_older()
            || !self.leftover.is_empty()
            || self.others.iter().any(|other| !other.before.is_empty())
            || self
                .settings
                .iter()
                .any(|setting| !setting.record.is_gone())
    }

    /// The settings by which someone chose a signer of their own in this file since setup:
    /// one that is neither warden's nor what setup found. What was there before an older
    /// version's setup is not known, so there any other counts.
    pub(super) fn chosen_since(&self) -> Vec<&'static str> {
        let older = self.is_older();
        let own = self
            .settings
            .iter()
            .filter(|setting| !SHARED.contains(&setting.name) && setting.is_chosen_since(older));
        let others = self.others.iter().filter(|other| {
            let mut values = other.values.iter();
            values.any(|value| !other.before.contains(value))
        });
        own.map(|setting| setting.name)
            .chain(others.map(|other| other.name))
            .collect()
    }

    /// Finish putting back a setting with several values, where an undo was killed between
    /// two of them. One that somebody changed since is left to them.
    pub(super) fn resume(&mut self, scope: Scope) -> Result<()> {
        for setting in &mut self.settings {
            let Setting {
                name,
                values,
                record,
            } = setting;
            if let Some(wanted) = &record.undoing
                && !record.is_none()
                && !values.is_empty()
                && wanted.starts_with(values)
            {
                for value in wanted.iter().skip(values.len()) {
                    add_value(scope, name, value)?;
                }
                values.clone_from(wanted);
                println!("{name}: it is {} again", quoted(values));
                record.set_undone(scope, name)?;
            }
            record.clear_undoing(scope, name)?;
        }
        Ok(())
    }

    /// Record what writing `wanted` replaces, for all settings before any is written, and
    /// the other signers: what an undo now would leave.
    pub(super) fn record(&mut self, scope: Scope, wanted: &[(&'static str, String)]) -> Result<()> {
        let older = self.is_older();
        let is_chosen = !self.chosen_since().is_empty();
        for (setting, (name, value)) in self.settings.iter_mut().zip(wanted) {
            let undone = setting
                .undone(older.then_some(value))
                .filter(|_| !(is_chosen && SHARED.contains(name)));
            let unknown = undone.is_some() && setting.is_unknown();
            let replaced = undone.unwrap_or_else(|| setting.values.clone());
            setting
                .record
                .before_writing(scope, name, value, replaced, unknown)?;
        }
        for other in &mut self.others {
            set_values(scope, &before_key(other.name), &other.before, &other.values)?;
            other.before.clone_from(&other.values);
        }
        Ok(())
    }

    /// Remove all records, now that everything is undone.
    pub(super) fn remove_records(&mut self, scope: Scope) -> Result<()> {
        for setting in &mut self.settings {
            setting.record.remove(scope, setting.name)?;
        }
        for other in &self.others {
            set_values(scope, &before_key(other.name), &other.before, &[])?;
        }
        set_values(scope, BEFORE_SIGNERS, &self.leftover, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::{Record, Replaced};
    use super::{FORMAT, KEY, PROGRAM, SIGN_COMMITS, Setting};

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
            (KEY, &[], &["key::a"], &["old"], None, None),
            // Killed after the record and before the setting: nothing is doubled.
            (
                SIGN_COMMITS,
                &["false", "true"],
                &["true"],
                &["false", "true"],
                None,
                Some(&["false", "true"]),
            ),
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
                    undoing: None,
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
