//! What `warden setup git` wrote and what it replaced, kept beside the settings in the
//! same git configuration file, so that undoing it has nothing to guess:
//!
//! ```text
//! [warden "signers"]
//!     found = {"gpg.program":["/opt/bin/gpg2"]}
//! [warden "gpg.format"]
//!     replaced = {"values":["openpgp"]}
//!     wrote = ssh
//! [warden "gpg.ssh.program"]
//!     wrote = /opt/bin/warden
//!     finished = true
//! ```
//!
//! Git ignores the section. The values replaced cannot stay in the setting itself, as
//! `setup github` leaves those of a credential helper: with two values in it, `git config
//! commit.gpgsign false` is refused.
//!
//! `found` is written first, and once: the signers that were there before warden. A setup
//! that runs again leaves it.
//!
//! `wrote` is written for all of the settings before the first of them is, and holds both the
//! old and the new value while warden replaces its own. `replaced` is one value, however many
//! it holds, so that git changes it in one write. A command killed at any point therefore
//! leaves a record that is right about the settings as they are.
//!
//! `finished = true` is on the program alone, the last setting written: a setup got to its
//! end here.
//!
//! An undo removes `wrote` from each setting once that is put back, so that it is not
//! touched again. Where it has several values to put back, which takes git several writes, it
//! first records them all in one: `undoing = ["false","true"]`. Once it has said everything,
//! `found = undone` says that the records only wait to be removed.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::git_settings::{Scope, add_value, set_values};

/// Where a development version recorded digests of other signers.
pub(super) const BEFORE_SIGNERS: &str = "warden.signers.before";

/// The key that holds the signers that the first setup found, by the names of the settings.
pub(super) const FOUND: &str = "warden.signers.found";

/// What [`FOUND`] is once an undo has only the records left to remove.
pub(super) const UNDONE: &str = "undone";

/// The record of one setting. Without a value written, it does not say that the setting is
/// warden's.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Record {
    /// The values setup wrote.
    pub(super) wrote: Vec<String>,
    /// What an undo puts there.
    pub(super) replaced: Replaced,
    /// Whether a setup got to its end.
    pub(super) finished: bool,
    /// The values that an undo has begun to put back one by one.
    pub(super) undoing: Option<Vec<String>>,
}

/// What a value of warden's took the place of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Replaced {
    /// The values, in order.
    pub(super) values: Vec<String>,
    /// Whether an older version replaced something before, which it did not record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) unknown: bool,
    /// Whether someone set them after the first setup, so that they are not from before
    /// warden.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) since: bool,
}

impl Replaced {
    /// From the values of its key. A development version wrote the values themselves.
    fn parse(recorded: Vec<String>) -> Self {
        let parsed = match recorded.as_slice() {
            [one] => serde_json::from_str(one).ok(),
            _ => None,
        };
        parsed.unwrap_or(Self {
            values: recorded,
            ..Self::default()
        })
    }

    /// Whether it says no more than that there was nothing, which is not recorded.
    fn is_nothing(&self) -> bool {
        *self == Self::default()
    }
}

/// The key that holds the values setup wrote to the setting `name`.
pub fn wrote_key(name: &str) -> String {
    format!("warden.{name}.wrote")
}

fn replaced_key(name: &str) -> String {
    format!("warden.{name}.replaced")
}

fn undoing_key(name: &str) -> String {
    format!("warden.{name}.undoing")
}

/// The key that says that a setup got to its end, for the program `name`.
pub fn finished_key(name: &str) -> String {
    format!("warden.{name}.finished")
}

/// Set `key`, there or not as `is_there` says, to the one value `wanted`, or remove it.
fn set_one(scope: Scope, key: &str, is_there: bool, wanted: Option<String>) -> Result<()> {
    match wanted {
        Some(wanted) => set_values(scope, key, &[], &[wanted]),
        None if is_there => set_values(scope, key, &[String::new()], &[]),
        None => Ok(()),
    }
}

impl Record {
    /// The record of `name` among `entries`, the keys and values of a configuration file.
    pub(super) fn of(entries: &[(String, String)], name: &str) -> Self {
        let values = |wanted: &str| -> Vec<String> {
            entries
                .iter()
                .filter(|(key, _)| key == wanted)
                .map(|(_, value)| value.clone())
                .collect()
        };
        Self {
            wrote: values(&wrote_key(name)),
            replaced: Replaced::parse(values(&replaced_key(name))),
            finished: !values(&finished_key(name)).is_empty(),
            // One that somebody edited so that it cannot be read is as none.
            undoing: values(&undoing_key(name))
                .last()
                .map(|undoing| serde_json::from_str(undoing).unwrap_or_default()),
        }
    }

    /// Whether it does not say that the setting is warden's.
    pub(super) const fn is_none(&self) -> bool {
        self.wrote.is_empty()
    }

    /// Whether nothing of it is in the file.
    pub(super) fn is_gone(&self) -> bool {
        self.wrote.is_empty()
            && self.replaced.is_nothing()
            && !self.finished
            && self.undoing.is_none()
    }

    /// Record that setup is about to write `value`, and that `replaced` is what an undo puts
    /// in its place.
    pub(super) fn before_writing(
        &mut self,
        scope: Scope,
        name: &str,
        value: &str,
        replaced: Replaced,
    ) -> Result<()> {
        if self.replaced != replaced {
            let wanted = if replaced.is_nothing() {
                None
            } else {
                Some(serde_json::to_string(&replaced)?)
            };
            set_one(scope, &replaced_key(name), true, wanted)?;
            self.replaced = replaced;
        }
        if !self.wrote.iter().any(|wrote| wrote == value) {
            add_value(scope, &wrote_key(name), value)?;
            self.wrote.push(value.to_owned());
        }
        Ok(())
    }

    /// Record that `value` is written, and is all that is warden's.
    pub(super) fn written(&self, scope: Scope, name: &str, value: &str) -> Result<()> {
        set_values(scope, &wrote_key(name), &self.wrote, &[value.to_owned()])
    }

    /// Record that setup got to its end.
    pub(super) fn set_finished(&self, scope: Scope, name: &str) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        set_one(scope, &finished_key(name), false, Some("true".to_owned()))
    }

    /// Put `wanted` in the place of `old`, all the values of `name`.
    pub(super) fn put_back(
        &mut self,
        scope: Scope,
        name: &str,
        old: &[String],
        wanted: &[String],
    ) -> Result<()> {
        if old != wanted && wanted.len() > 1 {
            let undoing = serde_json::to_string(wanted)?;
            set_one(scope, &undoing_key(name), false, Some(undoing))?;
            self.undoing = Some(wanted.to_vec());
        }
        set_values(scope, name, old, wanted)
    }

    /// Record that nothing in the setting is warden's any more.
    pub(super) fn set_undone(&mut self, scope: Scope, name: &str) -> Result<()> {
        set_values(scope, &wrote_key(name), &self.wrote, &[])?;
        self.wrote.clear();
        Ok(())
    }

    pub(super) fn clear_undoing(&mut self, scope: Scope, name: &str) -> Result<()> {
        set_one(scope, &undoing_key(name), self.undoing.is_some(), None)?;
        self.undoing = None;
        Ok(())
    }

    /// Remove the record.
    pub(super) fn remove(&mut self, scope: Scope, name: &str) -> Result<()> {
        self.set_undone(scope, name)?;
        self.clear_undoing(scope, name)?;
        let is_recorded = !self.replaced.is_nothing();
        set_one(scope, &replaced_key(name), is_recorded, None)?;
        set_one(scope, &finished_key(name), self.finished, None)
    }
}
