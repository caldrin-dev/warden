//! What `warden setup git` wrote and what it replaced, kept beside the settings in the
//! same git configuration file, so that undoing it has nothing to guess:
//!
//! ```text
//! [warden "gpg.format"]
//!     replaced = openpgp
//!     wrote = ssh
//! [warden "gpg.ssh.program"]
//!     wrote = /opt/bin/warden
//!     finished = true
//! [warden "gpg.program"]
//!     before = /opt/bin/gpg2
//! ```
//!
//! Git ignores the section. The values replaced cannot stay in the setting itself, as
//! `setup github` leaves those of a credential helper: with two values in it, `git config
//! commit.gpgsign false` is refused.
//!
//! `wrote` is written for all of the settings before the first of them is, and holds both the
//! old and the new value while warden replaces its own. A command killed at any point
//! therefore leaves a record that is right about the settings as they are.
//!
//! `unknown = true` is there instead of `replaced` where warden's value was already there
//! without a record, from an older version: what that one replaced is lost.
//!
//! `finished = true` is on the program alone, the last setting written: a setup got to its
//! end here. `before` is what setup found in a setting that chooses a signer and that it
//! does not write.
//!
//! An undo removes `wrote` from each setting once that is put back, so that it is not
//! touched again, and the rest once all are. Where it has several values to put back, which
//! takes git several writes, it first records them all in one: `undoing = ["false","true"]`.

use anyhow::Result;

use crate::git_settings::{Scope, add_value, set_values};

/// Where a development version recorded digests of other signers.
pub(super) const BEFORE_SIGNERS: &str = "warden.signers.before";

/// The record of one setting. Without a value written, it does not say that the setting is
/// warden's.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Record {
    /// The values setup wrote.
    pub(super) wrote: Vec<String>,
    /// What was there before.
    pub(super) replaced: Replaced,
    /// Whether a setup got to its end.
    pub(super) finished: bool,
    /// The values that an undo has begun to put back one by one.
    pub(super) undoing: Option<Vec<String>>,
}

/// What a value of warden's took the place of.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Replaced {
    /// The values, in order.
    pub(super) values: Vec<String>,
    /// Whether an older version replaced something before, which it did not record.
    pub(super) unknown: bool,
}

/// The key that holds the values setup wrote to the setting `name`.
pub fn wrote_key(name: &str) -> String {
    format!("warden.{name}.wrote")
}

fn replaced_key(name: &str) -> String {
    format!("warden.{name}.replaced")
}

fn unknown_key(name: &str) -> String {
    format!("warden.{name}.unknown")
}

fn undoing_key(name: &str) -> String {
    format!("warden.{name}.undoing")
}

/// The key that says that a setup got to its end, for the program `name`.
pub fn finished_key(name: &str) -> String {
    format!("warden.{name}.finished")
}

/// The key that holds what setup found in the setting `name`, which it does not write.
pub(super) fn before_key(name: &str) -> String {
    format!("warden.{name}.before")
}

/// Set `key`, now there or not as `old` says, to `true`, or remove it.
fn set_flag(scope: Scope, key: &str, old: bool, wanted: bool) -> Result<()> {
    let values = |on: bool| if on { vec!["true".to_owned()] } else { vec![] };
    set_values(scope, key, &values(old), &values(wanted))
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
            replaced: Replaced {
                values: values(&replaced_key(name)),
                unknown: !values(&unknown_key(name)).is_empty(),
            },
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
    pub(super) const fn is_gone(&self) -> bool {
        self.wrote.is_empty()
            && self.replaced.values.is_empty()
            && !self.replaced.unknown
            && !self.finished
            && self.undoing.is_none()
    }

    /// Record that setup is about to write `value` over `values`, where an older version
    /// may have replaced something `unknown` before.
    pub(super) fn before_writing(
        &mut self,
        scope: Scope,
        name: &str,
        value: &str,
        values: Vec<String>,
        unknown: bool,
    ) -> Result<()> {
        let replaced = Replaced { values, unknown };
        if self.is_none() || self.replaced != replaced {
            // Nothing is taken for warden's while what it replaced is being written.
            self.set_undone(scope, name)?;
            let old = &self.replaced;
            set_flag(scope, &unknown_key(name), old.unknown, unknown)?;
            set_values(scope, &replaced_key(name), &old.values, &replaced.values)?;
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
        set_flag(scope, &finished_key(name), self.finished, true)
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
            set_values(scope, &undoing_key(name), &[], &[undoing])?;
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
        set_flag(scope, &undoing_key(name), self.undoing.is_some(), false)?;
        self.undoing = None;
        Ok(())
    }

    /// Remove the record.
    pub(super) fn remove(&mut self, scope: Scope, name: &str) -> Result<()> {
        self.set_undone(scope, name)?;
        self.clear_undoing(scope, name)?;
        set_flag(scope, &unknown_key(name), self.replaced.unknown, false)?;
        set_values(scope, &replaced_key(name), &self.replaced.values, &[])?;
        set_flag(scope, &finished_key(name), self.finished, false)
    }
}
