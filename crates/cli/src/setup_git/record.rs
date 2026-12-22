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
//! `finished = true` is on the program alone, the last setting written. With it, a program
//! that is the one replaced is one that somebody chose again since, and not one that setup
//! had yet to replace when it was killed.

use anyhow::Result;

use crate::git_settings::{Scope, add_value, set_values};

/// The record of one setting. Without a value written, it says nothing: a command killed
/// while it wrote or removed the record can leave the rest.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Record {
    /// The values setup wrote.
    pub(super) wrote: Vec<String>,
    /// What was there before.
    pub(super) replaced: Replaced,
    /// Whether a setup got to its end since this record was begun.
    pub(super) finished: bool,
}

/// What a value of warden's took the place of.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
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

/// The key that says that a setup got to its end, for the program `name`.
pub fn finished_key(name: &str) -> String {
    format!("warden.{name}.finished")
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
        }
    }

    /// Whether it says nothing about the setting.
    pub(super) const fn is_none(&self) -> bool {
        self.wrote.is_empty()
    }

    /// Whether nothing of it is in the file.
    pub(super) const fn is_gone(&self) -> bool {
        self.wrote.is_empty()
            && self.replaced.values.is_empty()
            && !self.replaced.unknown
            && !self.finished
    }

    /// Record that setup is about to write `value` over `replaced`.
    pub(super) fn before_writing(
        &mut self,
        scope: Scope,
        name: &str,
        value: &str,
        replaced: Replaced,
    ) -> Result<()> {
        if self.is_none() || self.replaced != replaced {
            // Nothing is taken for warden's while what it replaced is being written.
            set_values(scope, &wrote_key(name), &self.wrote, &[])?;
            self.wrote.clear();
            let old = &self.replaced;
            set_flag(scope, &unknown_key(name), old.unknown, replaced.unknown)?;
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

    /// Record whether setup got to its end.
    pub(super) fn set_finished(&mut self, scope: Scope, name: &str, finished: bool) -> Result<()> {
        set_flag(scope, &finished_key(name), self.finished, finished)?;
        self.finished = finished;
        Ok(())
    }

    /// Remove the record, now that the setting is undone. Without `wrote` it counts for
    /// nothing, so that goes first.
    pub(super) fn remove(&self, scope: Scope, name: &str) -> Result<()> {
        set_values(scope, &wrote_key(name), &self.wrote, &[])?;
        set_flag(scope, &unknown_key(name), self.replaced.unknown, false)?;
        set_values(scope, &replaced_key(name), &self.replaced.values, &[])?;
        set_flag(scope, &finished_key(name), self.finished, false)
    }
}
