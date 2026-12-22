//! Whether something other than warden may sign by the settings that `warden setup git`
//! wrote. Someone who chose another signer relies on them, though warden wrote them: taken
//! away, that person's commits would silently be unsigned. They go only where nothing that
//! undo can reach may rely on them.

use anyhow::Result;

use super::reach::{Reliance, reliances};
use super::{FORMAT, PROGRAM, SIGN_COMMITS, Setting, is_older};
use crate::doctor::github::{Entry, places};
use crate::doctor::signing::{in_force, is_wardens_program, signs_commits};
use crate::git_settings::Scope;

/// The settings that any program signing over SSH needs as warden does.
const SHARED: [&str; 2] = [FORMAT, SIGN_COMMITS];

/// The `gpg.format` that warden signs in.
pub(super) const SSH: &str = "ssh";

/// The signers other than warden that may sign by what setup wrote.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Chosen {
    /// The file names another program, or none, for which git takes `ssh-keygen`. It signs
    /// by [`SHARED`].
    program: bool,
    /// The file names another format, or none, for which git has another program. It signs
    /// by [`SIGN_COMMITS`].
    format: bool,
    /// Those that other files may choose.
    elsewhere: Vec<Reliance>,
}

impl Chosen {
    /// The signer that `settings`, those of one file, name. That is what a setup of that
    /// file replaces: one named elsewhere stays in force after it or never was.
    pub(super) fn in_file(settings: &[Setting]) -> Self {
        let last = |name: &str| {
            let setting = settings.iter().find(|setting| setting.name == name)?;
            Some((setting, setting.values.last()?))
        };
        let is_wardens =
            last(PROGRAM).is_some_and(|(setting, value)| setting.is_wardens(value, None));
        Self {
            program: (is_finished(settings) || is_older(settings)) && !is_wardens,
            format: last(FORMAT).is_none_or(|(_, value)| value != SSH),
            elsewhere: Vec::new(),
        }
    }

    /// The signers that `settings`, those of the file of `scope`, name, or any other file
    /// that undo can reach.
    pub(super) fn anywhere(scope: Scope, settings: &[Setting]) -> Result<Self> {
        Ok(Self {
            elsewhere: reliances(scope, settings)?,
            ..Self::in_file(settings)
        })
    }

    /// Whether the program is another.
    pub(super) const fn is_program(&self) -> bool {
        self.program
    }

    /// Why a signer may need the setting `name` as it is, if one may.
    pub(super) fn needs(&self, name: &str) -> Option<String> {
        if !SHARED.contains(&name) {
            return None;
        }
        let mut why = Vec::new();
        if self.program {
            why.push("gpg.ssh.program is no longer warden's");
        } else if self.format && name == SIGN_COMMITS {
            why.push("gpg.format is no longer ssh");
        }
        let elsewhere = self.elsewhere.iter();
        why.extend(
            elsewhere
                .filter(|reliance| reliance.on_format || name == SIGN_COMMITS)
                .map(|reliance| reliance.why.as_str()),
        );
        (!why.is_empty()).then(|| {
            format!(
                "as {}, and what signs by that may need it",
                why.join(" and ")
            )
        })
    }
}

/// Whether a setup got to its end in the file of `settings`, by its record. Before that, a
/// program that is not a warden is one that setup had yet to replace.
fn is_finished(settings: &[Setting]) -> bool {
    settings
        .iter()
        .any(|setting| setting.name == PROGRAM && setting.record.finished)
}

/// What to say where the current repository names a signer of its own, but had git sign
/// with it by settings that a global undo took away. Git read `before`, and now `after`.
pub(super) fn relied_on_global(before: &[Entry], after: &[Entry]) -> Option<String> {
    let own: Vec<&Entry> = [PROGRAM, FORMAT]
        .into_iter()
        .filter_map(|name| in_force(before, name))
        .filter(|entry| entry.source.is_repository())
        .filter(|entry| entry.value != SSH && !is_wardens_program(before, &entry.value))
        .collect();
    let value = |found, name| in_force(found, name).map(|entry: &Entry| entry.value.clone());
    let gone: Vec<&str> = SHARED
        .into_iter()
        .filter(|name| value(before, name) != value(after, name))
        .collect();
    if own.is_empty() || gone.is_empty() || !signs_commits(before) {
        return None;
    }
    Some(format!(
        "This repository names its own signer, {}, but relied on the global {}, which this \
         changed. Set what it needs in its own configuration, or git no longer signs every commit \
         here with it",
        places(&own),
        gone.join(" and ")
    ))
}
