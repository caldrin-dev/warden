//! Whether something other than warden signs by the settings that `warden setup git` wrote.
//! Someone who chose another signer since relies on them, though warden wrote them: taken
//! away, that person's commits would silently be unsigned.

use super::{FORMAT, PROGRAM, SIGN_COMMITS, Setting};
use crate::doctor::github::{Entry, places};
use crate::doctor::signing::{in_force, signs_commits};
use crate::git_settings::is_warden;

/// The settings that any program signing over SSH needs as warden does.
const SHARED: [&str; 2] = [FORMAT, SIGN_COMMITS];

/// The `gpg.format` that warden signs in.
const SSH: &str = "ssh";

/// Which signer someone chose since warden was set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Chosen {
    /// Another program, or none, for which git takes `ssh-keygen`. It signs by [`SHARED`].
    program: bool,
    /// Another format, for which git has another program. It signs by [`SIGN_COMMITS`].
    format: bool,
}

impl Chosen {
    /// The signer that `settings`, those of one file, name. That is what a setup of that
    /// file replaces: one named elsewhere stays in force after it or never was.
    pub(super) fn in_file(settings: &[Setting]) -> Self {
        let last = |name: &str| {
            let setting = settings.iter().find(|setting| setting.name == name);
            setting.and_then(|setting| setting.values.last())
        };
        Self {
            program: is_finished(settings) && !last(PROGRAM).is_some_and(|value| is_warden(value)),
            format: last(FORMAT).is_none_or(|value| value != SSH),
        }
    }

    /// The signer that `settings` name, or that git goes by where it reads `found`, which
    /// other files are part of. `older` is whether an older version, which kept no record,
    /// was set up in `settings`.
    pub(super) fn anywhere(settings: &[Setting], older: bool, found: &[Entry]) -> Self {
        let is_set = |name: &str| {
            let mut named = settings.iter().filter(|setting| setting.name == name);
            named.any(|setting| !setting.values.is_empty())
        };
        let here = Self::in_file(settings);
        let program = in_force(found, PROGRAM).is_some_and(|entry| is_warden(&entry.value));
        let format = in_force(found, FORMAT).is_some_and(|entry| entry.value == SSH);
        Self {
            program: here.program || ((older || is_finished(settings)) && !program),
            // Unset in the file, the format is what another one says.
            format: (here.format && is_set(FORMAT)) || !format,
        }
    }

    /// Whether the program is another.
    pub(super) const fn is_program(self) -> bool {
        self.program
    }

    /// Why the signer chosen needs the setting `name` as it is, if it does.
    pub(super) fn needs(self, name: &str) -> Option<&'static str> {
        if self.program && SHARED.contains(&name) {
            Some("as gpg.ssh.program is no longer warden's and what signs now may need it")
        } else if self.format && name == SIGN_COMMITS {
            Some("as gpg.format is no longer ssh and what signs now may need it")
        } else {
            None
        }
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
        .filter(|entry| entry.value != SSH && !is_warden(&entry.value))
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
