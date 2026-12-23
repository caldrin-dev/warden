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
//! touched again. A program called warden goes with the one recorded, whatever its path. After
//! that, and before `wrote`, it makes `finished = undone`: a program that is there while the
//! record says so is someone's own, also one called warden, unless `wrote` names it. Where it has several values to put
//! back, which takes git several writes, it first records them all in one: `undoing =
//! ["false","true"]`. Once it has said everything, `found = undone` says that the records only
//! wait to be removed, and the run that removes them takes nothing else out.
//!
//! Without any record, a program called warden is taken for the setup of an older version,
//! which kept none.
//!
//! A setup or an undo reads all of it before it changes anything, and refuses where a record
//! is not as written above. That goes for a field it does not know too: once [`Replaced`] has a
//! new one, a warden from before it, run after a downgrade, calls each record that holds it
//! damaged. So leave a new field out of the record wherever it says nothing, as `unknown` and
//! `since` are.
//!
//! Where `wrote` of the program is gone, which is what the refusal of a damaged one says to
//! do, `finished = true` still says that a setup wrote one. It is certain which if there is
//! only one that was not there before, and that is called warden or is the program that runs.
//! Anything else is refused until someone records which it was, or that it was none:
//! `finished = undone`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Error, Result, anyhow};
use serde::{Deserialize, Serialize};

use super::included::target;
use super::state::NAMES;
use super::{FORMAT, KEY, PROGRAM, SIGN_COMMITS, command};
use crate::git_settings::{Scope, add_value, quoted, set_values};
use crate::setup_github::paste_quote;

/// The start of every key warden ever wrote.
pub(super) const KEY_PREFIX: &str = "key::";

/// Where a development version recorded digests of other signers.
pub(super) const BEFORE_SIGNERS: &str = "warden.signers.before";

/// The key that holds the signers that the first setup found, by the names of the settings.
pub(super) const FOUND: &str = "warden.signers.found";

/// What [`FOUND`] is once an undo has only the records left to remove, and
/// [`finished_key`] once it has put back the program.
pub(super) const UNDONE: &str = "undone";

/// The record of one setting. Without a value written, it does not say that the setting is
/// warden's.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Record {
    /// The values setup wrote.
    pub(super) wrote: Vec<String>,
    /// What an undo puts there.
    pub(super) replaced: Replaced,
    /// What got to its end, for the program.
    pub(super) finished: Option<Finished>,
    /// The values that an undo has begun to put back one by one.
    pub(super) undoing: Option<Vec<String>>,
}

/// What the program says of the setup, once that has written it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Finished {
    /// A setup got to its end: it wrote a program.
    Setup,
    /// That program is not there any more.
    Undone,
}

impl Finished {
    const fn recorded(self) -> &'static str {
        match self {
            Self::Setup => "true",
            Self::Undone => UNDONE,
        }
    }

    fn parse(recorded: &str) -> Option<Self> {
        let all = [Self::Setup, Self::Undone];
        all.into_iter().find(|one| one.recorded() == recorded)
    }
}

/// The values of each setting that chooses a signer, by its name.
pub(super) type Signers = BTreeMap<String, Vec<String>>;

/// What [`FOUND`] says.
#[derive(Debug)]
pub(super) enum Found {
    /// The signers that were there before warden.
    Signers(Signers),
    /// [`UNDONE`].
    Undone,
}

impl Found {
    /// The one among `entries`, the keys and values of a configuration file.
    pub(super) fn of(entries: &[(String, String)]) -> Result<Option<Self>, Damaged> {
        read_one(entries, FOUND, |found| {
            if found == UNDONE {
                return Some(Self::Undone);
            }
            serde_json::from_str(found).ok().map(Self::Signers)
        })
    }
}

/// The key of a record that is not as warden writes it, at whatever point it is killed:
/// someone changed it. What it said is not known, so nothing can go by it.
#[derive(Debug)]
pub(super) struct Damaged(String);

impl Damaged {
    /// Why nothing is done in the file of `scope`, and what to do.
    pub(super) fn refusal(&self, scope: Scope) -> Error {
        let Self(key) = self;
        let file = file_of(scope);
        anyhow!(
            "nothing was changed: {key} in {file} is damaged. `{}` keeps there what it wrote and \
             replaced, and this is not as it wrote it. Correct it with an editor, or remove it \
             with `git config {} --unset-all {key}`, and run this again. If you remove it, warden \
             no longer knows what it said and may not put back everything as it was: check {} \
             after an undo",
            command(scope),
            scope.flag(),
            NAMES.join(", ")
        )
    }
}

/// The file of `scope`, to print.
fn file_of(scope: Scope) -> String {
    match target(scope) {
        Ok(Some(path)) => path.display().to_string().escape_debug().to_string(),
        Ok(None) | Err(_) => scope.name().to_owned(),
    }
}

/// Why nothing is done in the file of `scope` where a setup is recorded, but not which of
/// `programs`, the values there, it wrote, and what to do. It can be one of `candidates`.
pub(super) fn unrecorded_refusal(
    scope: Scope,
    programs: &[String],
    candidates: &BTreeSet<&String>,
) -> Error {
    let git = format!("git config {}", scope.flag());
    let setup = command(scope);
    let file = file_of(scope);
    let wrote = wrote_key(PROGRAM);
    let commands: String = candidates
        .iter()
        .map(|program| match paste_quote(program) {
            Some(pasted) => format!("  If setup wrote {program:?}: {git} {wrote} {pasted}\n"),
            None => format!(
                "  If setup wrote {program:?}, which is not safe to paste into a command, set \
                 {wrote} to it in {file} with an editor\n"
            ),
        })
        .collect();
    anyhow!(
        "nothing was changed: {PROGRAM} in {file} is {}, and the record of which program \
         `{setup}` wrote is gone. Say which it was, then run this again:\n\
         {commands}  If setup wrote none that is there now: {git} {} {UNDONE}\n\
         `{setup} --undo` then takes out the program that setup wrote and any other called \
         warden, or leaves all of them if it wrote none. `{setup}` writes its own in the place \
         of all of them, and records those that the undo would leave, for an undo after that to \
         put them back",
        quoted(programs),
        finished_key(PROGRAM)
    )
}

/// What the value of `key` among `entries` says as `read` takes it, if it is there. It is
/// damaged where there are several, or `read` gives `None`.
fn read_one<T>(
    entries: &[(String, String)],
    key: &str,
    read: impl FnOnce(&str) -> Option<T>,
) -> Result<Option<T>, Damaged> {
    let mut values = entries.iter().filter(|(name, _)| name == key);
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some((_, one)), None) => read(one).map(Some).ok_or_else(|| Damaged(key.to_owned())),
        (Some(_), Some(_)) => Err(Damaged(key.to_owned())),
    }
}

/// `values` recorded of the setting `name`, or `None` if git would not take them back.
/// Booleans are as [`bool_values`](crate::git_settings::bool_values) gives them.
fn restorable(name: &str, values: Vec<String>) -> Option<Vec<String>> {
    if name == SIGN_COMMITS {
        let values = values.iter().map(|value| Some(as_bool(value)?.to_string()));
        return values.collect();
    }
    // It could not be given to git.
    let is_text = !values.iter().any(|value| value.contains('\0'));
    is_text.then_some(values)
}

/// What git takes `value` for where it wants a boolean, if it is one.
fn as_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" | "" => Some(false),
        number => number.parse::<i32>().ok().map(|number| number != 0),
    }
}

/// Whether `value` is one that setup could have written to the setting `name`.
fn is_from_setup(name: &str, value: &str) -> bool {
    match name {
        FORMAT => value == "ssh",
        SIGN_COMMITS => value == "true",
        KEY => value.starts_with(KEY_PREFIX),
        _ => !value.is_empty(),
    }
}

/// What a value of warden's took the place of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// What was `recorded` of the setting `name`, or `None` if warden did not write it so.
    fn parse(name: &str, recorded: &str) -> Option<Self> {
        let parsed: Self = serde_json::from_str(recorded).ok()?;
        let replaced = Self {
            values: restorable(name, parsed.values)?,
            ..parsed
        };
        (!replaced.is_nothing()).then_some(replaced)
    }

    /// Whether it says no more than that there was nothing, which is not recorded.
    fn is_nothing(&self) -> bool {
        *self == Self::default()
    }
}

/// The key that holds the values setup wrote to the setting `name`.
pub(crate) fn wrote_key(name: &str) -> String {
    format!("warden.{name}.wrote")
}

fn replaced_key(name: &str) -> String {
    format!("warden.{name}.replaced")
}

fn undoing_key(name: &str) -> String {
    format!("warden.{name}.undoing")
}

/// The key that says that a setup got to its end, for the program `name`.
pub(crate) fn finished_key(name: &str) -> String {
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
    pub(super) fn of(entries: &[(String, String)], name: &str) -> Result<Self, Damaged> {
        let key = wrote_key(name);
        let wrote = entries.iter().filter(|(entry, _)| *entry == key);
        let wrote: Vec<String> = wrote.map(|(_, value)| value.clone()).collect();
        if !wrote.iter().all(|value| is_from_setup(name, value)) {
            return Err(Damaged(key));
        }
        let replaced = read_one(entries, &replaced_key(name), |replaced| {
            Replaced::parse(name, replaced)
        })?;
        let finished = read_one(entries, &finished_key(name), Finished::parse)?;
        let undoing = read_one(entries, &undoing_key(name), |undoing| {
            restorable(name, serde_json::from_str(undoing).ok()?)
        })?;
        Ok(Self {
            wrote,
            replaced: replaced.unwrap_or_default(),
            finished,
            undoing,
        })
    }

    /// Whether it does not say that the setting is warden's.
    pub(super) const fn is_none(&self) -> bool {
        self.wrote.is_empty()
    }

    /// Whether nothing of it is in the file.
    pub(super) fn is_gone(&self) -> bool {
        self.wrote.is_empty()
            && self.replaced.is_nothing()
            && self.finished.is_none()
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

    /// Record what got to its end.
    pub(super) fn set_finished(&self, scope: Scope, name: &str, finished: Finished) -> Result<()> {
        if self.finished == Some(finished) {
            return Ok(());
        }
        let recorded = finished.recorded().to_owned();
        set_one(scope, &finished_key(name), false, Some(recorded))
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
        if !self.is_none() && self.finished.is_some() {
            self.set_finished(scope, name, Finished::Undone)?;
            self.finished = Some(Finished::Undone);
        }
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
        set_one(scope, &finished_key(name), self.finished.is_some(), None)
    }
}
