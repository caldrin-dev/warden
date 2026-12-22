//! Every file of git's configuration that may choose a signer, whether or not git reads it
//! where warden is run: an `includeIf` that does not hold here may hold where someone
//! commits. Setup looks at them before it writes anything, and undo again: what was there
//! before warden does not rely on it. What cannot be read counts as choosing a signer,
//! unless it could not be read before either.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf, absolute};

use anyhow::{Context as _, Result, anyhow};

use super::signers::SSH;
use super::snapshot::Snapshot;
use super::{FORMAT, KEY, PROGRAM, Setting};
use crate::doctor::github::{Entry, Source, places, signer_entries};
use crate::git_settings::{Scope, common_dir, global_files, is_there};

/// The setting for a command that says which key to sign with over SSH.
const KEY_COMMAND: &str = "gpg.ssh.defaultkeycommand";

/// How many files are followed. Git itself follows no more than 10 includes in a row.
const MAX_FILES: usize = 100;

/// Stands for the file that setup changes, wherever it is, in a [`Snapshot`].
const TARGET: &str = "";

/// Stands for git's environment and command line in a [`Snapshot`].
const COMMAND: &str = "command";

/// A signer that may rely on the settings warden wrote.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reliance {
    /// Why it may, naming the file.
    pub(super) why: String,
    /// Whether it may rely on `gpg.format`, and not on `commit.gpgsign` alone.
    pub(super) on_format: bool,
}

/// What is within reach.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Reach {
    /// The signers that may rely on what warden wrote: those that were not there before.
    pub(super) relying: Vec<Reliance>,
    /// Why something was not looked at, where that was so before, too.
    pub(super) not_looked_at: Vec<String>,
    /// All of it, to compare with later.
    pub(super) seen: Snapshot,
}

fn is_include(entry: &Entry) -> bool {
    entry.key.starts_with("include")
}

/// What a setup of `scope`, whose file holds `settings`, has within reach. `before` is what
/// was there before that setup; without it, everything counts as chosen since. The settings
/// of that file itself are not looked at, but what it includes is.
///
/// For a global setup, that is also the system's file and both global ones. For a local one
/// it is the `config.worktree` of every worktree, as they share the file. The files read
/// before the repository's do not count there: warden's settings win over them, so nobody
/// signs by those together with warden's.
pub(super) fn reach(
    scope: Scope,
    settings: &[Setting],
    before: Option<&Snapshot>,
) -> Result<Reach> {
    let everywhere =
        signer_entries(None).map_err(|reason| anyhow!("{reason}, so nothing was changed"))?;
    let (target, others) = match scope {
        Scope::Global => {
            let mut others = global_files();
            let target = others
                .iter()
                .rposition(|path| matches!(is_there(path), Ok(true)))
                .map(|at| others.remove(at));
            others.extend(system_files(&everywhere));
            (target, others)
        }
        Scope::Local => {
            // The same from every directory.
            let common = common_dir()?
                .canonicalize()
                .context("cannot find the repository, so nothing was changed")?;
            let worktrees = worktree_files(&common)?;
            (Some(common.join("config")), worktrees)
        }
    };
    let mut walk = Walk {
        settings,
        before,
        reach: Reach::default(),
    };
    walk.command(&everywhere);
    walk.files(target, others);
    Ok(walk.reach)
}

/// The files of the system's configuration that choose a signer or include another file.
fn system_files(everywhere: &[Entry]) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = everywhere
        .iter()
        .filter(|entry| entry.source == Source::System)
        .filter_map(|entry| entry.origin.strip_prefix("file:"))
        .map(PathBuf::from)
        .collect();
    files.dedup();
    files
}

/// The `config.worktree` of each worktree of the repository in `common`, there or not.
fn worktree_files(common: &Path) -> Result<Vec<PathBuf>> {
    let mut files = vec![common.join("config.worktree")];
    let linked = common.join("worktrees");
    if linked.try_exists().context("nothing was changed")? {
        let context = || format!("cannot list {}, so nothing was changed", linked.display());
        for entry in linked.read_dir().with_context(context)? {
            files.push(entry.with_context(context)?.path().join("config.worktree"));
        }
    }
    // Which ones are looked at must not change where there are too many.
    files.sort();
    Ok(files)
}

struct Walk<'a> {
    settings: &'a [Setting],
    before: Option<&'a Snapshot>,
    reach: Reach,
}

impl Walk<'_> {
    /// Whether what `parts` say was not there before.
    fn is_new(&mut self, parts: [&str; 3]) -> bool {
        self.reach.seen.add(parts);
        self.before.is_none_or(|before| !before.has(parts))
    }

    /// Take note of something that is not looked at, for which `parts` stand. `is_new` is
    /// whether it is within reach only since.
    fn skip(&mut self, parts: [&str; 3], is_new: bool, why: String) {
        if self.is_new(parts) || is_new {
            self.rely(Reliance {
                why,
                on_format: true,
            });
        } else if !self.reach.not_looked_at.contains(&why) {
            self.reach.not_looked_at.push(why);
        }
    }

    fn rely(&mut self, reliance: Reliance) {
        if !self.reach.relying.contains(&reliance) {
            self.reach.relying.push(reliance);
        }
    }

    /// Git's environment or command line, among `everywhere`. An include there is not
    /// followed.
    fn command(&mut self, everywhere: &[Entry]) {
        for entry in everywhere {
            if entry.source != Source::Command {
                continue;
            }
            if is_include(entry) {
                let why = format!("{} is not followed", places(&[entry]));
                self.skip([COMMAND, &entry.key, &entry.value], false, why);
            } else {
                self.signer(COMMAND, std::slice::from_ref(entry), false);
            }
        }
    }

    /// `target`, but for its own settings, and `others`, and every file they include,
    /// whatever the condition.
    fn files(&mut self, target: Option<PathBuf>, others: Vec<PathBuf>) {
        let target_file = target.as_ref().and_then(|path| path.canonicalize().ok());
        let from_git = target.into_iter().chain(others);
        // With whether a file is within reach only since.
        let mut queue: VecDeque<(PathBuf, bool)> = from_git.map(|path| (path, false)).collect();
        let mut seen = HashSet::new();
        while let Some((path, is_new)) = queue.pop_front() {
            let there = is_there(&path);
            // Git ignores it too.
            if there == Ok(false) {
                continue;
            }
            let file = path.canonicalize().or_else(|_| absolute(&path));
            let file = file.unwrap_or_else(|_| path.clone());
            // A relative include starts at the directory the file was found in, links and all.
            let directory = path.parent().map(Path::canonicalize).and_then(Result::ok);
            // Before git is run for it: a file can be included any number of times.
            if !seen.insert((file.clone(), directory, is_new)) {
                continue;
            }
            let shown = path.display().to_string();
            let shown = shown.escape_debug();
            let name = if target_file.as_ref() == Some(&file) {
                TARGET.into()
            } else {
                file.to_string_lossy()
            };
            if seen.len() > MAX_FILES {
                let why = format!(
                    "git's configuration includes more than {MAX_FILES} files, of which {shown} was \
                     not looked at"
                );
                self.skip([&name, "too many", ""], is_new, why);
                return;
            }
            let entries = match there.and_then(|_| read(&path)) {
                Ok(entries) => entries,
                Err(why) => {
                    let why = format!("{shown} cannot be read ({why})");
                    self.skip([&name, "unreadable", ""], is_new, why);
                    continue;
                }
            };
            for entry in entries.iter().filter(|entry| is_include(entry)) {
                let parts = [&*name, &entry.key, &entry.value];
                if entry.value.contains(char::REPLACEMENT_CHARACTER) {
                    let why = format!("{shown} includes a path that is not valid UTF-8");
                    self.skip(parts, is_new, why);
                } else {
                    let is_new = self.is_new(parts) || is_new;
                    queue.push_back((path.with_file_name("").join(&entry.value), is_new));
                }
            }
            if name != TARGET {
                self.signer(&name, &entries, is_new);
            }
        }
    }

    /// What the signer that `entries`, those of `file`, choose may rely on, if they choose one
    /// that is not warden's, and did not before or were not within reach, as `is_new` says.
    fn signer(&mut self, file: &str, entries: &[Entry], is_new: bool) {
        let settings = self.settings;
        let is_wardens = |entry: &Entry| {
            let mut named = settings.iter().filter(|setting| setting.name == entry.key);
            named.any(|setting| setting.is_wardens(&entry.value, None))
        };
        let mut chosen = Vec::new();
        for entry in entries.iter().filter(|entry| !is_include(entry)) {
            let is_new = self.is_new([file, &entry.key, &entry.value]) || is_new;
            let is_signer = match entry.key.as_str() {
                FORMAT => entry.value != SSH,
                _ => !is_wardens(entry),
            };
            if is_new && is_signer {
                chosen.push(entry);
            }
        }
        let Some(first) = chosen.first() else {
            return;
        };
        let what = match first.key.as_str() {
            FORMAT => "no longer ssh",
            PROGRAM => "no longer warden's",
            _ => "not warden's",
        };
        let place = places(&[first]);
        let place = place.strip_prefix(&first.key).unwrap_or(&place);
        self.rely(Reliance {
            why: format!("{} is {what}{place}", first.key),
            // The programs of other formats have no use for `ssh`.
            on_format: entries.iter().all(|entry| entry.key != FORMAT)
                && chosen
                    .iter()
                    .any(|entry| [PROGRAM, KEY, KEY_COMMAND].contains(&entry.key.as_str())),
        });
    }
}

/// What the file at `path` says of signers and includes, or why it cannot be read.
fn read(path: &Path) -> Result<Vec<Entry>, String> {
    signer_entries(Some(path.to_str().ok_or("its path is not valid UTF-8")?))
}
