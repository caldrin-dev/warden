//! Every file of git's configuration that may choose a signer, whether or not git reads it
//! where undo is run: an `includeIf` that does not hold here may hold where someone
//! commits. What cannot be read counts as choosing one.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};

use super::signers::SSH;
use super::{FORMAT, KEY, PROGRAM, Setting};
use crate::doctor::github::{Entry, Source, places, signer_entries};
use crate::git_settings::{Scope, common_dir, global_files, is_there};

/// The setting for a command that says which key to sign with over SSH.
const KEY_COMMAND: &str = "gpg.ssh.defaultkeycommand";

/// How many files are followed. Git itself follows no more than 10 includes in a row.
const MAX_FILES: usize = 100;

/// A signer that may rely on the settings warden wrote.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reliance {
    /// Why it may, naming the file.
    pub(super) why: String,
    /// Whether it may rely on `gpg.format`, and not on `commit.gpgsign` alone.
    pub(super) on_format: bool,
}

impl Reliance {
    fn unreadable(path: &Path, why: &str) -> Self {
        let path = path.display().to_string();
        Self {
            why: format!("{} cannot be read ({why})", path.escape_debug()),
            on_format: true,
        }
    }

    /// What the signer that `entries`, those of one file, choose may rely on, if they choose
    /// one that is not warden's by `settings` and their record.
    fn of(entries: &[Entry], settings: &[Setting]) -> Option<Self> {
        let is_wardens = |entry: &Entry| {
            let mut named = settings.iter().filter(|setting| setting.name == entry.key);
            named.any(|setting| setting.is_wardens(&entry.value, None))
        };
        let chosen: Vec<&Entry> = entries
            .iter()
            .filter(|entry| !is_include(entry))
            .filter(|entry| match entry.key.as_str() {
                FORMAT => entry.value != SSH,
                _ => !is_wardens(entry),
            })
            .collect();
        let first = chosen.first()?;
        let what = match first.key.as_str() {
            FORMAT => "no longer ssh",
            PROGRAM => "no longer warden's",
            _ => "not warden's",
        };
        let place = places(&[first]);
        let place = place.strip_prefix(&first.key).unwrap_or(&place);
        Some(Self {
            why: format!("{} is {what}{place}", first.key),
            // The programs of other formats have no use for `ssh`.
            on_format: entries.iter().all(|entry| entry.key != FORMAT)
                && chosen
                    .iter()
                    .any(|entry| [PROGRAM, KEY, KEY_COMMAND].contains(&entry.key.as_str())),
        })
    }
}

fn is_include(entry: &Entry) -> bool {
    entry.key.starts_with("include")
}

/// The signers that may rely on what a setup of `scope`, whose file holds `settings`, wrote.
/// The settings of that file itself are not looked at, but what it includes is.
///
/// For a global undo, that is also the system's file and both global ones. For a local one
/// it is the `config.worktree` of every worktree, as they share the file. The files read
/// before the repository's do not count there: warden's settings win over them, so nobody
/// signs by those together with warden's.
pub(super) fn reliances(scope: Scope, settings: &[Setting]) -> Result<Vec<Reliance>> {
    let everywhere =
        signer_entries(None).map_err(|reason| anyhow!("{reason}, so nothing was changed"))?;
    let mut found = Vec::new();
    // Git's environment or command line. An include there is not followed.
    for entry in &everywhere {
        if entry.source == Source::Command {
            if is_include(entry) {
                found.push(Reliance {
                    why: format!("undo does not follow {}", places(&[entry])),
                    on_format: true,
                });
            }
            found.extend(Reliance::of(std::slice::from_ref(entry), settings));
        }
    }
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
            let common = common_dir()?;
            let worktrees = worktree_files(&common)?;
            (Some(common.join("config")), worktrees)
        }
    };
    follow(target, others, settings, &mut found);
    Ok(found)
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
    Ok(files)
}

/// Add to `found` what `target`, but for its own settings, and `others` choose, and every
/// file they include, whatever the condition.
fn follow(
    target: Option<PathBuf>,
    others: Vec<PathBuf>,
    settings: &[Setting],
    found: &mut Vec<Reliance>,
) {
    let target_file = target.as_ref().and_then(|path| path.canonicalize().ok());
    let mut queue: VecDeque<PathBuf> = target.into_iter().chain(others).collect();
    let mut seen = HashSet::new();
    while let Some(path) = queue.pop_front() {
        let (file, entries) = match read(&path) {
            Ok(Some(read)) => read,
            // Git ignores it too.
            Ok(None) => continue,
            Err(why) => {
                let unreadable = Reliance::unreadable(&path, &why);
                if !found.contains(&unreadable) {
                    found.push(unreadable);
                }
                continue;
            }
        };
        // A relative include starts at the directory the file was found in, links and all.
        let directory = path.parent().map(Path::canonicalize).and_then(Result::ok);
        if !seen.insert((file.clone(), directory)) {
            continue;
        }
        if seen.len() > MAX_FILES {
            found.push(Reliance {
                why: format!(
                    "git's configuration includes more than {MAX_FILES} files, of which {} was \
                     not looked at",
                    path.display().to_string().escape_debug()
                ),
                on_format: true,
            });
            return;
        }
        let includes = entries.iter().filter(|entry| is_include(entry));
        queue.extend(includes.map(|entry| path.with_file_name("").join(&entry.value)));
        if target_file.as_ref() != Some(&file) {
            found.extend(Reliance::of(&entries, settings));
        }
    }
}

/// The file that `path` leads to and what it says of signers and includes, `None` if there
/// is none, or why it cannot be read.
fn read(path: &Path) -> Result<Option<(PathBuf, Vec<Entry>)>, String> {
    if !is_there(path)? {
        return Ok(None);
    }
    let file = path.canonicalize().map_err(|e| e.to_string())?;
    let name = path.to_str().ok_or("its path is not valid UTF-8")?;
    let entries = signer_entries(Some(name))?;
    if entries
        .iter()
        .any(|entry| is_include(entry) && entry.value.contains(char::REPLACEMENT_CHARACTER))
    {
        return Err("it includes a path that is not valid UTF-8".to_owned());
    }
    Ok(Some((file, entries)))
}
