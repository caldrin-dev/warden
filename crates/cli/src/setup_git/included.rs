//! The files that a configuration file includes, for an undo of that file to name those that
//! choose a signer, whether or not git reads them where it is run: an `includeIf` that does
//! not hold here may hold where someone commits. Nothing is decided by them.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::{FORMAT, SIGN_COMMITS};
use crate::doctor::github::{Entry, includes, places, signer_entries};
use crate::git_settings::{At, Host, Scope, common_dir, global_files, is_there, say};
use crate::setup_github::paste_quote;

/// How many files are looked at. Git itself follows no more than 10 includes in a row.
const MAX_FILES: usize = 100;

/// What is said of signers in the files that a file includes.
#[derive(Debug, Default)]
pub(super) struct Included {
    files: Vec<SignerFile>,
    /// What could not be looked at, and why.
    unread: Vec<String>,
}

/// A file that chooses a signer.
#[derive(Debug)]
struct SignerFile {
    path: String,
    signers: Vec<Entry>,
    overrides: Vec<Override>,
}

/// A setting that has no effect in an included file, as a file on the way to it sets it after
/// the include.
#[derive(Debug, Clone)]
struct Override {
    name: String,
    /// The file that sets it, to print.
    by: String,
}

impl Included {
    /// Look at the files that the file of `at` includes, as they are now.
    pub(super) fn look(at: At<'_>) -> Self {
        let mut found = Self::default();
        match target(at) {
            Ok(Some(target)) => found.follow(at.on, target),
            Ok(None) => {}
            Err(why) => found.unread.push(format!("{} ({why:#})", at.scope.name())),
        }
        found
    }

    fn follow(&mut self, on: &dyn Host, target: PathBuf) {
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([(target, Vec::<Override>::new())]);
        while let Some((path, overrides)) = queue.pop_front() {
            let shown = path.display().to_string();
            let shown = shown.escape_debug();
            match is_there(&path) {
                Ok(true) => {}
                // Git ignores it too.
                Ok(false) => continue,
                Err(why) => {
                    self.unread(format!("{shown} ({why})"));
                    continue;
                }
            }
            let is_target = seen.is_empty();
            if !seen.insert(path.canonicalize().unwrap_or_else(|_| path.clone())) {
                continue;
            }
            if seen.len() > MAX_FILES {
                self.unread(format!("{shown} (there are more than {MAX_FILES} files)"));
                return;
            }
            let Some(file) = path.to_str() else {
                self.unread(format!("{shown} (its path is not valid UTF-8)"));
                continue;
            };
            if !is_target {
                match signer_entries(on, file) {
                    Ok(signers) if signers.is_empty() => {}
                    Ok(signers) => self.files.push(SignerFile {
                        path: file.to_owned(),
                        signers,
                        overrides: overrides.clone(),
                    }),
                    Err(why) => self.unread(format!("{shown} ({why})")),
                }
            }
            match includes(on, file) {
                // The last first: of a file included twice, that is the one that counts.
                Ok(all) => queue.extend(all.into_iter().rev().map(|include| {
                    let here = include.overridden.into_iter().map(|name| Override {
                        name,
                        by: shown.to_string(),
                    });
                    // A relative one starts at the file that has it.
                    let path = path.with_file_name("").join(include.path);
                    (path, overrides.iter().cloned().chain(here).collect())
                })),
                Err(why) => self.unread(format!("what {shown} includes ({why})")),
            }
        }
    }

    fn unread(&mut self, what: String) {
        if !self.unread.contains(&what) {
            self.unread.push(what);
        }
    }

    /// Say that signing may have changed there, now that the file of `at` has these
    /// values of `gpg.format` and `commit.gpgsign`.
    pub(super) fn say(&self, at: At<'_>, format: &str, sign_commits: &str) {
        if !self.files.is_empty() {
            let signers: Vec<&Entry> = self.files.iter().flat_map(|file| &file.signers).collect();
            say!(
                at,
                "Commit signing may have changed where git also reads {}. {} now has gpg.format \
                 {format} and commit.gpgsign {sign_commits}. To sign every commit there again, the \
                 second command only for a signer over SSH:",
                places(&signers),
                at.scope.name(),
            );
        }
        for file in &self.files {
            file.say_commands(at);
        }
        if !self.unread.is_empty() {
            say!(
                at,
                "Could not look at {}. If a signer is chosen there, check that commits are still \
                 signed",
                self.unread.join(", ")
            );
        }
    }
}

impl SignerFile {
    /// Print the commands that have git sign every commit where it reads this file, and what
    /// keeps them from it.
    fn say_commands(&self, at: At<'_>) {
        let shown = self.path.escape_debug();
        if let Some(path) = paste_quote(&self.path) {
            for (name, value) in [(SIGN_COMMITS, "true"), (FORMAT, "ssh")] {
                say!(at, "  git config --file {path} {name} {value}");
            }
        } else {
            say!(
                at,
                "  In {shown}, set {SIGN_COMMITS} to true, and {FORMAT} to ssh, with an editor: \
                 its name is not safe to paste"
            );
        }
        for Override { name, by } in &self.overrides {
            say!(
                at,
                "  {name} has no effect in {shown} while {by} sets it further down than the \
                 include that leads there: move that include below it first"
            );
        }
    }
}

/// The file that `git config` changes for `at`, if it is there, by a path that holds
/// wherever a command with it is run.
pub(super) fn target(at: At<'_>) -> Result<Option<PathBuf>> {
    let file = match at.scope {
        Scope::Global => {
            let is_readable = |path: &PathBuf| is_there(Path::new(path)) == Ok(true);
            global_files(at.on).into_iter().rfind(is_readable)
        }
        Scope::Local => Some(common_dir(at.on)?.join("config")),
    };
    Ok(file.map(std::path::absolute).transpose()?)
}
