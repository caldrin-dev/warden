//! The files that a configuration file includes, for an undo of that file to name those that
//! choose a signer, whether or not git reads them where it is run: an `includeIf` that does
//! not hold here may hold where someone commits. Nothing is decided by them.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::Result;
use warden_broker_proto::output::println;

use super::{FORMAT, SIGN_COMMITS};
use crate::doctor::github::{Entry, includes, places, signer_entries};
use crate::git_settings::{Scope, common_dir, global_files, is_there};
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
    /// Look at the files that the file of `scope` includes, as they are now.
    pub(super) fn look(scope: Scope) -> Self {
        let mut found = Self::default();
        match target(scope) {
            Ok(Some(target)) => found.follow(target),
            Ok(None) => {}
            Err(why) => found.unread.push(format!("{} ({why:#})", scope.name())),
        }
        found
    }

    fn follow(&mut self, target: PathBuf) {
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
                match signer_entries(file) {
                    Ok(signers) if signers.is_empty() => {}
                    Ok(signers) => self.files.push(SignerFile {
                        path: file.to_owned(),
                        signers,
                        overrides: overrides.clone(),
                    }),
                    Err(why) => self.unread(format!("{shown} ({why})")),
                }
            }
            match includes(file) {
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

    /// Say that signing may have changed there, now that the file of `scope` has these
    /// values of `gpg.format` and `commit.gpgsign`.
    pub(super) fn say(&self, scope: Scope, format: &str, sign_commits: &str) {
        if !self.files.is_empty() {
            let signers: Vec<&Entry> = self.files.iter().flat_map(|file| &file.signers).collect();
            println!(
                "Commit signing may have changed where git also reads {}. {} now has gpg.format \
                 {format} and commit.gpgsign {sign_commits}. To sign every commit there again, the \
                 second command only for a signer over SSH:",
                places(&signers),
                scope.name(),
            );
        }
        for file in &self.files {
            file.say_commands();
        }
        if !self.unread.is_empty() {
            println!(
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
    fn say_commands(&self) {
        let shown = self.path.escape_debug();
        if let Some(path) = paste_quote(&self.path) {
            for (name, value) in [(SIGN_COMMITS, "true"), (FORMAT, "ssh")] {
                println!("  git config --file {path} {name} {value}");
            }
        } else {
            println!(
                "  In {shown}, set {SIGN_COMMITS} to true, and {FORMAT} to ssh, with an editor: \
                 its name is not safe to paste"
            );
        }
        for Override { name, by } in &self.overrides {
            println!(
                "  {name} has no effect in {shown} while {by} sets it further down than the \
                 include that leads there: move that include below it first"
            );
        }
    }
}

/// The file that `git config` changes for `scope`, if it is there, by a path that holds
/// wherever a command with it is run.
pub(super) fn target(scope: Scope) -> Result<Option<PathBuf>> {
    let file = match scope {
        Scope::Global => {
            let is_readable = |path: &PathBuf| is_there(Path::new(path)) == Ok(true);
            global_files().into_iter().rfind(is_readable)
        }
        Scope::Local => Some(common_dir()?.join("config")),
    };
    Ok(file.map(std::path::absolute).transpose()?)
}
