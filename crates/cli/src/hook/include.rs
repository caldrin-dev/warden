//! `Include` lines of `~/.ssh/config`: which files an argument names, and
//! their text for the alias reader.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::files::{MAX_BYTES, is_regular_file};

/// The most directory entries and files one run looks at on the disk.
const MAX_LOOKUPS: usize = 10_000;

/// Resolves the `Include` arguments of one run. All of them share one budget
/// of [`MAX_BYTES`] of text and one of [`MAX_LOOKUPS`] directory entries
/// listed and files read, so many lines or directories cannot add up to more,
/// and each directory is listed once.
pub(crate) struct Includes<'a> {
    home: &'a Path,
    remaining: Cell<u64>,
    lookups: Cell<usize>,
    listings: RefCell<HashMap<PathBuf, Vec<String>>>,
}

impl<'a> Includes<'a> {
    /// A resolver for the user whose home directory is `home`.
    #[must_use]
    pub(crate) fn new(home: &'a Path) -> Self {
        Self::with_lookups(home, MAX_LOOKUPS)
    }

    fn with_lookups(home: &'a Path, lookups: usize) -> Self {
        Self {
            home,
            lookups: Cell::new(lookups),
            remaining: Cell::new(MAX_BYTES),
            listings: RefCell::new(HashMap::new()),
        }
    }

    /// The text of the files an `Include` argument names, joined by
    /// newlines: `~/` stands for the home directory, a relative path is
    /// relative to `<home>/.ssh`, and `*` and `?` match in the last path
    /// component only. Files come from `read` (which refuses what is not a
    /// small regular file) in sorted order. Once a shared budget is spent
    /// nothing is listed or read any more. `None` when nothing was read.
    pub(crate) fn text(
        &self,
        argument: &str,
        read: &dyn Fn(&Path) -> Option<String>,
    ) -> Option<String> {
        let mut text = String::new();
        for word in argument.split_whitespace() {
            let word = word.trim_matches('"');
            for file in self.expand(word) {
                if self.spent() {
                    return (!text.is_empty()).then_some(text);
                }
                self.lookups.set(self.lookups.get() - 1);
                let Some(body) = read(&file) else {
                    continue;
                };
                let joined = u64::try_from(body.len() + 1).unwrap_or(u64::MAX);
                if joined > self.remaining.get() {
                    self.remaining.set(0);
                    return (!text.is_empty()).then_some(text);
                }
                self.remaining.set(self.remaining.get() - joined);
                text.push_str(&body);
                text.push('\n');
            }
        }
        (!text.is_empty()).then_some(text)
    }

    /// Whether nothing more may be read.
    fn spent(&self) -> bool {
        self.remaining.get() == 0 || self.lookups.get() == 0
    }

    /// The paths a single `Include` pattern names, sorted.
    fn expand(&self, pattern: &str) -> Vec<PathBuf> {
        if self.spent() {
            return Vec::new();
        }
        let full = match pattern.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None if pattern.starts_with('/') => PathBuf::from(pattern),
            None => self.home.join(".ssh").join(pattern),
        };
        let Some(name) = full.file_name().and_then(|name| name.to_str()) else {
            return Vec::new();
        };
        if !name.contains(['*', '?']) {
            return vec![full];
        }
        let Some(dir) = full.parent() else {
            return Vec::new();
        };
        let mut listings = self.listings.borrow_mut();
        let entries = listings
            .entry(dir.to_path_buf())
            .or_insert_with_key(|dir| list(dir, &self.lookups));
        entries
            .iter()
            .filter(|entry| glob_matches(name, entry))
            .map(|entry| dir.join(entry))
            .collect()
    }
}

/// The names of the regular files in `dir`, sorted; devices, pipes and
/// directories are never candidates. Each entry looked at is taken from
/// `lookups`, and none past it.
fn list(dir: &Path, lookups: &Cell<usize>) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .take(lookups.get())
        .inspect(|_| lookups.set(lookups.get() - 1))
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            is_regular_file(&entry.path()).then_some(name)
        })
        .collect();
    names.sort();
    names
}

/// Whether `name` matches `pattern`, where `*` is any run of characters and
/// `?` any one. Like the shell's glob, a name with a leading `.` matches
/// only a pattern that starts with `.`.
fn glob_matches(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(c) if *c == '?' || *c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => {
                let Some((star_p, star_n)) = star else {
                    return false;
                };
                p = star_p + 1;
                n = star_n + 1;
                star = Some((star_p, star_n + 1));
            }
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests;
