//! Git's own answers about its credential settings for `https://github.com`: which
//! entries apply, in what order, and which file each is in.

use std::collections::{BTreeMap, btree_map};

use crate::git_settings::{GitCall, Host, already_bools};

/// Why nothing is known where there is no git.
const NOT_RUN: &str = "git could not be run";

/// The host git asks about.
const GITHUB_HOST: &str = "github.com";

/// The part of git's configuration an entry is in, in the order git reads them. A file
/// one includes counts as that part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Source {
    System,
    Global,
    /// The repository's `.git/config`, which its worktrees share.
    Local,
    /// The worktree's `config.worktree`.
    Worktree,
    /// Git's environment or command line.
    Command,
}

impl Source {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            // Apple's git reads a file of its own before the system's, and calls it "unknown".
            "system" | "unknown" => Self::System,
            "global" => Self::Global,
            "local" => Self::Local,
            "worktree" => Self::Worktree,
            "command" => Self::Command,
            _ => return None,
        })
    }

    /// Whether it is the current repository's own.
    pub(crate) const fn is_repository(self) -> bool {
        matches!(self, Self::Local | Self::Worktree)
    }
}

/// One credential entry of git's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Its key, such as `credential.helper` or `credential.https://github.com.helper`.
    pub key: String,
    /// Its value: for a helper, empty to drop the helpers before it.
    pub value: String,
    pub source: Source,
    /// Where git says it is, such as `file:/home/build-agent/.gitconfig`.
    pub origin: String,
}

impl Entry {
    /// The entry and where it is, without its value, which may hold a secret.
    pub(crate) fn place(&self) -> String {
        match self.origin.strip_prefix("file:") {
            Some(file) => format!("{} in {}", self.key, file.escape_debug()),
            None => format!("{} in git's environment or command line", self.key),
        }
    }

    /// The URL its section names, `None` for a generic `[credential]` section.
    fn pattern(&self) -> Option<&str> {
        let (section, _) = self.key.rsplit_once('.')?;
        section.strip_prefix("credential.")
    }

    /// Whether an entry that applies to some `https://github.com` URL applies to all.
    pub(crate) fn is_for_all_of_github(&self) -> bool {
        self.pattern().is_none_or(|pattern| {
            let (_, url) = probe(pattern);
            url.trim_end_matches('/') == format!("https://{GITHUB_HOST}")
        })
    }

    /// Whether an entry that applies to `https://github.com` applies to other hosts too:
    /// a generic one, or one with a wildcard.
    pub(crate) fn is_for_other_hosts(&self) -> bool {
        self.pattern().is_none_or(|pattern| pattern.contains('*'))
    }
}

/// The fixed reason for git failing to read its configuration.
fn unreadable(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("git could not read its configuration (exit {code})"),
        None => "git could not read its configuration (stopped by a signal)".to_owned(),
    }
}

/// Every entry of git's configuration whose key matches `pattern`, in the order git reads
/// them, included files and `config.worktree` too, with `kind` options on how to print the
/// values. Only git's "nothing matches" (exit 1) means none.
fn entries(on: &dyn Host, kind: &[&str], pattern: &str) -> Result<Vec<Entry>, String> {
    entries_in(on, false, kind, pattern)
}

/// [`entries`], with git in the C locale if `in_c_locale`.
fn entries_in(
    on: &dyn Host,
    in_c_locale: bool,
    kind: &[&str],
    pattern: &str,
) -> Result<Vec<Entry>, String> {
    let mut args = vec!["config", "--show-scope", "--show-origin", "--null"];
    args.extend(kind);
    args.extend(["--get-regexp", pattern]);
    let call = GitCall {
        args: &args,
        in_c_locale,
        ..GitCall::default()
    };
    let out = on.git(call).map_err(|_| NOT_RUN.to_owned())?;
    match out.status.code() {
        Some(0) => {}
        Some(1) => return Ok(Vec::new()),
        code => return Err(unreadable(code)),
    }
    parse(&String::from_utf8_lossy(&out.stdout))
        .ok_or_else(|| "git listed its configuration in a form not known here".to_owned())
}

/// The entries of `git config --show-scope --show-origin --null`: three fields each, the
/// last one the key and, after a newline, the value.
fn parse(listed: &str) -> Option<Vec<Entry>> {
    let mut fields = listed.split_terminator('\0');
    let mut entries = Vec::new();
    while let Some(source) = fields.next() {
        let (origin, entry) = (fields.next()?, fields.next()?);
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        entries.push(Entry {
            key: key.to_owned(),
            value: value.to_owned(),
            source: Source::parse(source)?,
            origin: origin.to_owned(),
        });
    }
    Some(entries)
}

/// The section to give git for `pattern`, and the `https://github.com` URL that
/// `pattern` matches if any does: the pattern's own user and path on github.com. A
/// pattern without a scheme is a partial URL, which matches any scheme; it is
/// written as an https one.
pub(super) fn probe(pattern: &str) -> (String, String) {
    let (section, rest) = match pattern.split_once("://") {
        Some((_, rest)) => (pattern.to_owned(), rest),
        None => (format!("https://{pattern}"), pattern),
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    let user = authority
        .rsplit_once('@')
        .map_or_else(String::new, |(user, _)| format!("{user}@"));
    (section, format!("https://{user}{GITHUB_HOST}{path}"))
}

/// Whether git applies `credential.<pattern>.*` to some `https://github.com` URL,
/// as git's own URL matching says.
fn pattern_matches(pattern: &str, on: &dyn Host) -> Result<bool, String> {
    let (section, url) = probe(pattern);
    // Most are this one, which setup writes, and every URL matches itself.
    if section == url && url == format!("https://{GITHUB_HOST}") {
        return Ok(true);
    }
    let section = section.replace('\\', r"\\").replace('"', "\\\"");
    let config = format!("[credential \"{section}\"]\n\thelper = x\n");
    let args = [
        "config",
        "--file",
        "-",
        "--get-urlmatch",
        "credential.helper",
        &url,
    ];
    let call = GitCall {
        args: &args,
        input: Some(config.as_bytes()),
        ..GitCall::default()
    };
    let out = on.git(call).map_err(|_| NOT_RUN.to_owned())?;
    match out.status.code() {
        Some(0) => Ok(out.stdout == b"x\n"),
        Some(1) => Ok(false),
        code => Err(unreadable(code)),
    }
}

/// Those of `entries` that git applies to some GitHub URL, in order: the generic ones and
/// those whose URL `matches`.
pub(super) fn for_github(
    entries: Vec<Entry>,
    matches: impl Fn(&str) -> Result<bool, String>,
) -> Result<Vec<Entry>, String> {
    let mut applying = Vec::new();
    for entry in entries {
        if entry.pattern().map_or(Ok(true), &matches)? {
            applying.push(entry);
        }
    }
    Ok(applying)
}

/// The credential helpers git asks for some `https://github.com` URL, in order.
pub(super) fn helpers(on: &dyn Host) -> Result<Vec<Entry>, String> {
    let entries = entries(on, &[], r"^credential\.(.*\.)?helper$")?;
    for_github(entries, |pattern| pattern_matches(pattern, on))
}

/// The values of `useHttpPath` that git applies to some `https://github.com` URL, each
/// `true` or `false`, in the order git reads them.
pub(super) fn use_http_path_entries(on: &dyn Host) -> Result<Vec<Entry>, String> {
    let entries = entries(on, &[], r"^credential\.(.*\.)?usehttppath$")?;
    let mut applying = for_github(entries, |pattern| pattern_matches(pattern, on))?;
    if already_bools(applying.iter().map(|entry| entry.value.as_str())).is_some() {
        return Ok(applying);
    }
    // Only now as booleans: git refuses one that is none, and those of other hosts are
    // nobody's concern here. A key's values come in the order they were listed in.
    let mut read: BTreeMap<String, std::vec::IntoIter<String>> = BTreeMap::new();
    for entry in &mut applying {
        let values = match read.entry(entry.key.clone()) {
            btree_map::Entry::Occupied(values) => values.into_mut(),
            btree_map::Entry::Vacant(place) => {
                place.insert(bool_values(on, &entry.key)?.into_iter())
            }
        };
        entry.value = values
            .next()
            .ok_or_else(|| "git's configuration changed while it was read".to_owned())?;
    }
    Ok(applying)
}

/// The values of exactly `key`, each `true` or `false`, in the order git reads them.
fn bool_values(on: &dyn Host, key: &str) -> Result<Vec<String>, String> {
    let args = ["config", "--type=bool", "--null", "--get-all", key];
    let call = GitCall {
        args: &args,
        ..GitCall::default()
    };
    let out = on.git(call).map_err(|_| NOT_RUN.to_owned())?;
    match out.status.code() {
        Some(0) => Ok(String::from_utf8_lossy(&out.stdout)
            .split_terminator('\0')
            .map(ToOwned::to_owned)
            .collect()),
        Some(1) => Ok(Vec::new()),
        code => Err(unreadable(code)),
    }
}

/// Git's settings for signing commits, every value of each in the order git reads them,
/// `kind` being further options of `git config`. `commit.gpgsign` is `true` or `false`.
/// With them comes warden's record of the program it wrote and of a finished setup, which
/// are no settings of git's.
pub(crate) fn signing_entries(on: &dyn Host, kind: &[&str]) -> Result<Vec<Entry>, String> {
    const SIGN_COMMITS: &str = "commit.gpgsign";
    let (sign_commits, mut found): (Vec<Entry>, Vec<Entry>) = entries(
        on,
        kind,
        r"^(gpg\.format|gpg\.ssh\.program|user\.signingkey|commit\.gpgsign|warden\.gpg\.ssh\.program\.(wrote|finished))$",
    )?
    .into_iter()
    .partition(|entry| entry.key == SIGN_COMMITS);
    if already_bools(sign_commits.iter().map(|entry| entry.value.as_str())).is_some() {
        found.extend(sign_commits);
    } else {
        let kind = [kind, &["--type=bool"]].concat();
        found.extend(entries(on, &kind, r"^commit\.gpgsign$")?);
    }
    Ok(found)
}

/// The settings of `file` that say what git signs with, in any format, and whether. None of
/// a file that it includes.
pub(crate) fn signer_entries(on: &dyn Host, file: &str) -> Result<Vec<Entry>, String> {
    entries(
        on,
        &["--no-includes", "--file", file],
        r"^(gpg\.format|gpg\.(.*\.)?program|gpg\.ssh\.defaultkeycommand|user\.signingkey|commit\.gpgsign)$",
    )
}

/// A file that another includes.
pub(crate) struct Include {
    /// Its path, `~` resolved.
    pub path: String,
    /// Those of `gpg.format` and `commit.gpgsign` that the other file sets after it, which
    /// win over its own.
    pub overridden: Vec<String>,
}

/// The includes of `file`, in order, whether or not a condition holds.
///
/// Git runs in the C locale: in another, a key whose condition is not valid text there
/// matches no pattern.
pub(crate) fn includes(on: &dyn Host, file: &str) -> Result<Vec<Include>, String> {
    let kind = ["--no-includes", "--file", file];
    let paths = entries_in(
        on,
        true,
        &[&kind[..], &["--type=path"]].concat(),
        r"^include(if\..*)?\.path$",
    )?;
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    // Not as paths, which the others are not.
    let all = entries_in(
        on,
        true,
        &kind,
        r"^(include(if\..*)?\.path|gpg\.format|commit\.gpgsign)$",
    )?;
    let is_include = |entry: &Entry| entry.key.starts_with("include");
    let mut includes = Vec::new();
    for (at, _) in all
        .iter()
        .enumerate()
        .filter(|(_, entry)| is_include(entry))
    {
        let mut overridden: Vec<String> = Vec::new();
        for entry in all.iter().skip(at).filter(|entry| !is_include(entry)) {
            if !overridden.contains(&entry.key) {
                overridden.push(entry.key.clone());
            }
        }
        includes.push(overridden);
    }
    if includes.len() != paths.len() {
        return Err("git's configuration changed while it was read".to_owned());
    }
    let includes = paths.into_iter().zip(includes);
    Ok(includes
        .map(|(entry, overridden)| Include {
            path: entry.value,
            overridden,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_of_apples_git_counts_as_the_systems() {
        let listed = "unknown\0file:/Library/git-core/gitconfig\0credential.helper\nosxkeychain\0\
                      global\0file:/home/a/.gitconfig\0credential.helper\nstore\0";
        let entries = parse(listed).unwrap();
        let read: Vec<_> = entries
            .iter()
            .map(|entry| (entry.source, entry.value.as_str()))
            .collect();
        assert_eq!(
            read,
            [(Source::System, "osxkeychain"), (Source::Global, "store")]
        );
        assert!(entries[0].source < entries[1].source);
        assert_eq!(parse(&listed.replace("unknown", "elsewhere")), None);
    }
}
