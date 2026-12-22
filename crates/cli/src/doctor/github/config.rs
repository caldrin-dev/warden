//! Git's own answers about its credential settings for `https://github.com`: which
//! entries apply, in what order, and which file each is in.

use std::io::Write as _;
use std::process::{Command, Stdio};

/// The host git asks about.
const GITHUB_HOST: &str = "github.com";

/// The part of git's configuration an entry is in, in the order git reads them. A file
/// one includes counts as that part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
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
            "system" => Self::System,
            "global" => Self::Global,
            "local" => Self::Local,
            "worktree" => Self::Worktree,
            "command" => Self::Command,
            _ => return None,
        })
    }

    /// Whether it is the current repository's own.
    pub const fn is_repository(self) -> bool {
        matches!(self, Self::Local | Self::Worktree)
    }
}

/// One credential entry of git's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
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
    pub fn place(&self) -> String {
        match self.origin.strip_prefix("file:") {
            Some(file) => format!("{} in {}", self.key, file.escape_debug()),
            None => format!("{} in git's environment or command line", self.key),
        }
    }
}

/// Run `git` with `args`, set up by `configure`, with `stdin` as its input. `None`
/// if it could not run.
fn git(
    configure: &impl Fn(&mut Command),
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Option<std::process::Output> {
    let mut cmd = Command::new("git");
    configure(&mut cmd);
    let mut child = cmd
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(input) = stdin {
        child.stdin.take()?.write_all(input).ok()?;
    }
    child.wait_with_output().ok()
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
fn entries(
    configure: &impl Fn(&mut Command),
    kind: &[&str],
    pattern: &str,
) -> Result<Vec<Entry>, String> {
    let mut args = vec!["config", "--show-scope", "--show-origin", "--null"];
    args.extend(kind);
    args.extend(["--get-regexp", pattern]);
    let out = git(configure, &args, None).ok_or_else(|| "git could not be run".to_owned())?;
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
fn pattern_matches(pattern: &str, configure: &impl Fn(&mut Command)) -> Result<bool, String> {
    let (section, url) = probe(pattern);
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
    let out = git(configure, &args, Some(config.as_bytes()))
        .ok_or_else(|| "git could not be run".to_owned())?;
    match out.status.code() {
        Some(0) => Ok(out.stdout == b"x\n"),
        Some(1) => Ok(false),
        code => Err(unreadable(code)),
    }
}

/// Those of `entries` that git asks for some GitHub URL, in order: the generic ones and
/// those whose URL `matches`.
pub(super) fn github_helpers(
    entries: Vec<Entry>,
    matches: impl Fn(&str) -> Result<bool, String>,
) -> Result<Vec<Entry>, String> {
    let mut helpers = Vec::new();
    for helper in entries {
        let pattern = helper
            .key
            .strip_prefix("credential.")
            .and_then(|rest| rest.strip_suffix(".helper"));
        let applies = match pattern {
            _ if helper.key == "credential.helper" => true,
            Some(pattern) => matches(pattern)?,
            None => false,
        };
        if applies {
            helpers.push(helper);
        }
    }
    Ok(helpers)
}

/// The credential helpers git asks for some `https://github.com` URL, in order.
pub(super) fn helpers(configure: &impl Fn(&mut Command)) -> Result<Vec<Entry>, String> {
    let entries = entries(configure, &[], r"^credential\.(.*\.)?helper$")?;
    github_helpers(entries, |pattern| pattern_matches(pattern, configure))
}

/// The values of `credential.https://github.com.useHttpPath`, each `true` or `false`, in
/// the order git reads them: the last one counts.
pub(super) fn use_http_path_entries(
    configure: &impl Fn(&mut Command),
) -> Result<Vec<Entry>, String> {
    entries(
        configure,
        &["--type=bool"],
        r"^credential\.https://github\.com\.usehttppath$",
    )
}

/// Whether git reads `useHttpPath` as true for `https://github.com`, the way it resolves
/// the setting: a generic value counts, and a `github.com` one wins.
pub(super) fn use_http_path(configure: &impl Fn(&mut Command)) -> Result<bool, String> {
    let args = [
        "config",
        "--type=bool",
        "--get-urlmatch",
        "credential.useHttpPath",
        "https://github.com",
    ];
    let out = git(configure, &args, None).ok_or_else(|| "git could not be run".to_owned())?;
    match out.status.code() {
        Some(0) => Ok(out.stdout == b"true\n"),
        // 1: the key is not set.
        Some(1) => Ok(false),
        code => Err(unreadable(code)),
    }
}
