//! Reading and changing one of git's configuration files with `git config`, for `warden
//! setup`. A file that it includes is not read as part of it.

use std::ffi::OsString;
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context as _, Result, bail, ensure};
use warden_broker_proto::output::println;

/// Which of git's configuration files to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// `git config --global`.
    Global,
    /// `git config --local`.
    Local,
}

impl Scope {
    /// The option of `git config` that names this file.
    pub(crate) const fn flag(self) -> &'static str {
        match self {
            Self::Global => "--global",
            Self::Local => "--local",
        }
    }

    /// What this file is, to start a sentence with.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Global => "Git's global configuration",
            Self::Local => "This repository's configuration",
        }
    }
}

/// Whether `program` is a path to, or the name of, a program called `warden`.
pub(crate) fn is_warden(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|name| name == "warden")
}

/// Refuse outside a git repository when `scope` is one's, before anything is read or
/// written.
pub(crate) fn ensure_exists(scope: Scope) -> Result<()> {
    if scope == Scope::Local {
        common_dir()?;
    }
    Ok(())
}

/// The directory of the current repository that its worktrees share.
///
/// # Errors
/// If there is no repository here that git can use.
pub(crate) fn common_dir() -> Result<PathBuf> {
    let mut out = Command::new("git")
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .context("cannot run git")?;
    ensure!(
        out.status.success(),
        "not in a git repository that git can use, so nothing was changed. Run this in the \
         repository to set up: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    if out.stdout.last() == Some(&b'\n') {
        out.stdout.pop();
    }
    Ok(OsString::from_vec(out.stdout).into())
}

/// The files that git takes for its global configuration, there or not, in the order it
/// reads them. The last one there is what `git config --global` changes.
pub(crate) fn global_files() -> Vec<PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if let Some(only) = std::env::var_os("GIT_CONFIG_GLOBAL") {
        return vec![only.into()];
    }
    let home = set("HOME").map(PathBuf::from);
    let config = set("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|home| home.join(".config")));
    let files = [
        config.map(|config| config.join("git/config")),
        home.map(|home| home.join(".gitconfig")),
    ];
    files.into_iter().flatten().collect()
}

/// Refuse when a file of the global configuration is there but cannot be read, before
/// anything is changed: git takes it for one that is not there, and what it says of the
/// settings would be wrong. For a repository's own, git fails by itself.
pub(crate) fn ensure_readable(scope: Scope) -> Result<()> {
    if scope == Scope::Local {
        return Ok(());
    }
    for path in global_files() {
        if let Err(why) = is_there(&path) {
            bail!(
                "cannot read {}, which is git's global configuration, so nothing was changed: \
                 {why}",
                path.display()
            );
        }
    }
    Ok(())
}

/// Whether there is a configuration file at `path`: git goes on without one that is not
/// there. The error says why one that is there cannot be read.
pub(crate) fn is_there(path: &Path) -> Result<bool, String> {
    // Before it is opened, which would wait for whatever writes to a pipe.
    let opened = match path.metadata() {
        Ok(meta) if meta.is_dir() => return Err("it is a directory".to_owned()),
        Ok(meta) if meta.is_file() => File::open(path),
        Ok(_) if path == Path::new("/dev/null") => return Ok(false),
        Ok(_) => return Err("it is not a regular file".to_owned()),
        Err(e) => Err(e),
    };
    match opened {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn git_config(scope: Scope, args: &[&str]) -> Result<Output> {
    Command::new("git")
        .args(["config", scope.flag()])
        .args(args)
        .output()
        .context("cannot run git")
}

fn check(out: &Output, what: &str) -> Result<()> {
    ensure!(
        out.status.success(),
        "git config {what} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Run `git config` with `action`, which changes `key`, and `value`.
fn change(scope: Scope, action: &str, key: &str, value: Option<&str>) -> Result<()> {
    let mut args = vec![action, key];
    args.extend(value);
    check(&git_config(scope, &args)?, &format!("{action} {key}"))
}

/// The values of `key` in `scope`, in order.
pub(crate) fn values(scope: Scope, key: &str) -> Result<Vec<String>> {
    values_as(scope, &[], key)
}

/// The values of `key` in `scope`, in order, each `true` or `false` however it is written.
pub(crate) fn bool_values(scope: Scope, key: &str) -> Result<Vec<String>> {
    values_as(scope, &["--type=bool"], key)
}

/// The keys in `scope` that match `pattern`, as git writes them, each with a value, in
/// order.
pub(crate) fn matching(scope: Scope, pattern: &str) -> Result<Vec<(String, String)>> {
    Ok(listed(scope, &["--null", "--get-regexp", pattern])?
        .into_iter()
        .map(|entry| match entry.split_once('\n') {
            Some((key, value)) => (key.to_owned(), value.to_owned()),
            None => (entry, String::new()),
        })
        .collect())
}

/// [`values`], printed by git as `kind` says.
fn values_as(scope: Scope, kind: &[&str], key: &str) -> Result<Vec<String>> {
    listed(scope, &[kind, &["--null", "--get-all", key]].concat())
}

/// What `git config` with `args` lists of `scope`, `--null` being one of them.
fn listed(scope: Scope, args: &[&str]) -> Result<Vec<String>> {
    let what = args.join(" ");
    let out = git_config(scope, args)?;
    // 1: nothing is set.
    if out.status.code() == Some(1) {
        return Ok(Vec::new());
    }
    check(&out, &what)?;
    let text = String::from_utf8(out.stdout)
        .with_context(|| format!("git config {what}: a value is not valid UTF-8"))?;
    Ok(text.split_terminator('\0').map(ToOwned::to_owned).collect())
}

/// `values` to print: in quotes and escaped, as anything may be in a configuration file.
pub(crate) fn quoted(values: &[String]) -> String {
    let values: Vec<String> = values.iter().map(|value| format!("{value:?}")).collect();
    values.join(", ")
}

/// What to say of warden's settings that git still reads at `places` once `scope` is
/// undone.
pub(crate) fn left_elsewhere(scope: Scope, places: &str) -> String {
    let why = match scope {
        Scope::Global => {
            "`git config --global` changes only ~/.gitconfig where there is one, and never a file \
             that another includes"
        }
        Scope::Local => "`git config --local` does not change a file that another includes",
    };
    format!(
        "Git still reads settings of warden's from a file that this does not change: {places}. \
         {why}. Remove warden's settings from that file to be rid of them."
    )
}

/// Replace `old`, all the values of `key` in `scope`, by `wanted`. The first of `wanted`
/// takes the place of `old` in one write, so that stopping there loses no more.
pub(crate) fn set_values(scope: Scope, key: &str, old: &[String], wanted: &[String]) -> Result<()> {
    if old == wanted {
        return Ok(());
    }
    let Some((first, rest)) = wanted.split_first() else {
        return change(scope, "--unset-all", key, None);
    };
    change(scope, "--replace-all", key, Some(first))?;
    for value in rest {
        add_value(scope, key, value)?;
    }
    Ok(())
}

/// [`set_values`], printing `old` first.
pub(crate) fn replace_values(
    scope: Scope,
    key: &str,
    old: &[String],
    wanted: &[String],
) -> Result<()> {
    for value in old {
        println!("{key}: was {value:?}");
    }
    set_values(scope, key, old, wanted)
}

/// Add `value` to `key` in `scope`, after those it has there.
pub(crate) fn add_value(scope: Scope, key: &str, value: &str) -> Result<()> {
    change(scope, "--add", key, Some(value))
}

#[cfg(test)]
mod tests {
    use super::{Scope, is_warden};

    #[test]
    fn the_scope_is_git_configs_flag() {
        assert_eq!(Scope::Global.flag(), "--global");
        assert_eq!(Scope::Local.flag(), "--local");
    }

    #[test]
    fn a_warden_is_known_by_its_file_name() {
        for (program, known) in [
            ("/opt/bin/warden", true),
            ("warden", true),
            ("/opt/warden/ssh-keygen", false),
            ("/opt/bin/warden-server", false),
            ("", false),
        ] {
            assert_eq!(is_warden(program), known, "{program}");
        }
    }
}
