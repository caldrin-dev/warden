//! `warden setup claude`: install the warden plugin for Claude Code.
//!
//! Runs `claude plugin` to add this repository's marketplace, pinned to the
//! release tag of this CLI's own version, and to install the plugin at user
//! scope. Running it again after upgrading warden is the upgrade. Each command
//! runs without a shell, and the first that fails stops the rest, with its exit
//! status. This command touches no file itself and needs no grant. Without
//! `claude` on the `PATH`, it prints the `/plugin` commands to run in a session
//! instead.
//!
//! It first asks `claude` where the marketplace named `warden` comes from
//! ([`look`]), because Claude Code refuses to add it over another tag or a folder:
//!
//! - There is none, or it is the wanted tag: add, install, update. A plugin that
//!   the user turned off is not installed again, because that turns it on.
//! - It is another git source: remove it first. That uninstalls the plugin, so
//!   one that the user had turned off is turned off again after the install.
//! - It is a local folder, such as the one Homebrew installs, or a source not
//!   known here: change nothing, unless `--github` says to replace it too.
//!
//! What cannot be read stops the command before it changes anything, also with
//! `--github`: a removal that forgets that the plugin was turned off would turn
//! the hooks on for a user who does not want them.
//!
//! Every `claude` runs in the root directory. In a project, `claude plugin list`
//! mixes the project's settings into `enabled`, and removing a marketplace edits
//! them.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use anyhow::Result;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::output::Stream;

use crate::{EXIT_ERROR, Exit};
use look::Source;

mod look;

/// The GitHub repository that holds the marketplace.
const REPOSITORY: &str = "caldrin-dev/warden";

/// The plugin, as `<plugin>@<marketplace>`.
const PLUGIN: &str = "warden@warden";

/// The program that manages Claude Code plugins.
const CLAUDE: &str = "claude";

/// The name of this repository's marketplace.
const MARKETPLACE: &str = "warden";

/// Runs `claude` with these arguments and returns what it prints, or why it
/// cannot be had.
type Look<'a> = dyn FnMut(&[&str]) -> Result<Vec<u8>, String> + 'a;

/// What has to be done to have the plugin of this version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// Add the marketplace, or find it there, and install or update the plugin. One
    /// that is there but `disabled` is only updated, as an install turns it on.
    Install { disabled: bool },
    /// Remove the marketplace, and the plugin with it, then install both. Turn the
    /// plugin off again if it was `disabled`.
    Replace { disabled: bool },
}

/// The release tag of `version`.
fn tag(version: &str) -> String {
    format!("v{version}")
}

/// The marketplace source pinned to the release tag of `version`.
fn pinned(version: &str) -> String {
    format!("{REPOSITORY}#{}", tag(version))
}

/// The commands that carry out `plan` for `version`, each as its argv.
fn commands(plan: Plan, version: &str) -> Vec<Vec<String>> {
    let source = pinned(version);
    let add = vec!["plugin", "marketplace", "add", &source];
    let install = vec!["plugin", "install", PLUGIN];
    let update = vec!["plugin", "update", PLUGIN];
    let steps = match plan {
        Plan::Install { disabled: false } => vec![add, install, update],
        Plan::Install { disabled: true } => vec![add, update],
        Plan::Replace { disabled } => {
            let remove = vec!["plugin", "marketplace", "remove", MARKETPLACE];
            let mut steps = vec![remove, add, install];
            if disabled {
                steps.push(vec!["plugin", "disable", PLUGIN]);
            }
            steps
        }
    };
    steps
        .into_iter()
        .map(|args| {
            std::iter::once(CLAUDE)
                .chain(args)
                .chain(["--scope", "user"])
                .map(str::to_owned)
                .collect()
        })
        .collect()
}

/// What to add to the error when the command at `index` of `plan` failed: how the
/// commands before it left the plugin.
fn aftermath(plan: Plan, index: usize) -> &'static str {
    match (plan, index) {
        (Plan::Install { .. }, _) | (Plan::Replace { .. }, 0) => "",
        (Plan::Replace { disabled: false }, _) => {
            ". The earlier plugin was removed, so the Claude Code plugin is now not installed. \
             Run `warden setup claude` again to install it"
        }
        (Plan::Replace { disabled: true }, 1 | 2) => {
            ". The earlier plugin was removed, so the Claude Code plugin is now not installed. \
             Run `warden setup claude` again to install it. It was disabled, which that run \
             cannot know: `claude plugin disable warden@warden --scope user` disables it again"
        }
        (Plan::Replace { disabled: true }, _) => {
            ". The Claude Code plugin is installed, but it was disabled and is now enabled: \
             `claude plugin disable warden@warden --scope user` disables it again"
        }
    }
}

/// The first executable regular file called `name` in `path_var`. Relative and
/// empty entries, which depend on the current directory, are skipped.
fn find_on_path(path_var: &OsStr, name: &str) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|path| {
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// What `look` returns for `args`, as `read` understands it, or the error that
/// says that it is not known `what`.
fn ask<T>(
    look: &mut Look<'_>,
    args: &[&str],
    what: &str,
    read: impl FnOnce(&[u8]) -> Result<T, String>,
) -> Result<T, Exit> {
    look(args)
        .and_then(|listed| read(&listed))
        .map_err(|reason| {
            Exit::new(
                EXIT_ERROR,
                format!(
                    "could not tell {what} (`{CLAUDE} {}`: {reason}), so nothing was changed. \
                 `warden setup claude` needs that list, also with `--github`",
                    args.join(" ")
                ),
            )
        })
}

/// What to do for `version`, from what `look` shows. A marketplace that is not a
/// git one is replaced only if `github`.
fn plan(github: bool, version: &str, look: &mut Look<'_>) -> Result<Plan, Exit> {
    let tag = tag(version);
    let source = ask(
        look,
        &look::MARKETPLACES,
        "where the Claude Code plugin comes from",
        |listed| look::source(listed, &tag),
    )?;
    let replace = match source {
        // Without its marketplace, the plugin may still be there, and turned off.
        Source::Absent | Source::Wanted => false,
        Source::Local(path) if !github => {
            return Err(Exit::new(
                EXIT_ERROR,
                format!(
                    "the Claude Code plugin follows the local folder {}, so nothing was changed. \
                     `{CLAUDE} plugin update {PLUGIN}` updates it from there. `warden setup \
                     claude --github` moves it to the release tag {tag} on GitHub",
                    sanitize(&path)
                ),
            ));
        }
        Source::Unknown if !github => {
            return Err(Exit::new(
                EXIT_ERROR,
                format!(
                    "the Claude Code plugin comes from a kind of source that this version of \
                     warden does not know, so nothing was changed. `warden setup claude \
                     --github` moves it to the release tag {tag} on GitHub"
                ),
            ));
        }
        Source::OtherGit | Source::Local(_) | Source::Unknown => true,
    };
    let disabled = ask(
        look,
        &look::PLUGINS,
        "whether the Claude Code plugin is enabled",
        look::disabled,
    )?;
    Ok(if replace {
        Plan::Replace { disabled }
    } else {
        Plan::Install { disabled }
    })
}

/// Finds out with `look` what to do for `version`, prints each command to `out`
/// and, unless `dry_run`, runs it with `run_one`. Both take the arguments of
/// `claude`. Without `has_claude`, prints the `/plugin` commands to run in a
/// Claude Code session instead.
fn run_with(
    dry_run: bool,
    github: bool,
    version: &str,
    has_claude: bool,
    out: &mut dyn Write,
    look: &mut Look<'_>,
    run_one: &mut dyn FnMut(&[String]) -> io::Result<ExitStatus>,
) -> Result<()> {
    if !has_claude {
        writeln!(
            out,
            "{CLAUDE} is not on the PATH. If Claude Code already has a marketplace named \
             {MARKETPLACE}, this replaces it, also one that follows a local folder such as \
             Homebrew's, and turns the plugin on. First run this in a session, which also \
             uninstalls the plugin:\n\
             /plugin marketplace remove {MARKETPLACE}\n\
             Then, or if it has none, run:\n\
             /plugin marketplace add {}\n\
             /plugin install {PLUGIN}",
            pinned(version)
        )?;
        return Ok(());
    }
    let plan = plan(github, version, look)?;
    for (index, command) in commands(plan, version).iter().enumerate() {
        let line = command.join(" ");
        let printed = writeln!(out, "{line}").and_then(|()| out.flush());
        if dry_run {
            printed?;
            continue;
        }
        let (code, reason) = match printed.and_then(|()| run_one(&command[1..])) {
            Ok(status) if status.success() => continue,
            Ok(status) => (
                status
                    .code()
                    .and_then(|code| u8::try_from(code).ok())
                    .filter(|&code| code != 0)
                    .unwrap_or(EXIT_ERROR),
                format!("failed: {status}"),
            ),
            Err(error) => (EXIT_ERROR, format!("could not be run: {error}")),
        };
        let after = aftermath(plan, index);
        return Err(Exit::new(code, format!("`{line}` {reason}{after}")).into());
    }
    Ok(())
}

/// `warden setup claude`.
pub(crate) fn run(dry_run: bool, github: bool) -> Result<()> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let found = find_on_path(&path_var, CLAUDE);
    let program = found.as_deref().unwrap_or(Path::new(CLAUDE));
    let claude = || {
        let mut command = Command::new(program);
        command.current_dir("/");
        command
    };
    run_with(
        dry_run,
        github,
        env!("CARGO_PKG_VERSION"),
        found.is_some(),
        // With nobody reading, the commands still have to run.
        &mut Stream::Stdout,
        &mut |args| look::capture(claude().args(args), look::MAX_LIST_BYTES),
        &mut |args| claude().args(args).status(),
    )
}

#[cfg(test)]
mod tests;
