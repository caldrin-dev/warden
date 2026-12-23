//! `warden hook check`: the command a Claude Code `PreToolUse` hook runs on
//! every shell command, to flag the ways around warden.
//!
//! It makes no network call and never fails: whatever goes wrong, it prints
//! nothing and the caller exits 0, so the hook cannot stop work by breaking.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::Value;
use warden_agent_hook::context::{Context, Coverage, SshAliases};
use warden_agent_hook::detect;

use super::cache;
use super::claude::{self, Event};
use super::files::Reader;
use super::git;
use super::include::Includes;
use super::settings;
use super::sockets::RecordedSockets;
use crate::{agent, unix_now};

/// What `parse_event` accepts, plus one byte so that it can see an event that
/// is over the cap.
const STDIN_LIMIT: u64 = 65_536 + 1;

/// Reads one event from stdin and prints the answer, if there is one.
pub(crate) fn run() {
    let mut stdin = Vec::new();
    if std::io::stdin()
        .lock()
        .take(STDIN_LIMIT)
        .read_to_end(&mut stdin)
        .is_err()
    {
        return;
    }
    if let Some(answer) = respond(&stdin, SystemTime::now()) {
        // With the output closed there is nobody to tell.
        let _ = writeln!(std::io::stdout().lock(), "{answer}");
    }
}

/// The answer for the event in `stdin`, `None` when there is nothing to say.
fn respond(stdin: &[u8], now: SystemTime) -> Option<Value> {
    let event = claude::parse_event(stdin)?;
    let coverage = cache::read(now).map(|offers| Coverage::from(&offers));
    // With no known directory no socket counts as warden's: an empty one exempts nothing.
    let socket_dir = agent::socket_dir().unwrap_or_default();
    let context = build_context(&event, coverage, &Machine::current(), socket_dir);
    let (settings, note) = settings::load();
    let verdict = detect::check(&event.command, &context, &settings);
    claude::answer(&verdict, note.as_deref(), event.permission_mode.as_deref())
}

/// Where the hook finds the owner's files and `gh`, from the environment.
#[derive(Default)]
struct Machine {
    /// The home directory.
    home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`, when set and not empty.
    xdg_config_home: Option<PathBuf>,
    /// `$PATH`.
    path: Option<OsString>,
    /// Where the CLI keeps its grant records, whether it exists or not.
    grants: Option<PathBuf>,
}

impl Machine {
    fn current() -> Self {
        Self {
            home: dirs::home_dir(),
            xdg_config_home: std::env::var_os("XDG_CONFIG_HOME")
                .filter(|dir| !dir.is_empty())
                .map(PathBuf::from),
            path: std::env::var_os("PATH"),
            grants: agent::state_dir_path().ok().map(|dir| dir.join("grants")),
        }
    }
}

/// What the detection library looks at besides the command.
fn build_context(
    event: &Event,
    coverage: Option<Coverage>,
    machine: &Machine,
    socket_dir: PathBuf,
) -> Context {
    let reader = Reader::new(event.cwd.as_deref());
    let home = machine.home.as_deref();
    let git = git::git_config(
        event.cwd.as_deref(),
        home,
        machine.xdg_config_home.as_deref(),
        &reader,
    );
    let gh_wrapped = git::gh_wrapped(machine.path.as_deref(), &reader);
    let aliases = home.map_or_else(SshAliases::default, |home| {
        let includes = Includes::new(home);
        let include = |argument: &str| includes.text(argument, &|p| reader.read(p));
        reader
            .read(&home.join(".ssh/config"))
            .map_or_else(SshAliases::default, |text| {
                SshAliases::parse(&text, &include)
            })
    });
    let recorded = RecordedSockets::new(machine.grants.clone(), unix_now());
    Context {
        coverage,
        aliases,
        warden_socket_dir_real: real_dir(&socket_dir),
        warden_socket_dir: socket_dir,
        is_recorded_socket: Box::new(move |path: &str| recorded.contains(path)),
        read_small_file: Box::new(move |path: &Path| reader.read(path)),
        git,
        gh_wrapped,
    }
}

/// `dir` with links resolved: its parent's real path joined with its name,
/// because the directory itself may not exist yet.
fn real_dir(dir: &Path) -> Option<PathBuf> {
    let real_parent = std::fs::canonicalize(dir.parent()?).ok()?;
    Some(real_parent.join(dir.file_name()?))
}

#[cfg(test)]
mod tests;
