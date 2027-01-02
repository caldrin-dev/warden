//! A git that answers what [`Host`] asks, in this process: starting the real one for each
//! setting takes most of the time of a test of `warden setup`, which starts it dozens of
//! times. It reads and changes real files, so that a test can run the real git on what it
//! left.
//!
//! [`contract`] runs the same commands on both and compares what comes of them. What is not
//! compared there panics here, so that no test goes by a guess.

mod contract;
mod file;
mod url;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::sync::Mutex;

use regex::bytes::{Regex, RegexBuilder};

use self::file::{Entry, Replaces, Unchanged};
use crate::git_settings::{GitCall, Host, run_git};

/// The exit code of git where it stops for good.
const FATAL: i32 = 128;

/// How deep git follows includes.
const MAX_DEPTH: usize = 10;

/// Which git a [`Machine`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Git {
    Fake,
    Real,
}

/// A machine for one test: the directory git runs in and the variables it finds its files by.
pub(crate) struct Machine {
    git: Git,
    dir: PathBuf,
    vars: BTreeMap<&'static str, OsString>,
    program: Option<String>,
    said: Mutex<String>,
    /// The global configuration after each change, where [`record`](Self::record) asked.
    written: Mutex<Option<Vec<Vec<u8>>>>,
}

/// A repository without git, as `git init` leaves it in all that matters here.
pub(crate) fn make_repository(dir: &Path) {
    for sub in ["objects", "refs"] {
        fs::create_dir_all(dir.join(".git").join(sub)).unwrap();
    }
    fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let config = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n";
    fs::write(dir.join(".git/config"), config).unwrap();
}

/// Such a repository whose `origin` is `url`, in place of any that `dir` had.
pub(crate) fn make_repository_of(dir: &Path, url: &str) {
    make_repository(dir);
    let config = dir.join(".git/config");
    let mut config = fs::File::options().append(true).open(config).unwrap();
    writeln!(config, "[remote \"origin\"]\n\turl = {url}").unwrap();
}

/// `text` as git reads it. Each is built once and kept, as building one takes longer than all else
/// here, and so does the first match of each copy.
fn pattern(text: &str) -> &'static Regex {
    static BUILT: Mutex<BTreeMap<String, &'static Regex>> = Mutex::new(BTreeMap::new());
    let mut built = BUILT.lock().unwrap();
    built.entry(text.to_owned()).or_insert_with(|| {
        let pattern = RegexBuilder::new(text)
            .unicode(false)
            .dot_matches_new_line(true)
            .build()
            .unwrap();
        Box::leak(Box::new(pattern))
    })
}

/// One entry as git lists it.
struct Listed {
    scope: &'static str,
    /// The file it is in, as git names it.
    path: PathBuf,
    entry: Entry,
}

/// What stops a command: its exit code and why.
struct Failed(i32, String);

fn fatal(why: impl Into<String>) -> Failed {
    Failed(FATAL, why.into())
}

/// The options and the action of a `git config`.
#[derive(Default)]
struct Config<'a> {
    file: Option<(&'static str, &'a str)>,
    action: &'a str,
    kind: &'a str,
    includes: Option<bool>,
    is_null: bool,
    shows_scope: bool,
    shows_origin: bool,
    operands: Vec<&'a str>,
}

impl<'a> Config<'a> {
    fn parse(args: &[&'a str]) -> Self {
        let mut config = Self::default();
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            match arg {
                "--global" | "--local" => config.file = Some(("", arg)),
                "--file" => config.file = Some(("command", args.next().unwrap())),
                "--null" => config.is_null = true,
                "--includes" => config.includes = Some(true),
                "--no-includes" => config.includes = Some(false),
                "--show-scope" => config.shows_scope = true,
                "--show-origin" => config.shows_origin = true,
                "--type=bool" | "--type=path" => config.kind = &arg["--type=".len()..],
                "--get" | "--get-all" | "--get-regexp" | "--get-urlmatch" | "--list" | "--add"
                | "--replace-all" | "--unset" | "--unset-all" => {
                    config.action = arg;
                    config.operands.extend(args.by_ref());
                }
                _ if !arg.starts_with('-') => {
                    config.operands.push(arg);
                    config.operands.extend(args.by_ref());
                    config.action = if config.operands.len() == 1 {
                        "--get"
                    } else {
                        "set"
                    };
                }
                _ => panic!("git config {arg} is not in the fake git"),
            }
        }
        config
    }

    fn print(&self, listed: &Listed, home: Option<&OsString>) -> Result<Vec<u8>, Failed> {
        let end = if self.is_null { b'\0' } else { b'\n' };
        let between = if self.is_null { b'\0' } else { b'\t' };
        let mut line = Vec::new();
        if self.shows_scope {
            line.extend(listed.scope.as_bytes());
            line.push(between);
        }
        if self.shows_origin {
            line.extend(b"file:");
            line.extend(listed.path.as_os_str().as_bytes());
            line.push(between);
        }
        let value = self.value(&listed.entry, home)?;
        if matches!(self.action, "--get-regexp" | "--list") {
            line.extend(&listed.entry.key);
            if value.is_some() {
                line.push(match (self.is_null, self.action) {
                    (true, _) => b'\n',
                    (false, "--list") => b'=',
                    (false, _) => b' ',
                });
            }
        }
        line.extend(value.unwrap_or_default());
        line.push(end);
        Ok(line)
    }

    /// The value of `entry` as its type is printed.
    fn value(&self, entry: &Entry, home: Option<&OsString>) -> Result<Option<Vec<u8>>, Failed> {
        let Some(value) = &entry.value else {
            return Ok((self.kind == "bool").then(|| b"true".to_vec()));
        };
        match self.kind {
            "bool" => {
                let value = String::from_utf8_lossy(value).to_ascii_lowercase();
                let is_true = match value.as_str() {
                    "true" | "yes" | "on" => true,
                    "false" | "no" | "off" | "" => false,
                    number => number.parse::<i64>().map_err(|_| fatal("bad boolean"))? != 0,
                };
                Ok(Some(is_true.to_string().into_bytes()))
            }
            "path" => expand(value, home).map(|path| Some(path.into_os_string().into_vec())),
            _ => Ok(Some(value.clone())),
        }
    }
}

/// `path` with `~/` resolved. Another user's home is never found.
fn expand(path: &[u8], home: Option<&OsString>) -> Result<PathBuf, Failed> {
    let path = PathBuf::from(OsString::from_vec(path.to_vec()));
    if let Ok(below) = path.strip_prefix("~") {
        return Ok(Path::new(home.unwrap()).join(below));
    }
    if path.as_os_str().as_bytes().starts_with(b"~") {
        return Err(fatal("failed to expand user dir"));
    }
    Ok(path)
}

impl Machine {
    /// One whose git runs in `dir`, with `vars` alone to find its files by.
    pub(crate) fn new(git: Git, dir: &Path, vars: &[(&'static str, &Path)]) -> Self {
        let vars = vars
            .iter()
            .map(|(name, value)| (*name, value.as_os_str().to_owned()));
        Self {
            git,
            dir: dir.to_owned(),
            vars: vars.collect(),
            program: None,
            said: Mutex::default(),
            written: Mutex::default(),
        }
    }

    /// The same machine where warden is at `program`.
    pub(crate) fn with_warden(mut self, program: &Path) -> Self {
        self.program = Some(program.to_str().unwrap().to_owned());
        self
    }

    /// All that was said since this was asked last.
    pub(crate) fn said(&self) -> String {
        std::mem::take(&mut self.said.lock().unwrap())
    }

    /// Copies the global configuration after each change from now on.
    pub(crate) fn record(&self) {
        *self.written.lock().unwrap() = Some(Vec::new());
    }

    /// The copies since [`record`](Self::record).
    pub(crate) fn recorded(&self) -> Vec<Vec<u8>> {
        self.written.lock().unwrap().take().unwrap()
    }

    /// The file that `git config --global` is about.
    fn global(&self) -> PathBuf {
        let files = crate::git_settings::global_files(self);
        let there = files.iter().rfind(|file| file.exists());
        there.or(files.last()).unwrap().clone()
    }

    /// The directory of the repository that git runs in.
    fn git_dir(&self) -> Result<PathBuf, Failed> {
        if self.dir.join(".git").is_dir() {
            Ok(PathBuf::from(".git"))
        } else {
            Err(fatal("not a git repository"))
        }
    }

    /// The file that `config` names, and its scope.
    fn named(&self, config: &Config<'_>) -> Result<Option<(&'static str, PathBuf)>, Failed> {
        Ok(match config.file {
            None => None,
            Some(("", "--global")) => Some(("global", self.global())),
            Some(("", _)) => Some(("local", self.git_dir()?.join("config"))),
            Some((scope, file)) => Some((scope, file.into())),
        })
    }

    /// Everything git reads for `config`, in order.
    fn read(&self, config: &Config<'_>) -> Result<Vec<Listed>, Failed> {
        let mut all = Vec::new();
        if let Some((scope, path)) = self.named(config)? {
            let follows = config.includes.unwrap_or(false);
            // Of a file that is not there, or may not be read, git finds nothing set, but it
            // does not list it.
            if config.action == "--list" {
                fs::File::open(self.dir.join(&path))
                    .map_err(|e| fatal(format!("unable to read config file: {e}")))?;
            }
            self.read_file(scope, &path, follows, 0, &mut all)?;
            return Ok(all);
        }
        for path in crate::git_settings::global_files(self) {
            self.read_file("global", &path, true, 0, &mut all)?;
        }
        if let Ok(dir) = self.git_dir() {
            self.read_file("local", &dir.join("config"), true, 0, &mut all)?;
            let has_worktree = all.iter().any(|listed| {
                listed.entry.key == b"extensions.worktreeconfig"
                    && listed.entry.value.as_deref() == Some(b"true")
            });
            if has_worktree {
                self.read_file("worktree", &dir.join("config.worktree"), true, 0, &mut all)?;
            }
        }
        Ok(all)
    }

    fn read_file(
        &self,
        scope: &'static str,
        path: &Path,
        follows: bool,
        depth: usize,
        all: &mut Vec<Listed>,
    ) -> Result<(), Failed> {
        if depth > MAX_DEPTH {
            return Err(fatal("exceeded maximum include depth"));
        }
        let text = match fs::read(self.dir.join(path)) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if depth > 0 || scope == "local" => return Err(fatal(e.to_string())),
            // Git warns, and goes on as if there were none.
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    && ["global", "command"].contains(&scope) =>
            {
                return Ok(());
            }
            Err(e) => panic!(
                "{}, which is {scope}, is not in the fake git: {e}",
                path.display()
            ),
        };
        let entries = file::entries(&text)
            .map_err(|file::Malformed| fatal(format!("bad config in {}", path.display())))?;
        for entry in entries {
            let included = self.included(&entry).filter(|()| follows);
            let value = entry.value.clone();
            all.push(Listed {
                scope,
                path: path.to_owned(),
                entry,
            });
            if let Some(included) = included.and(value) {
                let included = expand(&included, self.vars.get("HOME"))?;
                // A relative one starts at the file that has it.
                let included = path.with_file_name("").join(included);
                self.read_file(scope, &included, true, depth + 1, all)?;
            }
        }
        Ok(())
    }

    /// Something if `entry` includes a file here.
    fn included(&self, entry: &Entry) -> Option<()> {
        if entry.key == b"include.path" {
            return Some(());
        }
        let condition = entry.key.strip_prefix(b"includeif.")?;
        let condition = condition.strip_suffix(b".path")?;
        let holds = if let Some(dir) = condition.strip_prefix(b"gitdir:") {
            let dir = dir.strip_suffix(b"/").expect("only whole directories");
            let dir = expand(dir, self.vars.get("HOME")).ok()?;
            let here = self.dir.canonicalize().ok()?;
            dir.canonicalize().is_ok_and(|dir| here.starts_with(dir))
        } else if let Some(branch) = condition.strip_prefix(b"onbranch:") {
            let head = fs::read(self.dir.join(".git/HEAD")).ok()?;
            head.strip_prefix(b"ref: refs/heads/")?.starts_with(branch)
        } else {
            panic!("this condition is not in the fake git");
        };
        holds.then_some(())
    }

    fn list(&self, config: &Config<'_>, in_c_locale: bool) -> Result<Vec<u8>, Failed> {
        let mut all = self.read(config)?;
        match config.action {
            "--get" | "--get-all" => {
                let key = file::canonical(config.operands[0]);
                all.retain(|listed| listed.entry.key == key);
                if config.action == "--get" {
                    all.drain(..all.len().saturating_sub(1));
                }
            }
            "--get-regexp" => {
                let pattern = pattern(config.operands[0]);
                // In another locale, what is not valid text there matches nothing.
                all.retain(|listed| {
                    let key = &listed.entry.key;
                    pattern.is_match(key) && (in_c_locale || std::str::from_utf8(key).is_ok())
                });
            }
            _ => {}
        }
        if all.is_empty() && config.action != "--list" {
            return Err(Failed(1, String::new()));
        }
        let home = self.vars.get("HOME");
        let lines: Result<Vec<_>, _> = all.iter().map(|one| config.print(one, home)).collect();
        Ok(lines?.concat())
    }

    fn change(&self, config: &Config<'_>) -> Result<(), Failed> {
        let named = self.named(config)?;
        let (_, path) = match named {
            Some(named) => named,
            None => ("local", self.git_dir()?.join("config")),
        };
        let path = self.dir.join(path);
        let (replaces, value) = match config.action {
            "--add" => (Replaces::Nothing, Some(config.operands[1])),
            "--replace-all" => (Replaces::All, Some(config.operands[1])),
            "set" => (Replaces::One, Some(config.operands[1])),
            "--unset" => (Replaces::One, None),
            _ => (Replaces::All, None),
        };
        let mut lock = path.clone().into_os_string();
        lock.push(".lock");
        let mut locked = fs::File::create_new(&lock)
            .map_err(|e| Failed(255, format!("could not lock config file: {e}")))?;
        let changed = match fs::read(&path) {
            Ok(text) => file::change(&text, config.operands[0], replaces, value),
            // It ends as for one that is malformed.
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Unchanged::Malformed),
            Err(_) if value.is_none() => Err(Unchanged::Count),
            Err(_) => file::change(b"", config.operands[0], replaces, value),
        };
        let changed = changed.map_err(|why| {
            fs::remove_file(&lock).unwrap();
            match why {
                Unchanged::Malformed => Failed(3, "invalid config file".to_owned()),
                Unchanged::Count => Failed(5, "none, or several".to_owned()),
            }
        })?;
        locked.write_all(&changed).unwrap();
        fs::rename(&lock, &path).unwrap();
        Ok(())
    }

    /// The section in `input` that is for the URL asked about, if it is.
    fn for_url(config: &Config<'_>, input: &[u8]) -> Result<Vec<u8>, Failed> {
        let [key, url] = config.operands[..] else {
            panic!("git config --get-urlmatch takes a name and a URL");
        };
        let (section, variable) = key.split_once('.').unwrap();
        let entries = file::entries(input).map_err(|file::Malformed| fatal("bad config"))?;
        let found = entries.into_iter().find(|entry| {
            let entry = std::str::from_utf8(&entry.key).unwrap();
            let pattern = entry.strip_prefix(&format!("{section}."));
            let pattern = pattern.and_then(|rest| rest.strip_suffix(&format!(".{variable}")));
            pattern.is_some_and(|pattern| url::matches(pattern, url))
        });
        let found = found.ok_or_else(|| Failed(1, String::new()))?;
        Ok([found.value.unwrap_or_default(), b"\n".to_vec()].concat())
    }

    fn answer(&self, call: GitCall<'_>) -> Result<Vec<u8>, Failed> {
        // Whatever it is asked, git reads its own configuration first.
        self.read(&Config::default())?;
        let args = match call.args {
            ["rev-parse", "--git-common-dir"] => {
                let dir = self.dir.canonicalize().unwrap().join(self.git_dir()?);
                return Ok([dir.as_os_str().as_bytes(), b"\n"].concat());
            }
            ["config", args @ ..] => args,
            other => panic!("git {other:?} is not in the fake git"),
        };
        let config = Config::parse(args);
        match config.action {
            "--get-urlmatch" => Self::for_url(&config, call.input.unwrap()),
            "--add" | "--replace-all" | "--unset" | "--unset-all" | "set" => {
                self.change(&config)?;
                if let Some(written) = &mut *self.written.lock().unwrap() {
                    written.push(fs::read(self.global()).unwrap());
                }
                Ok(Vec::new())
            }
            _ => self.list(&config, call.in_c_locale),
        }
    }
}

impl Host for Machine {
    fn git(&self, call: GitCall<'_>) -> io::Result<Output> {
        if self.git == Git::Real {
            let mut git = Command::new("git");
            for name in [
                "GIT_CONFIG_GLOBAL",
                "GIT_DIR",
                "GIT_WORK_TREE",
                "XDG_CONFIG_HOME",
            ] {
                git.env_remove(name);
            }
            git.env("PATH", warden_broker::testkit::git::path())
                .envs(&self.vars)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(&self.dir);
            return run_git(&mut git, call);
        }
        let (code, stdout, stderr) = match self.answer(call) {
            Ok(stdout) => (0, stdout, String::new()),
            Err(Failed(code, why)) => (code, Vec::new(), why),
        };
        Ok(Output {
            status: ExitStatus::from_raw(code << 8),
            stdout,
            stderr: stderr.into_bytes(),
        })
    }

    fn var(&self, name: &str) -> Option<OsString> {
        self.vars.get(name).cloned()
    }

    fn program(&self) -> Option<String> {
        self.program.clone()
    }

    fn say(&self, line: fmt::Arguments<'_>) {
        writeln!(self.said.lock().unwrap(), "{line}").unwrap();
    }
}
