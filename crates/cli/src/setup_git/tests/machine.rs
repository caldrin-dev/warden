//! A throwaway home and repository where `warden setup git` and its undo run in this process.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::sync::Mutex;

use anyhow::Result;
use tempfile::TempDir;
use warden_broker_proto::commit_signing::CommitSigningKeyView;
use warden_broker_proto::doctor::Status;

use crate::doctor::signing::{SigningState, git_signing_check, live_setup};
use crate::fake_git::{self, Git, make_repository};
use crate::git_settings::{At, GitCall, Host as _, Scope, ensure_exists};

pub(super) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub(super) struct Machine {
    pub(super) root: TempDir,
    /// The broker's public key.
    key: Mutex<String>,
}

impl Machine {
    pub(super) fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("wdg")
            .tempdir_in("/tmp")
            .unwrap();
        for sub in ["home", "config", "bin"] {
            fs::create_dir(root.path().join(sub)).unwrap();
        }
        let key = Mutex::new("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFirst".to_owned());
        let machine = Self { root, key };
        make_repository(&machine.repo());
        // Doctor checks that the program is there.
        for name in ["warden", "warden-cli"] {
            let program = machine.program(name);
            fs::write(&program, "").unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        }
        machine
    }

    /// One with `own` as git's global configuration.
    pub(super) fn with(own: &str) -> Self {
        let machine = Self::new();
        fs::write(file(&machine, "--global"), own).unwrap();
        machine
    }

    pub(super) fn repo(&self) -> PathBuf {
        self.root.path().join("repo")
    }

    /// A program of this name that is there.
    pub(super) fn program(&self, name: &str) -> PathBuf {
        self.root.path().join("bin").join(name)
    }

    pub(super) fn key(&self) -> String {
        self.key.lock().unwrap().clone()
    }

    /// The broker has this key from now on.
    pub(super) fn set_key(&self, key: &str) {
        key.clone_into(&mut self.key.lock().unwrap());
    }

    /// Where git finds its files: its global configuration is `global`, or else where the
    /// home and `XDG_CONFIG_HOME` have it.
    fn vars<'a>(
        global: Option<&'a Path>,
        home: &'a Path,
        config: &'a Path,
    ) -> Vec<(&'static str, &'a Path)> {
        let mut vars = vec![("HOME", home), ("XDG_CONFIG_HOME", config)];
        vars.extend(global.map(|global| ("GIT_CONFIG_GLOBAL", global)));
        vars
    }

    /// The machine as the code under test sees it, git running in `dir`.
    pub(super) fn host(&self, global: Option<&Path>, dir: &Path) -> fake_git::Machine {
        self.host_with(Git::Fake, global, dir)
    }

    /// The same with this git.
    pub(super) fn host_with(
        &self,
        git: Git,
        global: Option<&Path>,
        dir: &Path,
    ) -> fake_git::Machine {
        let [home, config] = ["home", "config"].map(|sub| self.root.path().join(sub));
        fake_git::Machine::new(git, dir, &Self::vars(global, &home, &config))
    }

    fn git_with(&self, global: &Path, args: &[&str]) -> Output {
        let call = GitCall {
            args,
            ..GitCall::default()
        };
        self.host(Some(global), &self.repo()).git(call).unwrap()
    }

    pub(super) fn git(&self, args: &[&str]) -> Output {
        self.git_with(&file(self, "--global"), args)
    }

    pub(super) fn git_ok(&self, args: &[&str]) -> String {
        let out = self.git(args);
        assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
        text(&out.stdout).trim().to_owned()
    }

    /// The real git, on the same files, in `dir`.
    pub(super) fn real_git(&self, dir: &Path) -> Command {
        let mut git = Command::new("git");
        let [home, config] = ["home", "config"].map(|sub| self.root.path().join(sub));
        git.env("PATH", warden_broker::testkit::git::path())
            .envs(Self::vars(Some(&file(self, "--global")), &home, &config))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "build-agent")
            .env("GIT_AUTHOR_EMAIL", "build-agent@example.com")
            .env("GIT_COMMITTER_NAME", "build-agent")
            .env("GIT_COMMITTER_EMAIL", "build-agent@example.com")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(dir);
        git
    }

    /// Has a shell read `commands`, as they were printed, in the home, and runs each git of
    /// them on `global`.
    pub(super) fn paste(&self, global: &Path, commands: &str) {
        let script = format!("git() {{ printf '%s\\0' \"$@\"; printf '\\001\\0'; }}\n{commands}\n");
        let out = Command::new("sh")
            .args(["-c", &script])
            .current_dir(self.root.path().join("home"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{commands}: {}", text(&out.stderr));
        let words = text(&out.stdout);
        let words: Vec<&str> = words.split_terminator('\0').collect();
        let gits = words.split_inclusive(|word| *word == "\u{1}");
        let mut count = 0;
        for git in gits {
            let (_, args) = git.split_last().unwrap();
            let out = self.git_with(global, args);
            assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
            count += 1;
        }
        assert!(count > 0, "{commands}");
    }
}

/// Runs `warden setup git` with `extra` by `program`, and gives back what it printed and how
/// it ended, as the command does.
pub(super) fn run_by(
    machine: &Machine,
    host: &fake_git::Machine,
    program: &Path,
    extra: &[&str],
) -> Output {
    let scope = if extra.contains(&"--local") {
        Scope::Local
    } else {
        Scope::Global
    };
    let at = At { on: host, scope };
    let program = program.to_str().unwrap();
    let done: Result<()> = if extra.contains(&"--undo") {
        super::super::undo::undo_as(at, Some(program))
    } else {
        let key = CommitSigningKeyView {
            public_key: machine.key(),
            fingerprint: "SHA256:example".to_owned(),
        };
        ensure_exists(at).and_then(|()| super::super::write_all(at, program, None, &key))
    };
    let (code, stderr) = match done {
        Ok(()) => (0, String::new()),
        Err(e) => (1, format!("warden: {e:#}\n")),
    };
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: host.said().into_bytes(),
        stderr: stderr.into_bytes(),
    }
}

/// Runs `warden setup git` with `extra`.
pub(super) fn run(machine: &Machine, extra: &[&str]) -> Output {
    run_on(machine, &file(machine, "--global"), extra)
}

/// The same with `global` as git's global configuration.
pub(super) fn run_on(machine: &Machine, global: &Path, extra: &[&str]) -> Output {
    let host = machine.host(Some(global), &machine.repo());
    run_by(machine, &host, &machine.program("warden"), extra)
}

pub(super) fn succeeded(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
}

/// The file that `scope` names.
pub(super) fn file(machine: &Machine, scope: &str) -> PathBuf {
    if scope == "--local" {
        machine.repo().join(".git/config")
    } else {
        machine.root.path().join("home/gitconfig")
    }
}

/// Everything set in `config`, sorted: git moves a section it empties and fills again.
pub(super) fn all_in(machine: &Machine, config: &Path) -> Vec<String> {
    let listed = machine.git_ok(&["config", "--file", config.to_str().unwrap(), "--list"]);
    let mut lines: Vec<String> = listed
        .lines()
        // Without a value: git writes back the `true` it stands for.
        .map(|line| line.replace("commit.gpgsign=true", "commit.gpgsign"))
        .collect();
    lines.sort();
    lines
}

pub(super) fn append(file: &Path, contents: &str) {
    let mut all = match fs::read_to_string(file) {
        Ok(all) => all,
        Err(e) => {
            assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
            String::new()
        }
    };
    all.push_str(contents);
    fs::write(file, all).unwrap();
}

/// The check of git's signing setup by `warden doctor` for an agent with a grant: its exit
/// status, and what it says.
pub(super) fn doctor(machine: &Machine) -> (Option<i32>, String) {
    let global = file(machine, "--global");
    let host = machine.host(Some(&global), &machine.repo());
    let state = SigningState {
        grant_active: true,
        public_key: Some(machine.key()),
    };
    let check = git_signing_check(&live_setup(&host), Some(Ok(state)));
    let code = i32::from(check.status != Status::Pass);
    let action = check.action.unwrap_or_default();
    (Some(code), format!("{}\n{action}\n", check.detail))
}
