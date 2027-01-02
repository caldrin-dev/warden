//! The relay's SSH host key comes from the file `WARDEN_RELAY_HOST_KEY_FILE` names, and
//! `warden-server relay-key` makes one. The server only reads it.

use std::fs::{self, Permissions};
use std::io::{BufRead as _, BufReader, Read as _};
use std::net::TcpListener;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::local_backend_support::Files;

/// What a server that got past every check says here: its port is taken.
pub(crate) const REACHED_THE_PORT: &str = "binding the agent API";
/// What a server says that waits for its database, which it does for as long as it takes.
pub(crate) const WAITS: &str = "It stays up and tries again";
const FILE: &str = "WARDEN_RELAY_HOST_KEY_FILE";
const RELAY: (&str, &str) = ("WARDEN_RELAY_PUBLIC_ADDR", "relay.example.ts.net:2222");

pub(crate) fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden-server"));
    command
        .args(args)
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .stdin(Stdio::null());
    command
}

fn said(output: &Output) -> String {
    [&output.stdout, &output.stderr]
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .concat()
}

/// A directory with the server's database and policy, and a key that OpenSSH made.
pub(crate) struct Setup {
    dir: tempfile::TempDir,
    files: Files,
    taken: TcpListener,
    /// Where it runs, which stays empty.
    cwd: tempfile::TempDir,
}

impl Setup {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        warden_broker::testkit::create_database(&dir.path().join("warden.db"));
        let files = Files::new();
        files.policy("");
        Self {
            dir,
            cwd: tempfile::tempdir().unwrap(),
            files,
            taken: TcpListener::bind("127.0.0.1:0").unwrap(),
        }
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Run `serve` or `doctor` with the settings `more`. The API's port is taken, so a
    /// server that starts stops too. One that waits for its database is stopped here.
    pub(crate) fn run(&self, name: &str, more: &[(&str, &str)]) -> String {
        let mut child = command(&[name])
            .current_dir(self.cwd.path())
            .env(
                "WARDEN_DEPLOYMENT",
                warden_broker::store::fixture::setting(self.path("warden.db")),
            )
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "owner@example.com")
            .env("WARDEN_SECRET_BACKEND", "local")
            .env("WARDEN_LOCAL_POLICY_FILE", &self.files.settings.policy_file)
            .env("WARDEN_LOCAL_SECRETS_DIR", &self.files.settings.secrets_dir)
            .env("WARDEN_NOTIFY", "ntfy")
            .env("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden")
            .env(
                "WARDEN_API_LISTEN",
                self.taken.local_addr().unwrap().to_string(),
            )
            .envs(more.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            said.push_str(&line.unwrap());
            said.push('\n');
            if said.contains(WAITS) {
                child.kill().unwrap();
                break;
            }
        }
        let mut stderr = child.stderr.take().unwrap();
        stderr.read_to_string(&mut said).unwrap();
        assert!(!child.wait().unwrap().success(), "{said}");
        // Its state is in the database, and it only reads the key.
        assert_eq!(fs::read_dir(self.cwd.path()).unwrap().count(), 0);
        said
    }

    fn with_key(&self, name: &str, key: &Path) -> String {
        self.run(name, &[RELAY, (FILE, key.to_str().unwrap())])
    }
}

/// Whether doctor's report `said` has `check` as failed.
pub(crate) fn has_failed(said: &str, check: &str) -> bool {
    said.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("FAIL") && words.next() == Some(check)
    })
}

/// `ssh-keygen` with `args` and then `path`, and what it printed.
fn ssh_keygen(args: &[&str], path: &Path) -> String {
    let output = Command::new("ssh-keygen")
        .args(args)
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", said(&output));
    String::from_utf8(output.stdout).unwrap()
}

/// The fingerprint OpenSSH gives the key at `path`.
pub(crate) fn fingerprint(path: &Path) -> String {
    let line = ssh_keygen(&["-l", "-f"], path);
    line.split_whitespace().nth(1).unwrap().to_owned()
}

/// Such as the one an earlier version made: agents see the same key.
#[test]
fn an_existing_key_keeps_its_fingerprint_and_is_never_written() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    let expected = fingerprint(&key);
    let content = fs::read_to_string(&key).unwrap();
    assert!(content.lines().count() > 2, "a key of several lines");
    let keys = [0o600, 0o400, 0o440].map(|mode| {
        let copy = dir.path().join(format!("key-{mode:o}"));
        fs::copy(&key, &copy).unwrap();
        fs::set_permissions(&copy, Permissions::from_mode(mode)).unwrap();
        (mode, copy)
    });
    let shows = |setup: &Setup, command: &str, mode: u32, key: &Path| {
        let shown = setup.with_key(command, key);
        assert!(shown.contains(&expected), "{mode:o}: {shown}");
        assert!(!shown.contains("PRIVATE KEY"), "{shown}");
        for line in content.lines() {
            assert!(!shown.contains(line), "{shown}");
        }
        shown
    };
    let (shows, keys) = (&shows, &keys);
    // At once, each server with a database of its own, which one at a time has.
    std::thread::scope(|scope| {
        for (mode, key) in keys {
            scope.spawn(move || {
                let setup = &Setup::new();
                std::thread::scope(|scope| {
                    scope.spawn(move || shows(setup, "doctor", *mode, key));
                    let served = shows(setup, "serve", *mode, key);
                    assert!(served.contains(REACHED_THE_PORT), "{mode:o}: {served}");
                });
            });
        }
    });
    for (mode, key) in keys {
        assert_eq!(fs::read_to_string(key).unwrap(), content);
        let after = fs::metadata(key).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, *mode, "warden changed a file it only reads");
    }
}

#[test]
fn a_relay_without_a_usable_key_file_stops_the_server_and_doctor_fails() {
    let setup = Setup::new();
    let key = setup.path("key");
    ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    let shared = setup.path("shared");
    fs::copy(&key, &shared).unwrap();
    fs::set_permissions(&shared, Permissions::from_mode(0o660)).unwrap();
    let link = setup.path("link");
    symlink(&shared, &link).unwrap();
    let missing = setup.path("missing");
    let stopped = |command: &str, said: &str, check: &str| {
        if command == "doctor" {
            assert!(has_failed(said, check), "{said}");
        } else {
            assert!(!said.contains(REACHED_THE_PORT), "{said}");
        }
    };
    let (setup, stopped) = (&setup, &stopped);
    // At once: no server gets as far as the database, which one at a time has.
    std::thread::scope(|scope| {
        for command in ["serve", "doctor"] {
            scope.spawn(move || {
                let none = setup.run(command, &[RELAY]);
                stopped(command, &none, "config");
                assert!(none.contains(FILE), "{command}: {none}");
            });
            for (path, reason) in [
                (&missing, "No such file"),
                (&shared, "group can write"),
                (&link, "group can write"),
            ] {
                scope.spawn(move || {
                    let refused = setup.with_key(command, path);
                    assert!(refused.contains(reason), "{command} {reason}: {refused}");
                    stopped(command, &refused, "relay.host-key");
                });
            }
        }
    });
    assert!(!missing.exists(), "warden made a key");
}

/// Kubernetes shows each file of a secret as a link.
#[test]
fn a_link_to_a_key_is_followed() {
    let setup = Setup::new();
    let key = setup.path("key");
    ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    let link = setup.path("link");
    symlink(&key, &link).unwrap();
    let expected = fingerprint(&key);
    let served = setup.with_key("serve", &link);
    assert!(served.contains(REACHED_THE_PORT), "{served}");
    assert!(served.contains(&expected), "{served}");
    let doctor = setup.with_key("doctor", &link);
    assert!(doctor.contains(&expected), "{doctor}");
    assert!(!has_failed(&doctor, "relay.host-key"), "{doctor}");
}

/// An installation that never named the file has its key where an earlier version put it. A
/// new one would end what agents were granted under the old one.
#[test]
fn a_relay_without_a_key_file_is_told_of_the_old_key_before_a_new_one() {
    let setup = Setup::new();
    for command in ["serve", "doctor"] {
        let none = setup.run(command, &[RELAY]);
        let old = none.find("/data/relay_host_ed25519");
        let new = none.find("relay-key`");
        assert!(old.is_some() && old < new, "{command}: {none}");
        assert!(none.contains("ends the grants"), "{command}: {none}");
    }
}

/// Waiting for the database, which a server does for as long as it takes, cannot make it right.
#[test]
fn a_refused_key_stops_a_server_whose_database_is_missing() {
    let setup = Setup::new();
    let missing = setup.path("missing");
    let id = "0".repeat(32);
    let refused = setup.run(
        "serve",
        &[
            RELAY,
            (FILE, missing.to_str().unwrap()),
            ("WARDEN_DEPLOYMENT", &format!("warden_{id}:{id}")),
        ],
    );
    assert!(!refused.contains(WAITS), "{refused}");
    assert!(refused.contains("No such file"), "{refused}");
}

/// The file is a secret of the relay's: without the relay nothing reads it.
#[test]
fn without_the_relay_no_key_is_needed() {
    let setup = Setup::new();
    let missing = setup.path("missing");
    let served = setup.run("serve", &[(FILE, missing.to_str().unwrap())]);
    assert!(served.contains(REACHED_THE_PORT), "{served}");
}

#[test]
fn relay_key_prints_a_key_the_server_takes_and_its_fingerprint_apart() {
    let made = || {
        // No setting and no database: it is run before there is any.
        let output = command(&["relay-key"]).output().unwrap();
        assert!(output.status.success(), "{}", said(&output));
        output
    };
    let (one, other) = (made(), made());
    assert_ne!(one.stdout, other.stdout);
    let setup = Setup::new();
    let key = setup.path("key");
    fs::write(&key, &one.stdout).unwrap();
    fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
    let expected = fingerprint(&key);
    let printed = String::from_utf8(one.stderr).unwrap();
    assert_eq!(printed, format!("{expected}\n"));
    let text = String::from_utf8(one.stdout).unwrap();
    assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(text.ends_with("\n-----END OPENSSH PRIVATE KEY-----\n"));
    let served = setup.with_key("serve", &key);
    assert!(served.contains(REACHED_THE_PORT), "{served}");
    assert!(served.contains(&expected), "{served}");
}
