//! End to end: real `git` calling the real `warden` binary as its signing program,
//! against an in-process broker holding a key generated for the test. Git runs in a
//! throwaway `HOME`, with its global configuration in that directory and the system
//! one off, so nothing here reads or changes the configuration of whoever runs it.
//!
//! What setup and its undo decide, whatever is there before them and wherever they are
//! killed, is tested in `src/setup_git/tests`, on a git that is held to the real one.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use getrandom::{SysRng, rand_core::UnwrapErr};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use warden_broker::testkit::{CapturingNotifier, ClosedPort, TestBroker, git};
use warden_broker_proto::Window;

use crate::common::hasten;

const AGENT: &str = "build-agent";
const EMAIL: &str = "build-agent@example.com";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A throwaway home with a logged-in CLI and a git repository.
struct Machine {
    root: TempDir,
    key: String,
}

impl Machine {
    fn new(server: &url::Url, key: String) -> Self {
        let root = tempfile::Builder::new()
            .prefix("wdg")
            .tempdir_in("/tmp")
            .unwrap();
        for sub in ["home", "config/warden", "state", "tmp", "repo"] {
            fs::create_dir_all(root.path().join(sub)).unwrap();
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.path().join("config/warden/config.toml"))
            .unwrap();
        write!(f, "server = \"{server}\"\nagent = \"{AGENT}\"\n").unwrap();
        let machine = Self { root, key };
        machine.git_ok(&["init", "-q", "--template="]);
        machine
    }

    fn repo(&self) -> PathBuf {
        self.root.path().join("repo")
    }

    fn env(&self, cmd: &mut Command) {
        hasten(cmd, self.root.path())
            .env("HOME", self.root.path().join("home"))
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("home/gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("XDG_STATE_HOME", self.root.path().join("state"))
            .env("TMPDIR", self.root.path().join("tmp"))
            .env("WARDEN_AGENT_KEY", &self.key)
            .env("GIT_AUTHOR_NAME", AGENT)
            .env("GIT_AUTHOR_EMAIL", EMAIL)
            .env("GIT_COMMITTER_NAME", AGENT)
            .env("GIT_COMMITTER_EMAIL", EMAIL)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(self.repo())
            .stdin(Stdio::null());
    }

    fn warden(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden"));
        self.env(&mut cmd);
        cmd
    }

    fn git(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new("git");
        self.env(&mut cmd);
        cmd.args(args).output().unwrap()
    }

    fn git_ok(&self, args: &[&str]) -> String {
        let out = self.git(args);
        assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
        text(&out.stdout).trim().to_owned()
    }

    fn setup(&self) -> Output {
        self.warden().args(["setup", "git"]).output().unwrap()
    }

    /// The configuration that `setup` writes, without running it: for a test of what comes
    /// after it. `public` is the broker's key.
    fn set_up_as_setup_does(&self, public: &ssh_key::PublicKey) {
        let config = format!(
            "[gpg]\n\tformat = ssh\n[commit]\n\tgpgsign = true\n[user]\n\tsigningkey = key::{}\n\
             [gpg \"ssh\"]\n\tprogram = {}\n",
            public.to_openssh().unwrap(),
            env!("CARGO_BIN_EXE_warden")
        );
        fs::write(self.root.path().join("home/gitconfig"), config).unwrap();
    }

    fn commit(&self, message: &str) -> Output {
        self.git(&["commit", "--allow-empty", "-m", message])
    }

    /// Everything the machine holds containing `needle`.
    fn files_containing(&self, needle: &[u8]) -> Vec<PathBuf> {
        fn walk(dir: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    walk(&path, needle, hits);
                } else if kind.is_file()
                    && fs::read(&path)
                        .unwrap()
                        .windows(needle.len())
                        .any(|w| w == needle)
                {
                    hits.push(path);
                }
            }
        }
        let mut hits = Vec::new();
        walk(self.root.path(), needle, &mut hits);
        hits
    }

    fn spawn_request(&self) -> Child {
        self.warden()
            .args(["request", "signing", "--goal", "sign my commits"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

struct Setup {
    broker: TestBroker,
    machine: Machine,
}

async fn setup() -> Setup {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let urls = broker.spawn_behind_serve().await;
    let machine = Machine::new(&urls.api, key);
    Setup { broker, machine }
}

/// `warden request signing`, approved with a passkey as the owner would.
async fn get_grant(s: &Setup) -> Output {
    let child = s.machine.spawn_request();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let approved = s.broker.approve(&token, Window::D30).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    out
}

/// A machine with a grant, and git set up to sign by it.
async fn ready_to_sign() -> Setup {
    let s = setup().await;
    get_grant(&s).await;
    let public = s.broker.backend.commit_signing_public_key();
    s.machine.set_up_as_setup_does(&public);
    s
}

async fn audit_entries(s: &Setup, kind: &str) -> Vec<serde_json::Value> {
    s.broker.audit_events(kind).await
}

/// A file naming the broker's key as allowed to sign for the test's email.
fn allowed_signers(s: &Setup) -> PathBuf {
    let path = s.machine.root.path().join("allowed_signers");
    let public = s.broker.backend.commit_signing_public_key();
    fs::write(
        &path,
        format!(
            "{EMAIL} namespaces=\"git\" {}\n",
            public.to_openssh().unwrap()
        ),
    )
    .unwrap();
    path
}

/// A commit object without its signature header, which is what was signed.
fn without_signature(object: &[u8]) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut in_signature = false;
    for line in object.split_inclusive(|b| *b == b'\n') {
        in_signature = line.starts_with(b"gpgsig ") || (in_signature && line.starts_with(b" "));
        if !in_signature {
            kept.extend_from_slice(line);
        }
    }
    kept
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_git_commit_is_signed_through_the_broker_and_verifies() {
    let s = setup().await;
    get_grant(&s).await;
    let set_up = s.machine.setup();
    assert_eq!(set_up.status.code(), Some(0), "{}", text(&set_up.stderr));
    let said = text(&set_up.stdout);
    assert!(said.contains("not that anyone reviewed"), "{said}");

    let out = s.machine.commit("signed by warden");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let head = s.machine.git_ok(&["rev-parse", "HEAD"]);

    // The object holds an SSH signature.
    let object = s.machine.git_ok(&["cat-file", "commit", "HEAD"]);
    assert!(
        object.contains("gpgsig -----BEGIN SSH SIGNATURE-----"),
        "{object}"
    );

    // It verifies with git, going through this program to the real ssh-keygen: the
    // find-principals and verify calls.
    let allowed = allowed_signers(&s);
    s.machine.git_ok(&[
        "config",
        "gpg.ssh.allowedSignersFile",
        allowed.to_str().unwrap(),
    ]);
    let verified = s.machine.git(&["verify-commit", "--raw", "HEAD"]);
    assert!(
        verified.status.success(),
        "{}{}",
        text(&verified.stdout),
        text(&verified.stderr)
    );
    let shown = s.machine.git_ok(&["log", "-1", "--format=%G?|%GS"]);
    assert_eq!(shown, format!("G|{EMAIL}"));

    // With no signer listed, git asks for check-novalidate, which still works: the
    // signature is good, the key is just not trusted.
    fs::write(&allowed, "").unwrap();
    let unknown = s.machine.git_ok(&["log", "-1", "--format=%G?"]);
    assert_eq!(unknown, "U");

    // The audit log names the very commit git made, with its fields.
    let signed = audit_entries(&s, "commit_signed").await;
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0]["commit"], head.as_str());
    // What was signed can be told from the commit itself, whatever its id.
    let object = s.machine.git(&["cat-file", "commit", "HEAD"]).stdout;
    assert_eq!(
        signed[0]["payload_sha256"],
        hex::encode(Sha256::digest(without_signature(&object)))
    );
    assert_eq!(signed[0]["agent"], AGENT);
    assert_eq!(
        signed[0]["tree"],
        s.machine.git_ok(&["rev-parse", "HEAD^{tree}"]).as_str()
    );
    assert!(signed[0]["author"].as_str().unwrap().contains(EMAIL));

    // A second commit has a parent, on record too.
    assert!(s.machine.commit("second").status.success());
    let signed = audit_entries(&s, "commit_signed").await;
    assert_eq!(signed[1]["parents"], serde_json::json!([head]));
    assert_eq!(
        signed[1]["commit"],
        s.machine.git_ok(&["rev-parse", "HEAD"]).as_str()
    );

    // The key never reached this machine.
    let private = s.broker.backend.commit_signing_private_key();
    let pem = private.to_openssh(ssh_key::LineEnding::LF).unwrap();
    for line in pem.lines().filter(|l| !l.starts_with("-----")) {
        assert_eq!(
            s.machine.files_containing(line.as_bytes()),
            [] as [PathBuf; 0]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sha256_repository_gets_the_right_header_and_id() {
    let s = ready_to_sign().await;
    fs::remove_dir_all(s.machine.repo().join(".git")).unwrap();
    s.machine
        .git_ok(&["init", "-q", "--template=", "--object-format=sha256"]);
    let out = s.machine.commit("sha-256");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let object = s.machine.git_ok(&["cat-file", "commit", "HEAD"]);
    assert!(object.contains("gpgsig-sha256 -----BEGIN"), "{object}");
    let signed = audit_entries(&s, "commit_signed").await;
    assert_eq!(
        signed[0]["commit"],
        s.machine.git_ok(&["rev-parse", "HEAD"]).as_str()
    );
}

/// What a failed commit must look like: git stops, nothing was made, and the message
/// says why and how to ask. It offers no way to commit without a signature.
fn assert_commit_failed(s: &Setup, out: &Output, says: &str) {
    assert!(!out.status.success(), "the commit went through");
    let stderr = text(&out.stderr);
    assert!(stderr.contains(says), "{stderr}");
    assert!(!stderr.contains("no-gpg-sign"), "{stderr}");
    assert!(
        !s.machine
            .git(&["rev-parse", "--verify", "-q", "HEAD"])
            .status
            .success(),
        "a commit was made"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_grant_fails_the_commit_and_says_how_to_ask() {
    let s = ready_to_sign().await;
    s.broker.clock.advance(30 * 86_400);
    let out = s.machine.commit("not signed");
    assert_commit_failed(&s, &out, "warden request signing");
    assert_eq!(audit_entries(&s, "commit_signing_refused").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_grant_fails_the_next_commit() {
    let s = setup().await;
    let granted = text(&get_grant(&s).await.stdout);
    let public = s.broker.backend.commit_signing_public_key();
    s.machine.set_up_as_setup_does(&public);
    let grant = granted
        .strip_prefix("approved: grant ")
        .and_then(|r| r.split_once(" until "))
        .unwrap()
        .0
        .to_owned();
    assert!(s.machine.commit("before").status.success());
    let revoke = s
        .machine
        .warden()
        .args(["revoke", &grant])
        .output()
        .unwrap();
    assert_eq!(revoke.status.code(), Some(0), "{}", text(&revoke.stderr));
    let out = s.machine.commit("after");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("warden request signing"));
    assert_eq!(s.machine.git_ok(&["log", "--format=%s"]), "before");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_broker_fails_the_commit_and_says_so() {
    let s = ready_to_sign().await;
    // Nothing listens there, so the connection is refused at once.
    let closed = ClosedPort::hold();
    fs::write(
        s.machine.root.path().join("config/warden/config.toml"),
        format!("server = \"{}\"\nagent = \"{AGENT}\"\n", closed.url()),
    )
    .unwrap();
    let out = s.machine.commit("not signed");
    assert_commit_failed(&s, &out, "cannot reach the broker");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_key_fails_the_commit_until_setup_runs_again() {
    let s = ready_to_sign().await;
    s.broker.backend.set_commit_signing_key(Some(
        ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519).unwrap(),
    ));
    let out = s.machine.commit("old key");
    assert_commit_failed(&s, &out, "key changed");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signing_program_refuses_a_tag_object_and_another_namespace() {
    let s = ready_to_sign().await;
    let key_file = s.machine.root.path().join("signing.pub");
    let public = s.broker.backend.commit_signing_public_key();
    fs::write(&key_file, public.to_openssh().unwrap()).unwrap();
    let buffer = s.machine.root.path().join("buffer");
    fs::write(
        &buffer,
        "object 1111111111111111111111111111111111111111\ntype commit\ntag v1\n\
         tagger a <a@example.com> 1 +0000\n\nrelease\n",
    )
    .unwrap();
    let run = |namespace: &str| {
        s.machine
            .warden()
            .args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(&key_file)
            .arg(&buffer)
            .output()
            .unwrap()
    };
    let tag = run("git");
    assert!(!tag.status.success());
    assert!(
        text(&tag.stderr).contains("tag object"),
        "{}",
        text(&tag.stderr)
    );
    assert!(!buffer.with_extension("sig").exists());
    let commit = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
        author a <a@example.com> 1 +0000\ncommitter a <a@example.com> 1 +0000\n\nm\n";
    fs::write(&buffer, commit).unwrap();
    let other = run("file");
    assert!(!other.status.success());
    assert!(
        text(&other.stderr).contains("namespace"),
        "{}",
        text(&other.stderr)
    );
    assert_eq!(audit_entries(&s, "commit_signing_refused").await.len(), 2);
    assert_eq!(audit_entries(&s, "commit_signed").await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_changes_only_the_throwaway_config_and_doctor_reads_it() {
    let s = setup().await;
    let doctor = |machine: &Machine| {
        let out = machine.warden().arg("doctor").output().unwrap();
        (out.status.code(), text(&out.stdout))
    };
    let (_, before) = doctor(&s.machine);
    assert!(
        before.contains("Git does not sign through warden"),
        "{before}"
    );

    get_grant(&s).await;
    assert_eq!(s.machine.setup().status.code(), Some(0));
    let config = fs::read_to_string(s.machine.root.path().join("home/gitconfig")).unwrap();
    let public = s.broker.backend.commit_signing_public_key();
    assert!(config.contains(&public.to_openssh().unwrap()), "{config}");
    assert_eq!(s.machine.git_ok(&["config", "gpg.format"]), "ssh");
    assert_eq!(s.machine.git_ok(&["config", "commit.gpgsign"]), "true");
    assert_eq!(
        s.machine
            .git_ok(&["config", "user.signingkey"])
            .split_once("::")
            .unwrap()
            .0,
        "key"
    );
    let program = s.machine.git_ok(&["config", "gpg.ssh.program"]);
    assert!(Path::new(&program).is_absolute(), "{program}");

    let (_, granted) = doctor(&s.machine);
    assert!(granted.contains("Git signs through warden"), "{granted}");

    // --local leaves the global file alone.
    fs::remove_file(s.machine.root.path().join("home/gitconfig")).unwrap();
    let local = s
        .machine
        .warden()
        .args(["setup", "git", "--local"])
        .output()
        .unwrap();
    assert_eq!(local.status.code(), Some(0), "{}", text(&local.stderr));
    assert!(!s.machine.root.path().join("home/gitconfig").exists());
    assert_eq!(
        s.machine.git_ok(&["config", "--local", "gpg.format"]),
        "ssh"
    );

    s.broker.clock.advance(30 * 86_400);
    let (code, no_grant) = doctor(&s.machine);
    assert_eq!(code, Some(1), "{no_grant}");
    assert!(
        no_grant.contains("no active commit signing grant"),
        "{no_grant}"
    );
}

/// Someone's own settings.
const OWN: &str = "[user]\n\tname = someone\n[gpg]\n\tformat = openpgp\n";

/// [`OWN`] where setup wrote `program` and recorded it.
fn set_up_with(program: &str) -> String {
    format!(
        "{OWN}[warden \"signers\"]\n\tfound = {{}}\n\
         [warden \"gpg.ssh.program\"]\n\twrote = {program}\n\tfinished = true\n\
         [gpg \"ssh\"]\n\tprogram = {program}\n"
    )
}

/// What the binary does with what undo says and how it ends. The broker is not asked.
#[test]
fn undo_gives_the_configuration_back_and_refuses_a_damaged_record() {
    let set_up = set_up_with("/opt/bin/warden");
    let server = "http://127.0.0.1:1".parse().unwrap();
    let machine = Machine::new(&server, String::new());
    let config = machine.root.path().join("home/gitconfig");
    let undo = || {
        let mut cmd = machine.warden();
        cmd.args(["setup", "git", "--undo"]).output().unwrap()
    };
    fs::write(&config, &set_up).unwrap();
    let undone = undo();
    assert_eq!(undone.status.code(), Some(0), "{}", text(&undone.stderr));
    let said = text(&undone.stdout);
    assert!(said.contains("gpg.ssh.program: removed"), "{said}");
    assert_eq!(fs::read_to_string(&config).unwrap(), OWN);

    let damaged = set_up.replace("found = {}", "found = x");
    fs::write(&config, &damaged).unwrap();
    let refused = undo();
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(text(&refused.stdout), "");
    let said = text(&refused.stderr);
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(fs::read_to_string(&config).unwrap(), damaged);
}

/// Both files hold a setup, and an undo of the repository's leaves the one that every other
/// repository goes by as it is, to the byte.
#[test]
fn a_local_undo_leaves_the_global_configuration_alone() {
    let server = "http://127.0.0.1:1".parse().unwrap();
    let machine = Machine::new(&server, String::new());
    let global = machine.root.path().join("home/gitconfig");
    let local = machine.repo().join(".git/config");
    let start = fs::read_to_string(&local).unwrap();
    let set_up = set_up_with("/opt/bin/warden");
    fs::write(&global, &set_up).unwrap();
    fs::write(&local, format!("{start}{set_up}")).unwrap();
    let mut undo = machine.warden();
    let undo = undo.args(["setup", "git", "--local", "--undo"]);
    let undone = undo.output().unwrap();
    assert_eq!(undone.status.code(), Some(0), "{}", text(&undone.stderr));
    assert_eq!(fs::read(&global).unwrap(), set_up.as_bytes());
    let left = fs::read_to_string(&local).unwrap();
    assert_eq!(left, format!("{start}{OWN}"));
}

/// Nothing says any more that setup wrote the program, and it is not called warden: only the
/// path that this one was started from tells that it is warden's.
#[test]
fn undo_knows_the_program_it_was_started_as_without_its_record() {
    let server = "http://127.0.0.1:1".parse().unwrap();
    let machine = Machine::new(&server, String::new());
    let config = machine.root.path().join("home/gitconfig");
    let (_dir, link) = linked_cli("warden-cli");
    let program = link.to_str().unwrap();
    let set_up = set_up_with(program).replace(&format!("\twrote = {program}\n"), "");
    assert!(!set_up.contains("wrote"), "{set_up}");
    fs::write(&config, set_up).unwrap();
    let mut undo = Command::new(&link);
    machine.env(&mut undo);
    let undone = undo.args(["setup", "git", "--undo"]).output().unwrap();
    assert_eq!(undone.status.code(), Some(0), "{}", text(&undone.stderr));
    let said = text(&undone.stdout);
    assert!(said.contains("gpg.ssh.program: removed"), "{said}");
    assert_eq!(fs::read_to_string(&config).unwrap(), OWN);
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_leaves_git_alone_without_a_grant() {
    let s = setup().await;
    let out = s.machine.setup();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("warden request signing"),
        "{}",
        text(&out.stderr)
    );
    assert!(!s.machine.root.path().join("home/gitconfig").exists());
}

/// A signing request made by a run that is killed is listed like any other, and
/// once approved it works with nothing to collect: nothing about it was local.
#[tokio::test(flavor = "multi_thread")]
async fn a_killed_runs_signing_request_is_listed_and_needs_no_collecting() {
    let s = setup().await;
    let mut child = s
        .machine
        .warden()
        .args(["request", "signing", "--goal", "sign my commits"])
        .args(["--session", "build-work"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    child.kill().unwrap();
    child.wait().unwrap();

    let status = |s: &Setup| {
        let out = s.machine.warden().arg("status").output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        text(&out.stdout)
    };
    let listed = status(&s);
    let (_, pending) = listed.split_once("pending requests:\n").unwrap();
    for part in [
        "commit signing for 30d",
        "session: \"build-work\"",
        "goal: sign my commits",
    ] {
        assert!(pending.contains(part), "{listed}");
    }
    let id = s.broker.state().requests.pending_expiries().await.unwrap();
    let waiting = s.broker.state().requests.pending_requests().await.unwrap();
    let fingerprint = waiting.readable[0].fingerprint.clone();
    assert!(pending.contains(&id[0].id.to_string()), "{listed}");
    assert!(pending.contains(&fingerprint.words()), "{listed}");
    assert!(pending.contains(fingerprint.as_str()), "{listed}");
    assert!(
        !listed.contains(&token) && !listed.contains("/approve"),
        "{listed}"
    );

    let approved = s.broker.approve(&token, Window::D30).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let listed = status(&s);
    let (_, rest) = listed.split_once("commit signing with ").unwrap();
    let (_, rest) = rest.split_once("grant ").unwrap();
    let grant = rest.split_whitespace().next().unwrap();
    assert!(!listed.contains("not on this machine"), "{listed}");

    let collected = s
        .machine
        .warden()
        .args(["request", "collect", grant])
        .output()
        .unwrap();
    let says = text(&collected.stderr);
    assert_eq!(collected.status.code(), Some(1), "{says}");
    assert!(says.contains("nothing to collect"), "{says}");
    assert_eq!(collected.stdout, [] as [u8; 0]);
    assert_eq!(
        s.machine.files_containing(grant.as_bytes()),
        [] as [PathBuf; 0]
    );

    // What the message says: git works, on the grant the killed run asked for.
    let setup_git = s.machine.setup();
    assert_eq!(
        setup_git.status.code(),
        Some(0),
        "{}",
        text(&setup_git.stderr)
    );
    let commit = s.machine.commit("signed after the run was killed");
    assert_eq!(commit.status.code(), Some(0), "{}", text(&commit.stderr));
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_leaves_git_alone_when_the_broker_has_no_key() {
    let s = setup().await;
    get_grant(&s).await;
    s.broker.backend.set_commit_signing_key(None);
    let out = s.machine.setup();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("commit signing is not configured"),
        "{}",
        text(&out.stderr)
    );
    assert!(!s.machine.root.path().join("home/gitconfig").exists());
}

/// Why `dir` would not do as the parent of a link warden records: the first entry from
/// `dir` up that is owned by someone other than the user or root, or writable by group or
/// others. `None` when the whole chain passes, which is the rule `exe_path` applies.
fn refusal(dir: &Path) -> Option<String> {
    let me = rustix::process::getuid().as_raw();
    for entry in dir.ancestors() {
        match fs::metadata(entry) {
            Ok(meta) if (meta.uid() == me || meta.uid() == 0) && meta.mode() & 0o022 == 0 => {}
            Ok(meta) => {
                return Some(format!(
                    "{} has owner {} and mode {:o}",
                    entry.display(),
                    meta.uid(),
                    meta.mode() & 0o7777
                ));
            }
            Err(e) => return Some(format!("{} cannot be read: {e}", entry.display())),
        }
    }
    None
}

/// A directory with a symlink of this name to the built CLI. The parent is the first of
/// Cargo's per-target temporary directory and the system temporary directory whose whole
/// chain of directories passes the rule warden applies; a link in a directory others can
/// write, such as `/tmp`, is rightly not recorded. When neither passes, the test fails and
/// names each, rather than passing without testing the rule or weakening it.
///
/// Nor does warden record a link to a program below a directory that everyone can write, so
/// a checkout in one fails the test here, which says so.
fn linked_cli(name: &str) -> (TempDir, PathBuf) {
    let built = fs::canonicalize(env!("CARGO_BIN_EXE_warden")).unwrap();
    for entry in built.ancestors() {
        assert!(
            fs::metadata(entry).unwrap().mode() & 0o002 == 0,
            "this test needs a build directory elsewhere: everyone can write {}, so warden \
             rightly records no link to a program below it",
            entry.display()
        );
    }
    let candidates = [
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")),
        std::env::temp_dir(),
    ];
    let mut refused = Vec::new();
    for candidate in &candidates {
        if fs::create_dir_all(candidate).is_ok() {
            match refusal(candidate) {
                None => return linked_cli_in(candidate, name),
                Some(why) => refused.push(format!("{}: {why}", candidate.display())),
            }
        } else {
            refused.push(format!("{}: cannot be created", candidate.display()));
        }
    }
    panic!(
        "no directory where warden would record a link: {}",
        refused.join("; ")
    );
}

/// The same under `parent`, without checking it.
fn linked_cli_in(parent: &Path, name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix("warden-link")
        .tempdir_in(parent)
        .unwrap();
    let link = dir.path().join(name);
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_warden"), &link).unwrap();
    (dir, link)
}

/// Started through a symlink, as Homebrew installs it, `setup git` records the symlink,
/// so an upgrade that replaces the versioned target does not break git. This holds on
/// Linux as well, where `current_exe` is already resolved and only `argv[0]` says how
/// the program was started.
#[tokio::test(flavor = "multi_thread")]
async fn setup_git_records_the_path_the_program_was_started_from() {
    let s = setup().await;
    get_grant(&s).await;
    let (_dir, link) = linked_cli("warden");
    let mut cmd = Command::new(&link);
    s.machine.env(&mut cmd);
    let out = cmd.args(["setup", "git"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let recorded = s.machine.git_ok(&["config", "gpg.ssh.program"]);
    assert_eq!(Path::new(&recorded), link);
}

/// The same, started by its bare name through `PATH`.
#[tokio::test(flavor = "multi_thread")]
async fn setup_git_finds_a_program_started_by_name_in_path() {
    let s = setup().await;
    get_grant(&s).await;
    let (dir, link) = linked_cli("warden");
    let mut path = vec![dir.path().to_path_buf()];
    path.extend(std::env::split_paths(&git::path()));
    let mut cmd = Command::new("warden");
    s.machine.env(&mut cmd);
    cmd.env("PATH", std::env::join_paths(path).unwrap());
    let out = cmd.args(["setup", "git"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let recorded = s.machine.git_ok(&["config", "gpg.ssh.program"]);
    assert_eq!(Path::new(&recorded), link);
}

/// A link in a directory others can write, such as `/tmp`, could be repointed, so the
/// resolved path is recorded instead.
#[tokio::test(flavor = "multi_thread")]
async fn setup_git_records_the_resolved_path_for_a_link_others_can_replace() {
    let s = setup().await;
    get_grant(&s).await;
    let (_dir, link) = linked_cli_in(Path::new("/tmp"), "warden");
    let mut cmd = Command::new(&link);
    s.machine.env(&mut cmd);
    let out = cmd.args(["setup", "git"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let recorded = s.machine.git_ok(&["config", "gpg.ssh.program"]);
    assert_eq!(
        Path::new(&recorded),
        fs::canonicalize(env!("CARGO_BIN_EXE_warden")).unwrap()
    );
    let stdout = text(&out.stdout);
    assert!(stdout.contains("others can write"), "{stdout}");
    assert!(stdout.contains("again after upgrading"), "{stdout}");
}
