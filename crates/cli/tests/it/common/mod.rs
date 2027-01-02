//! The harness shared by the end-to-end tests: the real `warden` binary in
//! a private, throwaway environment, driven against an in-process broker.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::Value;
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use warden_broker::policy::{ReleaseAppKey, ReleaseSigningKey};
use warden_broker::test_wait::within_hang;
use warden_broker::testkit::github_app::{RSA2048_PKCS8, token_answer};
use warden_broker::testkit::github_release::INSTALLATION_ID;
use warden_broker::testkit::sshd::current_user;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{FakeBackend, TestBroker, git};
use warden_broker_proto::Window;
use warden_broker_proto::release::RepoName;

/// The repository that [`offer_releases`] makes releasable, its ID on the fake GitHub, and the
/// commit on its default branch.
pub(crate) const RELEASE_REPO: &str = "example-owner/example-repo";
pub(crate) const RELEASE_REPO_ID: u64 = 1001;
pub(crate) const RELEASE_HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

/// Have `broker`, whose GitHub is `upstream`, able to tag and publish releases of
/// [`RELEASE_REPO`].
pub(crate) fn offer_releases(broker: &TestBroker, upstream: &HttpsUpstream) {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let release = ReleaseSigningKey::for_tests(RELEASE_REPO, key, None, true);
    broker.backend.add_release_key(release);
    let pem = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let app = ReleaseAppKey::new("987654".to_owned(), pem).unwrap();
    broker.backend.set_release_app(Some(app));

    let repository: RepoName = RELEASE_REPO.to_owned().try_into().unwrap();
    let github = upstream.github_release();
    github.install(&repository);
    let date = "2026-11-07T10:30:00Z";
    github.add_commit(&repository, RELEASE_HEAD, "Fix it\n", date, &[]);
    github.set_default_branch(&repository, "main", RELEASE_HEAD);
    // The fake's own token has ended by the real time, which this broker keeps.
    let token = token_answer(
        "ghs_example_release_token",
        now() + 3600,
        &[(RELEASE_REPO_ID, RELEASE_REPO)],
        &[("contents", "write"), ("metadata", "read")],
        "selected",
    );
    let route = format!("/{INSTALLATION_ID}/access_tokens");
    github.answer_path_with(&route, token);
}

/// A broker that offers SSH to `pi`, the API secret `github` and commit signing, and the CLI of
/// its agent `build-agent`.
pub(crate) async fn broker_and_cli() -> (TestBroker, Cli) {
    let broker = TestBroker::new().await;
    broker.clock.set(now());
    let secret = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(secret, "not-a-real-secret");
    let key = broker.add_agent("build-agent").await;
    let urls = broker.spawn_behind_serve().await;
    let cli = Cli::new(&urls.api, "build-agent", key);
    (broker, cli)
}

/// The CLI of another agent of `broker`, on a machine of its own. It reaches the broker as `cli`
/// does.
pub(crate) async fn another_cli(broker: &TestBroker, cli: &Cli, agent: &str) -> Cli {
    Cli::new(&cli.server, agent, broker.add_agent(agent).await)
}

/// Assert the exit code of `out`, and return what it printed.
pub(crate) fn exited(out: &Output, code: i32) -> (String, String) {
    let [stdout, stderr] = [&out.stdout, &out.stderr].map(|b| String::from_utf8_lossy(b).into());
    assert_eq!(out.status.code(), Some(code), "{stdout}{stderr}");
    (stdout, stderr)
}

/// A CLI and its broker, which gives `answers`, each a status and a body, to the calls it gets,
/// in order. It then hangs up, and returns the method and path of each call.
pub(crate) fn scripted_broker(
    answers: Vec<(&'static str, Value)>,
) -> (Cli, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let key = format!("wdn_{}", "S".repeat(43));
    let cli = Cli::new(&url.parse().unwrap(), "build-agent", key);
    let broker = std::thread::spawn(move || {
        let mut calls = Vec::new();
        for (status, body) in answers {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            let body = body.to_string();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            let (call, _) = first.split_once(" HTTP/").unwrap();
            calls.push(call.to_owned());
        }
        calls
    });
    (cli, broker)
}

pub(crate) fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

pub(crate) fn write_private(path: &Path, contents: &str) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(contents.as_bytes()).unwrap();
}

/// Run `check` on each of `cases`, all at once: each has a broker and a machine of its own, and
/// waits for processes most of the time.
pub(crate) async fn all_at_once<C, F>(cases: impl IntoIterator<Item = C>, check: impl Fn(C) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let checks: Vec<_> = cases.into_iter().map(check).map(tokio::spawn).collect();
    for done in checks {
        if let Err(failed) = done.await {
            std::panic::resume_unwind(failed.into_panic());
        }
    }
}

/// A list of trusted servers under `root` with nobody in it.
pub(crate) fn nobody_trusted(root: &Path) -> PathBuf {
    let roots = root.join("roots.pem");
    if !roots.exists() {
        let names = vec!["nobody.invalid".to_owned()];
        let nobody = rcgen::generate_simple_self_signed(names).unwrap();
        fs::write(&roots, nobody.cert.pem()).unwrap();
    }
    roots
}

/// Have `cmd`, a `warden` of a test whose files are under `root`, trust no server of the machine
/// that runs the test, whose list takes longer to read than all else the command does, find git
/// at once, and look again soon where it polls.
pub(crate) fn hasten<'c>(cmd: &'c mut Command, root: &Path) -> &'c mut Command {
    cmd.env("PATH", git::path())
        .env("SSL_CERT_FILE", nobody_trusted(root))
        .env_remove("SSL_CERT_DIR")
        .env("WARDEN_TEST_PAUSE_MS", "20")
}

/// Everything the CLI writes lives under one short temporary root.
pub(crate) struct Cli {
    pub root: TempDir,
    server: url::Url,
    key: String,
}

/// State and temp dirs contain a space, like macOS `~/Library/Application Support`:
/// paths handed to ssh options must survive ssh's whitespace splitting.
pub(crate) const STATE_DIR: &str = "app state";
pub(crate) const TMP_DIR: &str = "my tmp";

impl Cli {
    pub(crate) fn new(server: &url::Url, agent: &str, key: String) -> Self {
        let root = tempfile::Builder::new()
            .prefix("wdn")
            .tempdir_in("/tmp")
            .unwrap();
        for sub in ["config/warden", STATE_DIR, TMP_DIR] {
            fs::create_dir_all(root.path().join(sub)).unwrap();
        }
        write_private(
            &root.path().join("config/warden/config.toml"),
            &format!("server = \"{server}\"\nagent = \"{agent}\"\n"),
        );
        Self {
            root,
            server: server.clone(),
            key,
        }
    }

    /// `warden` in the throwaway directory, which is also its `HOME`, with no
    /// global or system git configuration: nothing on the machine running the
    /// test reaches it.
    pub(crate) fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden"));
        cmd.env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("XDG_STATE_HOME", self.root.path().join(STATE_DIR))
            .env("TMPDIR", self.root.path().join(TMP_DIR))
            .env_remove("XDG_RUNTIME_DIR")
            .env("WARDEN_AGENT_KEY", &self.key)
            .env("HOME", self.root.path())
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CEILING_DIRECTORIES",
                self.root.path().parent().unwrap(),
            )
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("WARDEN_GITHUB_PERMISSIONS")
            .current_dir(self.root.path())
            .stdin(Stdio::null());
        hasten(&mut cmd, self.root.path());
        cmd
    }

    pub(crate) fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    /// Kill every per-grant agent the CLI left running.
    fn kill_agents(&self) {
        let grants = self.root.path().join(STATE_DIR).join("warden/grants");
        let Ok(entries) = fs::read_dir(grants) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(raw) = fs::read_to_string(entry.path().join("grant.json")) else {
                continue;
            };
            let record: Value = serde_json::from_str(&raw).unwrap();
            let _ = Command::new("ssh-agent")
                .arg("-k")
                .env("SSH_AGENT_PID", record["pid"].to_string())
                .env("SSH_AUTH_SOCK", record["socket"].as_str().unwrap())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    /// Every file under the CLI's directories containing `needle`.
    pub(crate) fn files_containing(&self, needle: &str) -> Vec<PathBuf> {
        fn walk(dir: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    walk(&path, needle, hits);
                } else if kind.is_file() {
                    let bytes = fs::read(&path).unwrap();
                    if bytes.windows(needle.len()).any(|w| w == needle) {
                        hits.push(path);
                    }
                }
            }
        }
        let mut hits = Vec::new();
        walk(self.root.path(), needle.as_bytes(), &mut hits);
        hits
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        self.kill_agents();
    }
}

/// A spawned `warden`, killed and reaped on drop unless taken, so that a test
/// that fails or times out while waiting on it does not leave it running.
pub(crate) struct KillOnDrop(pub Option<Child>);

impl KillOnDrop {
    /// Start `command`, with its output piped.
    pub(crate) fn spawn(command: &mut Command) -> Self {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        Self(Some(command.spawn().unwrap()))
    }

    pub(crate) fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("the child has not been taken")
    }

    pub(crate) fn take(mut self) -> Child {
        self.0.take().expect("the child has not been taken")
    }

    pub(crate) fn stderr(&mut self) -> BufReader<ChildStderr> {
        BufReader::new(self.child().stderr.take().unwrap())
    }

    /// Wait for it to end. Returns its output, with what is left of `stderr`. A thread only
    /// reads the pipes: the child stays here, so it is killed if the test gives up.
    pub(crate) async fn output(mut self, mut stderr: BufReader<ChildStderr>) -> Output {
        let mut stdout = self.child().stdout.take().unwrap();
        let reading = tokio::task::spawn_blocking(move || {
            let (mut said, mut printed) = (Vec::new(), Vec::new());
            stderr.read_to_end(&mut said).unwrap();
            stdout.read_to_end(&mut printed).unwrap();
            (printed, said)
        });
        let (stdout, stderr) = within_hang("the command to end", reading).await.unwrap();
        Output {
            status: self.child().wait().unwrap(),
            stdout,
            stderr,
        }
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Start `warden request ssh <target> --user <current user> …` in the
/// background.
pub(crate) fn spawn_request(cli: &Cli, target: &str) -> Child {
    let user = current_user();
    cli.command()
        .args([
            "request",
            "ssh",
            target,
            "--user",
            &user,
            "--for",
            "15m",
            "--goal",
            "run the e2e test",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Approve the request behind `token` as the owner.
pub(crate) async fn approve(broker: &TestBroker, token: &str) {
    let approved = broker.approve(token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
}

/// Wait for a `warden request` to succeed; return the grant id it printed
/// and its stderr.
pub(crate) async fn approved_grant(child: Child) -> (String, String) {
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    approved_grant_in(out)
}

/// Like [`approved_grant`], from the output of the process.
pub(crate) fn approved_grant_in(out: Output) -> (String, String) {
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("fingerprint ") && stderr.contains("waiting for approval"),
        "{stderr}"
    );
    let rest = stdout
        .strip_prefix("approved: grant ")
        .unwrap_or_else(|| panic!("unexpected stdout: {stdout}"));
    let (grant, until) = rest.split_once(" until ").unwrap();
    assert_ne!(until.trim(), "");
    (grant.to_owned(), stderr)
}
