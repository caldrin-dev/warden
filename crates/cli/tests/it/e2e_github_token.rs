//! End to end: the real `warden` binary as git's credential helper and as the
//! source of `gh`'s token, against an in-process broker whose GitHub is a local
//! HTTPS server. Everything runs in a throwaway `HOME`, with git's global
//! configuration in that directory and the system one off, so nothing here reads
//! or changes the configuration of whoever runs it.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use tempfile::TempDir;
use warden_broker::github_app::GithubApi;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::{minted_answer, token_answer};
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{CapturingNotifier, TestBroker, git, github_app_key};
use warden_broker_proto::Window;

use crate::common::{hasten, nobody_trusted};

mod extras;
mod local;
mod narrowing;
mod offline;
mod old_broker;
mod scheduled;
mod set;
mod stable_path;
mod undo;
mod unused;

const AGENT: &str = "build-agent";
const TOKEN: &str = "ghs_e2eToken0123456789";
const REPO: &str = "example-owner/example-repo";
const REPO_ID: u64 = 1001;
const OTHER: &str = "example-owner/homebrew-tap";
const OTHER_ID: u64 = 1002;
const GITHUB_INPUT: &str =
    "protocol=https\nhost=github.com\npath=example-owner/example-repo.git\n\n";
const OTHER_INPUT: &str =
    "protocol=https\nhost=github.com\npath=example-owner/homebrew-tap.git\n\n";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A throwaway home with a logged-in CLI, a git repository and a fake `gh` that
/// prints the token it was given and its arguments.
struct Machine {
    root: TempDir,
    key: String,
}

impl Machine {
    fn new(server: &url::Url, key: String) -> Self {
        let root = tempfile::Builder::new()
            .prefix("wgh")
            .tempdir_in("/tmp")
            .unwrap();
        for sub in [
            "home/.local",
            "config/warden",
            "state",
            "tmp",
            "repo",
            "bin",
        ] {
            fs::create_dir_all(root.path().join(sub)).unwrap();
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.path().join("config/warden/config.toml"))
            .unwrap();
        write!(f, "server = \"{server}\"\nagent = \"{AGENT}\"\n").unwrap();
        // Before a test looks at which files change.
        nobody_trusted(root.path());
        let gh = root.path().join("bin/gh");
        fs::write(
            &gh,
            "#!/bin/sh\n: > \"$(dirname \"$0\")/gh-ran\"\nprintf 'token=%s\\n' \"$GH_TOKEN\"\nprintf 'args=%s\\n' \"$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
        Self { root, key }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn cache(&self) -> PathBuf {
        self.root.path().join("state/warden/github-token.json")
    }

    /// `~/.local/bin`, where setup puts its wrapper, and the directory of the fake `gh`.
    fn own_dirs(&self) -> [PathBuf; 2] {
        [self.home().join(".local/bin"), self.root.path().join("bin")]
    }

    /// `~/.local/bin` first, then the fake `gh`, then git and the system.
    fn path_var(&self) -> String {
        Self::path_of(self.own_dirs())
    }

    /// A `PATH` of `dirs`, then git and the system.
    fn path_of(dirs: [PathBuf; 2]) -> String {
        let mut dirs = Vec::from(dirs);
        dirs.extend(git::directory());
        dirs.extend(["/usr/bin", "/bin"].map(PathBuf::from));
        let path = std::env::join_paths(dirs).unwrap();
        path.into_string().unwrap()
    }

    fn env(&self, cmd: &mut Command) {
        hasten(cmd, self.root.path())
            .env("HOME", self.home())
            .env("PATH", self.path_var())
            .env("GIT_CONFIG_GLOBAL", self.home().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("XDG_STATE_HOME", self.root.path().join("state"))
            .env("TMPDIR", self.root.path().join("tmp"))
            .env("WARDEN_AGENT_KEY", &self.key)
            .env_remove("WARDEN_SESSION")
            .env_remove("GH_TOKEN")
            .env_remove("WARDEN_GITHUB_PERMISSIONS")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .current_dir(self.root.path().join("repo"));
    }

    fn warden(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden"));
        self.env(&mut cmd);
        cmd.stdin(Stdio::null());
        cmd
    }

    fn credential(&self, op: &str, input: &str) -> Output {
        let mut cmd = self.warden();
        cmd.args(["git-credential", op]);
        run_with_input(cmd, input)
    }

    fn git(&self, args: &[&str], input: &str) -> Output {
        let mut cmd = Command::new("git");
        self.env(&mut cmd);
        cmd.args(args);
        run_with_input(cmd, input)
    }
}

/// Run `cmd`, with `input` on its stdin.
fn run_with_input(mut cmd: Command, input: &str) -> Output {
    spawn_with_input(&mut cmd, input)
        .wait_with_output()
        .unwrap()
}

/// Start `cmd`, with `input` on its stdin and its output captured.
fn spawn_with_input(cmd: &mut Command, input: &str) -> Child {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child
}

/// What GitHub was asked, but for the reads of the installation, which the broker
/// makes at each view of an approval page.
fn upstream_calls(upstream: &HttpsUpstream) -> Vec<warden_broker::testkit::upstream::Received> {
    upstream
        .received()
        .into_iter()
        .filter(|call| call.method != "GET")
        .collect()
}

struct Setup {
    broker: TestBroker,
    upstream: HttpsUpstream,
    /// Where a machine reaches the broker.
    api: url::Url,
    machine: Machine,
}

async fn setup() -> Setup {
    setup_for(false).await
}

async fn setup_for(device: bool) -> Setup {
    let upstream = HttpsUpstream::start().await;
    // The approval page reads the installation's permissions at each view.
    upstream.answer_legacy_installation();
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let broker = TestBroker::with_github_api(api).await;
    broker.backend.set_github_app(Some(github_app_key().0));
    // Token expiry is judged by the local clock, so the broker keeps the real time.
    broker.clock.set(now());
    let (key, urls) = if device {
        let agent = AGENT.parse().unwrap();
        let state = broker.state();
        warden_broker::agents::add_device(&state.pool, &state.audit, &agent)
            .await
            .unwrap();
        (
            "invalid-bearer".to_owned(),
            broker.spawn_for_device(&agent).await,
        )
    } else {
        (
            broker.add_agent(AGENT).await,
            broker.spawn_behind_serve().await,
        )
    };
    let machine = Machine::new(&urls.api, key);
    Setup {
        broker,
        upstream,
        api: urls.api,
        machine,
    }
}

/// Queue GitHub's answer for the next mint: `token` for repository `(id, name)`,
/// ending an hour from now.
fn script_token(s: &Setup, token: &str, repository: (u64, &str)) {
    s.upstream.script_github_token(minted_answer(
        token,
        s.broker.clock.now() + 3600,
        &[repository],
    ));
}

/// Approve the request `token` for `window` as the owner would, with GitHub
/// resolving `repositories` (`(id, name)`) when the page asks and then minting
/// `mints` (`(token, repository)`) for the agent, in order.
async fn approve_for(
    s: &Setup,
    token: &str,
    window: Window,
    repositories: &[(u64, &str)],
    mints: &[(&str, (u64, &str))],
) {
    s.upstream.script_github_token(token_answer(
        "ghs_resolve_0123456789",
        s.broker.clock.now() + 3600,
        repositories,
        &[("metadata", "read")],
        "selected",
    ));
    for (mint, repository) in mints {
        script_token(s, mint, *repository);
    }
    let approved = s.broker.approve(token, window).await;
    assert!(approved.status.is_success(), "{}", approved.body);
}

async fn wait(child: Child) -> Output {
    tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

/// `warden request github` for [`REPO`], approved with a passkey as the owner would.
async fn get_grant(s: &Setup) -> Output {
    let child = s
        .machine
        .warden()
        .args(["request", "github", REPO, "--goal", "push the fix"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    approve_for(s, &token, Window::D30, &[(REPO_ID, REPO)], &[]).await;
    let out = wait(child).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_reaches_the_broker_when_local_git_cache_is_unusable_warden_uyy() {
    let s = setup().await;
    get_grant(&s).await;
    let agent = AGENT.parse().unwrap();
    let grant = s
        .broker
        .state()
        .requests
        .grants_for(&agent)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let cache_lock = s.machine.cache().with_extension("lock");
    fs::remove_file(&cache_lock).unwrap();
    fs::create_dir(cache_lock).unwrap();
    let revoked = wait(
        s.machine
            .warden()
            .args(["revoke", grant.grant.grant_id.as_str()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
    .await;
    assert!(!revoked.status.success(), "local cleanup failed");
    assert_eq!(
        s.broker.state().requests.grants_for(&agent).await.unwrap(),
        [] as [warden_broker_proto::ListedGrant; 0]
    );
}

/// The agent is told that one approval covers every repository it named.
#[tokio::test(flavor = "multi_thread")]
async fn request_github_for_several_repositories_says_so() {
    let s = setup().await;
    let child = s
        .machine
        .warden()
        .args(["request", "github", REPO, OTHER, "--goal", "push the fix"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let repositories = [(REPO_ID, REPO), (OTHER_ID, OTHER)];
    approve_for(&s, &token, Window::D30, &repositories, &[]).await;
    let out = wait(child).await;
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(
        said.contains("this request covers 2 repositories, and the owner sees it as such"),
        "{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_request_github_then_git_credential() {
    let s = setup().await;
    let requested = get_grant(&s).await;
    let said = text(&requested.stdout);
    assert!(said.contains("approved: grant"), "{said}");
    assert!(said.contains("warden setup github"), "{said}");

    let set_up = s
        .machine
        .warden()
        .args(["setup", "github"])
        .output()
        .unwrap();
    assert_eq!(set_up.status.code(), Some(0), "{}", text(&set_up.stderr));

    // Real git asks the helper and gets the token.
    script_token(&s, TOKEN, (REPO_ID, REPO));
    let filled = s.machine.git(&["credential", "fill"], GITHUB_INPUT);
    assert!(filled.status.success(), "{}", text(&filled.stderr));
    let out = text(&filled.stdout);
    assert!(out.contains("username=x-access-token\n"), "{out}");
    assert!(out.contains(&format!("password={TOKEN}\n")), "{out}");

    // The cache is private, and serves the next call without a mint.
    let mode = fs::metadata(s.machine.cache())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o600);
    let again = s.machine.credential("get", GITHUB_INPUT);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert_eq!(
        text(&again.stdout),
        format!("username=x-access-token\npassword={TOKEN}\n")
    );
    let token = s
        .machine
        .warden()
        .args(["github", "token", "--repo", REPO])
        .output()
        .unwrap();
    assert_eq!(token.status.code(), Some(0), "{}", text(&token.stderr));
    assert_eq!(text(&token.stdout), format!("{TOKEN}\n"));

    // Plain `gh` runs the wrapper, which hands the real one the token.
    let mut gh = Command::new("gh");
    s.machine.env(&mut gh);
    let gh = gh.args(["pr", "list", "-R", REPO]).output().unwrap();
    assert!(gh.status.success(), "{}", text(&gh.stderr));
    assert_eq!(
        text(&gh.stdout),
        format!("token={TOKEN}\nargs=pr list -R {REPO}\n")
    );
    // The approval page's lookup, then one mint; the cache serves the rest.
    assert_eq!(
        upstream_calls(&s.upstream).len(),
        2,
        "one mint, then the cache"
    );

    // Revoking the grant here drops its cached token.
    let minted = fs::read_to_string(s.machine.cache()).unwrap();
    let grant: serde_json::Value = serde_json::from_str(&minted).unwrap();
    assert_eq!(grant["version"], 4);
    assert_eq!(grant["entries"][0]["asked"], "default");
    assert_eq!(grant["entries"][0]["repository"], REPO);
    assert_eq!(grant["entries"][0]["repository_id"], REPO_ID);
    let grant = grant["entries"][0]["grant_id"].as_str().unwrap().to_owned();
    let revoked = s
        .machine
        .warden()
        .args(["revoke", &grant])
        .output()
        .unwrap();
    assert_eq!(revoked.status.code(), Some(0), "{}", text(&revoked.stderr));
    assert!(!s.machine.cache().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn token_without_grant_asks_the_owner_and_serves_once_approved() {
    let s = setup().await;
    let child = s
        .machine
        .warden()
        .args(["github", "token", "--repo", REPO])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    // The request it filed is a 30-day one, with the fixed goal and the directory.
    let status = s.machine.warden().arg("status").output().unwrap();
    let listed = text(&status.stdout);
    assert!(
        listed.contains(&format!("github token for {REPO} for 30d")),
        "{listed}"
    );
    assert!(
        listed.contains("requested automatically by the gh wrapper"),
        "{listed}"
    );
    approve_for(
        &s,
        &token,
        Window::D30,
        &[(REPO_ID, REPO)],
        &[(TOKEN, (REPO_ID, REPO))],
    )
    .await;
    let out = wait(child).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), format!("{TOKEN}\n"), "only the token");
    let said = text(&out.stderr);
    assert!(said.contains("waiting for approval"), "{said}");
    assert!(said.contains("request "), "{said}");
    assert!(!said.contains(TOKEN), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn token_without_grant_exits_5_with_guidance_when_denied() {
    let s = setup().await;
    let mut cmd = s.machine.warden();
    cmd.args(["git-credential", "get"]);
    let child = spawn_with_input(&mut cmd, GITHUB_INPUT);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let denied = s.broker.deny(&token).await;
    assert!(denied.status.is_success(), "{}", denied.body);
    let out = wait(child).await;
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "", "nothing for git on stdout");
    let said = text(&out.stderr);
    assert!(said.contains("denied"), "{said}");
    assert!(said.contains("Do not retry"), "{said}");
    assert!(said.contains("ask the owner"), "{said}");
    assert!(s.upstream.received().is_empty());
    assert!(!s.machine.cache().exists());
}

/// Read `child`'s stderr until it says it is waiting for approval. Returns what it
/// said so far and the rest of the stream.
async fn waiting(child: &mut Child) -> (String, BufReader<ChildStderr>) {
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    tokio::task::spawn_blocking(move || {
        let mut said = String::new();
        while !said.contains("waiting for approval") {
            let read = stderr.read_line(&mut said).unwrap();
            assert!(read > 0, "ended without waiting: {said}");
        }
        (said, stderr)
    })
    .await
    .unwrap()
}

fn spawn_token(s: &Setup, dir: &str) -> Child {
    let dir = s.machine.root.path().join(dir);
    fs::create_dir_all(&dir).unwrap();
    s.machine
        .warden()
        .args(["github", "token", "--repo", REPO])
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_automatic_request_waits_on_one_already_pending_and_leaves_it_on_ctrl_c() {
    let s = setup().await;
    let first = s
        .machine
        .warden()
        .args(["request", "github", REPO, "--goal", "push the fix"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);

    // An explicit request with another fingerprint still refuses to wait on it.
    let other = s
        .machine
        .warden()
        .args(["request", "github", REPO, "--goal", "something else"])
        .output()
        .unwrap();
    assert_eq!(other.status.code(), Some(1), "{}", text(&other.stderr));
    assert!(
        text(&other.stderr).contains("fingerprint differs"),
        "{}",
        text(&other.stderr)
    );

    // Ctrl-C on a command waiting on a request made elsewhere leaves it pending.
    let mut interrupted = spawn_token(&s, "elsewhere");
    let (said, mut rest) = waiting(&mut interrupted).await;
    assert!(said.contains("made elsewhere"), "{said}");
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&interrupted),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let out = wait(interrupted).await;
    assert_eq!(out.status.code(), Some(130));
    let mut said = String::new();
    rest.read_to_string(&mut said).unwrap();
    assert!(said.contains("left pending"), "{said}");
    assert_eq!(text(&out.stdout), "");

    // The gh wrapper, from another directory, waits on the same request; one
    // approval serves both.
    let mut second = spawn_token(&s, "another/repo");
    let (said, _rest) = waiting(&mut second).await;
    assert!(said.contains("made elsewhere"), "{said}");
    approve_for(
        &s,
        &token,
        Window::D30,
        &[(REPO_ID, REPO)],
        &[(TOKEN, (REPO_ID, REPO))],
    )
    .await;
    let first = wait(first).await;
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    let second = wait(second).await;
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(text(&second.stdout), format!("{TOKEN}\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn other_kinds_still_refuse_a_pending_request_of_another_fingerprint() {
    let s = setup().await;
    let mut first = s
        .machine
        .warden()
        .args(["request", "signing", "--goal", "sign my commits"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    s.broker.capture.next().await;
    let other = s
        .machine
        .warden()
        .args(["request", "signing", "--goal", "something else"])
        .output()
        .unwrap();
    first.kill().unwrap();
    first.wait().unwrap();
    assert_eq!(other.status.code(), Some(1), "{}", text(&other.stderr));
    assert!(
        text(&other.stderr).contains("fingerprint differs"),
        "{}",
        text(&other.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_automatic_request_can_be_approved_for_less_than_asked() {
    let s = setup().await;
    let mut cmd = s.machine.warden();
    cmd.args(["git-credential", "get"]);
    let child = spawn_with_input(&mut cmd, GITHUB_INPUT);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let status = s.machine.warden().arg("status").output().unwrap();
    let listed = text(&status.stdout);
    assert!(
        listed.contains(&format!("github token for {REPO} for 30d")),
        "{listed}"
    );
    approve_for(
        &s,
        &token,
        Window::D7,
        &[(REPO_ID, REPO)],
        &[(TOKEN, (REPO_ID, REPO))],
    )
    .await;
    let out = wait(child).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!("username=x-access-token\npassword={TOKEN}\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn git_push_gets_token_for_its_repository() {
    let s = setup().await;
    get_grant(&s).await;
    script_token(&s, TOKEN, (REPO_ID, REPO));
    let out = s.machine.credential("get", GITHUB_INPUT);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!("username=x-access-token\npassword={TOKEN}\n")
    );
    // GitHub was asked for that repository's id alone: the page's lookup, then one mint.
    let received = upstream_calls(&s.upstream);
    assert_eq!(received.len(), 2, "{received:?}");
    let body: serde_json::Value = serde_json::from_slice(&received[1].body).unwrap();
    assert_eq!(body["repository_ids"], json!([REPO_ID]));

    // The same repository spelled in another case is served from the cache.
    let again = s.machine.credential(
        "get",
        "protocol=https\nhost=github.com\npath=Example-Owner/EXAMPLE-repo.git\n\n",
    );
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert_eq!(text(&again.stdout), text(&out.stdout));
    assert_eq!(upstream_calls(&s.upstream).len(), 2, "no second mint");
}

#[tokio::test(flavor = "multi_thread")]
async fn second_repository_files_its_own_request() {
    let s = setup().await;
    get_grant(&s).await;
    script_token(&s, TOKEN, (REPO_ID, REPO));
    let first = s.machine.credential("get", GITHUB_INPUT);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));

    // The grant covers the first repository only: the second one asks the owner.
    let mut cmd = s.machine.warden();
    cmd.args(["git-credential", "get"]);
    let child = spawn_with_input(&mut cmd, OTHER_INPUT);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let status = s.machine.warden().arg("status").output().unwrap();
    let listed = text(&status.stdout);
    assert!(listed.contains(OTHER), "{listed}");
    let second = "ghs_e2eSecondRepo0123456789";
    approve_for(
        &s,
        &token,
        Window::D30,
        &[(OTHER_ID, OTHER)],
        &[(second, (OTHER_ID, OTHER))],
    )
    .await;
    let out = wait(child).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!("username=x-access-token\npassword={second}\n")
    );

    // Each repository keeps its own token in the cache.
    let before = upstream_calls(&s.upstream).len();
    let a = s.machine.credential("get", GITHUB_INPUT);
    let b = s.machine.credential("get", OTHER_INPUT);
    assert!(text(&a.stdout).contains(TOKEN), "{}", text(&a.stdout));
    assert!(text(&b.stdout).contains(second), "{}", text(&b.stdout));
    assert_eq!(
        upstream_calls(&s.upstream).len(),
        before,
        "both from the cache"
    );
}

/// No broker is configured here: answering at all would mean calling one.
fn offline() -> Machine {
    let machine = Machine::new(&"http://127.0.0.1:9/".parse().unwrap(), String::new());
    fs::remove_file(machine.root.path().join("config/warden/config.toml")).unwrap();
    machine
}

#[tokio::test(flavor = "multi_thread")]
async fn device_login_and_git_credentials_need_no_agent_key_or_disk_token() {
    let s = setup_for(true).await;
    let config = s.machine.root.path().join("config/warden/config.toml");
    let original = fs::read_to_string(&config).unwrap();
    let server = original.split('"').nth(1).unwrap();
    let login = |agent: &str| {
        s.machine
            .warden()
            .args(["login", "--server", server, "--agent", agent, "--device"])
            .output()
            .unwrap()
    };
    assert!(!login("other").status.success());
    assert_eq!(fs::read_to_string(&config).unwrap(), original);
    let out = login(AGENT);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains("device = true")
    );
    get_grant(&s).await;
    // warden-umg: independent helpers share one mint without storing a token locally.
    script_token(&s, TOKEN, (REPO_ID, REPO));
    let second = "ghs_secondToken0123456789";
    script_token(&s, second, (REPO_ID, REPO));
    for _ in 0..2 {
        let out = s.machine.credential("get", GITHUB_INPUT);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(text(&out.stdout).contains(TOKEN));
        assert!(!s.machine.cache().exists());
    }
    let fresh = s
        .machine
        .warden()
        .args(["github", "token", "--repo", REPO, "--fresh"])
        .output()
        .unwrap();
    assert!(fresh.status.success(), "{}", text(&fresh.stderr));
    assert_eq!(text(&fresh.stdout).trim(), second);
    let again = s.machine.credential("get", GITHUB_INPUT);
    assert!(text(&again.stdout).contains(second));
    assert_eq!(upstream_calls(&s.upstream).len(), 3);
    assert!(!s.machine.cache().exists());
    s.broker.clock.advance(3300);
    let boundary = s.machine.credential("get", GITHUB_INPUT);
    assert!(text(&boundary.stdout).contains(second));
    s.broker.clock.advance(1);
    script_token(&s, TOKEN, (REPO_ID, REPO));
    let renewed = s.machine.credential("get", GITHUB_INPUT);
    assert!(text(&renewed.stdout).contains(TOKEN));
    assert_eq!(upstream_calls(&s.upstream).len(), 4);
}
