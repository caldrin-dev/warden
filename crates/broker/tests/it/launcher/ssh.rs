//! Commands over SSH: what the owner is shown of one, that only it runs, and what stops it. They run
//! on a disposable sshd of this machine, as whoever runs the tests.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use tokio::io::copy_bidirectional_with_sizes;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use warden_broker::policy::{Listing, RelayCredential, SshMode, SshTarget};
use warden_broker::requests::{Clock as _, SystemClock};
use warden_broker::ssh_ca;
use warden_broker::test_wait::until;
use warden_broker::testkit::sshd::{Sshd, SshdLogin, current_user};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestLaunch, TestLauncher};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CreateCall;
use warden_broker_proto::operation::Digest;

use super::StatusCode;
use super::endings::APP;
use super::github::held::owner_revokes;
use super::github::{REPOSITORY, approve, approved_as, hand_over, may, told, wait_for_owner};
use super::launches::{PROJECT, refused};

mod cut;
mod limits;

const TARGET: &str = "build-host";
/// Another target of [`command_asker`], with the same users.
pub(super) const OTHER_TARGET: &str = "other-host";

/// How often somebody logged in, by the `log` of an sshd.
fn logins(log: &str) -> usize {
    log.matches("Accepted publickey for").count()
}

pub(super) fn random_key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

/// The target of these tests at `port` of this machine.
pub(super) fn target(port: u16, mode: SshMode, host: &PrivateKey) -> SshTarget {
    SshTarget {
        name: TARGET.parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        port,
        mode,
        users: vec![current_user().parse().unwrap()],
        host_keys: vec![host.public_key().clone()],
        listing: Listing::Full,
    }
}

/// An sshd that takes one login, and where its commands say that they started.
struct Host {
    sshd: Sshd,
    login: PrivateKey,
    dir: tempfile::TempDir,
}

impl Host {
    fn start() -> Self {
        let login = random_key();
        Self {
            sshd: Sshd::start(&SshdLogin::Key(login.public_key().clone())),
            login,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// The target that is reached at `port`, with the key of this host.
    fn at(&self, port: u16) -> SshTarget {
        let mut target = target(port, SshMode::Relay, &self.login);
        target.host_keys = vec![self.sshd.host_key().clone()];
        target
    }

    fn here(&self) -> SshTarget {
        self.at(self.sshd.port())
    }

    fn logs_in(&self, broker: &TestBroker, target: SshTarget) {
        let login = self.login.to_openssh(LineEnding::LF).unwrap();
        let login = RelayCredential::Key(login);
        broker.backend.set_relay_target(target, login);
    }

    fn marker(&self) -> PathBuf {
        self.dir.path().join("started")
    }

    /// A command that says that it started, and then does not end by itself.
    fn long_command(&self) -> String {
        Held::named(self, "started").command
    }
}

/// A command that says that it started, and ends once it is told to. It can run several times at
/// once.
struct Held {
    command: String,
    started: PathBuf,
    end: PathBuf,
}

impl Held {
    fn named(host: &Host, name: &str) -> Self {
        let started = host.dir.path().join(name);
        let end = host.dir.path().join(format!("{name}-end"));
        // One whose connection was closed runs on. It ends with the directory of its test, so that
        // no test leaves one behind.
        let command = format!(
            "printf x >> {0} && while [ -e {0} ] && [ ! -e {1} ]; do sleep 0.02; done",
            quoted(&started),
            quoted(&end)
        );
        Self {
            command,
            started,
            end,
        }
    }

    async fn started(&self) {
        self.started_times(1).await;
    }

    /// Once it runs `count` times.
    async fn started_times(&self, count: u64) {
        let said = || std::fs::metadata(&self.started).map_or(0, |file| file.len());
        until("the commands started", || said() >= count).await;
    }

    fn end(&self) {
        std::fs::write(&self.end, "").unwrap();
    }
}

/// `path` as one word of a shell.
fn quoted(path: &Path) -> String {
    format!("'{}'", path.to_str().unwrap().replace('\'', "'\\''"))
}

/// How much of a connection is passed on at once, which is more than one packet of SSH.
const ROOM: usize = 64 * 1024;

/// A connection that is passed on, until its task ends.
struct Passing(JoinHandle<()>);

/// Stands between the broker and a host, so that a test knows when the broker connects, and when it
/// closes its connection.
struct Between {
    listener: TcpListener,
    host: u16,
}

impl Between {
    async fn before(host: &Host) -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            host: host.sshd.port(),
        }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    /// Once the broker connected. It compared the target before that, and has not logged in.
    async fn connected(&self) -> TcpStream {
        let accepted = within_hang("the connection to the target", self.listener.accept());
        accepted.await.unwrap().0
    }

    /// Pass on what `broker` and the host say, until one of them closes the connection.
    async fn pass(&self, mut broker: TcpStream) -> Passing {
        let mut host = TcpStream::connect(("127.0.0.1", self.host)).await.unwrap();
        Passing(tokio::spawn(async move {
            // However it ends, it is over.
            let _ = copy_bidirectional_with_sizes(&mut broker, &mut host, ROOM, ROOM).await;
        }))
    }
}

/// Once the broker or the host closed a connection that is passed on.
async fn closed(passing: Passing) {
    let end = within_hang("the end of the connection", passing.0).await;
    end.unwrap();
}

/// A launcher that may run commands on the target as `user`, and may open issues.
async fn commander<'a>(broker: &'a TestBroker, user: &str) -> (TestLauncher<'a>, TestLaunch) {
    commander_as(APP, broker, user, may(&["issues:write"])).await
}

/// The launcher `name` that may run commands on the target as `user`, and what `entries` say.
async fn commander_as<'a>(
    name: &str,
    broker: &'a TestBroker,
    user: &str,
    mut entries: Value,
) -> (TestLauncher<'a>, TestLaunch) {
    entries.as_array_mut().unwrap().push(may_run(user));
    let launcher = TestLauncher::stored(broker, name, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

pub(super) fn may_run(user: &str) -> Value {
    json!({"project": PROJECT, "repository": REPOSITORY,
       "permission": {"kind": "ssh", "target": TARGET, "user": user}})
}

fn payload(command: &str, stdin: &str) -> Vec<u8> {
    let payload = json!({"command": command, "stdin_b64": STANDARD.encode(stdin)});
    payload.to_string().into_bytes()
}

/// The call that runs `command` with `stdin` as `user`, and its bytes.
pub(super) fn running(
    launch: &TestLaunch,
    user: &str,
    command: &str,
    stdin: &str,
) -> (CreateCall, Vec<u8>) {
    let bytes = payload(command, stdin);
    let asked = json!({
        "generation": launch.generation, "nonce": Id::random(), "repository": REPOSITORY,
        "call": {
            "kind": "ssh", "target": TARGET, "user": user, "command": command,
            "stdin": {"bytes": stdin.len(), "sha256": Digest::of(stdin.as_bytes()), "text": stdin},
        },
        "digest": Digest::of(&bytes),
    });
    (serde_json::from_value(asked).unwrap(), bytes)
}

/// The command of [`command_asker`], for the matrix of what ends a call.
pub(super) fn a_command(launch: &TestLaunch) -> (CreateCall, Vec<u8>) {
    running(launch, "deploy", "uptime", "")
}

/// Give `broker` two targets that nothing reaches, with a user `deploy`.
pub(super) fn has_targets(broker: &TestBroker) {
    let mut unreached = target(22, SshMode::Cert, &random_key());
    unreached.host = "build.example.com".to_owned();
    unreached.users = vec!["deploy".parse().unwrap(), "admin".parse().unwrap()];
    let mut other = unreached.clone();
    other.name = OTHER_TARGET.parse().unwrap();
    broker.backend.set_target(unreached);
    broker.backend.set_target(other);
}

/// A launcher that may run commands as `deploy` on a target that nothing reaches.
pub(super) async fn command_asker(broker: &TestBroker) -> (TestLauncher<'_>, TestLaunch) {
    has_targets(broker);
    commander(broker, "deploy").await
}

/// How the ledger has the call `operation`: its phase, and its exit status.
async fn kept_of(broker: &TestBroker, operation: &Id) -> (String, Option<i64>) {
    sqlx::query_as("SELECT phase, exit_status FROM proxy_operations WHERE operation = $1")
        .bind(operation.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// How the ledger has the only call: its phase, and its exit status.
async fn kept(broker: &TestBroker) -> (String, Option<i64>) {
    sqlx::query_as("SELECT phase, exit_status FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_command_is_shown_whole_and_only_it_runs() {
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let user = current_user();
    let principal = ssh_ca::principal(&TARGET.parse().unwrap(), &user.parse().unwrap());
    let ca = broker.backend.ca_public_key().clone();
    let sshd = Sshd::start(&SshdLogin::Certificate(ca, principal));
    let mut host = target(sshd.port(), SshMode::Cert, &random_key());
    host.host_keys = vec![sshd.host_key().clone()];
    broker.backend.set_target(host);
    // The sshd compares the times of the certificate with its own clock.
    broker.clock.set(SystemClock.now());
    let (launcher, launch) = commander(&broker, &user).await;

    let command = "cat; printf diagnostic >&2; exit 3";
    let (asked, bytes) = running(&launch, &user, command, "canary-input");
    let (operation, link) = wait_for_owner(&broker, &launch, &asked).await;
    let page = broker.get(&format!("/approve/{link}")).await.body;
    for shown in [
        "cat; printf diagnostic &gt;&amp;2; exit 3",
        "canary-input",
        &format!("ssh {user}@{TARGET}"),
        &format!("127.0.0.1:{}", sshd.port()),
        "Can modify: files and services",
    ] {
        assert!(page.contains(shown), "{shown}: {page}");
    }
    approve(&broker, &link).await;

    let mut with_a_user = json!({"command": command, "stdin_b64": STANDARD.encode("canary-input")});
    // The bytes say nothing of who runs them: that is in what was approved.
    with_a_user["user"] = json!("admin");
    for other in [
        payload("cat; printf diagnostic >&2; exit 4", "canary-input"),
        payload(command, "canary-inpux"),
        payload(command, ""),
        with_a_user.to_string().into_bytes(),
    ] {
        let answer = hand_over(&broker, &launch, operation.as_str(), other).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    assert!(!sshd.log().contains("Accepted"), "{}", sshd.log());

    let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let ended = json!({"status": 3, "stdout_b64": STANDARD.encode("canary-input"),
                       "stderr_b64": STANDARD.encode("diagnostic")});
    assert_eq!(answer.json(), ended);
    let again = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "completed", "{said}");
    assert_eq!(kept(&broker).await, ("completed".to_owned(), Some(3)));
    // The certificate names the app by a hash, and the call by its operation.
    let log = sshd.log();
    assert_eq!(logins(&log), 1, "{log}");
    let app = Digest::of(format!("launcher:{}", launcher.id().await).as_bytes());
    let named = format!("warden:ctl-{}:{operation}", &app.as_str()[..24]);
    assert!(log.contains(&named), "{named}: {log}");

    let history = broker.get("/history").await.body;
    for shown in [
        &format!("ssh {user}@{TARGET}"),
        "The command ended with exit code 3",
    ] {
        assert!(history.contains(shown), "{shown}: {history}");
    }
    let entries = broker.audit_events("proxy_operation").await;
    let done = entries.iter().find(|entry| entry["outcome"] == "completed");
    let done = done.unwrap();
    assert_eq!(done["exit_status"], 3);
    assert_eq!(done.get("http_status"), None);
    let audit = serde_json::to_string(&broker.audit_entries().await).unwrap();
    for text in [&history, &audit] {
        assert!(!text.contains("diagnostic") && !text.contains("canary-input"));
    }
}

/// The ledger needs an HTTP status of whatever was answered, and a command has none. So nothing may
/// tell the owner or the app of the one that is there.
#[tokio::test]
async fn nobody_is_told_of_an_http_status_of_a_command() {
    let broker = TestBroker::new().await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (_launcher, launch) = commander(&broker, &user).await;
    let (asked, bytes) = running(&launch, &user, "exit 3", "");
    let operation = approved_as(&broker, &launch, &asked).await;
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let before = (
        told(&broker, &launch, &operation).await,
        broker.get("/history").await.body,
        broker.get("/grants").await.body,
    );
    assert!(before.1.contains("The command ended with exit code 3"));
    let changed = sqlx::query("UPDATE proxy_operations SET http_status = 500")
        .execute(broker.operator())
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    let after = (
        told(&broker, &launch, &operation).await,
        broker.get("/history").await.body,
        broker.get("/grants").await.body,
    );
    assert_eq!(before, after);
}

/// It ends without a look at what it was given, which is more than a connection holds.
#[tokio::test]
async fn a_command_that_does_not_read_its_input_is_completed() {
    let broker = TestBroker::new().await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (_launcher, launch) = commander(&broker, &user).await;
    let stdin = "x".repeat(1024 * 1024);
    let bytes = payload("true", &stdin);
    let mut asked = json!(running(&launch, &user, "true", "").0);
    // The owner is shown the size and the hash of one this long.
    asked["call"]["stdin"] = json!({"bytes": stdin.len(), "sha256": Digest::of(stdin.as_bytes())});
    asked["digest"] = json!(Digest::of(&bytes));
    let asked = serde_json::from_value(asked).unwrap();
    let operation = approved_as(&broker, &launch, &asked).await;
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["status"], 0);
    let left = ("completed".to_owned(), Some(0));
    assert_eq!(kept(&broker).await, left);
}

/// The owner is not asked about a command that the project may not run, or that nothing could.
#[tokio::test]
async fn a_command_for_another_user_or_target_asks_nobody() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = command_asker(&broker).await;
    let before = broker.capture.rung().len();
    for (field, other) in [("user", "admin"), ("target", "other-host")] {
        let mut asked = json!(a_command(&launch).0);
        asked["call"][field] = json!(other);
        let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let not_enrolled = json!({"status": "refused", "reason": "not_enrolled"});
        assert_eq!(answer.json(), not_enrolled, "{field}");
    }
    // Warden cannot log in there as the user that the owner enrolled.
    broker
        .backend
        .set_target(target(22, SshMode::Cert, &random_key()));
    let answer = launch
        .post(&broker, "/v1/launch/create", &json!(a_command(&launch).0))
        .await;
    refused(&answer, StatusCode::BAD_REQUEST, "not_configured");
    let command = "a".repeat(32 * 1024 + 1);
    let mut asked = json!(a_command(&launch).0);
    asked["call"]["command"] = json!(command);
    let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    assert!(
        answer.body.contains("a command at most 32 KiB"),
        "{}",
        answer.body
    );
    assert_eq!(broker.capture.rung().len(), before);
}

#[tokio::test]
async fn a_changed_target_after_the_approval_stops_the_command() {
    let broker = TestBroker::new().await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (launcher, launch) = commander(&broker, &user).await;
    let (asked, bytes) = running(&launch, &user, "exit 0", "");
    let operation = approved_as(&broker, &launch, &asked).await;
    let using = || hand_over(&broker, &launch, operation.as_str(), bytes.clone());

    let mut other_key = host.here();
    other_key.host_keys = vec![random_key().public_key().clone()];
    // warden-q9fg: macOS guests can run the test itself as admin.
    let different_login = if user == "admin" { "deploy" } else { "admin" };
    let mut other_user = host.here();
    other_user.users = vec![different_login.parse().unwrap()];
    for changed in [other_key, host.at(9), other_user] {
        host.logs_in(&broker, changed);
        refused(&using().await, StatusCode::CONFLICT, "changed");
    }
    host.logs_in(&broker, host.here());
    launcher.enrol(&json!([may_run(different_login)])).await;
    refused(&using().await, StatusCode::FORBIDDEN, "not_enrolled");
    assert!(!host.sshd.log().contains("Accepted"));

    launcher.enrol(&json!([may_run(&user)])).await;
    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "approved", "{said}");
}

/// What changes while the broker connects.
#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    HostKey,
    Revoked,
}

/// The last look at the target and at the approval is once warden is logged in, right before the
/// command starts.
#[tokio::test]
async fn a_command_does_not_start_after_a_change_while_warden_logs_in() {
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let (host, user) = (Host::start(), current_user());
    let (_launcher, launch) = commander(&broker, &user).await;
    let mut scenes = broker.into_scenes().await;
    for (meanwhile, code) in [
        (Meanwhile::HostKey, "not_sent"),
        (Meanwhile::Revoked, "uncertain"),
    ] {
        let broker = scenes.next().await;
        let between = Between::before(&host).await;
        host.logs_in(&broker, host.at(between.port()));
        let (asked, bytes) = running(&launch, &user, &host.long_command(), "");
        let operation = approved_as(&broker, &launch, &asked).await;
        let change = async {
            let connected = between.connected().await;
            match meanwhile {
                Meanwhile::HostKey => {
                    let mut changed = host.at(between.port());
                    changed.host_keys.push(random_key().public_key().clone());
                    host.logs_in(&broker, changed);
                }
                Meanwhile::Revoked => {
                    owner_revokes(&broker, &launch, &operation).await;
                }
            }
            closed(between.pass(connected).await).await;
        };
        let using = hand_over(&broker, &launch, operation.as_str(), bytes);
        let (answer, ()) = tokio::join!(using, change);
        refused(&answer, StatusCode::BAD_GATEWAY, code);
        assert!(!host.marker().exists(), "{meanwhile:?}: the command ran");
    }
}

#[tokio::test]
async fn a_command_that_never_started_is_not_sent() {
    let host = Host::start();
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nobody = free.local_addr().unwrap().port();
    drop(free);
    let mut other_key = host.here();
    other_key.host_keys = vec![random_key().public_key().clone()];
    let stranger = RelayCredential::Key(random_key().to_openssh(LineEnding::LF).unwrap());
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let user = current_user();
    let (_launcher, launch) = commander(&broker, &user).await;
    let mut scenes = broker.into_scenes().await;
    for (what, at, login) in [
        ("no connection", host.at(nobody), None),
        ("another host", other_key, None),
        ("no login", host.here(), Some(stranger)),
    ] {
        let broker = scenes.next().await;
        match login {
            Some(login) => broker.backend.set_relay_target(at, login),
            None => host.logs_in(&broker, at),
        }
        let (asked, bytes) = running(&launch, &user, &host.long_command(), "");
        let operation = approved_as(&broker, &launch, &asked).await;
        let answer = hand_over(&broker, &launch, operation.as_str(), bytes).await;
        refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
        assert_eq!(
            answer.json()["error"],
            "The command never started: warden could not log in to build-host. Nothing was changed, \
             and you can ask again.",
            "{what}"
        );
        assert_eq!(kept(&broker).await, ("revoked".to_owned(), None), "{what}");
        assert!(!host.marker().exists(), "{what}");
    }
}

/// Once the command started, nobody knows what it did if its connection ends.
#[tokio::test]
async fn a_command_whose_connection_is_lost_is_uncertain() {
    let broker = TestBroker::new().await;
    let host = Host::start();
    let between = Between::before(&host).await;
    host.logs_in(&broker, host.at(between.port()));
    let user = current_user();
    let (_launcher, launch) = commander(&broker, &user).await;
    let (asked, bytes) = running(&launch, &user, &host.long_command(), "");
    let operation = approved_as(&broker, &launch, &asked).await;
    let lose = async {
        let passing = between.pass(between.connected().await).await;
        until("the command started", || host.marker().is_file()).await;
        passing.0.abort();
    };
    let using = hand_over(&broker, &launch, operation.as_str(), bytes);
    let (answer, ()) = tokio::join!(using, lose);
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    assert_eq!(kept(&broker).await, ("consumed".to_owned(), None));
}

#[tokio::test]
async fn a_day_has_its_uses_of_commands() {
    let broker = TestBroker::with_sessions(2, TestBroker::with_relay_sessions_per_day(1)).await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (_launcher, launch) = commander(&broker, &user).await;
    let (first, bytes) = running(&launch, &user, "exit 0", "");
    let (second, _) = running(&launch, &user, "exit 0", "");
    let first = approved_as(&broker, &launch, &first).await;
    let second = approved_as(&broker, &launch, &second).await;
    let answer = hand_over(&broker, &launch, first.as_str(), bytes.clone()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = hand_over(&broker, &launch, second.as_str(), bytes).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(told(&broker, &launch, &second).await["status"], "approved");
    assert_eq!(logins(&host.sshd.log()), 1);
}
