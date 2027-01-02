//! The service of the standalone mode, the real binary, on a database of its own.

use std::fs::Permissions;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use reqwest::{Client, StatusCode, header};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};
use warden_broker::test_wait::{for_listener, within_hang};

use super::start_over::fill;
use super::update::{prepared, version};
use super::{prepare_args, put_the_server_in, run_prepare, snapshot, socket_directory};
use crate::common::own_database::OwnDatabase;

fn this_user() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A directory as the installer makes it for the control socket, and the path of the socket.
fn control_directory() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&path, Permissions::from_mode(0o2750)).unwrap();
    (dir, path.join("control.sock"))
}

/// `warden-server serve` in the mode, on `database` as `role`, with its control socket at
/// `socket`, and with `changed` in place of its settings.
fn command(database: &OwnDatabase, role: &str, socket: &Path, changed: &[(&str, &str)]) -> Command {
    let options = database.options(None);
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden-server"));
    command
        .arg("serve")
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .env("PGDATABASE", options.get_database().unwrap())
        .env("PGUSER", role)
        .env("WARDEN_MODE", "standalone")
        .env("WARDEN_STATE_DIR", database.state_dir())
        .env("WARDEN_CONTROL_SOCKET", socket)
        .env("WARDEN_DATABASE_UID", this_user().to_string())
        .envs(changed.iter().copied())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

/// `path` on the control socket. It has no TLS, as the client connects to that Unix socket
/// whatever the host is, and nothing goes over a network.
fn url(path: &str) -> String {
    format!("http://warden{path}")
}

/// A running service.
pub(super) struct Service {
    _dir: TempDir,
    socket: PathBuf,
    child: Child,
    log: Lines<BufReader<ChildStdout>>,
    client: Client,
}

impl Service {
    pub(super) async fn start(database: &OwnDatabase, role: &str) -> Self {
        Self::start_with(database, role, &[]).await
    }

    pub(super) async fn start_with(
        database: &OwnDatabase,
        role: &str,
        changed: &[(&str, &str)],
    ) -> Self {
        let (dir, socket) = control_directory();
        let mut child = command(database, role, &socket, changed)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let log = BufReader::new(child.stdout.take().unwrap()).lines();
        for_listener("the control socket", &socket).await;
        let client = Client::builder()
            .unix_socket(socket.clone())
            .build()
            .unwrap();
        Self {
            _dir: dir,
            socket,
            child,
            log,
            client,
        }
    }

    /// Where its control socket is.
    pub(super) fn socket(&self) -> &Path {
        &self.socket
    }

    /// End it as a power cut does.
    pub(super) async fn kill(&mut self) {
        self.child.kill().await.unwrap();
    }

    pub(super) async fn get(&self, path: &str) -> reqwest::Response {
        let asked = self.client.get(url(path)).send();
        within_hang("an answer", asked).await.unwrap()
    }

    pub(super) async fn status(&self) -> Value {
        self.get("/v1/status").await.json().await.unwrap()
    }

    /// Wait until the service is in `state`, for `reason` if it does not run.
    pub(super) async fn until(&self, state: &str, reason: Option<&str>) -> Value {
        within_hang(&format!("{state} {reason:?}"), async {
            loop {
                let status = self.status().await;
                let service = &status["service"];
                if service["state"] == state && service["reason"].as_str() == reason {
                    break status;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
    }

    /// Read its log up to the next line that has `needle`, which it returns.
    pub(super) async fn logged(&mut self, needle: &str) -> String {
        within_hang(needle, async {
            loop {
                let line = self.log.next_line().await.unwrap().expect("more log");
                if line.contains(needle) {
                    break line;
                }
            }
        })
        .await
    }

    /// The rest of its log, once it has ended.
    pub(super) async fn rest_of_log(&mut self) -> String {
        within_hang("the end of the log", async {
            let mut rest = String::new();
            while let Some(line) = self.log.next_line().await.unwrap() {
                rest.push_str(&line);
                rest.push('\n');
            }
            rest
        })
        .await
    }

    fn pid(&self) -> u32 {
        self.child.id().expect("the service has not ended")
    }

    pub(super) fn is_alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Wait until it has ended, and give its exit code.
    pub(super) async fn ended(&mut self) -> Option<i32> {
        let ended = within_hang("the end of the service", self.child.wait()).await;
        ended.unwrap().code()
    }

    /// Stop it as a system does, and see that it ends well and takes its socket away.
    pub(super) async fn stop(&mut self) {
        let pid = Pid::from_raw(i32::try_from(self.pid()).unwrap()).unwrap();
        kill_process(pid, Signal::TERM).unwrap();
        assert_eq!(self.ended().await, Some(0));
        assert!(!self.socket.exists());
    }
}

#[tokio::test]
async fn it_starts_with_nothing_and_says_so() {
    let (database, role, _) = prepared().await;
    let mut service = Service::start(&database, &role.to_string()).await;
    let status = service.until("running", None).await;
    let instance = status["instance"].as_str().unwrap();
    assert_eq!(instance.len(), 32, "{status}");
    assert!(
        instance
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{status}"
    );
    assert!(status["started_at"].as_i64().unwrap() > 1_700_000_000);
    assert_eq!(
        status,
        json!({
            "mode": "standalone",
            "version": env!("CARGO_PKG_VERSION"),
            "instance": instance,
            "started_at": status["started_at"],
            "service": {"state": "running"},
            "audit_log_takes_entries": true,
            "setup": {
                "state": "no_owner",
                "had_owner": false,
                "owner": false,
                "secret_store": false,
                "agent": false,
                "granted": false,
                "next": {"step": "link_phone", "needs": "administrator"},
            },
            "you": "user",
        })
    );
    assert_eq!(service.status().await, status);

    for (path, code, body) in [
        ("/healthz", StatusCode::OK, "ok"),
        ("/v2", StatusCode::NOT_FOUND, r#"{"error":"not found"}"#),
    ] {
        let answer = service.get(path).await;
        assert_eq!(answer.status(), code, "{path}");
        assert_eq!(answer.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(answer.text().await.unwrap(), body);
    }
    let answer = service.get("/v1/status").await;
    assert_eq!(answer.headers()[header::CACHE_CONTROL], "no-store");

    service.stop().await;
}

/// The TCP and UDP sockets that the process `pid` has open.
#[cfg(target_os = "macos")]
fn internet_sockets(pid: u32) -> Vec<String> {
    let listed = std::process::Command::new("/usr/sbin/lsof")
        .args(["-a", "-n", "-P", "-p", &pid.to_string(), "-i"])
        .output()
        .unwrap();
    let listed = String::from_utf8(listed.stdout).unwrap();
    listed.lines().skip(1).map(str::to_owned).collect()
}

/// The TCP and UDP sockets that the process `pid` has open: those of its network whose inode is
/// one of its descriptors.
#[cfg(target_os = "linux")]
fn internet_sockets(pid: u32) -> Vec<String> {
    let open: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|descriptor| std::fs::read_link(descriptor.unwrap().path()).ok())
        .filter_map(|target| {
            let target = target.to_str()?;
            let inode = target.strip_prefix("socket:[")?.strip_suffix(']')?;
            Some(inode.to_owned())
        })
        .collect();
    let mut found = Vec::new();
    for kind in ["tcp", "tcp6", "udp", "udp6"] {
        // A kernel without IPv6 has no table for it, and no such socket either.
        let Ok(table) = std::fs::read_to_string(format!("/proc/{pid}/net/{kind}")) else {
            assert!(kind.ends_with('6'), "{kind}");
            continue;
        };
        for line in table.lines().skip(1) {
            let inode = line.split_whitespace().nth(9).unwrap();
            if open.iter().any(|one| one == inode) {
                found.push(format!("{kind} {line}"));
            }
        }
    }
    found
}

#[tokio::test]
async fn nothing_listens_but_the_control_socket() {
    // The default address of the agent API. If another program has it, it is held as well.
    let _held = TcpListener::bind("127.0.0.1:8080");
    let seen = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(
        !internet_sockets(std::process::id()).is_empty(),
        "the test does not see its own {seen:?}"
    );
    let (database, role, _) = prepared().await;
    let service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    assert_eq!(internet_sockets(service.pid()), Vec::<String>::new());
}

#[tokio::test]
async fn a_hosted_database_is_refused_in_the_mode() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let made = database.run(&[], &["init-database"]);
    assert!(made.status.success(), "{made:?}");
    let before = snapshot(&database.pool).await;
    let service = Service::start(&database, &role.to_string()).await;
    service.until("refused", Some("database_refused")).await;
    assert_eq!(snapshot(&database.pool).await, before);
}

/// With a phone and an agent in the database, what a header claims gives nothing.
#[tokio::test]
async fn forged_headers_change_nothing() {
    let (database, role, deployment) = prepared().await;
    fill(&database, &deployment).await;
    let service = Service::start(&database, &role.to_string()).await;
    let plain = service.until("running", None).await;
    assert_eq!(plain["you"], "user");
    let capability = json!({"example.com/cap/warden": [{"device": "build-agent"}]}).to_string();
    for (name, value) in [
        ("Tailscale-User-Login", "owner@example.com"),
        ("Tailscale-App-Capabilities", &capability),
        ("Authorization", "Bearer wdn_0123456789abcdef"),
        ("Authorization", "WardenDevice build-agent"),
    ] {
        let forged = |request: reqwest::RequestBuilder| {
            within_hang("an answer", request.header(name, value).send())
        };
        let status = forged(service.client.get(url("/v1/status"))).await;
        let status: Value = status.unwrap().json().await.unwrap();
        assert_eq!(status, plain, "{name}: {value}");
        for request in [
            service.client.get(url("/v1/grants")),
            service.client.post(url("/v1/requests")).json(&json!({})),
        ] {
            let answer = forged(request).await.unwrap();
            assert_eq!(answer.status(), StatusCode::NOT_FOUND, "{name}: {value}");
        }
    }
}

#[tokio::test]
async fn it_reports_while_the_database_is_away() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await.to_string();
    let empty = TempDir::new().unwrap();
    let empty = empty.path().canonicalize().unwrap();
    let mut away =
        Service::start_with(&database, &role, &[("PGHOST", empty.to_str().unwrap())]).await;
    let line = away.logged("database_unreachable").await;
    assert!(!line.contains(empty.to_str().unwrap()), "{line}");
    let status = away.until("waiting", Some("database_unreachable")).await;
    assert!(status["service"]["says"].is_string(), "{status}");
    assert_eq!(away.get("/healthz").await.text().await.unwrap(), "ok");

    let service = Service::start(&database, &role).await;
    service
        .until("waiting", Some("database_not_prepared"))
        .await;
    let (code, said) = run_prepare(&database, &role);
    assert_eq!(code, Some(0), "{said}");
    service.until("running", None).await;
}

/// As an update, or a start over, that failed leaves the database: the role is kept out.
#[tokio::test]
async fn it_waits_while_its_role_is_kept_out() {
    let (database, role, _) = prepared().await;
    let role = role.to_string();
    let name = database.options(None);
    let name = name.get_database().unwrap();
    database
        .change(format!(
            "REVOKE CONNECT ON DATABASE {name} FROM {role}, PUBLIC"
        ))
        .await;
    let mut service = Service::start(&database, &role).await;
    let line = service.logged("database_unreachable").await;
    assert!(!line.contains(&role) && !line.contains(name), "{line}");
    service.until("waiting", Some("database_unreachable")).await;
    let (code, said) = run_prepare(&database, &role);
    assert_eq!(code, Some(0), "{said}");
    service.until("running", None).await;
}

/// The status has the same reason for both causes, so only the log tells that the first is over.
#[tokio::test]
async fn a_new_cause_of_the_same_reason_is_logged() {
    let (database, role, _) = prepared().await;
    let role = role.to_string();
    let name = database.options(None);
    let name = name.get_database().unwrap();
    database.change(format!("ALTER ROLE {role} NOLOGIN")).await;
    let mut service = Service::start(&database, &role).await;
    let line = service.logged("database_unreachable").await;
    assert!(line.contains("refused with code 28000"), "{line}");
    database
        .change(format!(
            "REVOKE CONNECT ON DATABASE {name} FROM {role}, PUBLIC; ALTER ROLE {role} LOGIN"
        ))
        .await;
    let line = service.logged("database_unreachable").await;
    assert!(line.contains("refused with code 42501"), "{line}");
    service.until("waiting", Some("database_unreachable")).await;
}

#[tokio::test]
async fn it_waits_for_an_older_schema_and_refuses_a_newer_one() {
    let (database, role, deployment) = prepared().await;
    let role = role.to_string();
    let current = version(&database, &deployment).await;
    let set = async |version: i64| {
        let schema = deployment.schema();
        database
            .change(format!(
                "ALTER TABLE {schema}.broker_identity \
                     DROP CONSTRAINT IF EXISTS broker_identity_version_check; \
                 UPDATE {schema}.broker_identity SET version = {version}"
            ))
            .await;
    };
    set(current - 1).await;
    let mut first = Service::start(&database, &role).await;
    first.until("waiting", Some("database_older")).await;
    set(current).await;
    first.until("running", None).await;
    // It holds the lease, so another one would only wait.
    first.stop().await;

    set(current + 1).await;
    let mut newer = Service::start(&database, &role).await;
    newer.until("refused", Some("database_newer")).await;
    set(current).await;
    // A service that is started now runs, and the one that was refused stays so.
    let other = Service::start(&database, &role).await;
    other.until("running", None).await;
    newer.until("refused", Some("database_newer")).await;
    assert!(newer.is_alive());
}

#[tokio::test]
async fn a_database_directory_that_is_not_safe_is_refused() {
    let (database, role, _) = prepared().await;
    let role = role.to_string();
    let (_dir, closed) = socket_directory(0o700);
    let good = Service::start_with(&database, &role, &[("PGHOST", &closed)]).await;
    good.until("running", None).await;

    let (_dir, open) = socket_directory(0o777);
    let another = (this_user() + 1).to_string();
    for changed in [("PGHOST", open.as_str()), ("WARDEN_DATABASE_UID", &another)] {
        let service = Service::start_with(&database, &role, &[changed]).await;
        service.until("refused", Some("database_refused")).await;
    }
}

/// A directory that is not there yet may come with the database, so the service waits for it.
#[tokio::test]
async fn it_waits_for_a_database_directory_that_is_not_there() {
    let (database, role, _) = prepared().await;
    let parent = TempDir::new().unwrap();
    let parent = parent.path().canonicalize().unwrap();
    let missing = parent.join("database");
    let host = ("PGHOST", missing.to_str().unwrap());
    let mut service = Service::start_with(&database, &role.to_string(), &[host]).await;
    let line = service.logged("database_unreachable").await;
    assert!(line.contains("does not exist"), "{line}");
    assert!(!line.contains(host.1), "{line}");
    service.until("waiting", Some("database_unreachable")).await;
    // Put there whole, as the service looks at it at any moment.
    let made = parent.join("made");
    std::fs::create_dir(&made).unwrap();
    put_the_server_in(&made, 0o700);
    std::fs::rename(&made, &missing).unwrap();
    service.until("running", None).await;
}

/// One that the service may not open cannot be found to be safe, and waiting changes nothing.
#[tokio::test]
async fn a_database_directory_that_cannot_be_opened_is_refused() {
    let (database, role, _) = prepared().await;
    let (_dir, shut) = socket_directory(0o000);
    let host = ("PGHOST", shut.as_str());
    let mut service = Service::start_with(&database, &role.to_string(), &[host]).await;
    let line = service
        .logged("the directory of the database's socket")
        .await;
    // So that it can be deleted, whatever comes next.
    std::fs::set_permissions(&shut, Permissions::from_mode(0o700)).unwrap();
    assert!(line.contains("database_refused"), "{line}");
    assert!(line.contains("permission denied"), "{line}");
    assert!(!line.contains(&shut), "{line}");
    service.until("refused", Some("database_refused")).await;
    assert!(service.is_alive());
}

async fn output(mut command: Command) -> Output {
    within_hang("the end of the command", command.output())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_control_socket_that_is_held_ends_the_start() {
    let (database, role, _) = prepared().await;
    let (_dir, socket) = control_directory();
    let _other = UnixListener::bind(&socket).unwrap();
    let before = std::fs::symlink_metadata(&socket).unwrap();
    let ended = output(command(&database, &role.to_string(), &socket, &[])).await;
    assert_eq!(ended.status.code(), Some(1), "{ended:?}");
    let said = String::from_utf8(ended.stderr).unwrap();
    assert!(said.contains("something answers"), "{said}");
    let after = std::fs::symlink_metadata(&socket).unwrap();
    assert_eq!(after.ino(), before.ino());
    std::os::unix::net::UnixStream::connect(&socket).unwrap();
}

/// A service that was killed leaves its socket, which the next one replaces.
#[tokio::test]
async fn a_service_starts_after_one_that_was_killed() {
    let (database, role, _) = prepared().await;
    let role = role.to_string();
    let mut killed = Service::start(&database, &role).await;
    killed.kill().await;
    assert!(killed.socket.exists());
    let _next = command(&database, &role, &killed.socket, &[])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    for_listener("the next service", &killed.socket).await;
    killed.until("running", None).await;
}

#[tokio::test]
async fn only_the_commands_of_the_mode_run_in_it() {
    let (database, _, deployment) = prepared().await;
    let deployment = deployment.to_string();
    let before = snapshot(&database.pool).await;
    let mode = ("WARDEN_MODE", "standalone");
    for command in [
        &["init-database"][..],
        &["stage-catalog"],
        &["enroll"],
        &["healthcheck"],
        &["doctor"],
        &["issuer", "files", "/nowhere"],
        &["agent", "list"],
        &["delegate", "list"],
        &["app", "list"],
        &["launcher", "show", "alpha"],
        &["approver-device", "list"],
        &["passkey", "list"],
        &["audit", "verify"],
        &["serve", "--activation-file", "/nowhere"],
    ] {
        let ended = database.run(&[mode, ("WARDEN_DEPLOYMENT", &deployment)], command);
        assert_eq!(ended.status.code(), Some(1), "{command:?}: {ended:?}");
        let said = String::from_utf8(ended.stderr).unwrap();
        assert!(said.contains("WARDEN_MODE is standalone"), "{said}");
    }
    assert_eq!(snapshot(&database.pool).await, before);
    for command in ["relay-key", "receipt-key"] {
        let ended = database.run(&[mode], &[command]);
        assert!(ended.status.success(), "{command}: {ended:?}");
        let ended = database.run(&[("WARDEN_MODE", "other")], &[command]);
        assert_eq!(ended.status.code(), Some(1), "{command}: {ended:?}");
    }
}

#[tokio::test]
async fn the_commands_of_the_mode_work_in_it() {
    let (database, role, _) = prepared().await;
    let role = role.to_string();
    let mode = ("WARDEN_MODE", "standalone");
    let ended = database.run(&[mode], &prepare_args(&role));
    assert!(ended.status.success(), "{ended:?}");

    // It did its work: without `--confirm` that is to say what would go.
    let ended = database.run(
        &[mode],
        &["standalone", "start-over", "--service-role", &role],
    );
    let said = String::from_utf8(ended.stderr).unwrap();
    assert!(said.contains("To start over deletes deployment"), "{said}");

    let dir = TempDir::new().unwrap();
    let dir = dir.path().canonicalize().unwrap();
    let (draft, sealed) = (dir.join("draft.toml"), dir.join("policy.toml"));
    let policy = "[api_secrets.svc]\nwebsite = \"https://api.example.com\"\n\
                  credential_file = \"svc-token\"\nmax_window = \"1h\"\n\n[end_of_policy]\n";
    std::fs::write(&draft, policy).unwrap();
    let (draft, target) = (draft.to_str().unwrap(), sealed.to_str().unwrap());
    let ended = database.run(&[mode], &["seal-policy", "--from", draft, target]);
    assert!(ended.status.success(), "{ended:?}");
    assert!(sealed.exists());
}
