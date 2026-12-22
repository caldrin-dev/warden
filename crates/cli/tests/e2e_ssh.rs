//! End to end: the real `warden` binary against an in-process broker (behind a
//! stand-in for Tailscale Serve) and a throwaway, unprivileged `sshd` that
//! trusts the broker's CA and maps the target-scoped principal to the user,
//! as the documented host setup does.

mod common;

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

use getrandom::{SysRng, rand_core::UnwrapErr};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use tempfile::TempDir;
use warden_broker::policy::{Listing, SshMode, SshTarget};
use warden_broker::testkit::sshd::current_user;
use warden_broker::testkit::wait::{HANG, within_hang};
use warden_broker::testkit::{BaseUrls, CapturingNotifier, TestBroker};
use warden_broker_proto::{TargetName, UnixUser, Window};

use common::{
    Cli, STATE_DIR, TMP_DIR, approve, approved_grant, approved_grant_in, now, spawn_request,
    write_private,
};

const SSHD: &str = "/usr/sbin/sshd";
const TARGET: &str = "box";

/// A running `sshd` on a loopback port, killed on drop.
struct Sshd {
    child: Child,
    port: u16,
    _dir: TempDir,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A spawned `warden`, killed and reaped on drop unless taken, so that a test
/// that fails or times out while waiting on it does not leave it running.
struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("the child has not been taken")
    }

    fn take(mut self) -> Child {
        self.0.take().expect("the child has not been taken")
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

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Start `sshd` as the current user, trusting `ca_pub` for user certificates
/// whose principal is `warden:<host_target>:<user>` (`AuthorizedPrincipalsFile`).
/// Returns it with its host public key.
fn start_sshd(ca_pub: &str, host_target: &str) -> (Sshd, ssh_key::PublicKey) {
    assert!(
        Path::new(SSHD).exists(),
        "{SSHD} not found: the end-to-end test needs OpenSSH's sshd \
         (on Debian/Ubuntu: apt-get install openssh-server)"
    );
    // The host key is a server-side test fixture; it lives outside every
    // directory the CLI uses, which the on-disk scan covers.
    let dir = tempfile::Builder::new()
        .prefix("wsshd")
        .tempdir_in("/tmp")
        .unwrap();
    let host = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let host_key = dir.path().join("host_ed25519");
    write_private(&host_key, &host.to_openssh(LineEnding::LF).unwrap());
    let ca = dir.path().join("ca.pub");
    write_private(&ca, ca_pub);
    let principals = dir.path().join("principals");
    fs::create_dir(&principals).unwrap();
    let user = current_user();
    write_private(
        &principals.join(&user),
        &format!("warden:{host_target}:{user}\n"),
    );
    let mut config = format!(
        "HostKey {}\nTrustedUserCAKeys {}\nAuthorizedPrincipalsFile {}/%u\n\
         AuthorizedKeysFile none\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
         StrictModes no\nPidFile none\nListenAddress 127.0.0.1\n",
        host_key.display(),
        ca.display(),
        principals.display()
    );
    if cfg!(target_os = "linux") {
        config.push_str("UsePAM no\n");
    }
    let config_path = dir.path().join("sshd_config");
    write_private(&config_path, &config);

    let port = free_port();
    let child = Command::new(SSHD)
        .arg("-D")
        .arg("-e")
        .arg("-f")
        .arg(&config_path)
        .arg("-p")
        .arg(port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {SSHD}: {e}"));
    let mut sshd = Sshd {
        child,
        port,
        _dir: dir,
    };
    let deadline = Instant::now() + HANG;
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        if let Some(status) = sshd.child.try_wait().unwrap() {
            panic!("sshd exited early with {status}");
        }
        assert!(Instant::now() < deadline, "sshd did not start listening");
        std::thread::sleep(Duration::from_millis(50));
    }
    (sshd, host.public_key().clone())
}

/// A broker whose `box` target is the throwaway `sshd` (set up as the host
/// of target `box`), with an agent `e2e` configured in a fresh CLI environment.
struct Setup {
    broker: TestBroker,
    sshd: Sshd,
    cli: Cli,
    urls: BaseUrls,
}

async fn setup() -> Setup {
    setup_with_host_target(TARGET).await
}

/// Like [`setup`], but the `sshd` behind target `box` is configured as the
/// host of `host_target`: it accepts only `warden:<host_target>:<user>`.
async fn setup_with_host_target(host_target: &str) -> Setup {
    let broker = TestBroker::new().await;
    // Certificates are checked by a real sshd against the real time.
    broker.clock.set(now());
    let ca_pub = broker.backend.ca_public_key().to_openssh().unwrap();
    let (sshd, host_key) = start_sshd(&ca_pub, host_target);
    broker.backend.set_target(SshTarget {
        name: TargetName::try_from(TARGET.to_owned()).unwrap(),
        host: "127.0.0.1".to_owned(),
        port: sshd.port,
        mode: SshMode::Cert,
        users: vec![UnixUser::try_from(current_user()).unwrap()],
        max_window: Window::H1,
        host_keys: vec![host_key],
        listing: Listing::Full,
    });
    let urls = broker.spawn_behind_serve().await;
    let key = broker.add_agent("e2e").await;
    let cli = Cli::new(&urls.api, "e2e", key);
    Setup {
        broker,
        sshd,
        cli,
        urls,
    }
}

/// Run `warden request ssh box …`, approve it when the doorbell rings, and
/// return the grant id the CLI printed.
async fn request_and_approve(s: &Setup) -> String {
    let child = spawn_request(&s.cli, TARGET);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    approve(&s.broker, &token).await;
    approved_grant(child).await.0
}

/// What the agent's terminal says and what the owner's page says are the same
/// fingerprint, in both forms.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_cli_and_approval_page_show_the_same_fingerprint() {
    let s = setup().await;
    let child = spawn_request(&s.cli, TARGET);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let page = s.broker.get(&format!("/approve/{token}")).await;
    approve(&s.broker, &token).await;
    let (_grant, stderr) = approved_grant(child).await;

    let (_, rest) = stderr.split_once(", fingerprint ").unwrap();
    let (shown, _) = rest.split_once(" — waiting").unwrap();
    let (words, hex) = shown.split_once(" (").unwrap();
    let hex = hex.strip_suffix(')').unwrap();
    assert!(words.split('-').count() >= 5, "{stderr}");
    let framed = format!(r#"<code class="fingerprint">{words}</code>"#);
    assert!(page.body.contains(&framed), "{framed}: {}", page.body);
    let small = format!("In hex <code>{hex}</code>");
    assert!(page.body.contains(&small), "{small}: {}", page.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_request_approve_ssh_runs_command() {
    let s = setup().await;
    let grant = request_and_approve(&s).await;

    let ssh = s.cli.run(&["ssh", TARGET, "--", "echo", "ok"]);
    assert_eq!(
        ssh.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ssh.stderr)
    );
    assert_eq!(String::from_utf8(ssh.stdout).unwrap(), "ok\n");

    let status = s.cli.run(&["status"]);
    assert_eq!(status.status.code(), Some(0));
    assert!(String::from_utf8(status.stdout).unwrap().contains(&grant));

    let revoke = s.cli.run(&["revoke", &grant]);
    assert_eq!(
        revoke.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    let after = s.cli.run(&["ssh", TARGET, "--", "echo", "ok"]);
    assert_eq!(after.status.code(), Some(5));
    assert_eq!(after.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(after.stderr).unwrap();
    assert!(stderr.contains("no active grant for box"), "{stderr}");
    drop(s.sshd);
}

/// A tool that runs ssh itself, with its own options as an installer would
/// add them, connects through the block `warden ssh-config` wrote; once the
/// grant is revoked, `warden ssh-config` exits 5.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_ssh_config_block_lets_plain_ssh_connect() {
    let s = setup().await;
    let grant = request_and_approve(&s).await;
    let file = s.cli.root.path().join("tool dir").join("ssh_config");
    fs::create_dir_all(file.parent().unwrap()).unwrap();

    let out = s.cli.run(&[
        "ssh-config",
        TARGET,
        "--output",
        file.to_str().unwrap(),
        "--json",
        "--min-remaining",
        "5m",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["grant"], grant.as_str());
    assert_eq!(json["target"], TARGET);
    assert_eq!(json["port"], s.sshd.port);
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        json["config"].as_str().unwrap()
    );
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let ssh = Command::new("ssh")
        .arg("-F")
        .arg(&file)
        .args(["-o", "BatchMode=yes", "-o", "ControlMaster=no"])
        .args([TARGET, "echo", "ok"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        ssh.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ssh.stderr)
    );
    assert_eq!(String::from_utf8(ssh.stdout).unwrap(), "ok\n");

    // The grant is for an hour at most, so asking for more is refused.
    let long = s.cli.run(&["ssh-config", TARGET, "--min-remaining", "2h"]);
    assert_eq!(long.status.code(), Some(5));
    assert_eq!(long.stdout, [] as [u8; 0]);

    let revoke = s.cli.run(&["revoke", &grant]);
    assert_eq!(revoke.status.code(), Some(0));
    let after = s.cli.run(&["ssh-config", TARGET]);
    assert_eq!(after.status.code(), Some(5));
    assert_eq!(after.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(after.stderr).unwrap();
    assert!(
        stderr.contains("no active grant for box") && stderr.contains("warden request ssh box"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cert_for_other_target_is_rejected() {
    // The host trusts the same CA but is configured for target `nas`; a
    // certificate approved for `box` must not log in there.
    let s = setup_with_host_target("nas").await;
    let _grant = request_and_approve(&s).await;
    let ssh = s.cli.run(&["ssh", TARGET, "--", "echo", "ok"]);
    assert_ne!(ssh.status.code(), Some(0));
    assert_eq!(ssh.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(ssh.stderr).unwrap();
    assert!(stderr.contains("Permission denied"), "{stderr}");
    drop(s.sshd);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_private_key_never_on_disk() {
    let s = setup().await;
    let _grant = request_and_approve(&s).await;
    let ssh = s.cli.run(&["ssh", TARGET, "--", "true"]);
    assert_eq!(
        ssh.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ssh.stderr)
    );
    // The agent socket and grant metadata exist, so the scan covers the
    // directories the CLI actually wrote.
    assert_ne!(
        s.cli.files_containing("\"grant_id\""),
        [] as [std::path::PathBuf; 0]
    );
    assert_eq!(s.cli.files_containing("PRIVATE KEY"), Vec::<PathBuf>::new());
    let mode = fs::metadata(s.cli.root.path().join(STATE_DIR).join("warden"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

/// Each `warden request ssh` makes a new key, so the same command run again
/// does not wait on the pending request: it stops and says how to withdraw it.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_same_ssh_request_stops_on_the_pending_one() {
    let s = setup().await;
    let first = spawn_request(&s.cli, TARGET);
    s.broker.capture.next().await;

    let second = spawn_request(&s.cli, TARGET);
    let refused = tokio::task::spawn_blocking(move || second.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{said}");
    assert!(said.contains("not waiting on it"), "{said}");

    let (_, command) = said.trim_end().rsplit_once(": warden ").unwrap();
    let cancel = s.cli.run(&command.split_whitespace().collect::<Vec<_>>());
    assert_eq!(
        cancel.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&cancel.stderr)
    );
    let out = tokio::task::spawn_blocking(move || first.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(6));
}

#[tokio::test(flavor = "multi_thread")]
async fn poll_survives_server_restart_mid_wait() {
    let Setup {
        broker,
        sshd,
        cli,
        urls,
    } = setup().await;
    let mut child = KillOnDrop(Some(spawn_request(&cli, TARGET)));
    let token = CapturingNotifier::token(&broker.capture.next().await);

    // The broker rings the owner from its own task, which can run before the
    // create response reaches the CLI. Restarting then would drop the create,
    // which the CLI rightly does not retry, instead of a poll: wait until the CLI
    // says it has the request and is waiting.
    let stderr = BufReader::new(child.child().stderr.take().unwrap());
    let (stderr, seen) = within_hang(
        "the CLI waiting for approval",
        tokio::task::spawn_blocking(move || {
            let mut stderr = stderr;
            let mut seen = String::new();
            while !seen.contains("waiting for approval") {
                assert_ne!(stderr.read_line(&mut seen).unwrap(), 0, "{seen}");
            }
            (stderr, seen)
        }),
    )
    .await
    .unwrap();

    // The broker process goes away while the CLI is long-polling: its
    // listeners and any in-flight poll are dropped, and the port fails every
    // connection (a reset) until the CLI has found it gone and said it will retry. Only
    // then does the broker come back on it.
    let broker = broker.restart().await;
    let (mut stderr, mut seen) = within_hang(
        "the CLI retrying",
        tokio::task::spawn_blocking(move || {
            let (mut stderr, mut seen) = (stderr, seen);
            while !seen.contains("retrying") {
                assert_ne!(stderr.read_line(&mut seen).unwrap(), 0, "{seen}");
            }
            (stderr, seen)
        }),
    )
    .await
    .unwrap();
    broker.spawn_behind_serve_at(&urls).await;
    approve(&broker, &token).await;

    let mut out = tokio::task::spawn_blocking(move || child.take().wait_with_output())
        .await
        .unwrap()
        .unwrap();
    stderr.read_to_string(&mut seen).unwrap();
    out.stderr = seen.into_bytes();
    let (grant, stderr) = approved_grant_in(out);
    assert!(stderr.contains("retrying"), "{stderr}");
    let ssh = cli.run(&["ssh", TARGET, "--", "echo", "ok"]);
    assert_eq!(
        String::from_utf8(ssh.stdout).unwrap(),
        "ok\n",
        "grant {grant}; stderr: {}",
        String::from_utf8_lossy(&ssh.stderr)
    );
    drop(sshd);
}

/// Where the CLI of the test puts its agents' sockets.
fn socket_dir(cli: &Cli) -> PathBuf {
    let root = cli.root.path();
    if cfg!(target_os = "macos") {
        let uid = rustix::process::getuid().as_raw();
        root.join(TMP_DIR).join(format!("warden-{uid}"))
    } else {
        root.join(STATE_DIR).join("warden/sockets")
    }
}

/// Read the CLI's stderr until it says it waits for approval, or ends.
async fn read_until_waiting(child: &mut KillOnDrop) -> (BufReader<ChildStderr>, String) {
    let mut stderr = BufReader::new(child.child().stderr.take().unwrap());
    within_hang(
        "the CLI waiting for approval, or ending",
        tokio::task::spawn_blocking(move || {
            let mut seen = String::new();
            while !seen.contains("waiting for approval") {
                if stderr.read_line(&mut seen).unwrap() == 0 {
                    break;
                }
            }
            (stderr, seen)
        }),
    )
    .await
    .unwrap()
}

/// A socket directory the CLI cannot use, such as one another user made first,
/// fails the command before the owner is asked: no approval is spent on a grant
/// this machine could not use.
#[tokio::test(flavor = "multi_thread")]
async fn unusable_socket_directory_fails_before_the_owner_is_asked() {
    let s = setup().await;
    let sockets = socket_dir(&s.cli);
    fs::create_dir_all(sockets.parent().unwrap()).unwrap();
    fs::write(&sockets, b"").unwrap();

    let mut child = KillOnDrop(Some(spawn_request(&s.cli, TARGET)));
    let (_, said) = read_until_waiting(&mut child).await;
    assert!(!said.contains("waiting for approval"), "{said}");
    assert!(said.contains(sockets.to_str().unwrap()), "{said}");
    let status = tokio::task::spawn_blocking(move || child.take().wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(1), "{said}");
    let history = s.broker.state().requests.history(10).await.unwrap();
    assert!(history.is_empty(), "the broker got a request");
}

/// Without `ssh-agent` nothing could hold the grant's key, which the CLI says
/// before the owner is asked.
#[tokio::test(flavor = "multi_thread")]
async fn missing_ssh_agent_fails_before_the_owner_is_asked() {
    let s = setup().await;
    let empty = s.cli.root.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let child = s
        .cli
        .command()
        .args(["request", "ssh", TARGET, "--user", &current_user()])
        .args(["--for", "15m", "--goal", "run the e2e test"])
        .env("PATH", &empty)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = KillOnDrop(Some(child));
    let (_, said) = read_until_waiting(&mut child).await;
    assert!(!said.contains("waiting for approval"), "{said}");
    assert!(said.contains("cannot run ssh-agent"), "{said}");
    let history = s.broker.state().requests.history(10).await.unwrap();
    assert!(history.is_empty(), "the broker got a request");
}

/// A reboot or a logout ends the agent and can take its socket, but not the
/// owner's grant: the CLI names it to be revoked rather than say that there is
/// none.
#[tokio::test(flavor = "multi_thread")]
async fn live_grant_whose_agent_is_gone_is_named_to_be_revoked() {
    let s = setup().await;
    let grant = request_and_approve(&s).await;
    let dir = s.cli.root.path().join(STATE_DIR).join("warden/grants");
    let record = fs::read(dir.join(&grant).join("grant.json")).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
    fs::remove_file(record["socket"].as_str().unwrap()).unwrap();

    let refused = |command: &str| {
        let out = s.cli.run(&[command, TARGET]);
        assert_eq!(out.status.code(), Some(5));
        String::from_utf8(out.stderr).unwrap()
    };
    for command in ["ssh", "ssh-config"] {
        let said = refused(command);
        assert!(said.contains(&format!("warden revoke {grant}")), "{said}");
        assert!(said.contains("warden request ssh box"), "{said}");
        assert!(!said.contains("none was requested"), "{said}");
    }

    let revoked = s.cli.run(&["revoke", &grant]);
    assert_eq!(revoked.status.code(), Some(0));
    assert!(refused("ssh").contains("none was requested"));
}

/// Where the CLI put the agent's socket is all that leads to it once the grant's
/// record is damaged. The key goes all the same, and the broker's grant with it.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_with_a_damaged_record_finds_the_agent() {
    let s = setup().await;
    let grant = request_and_approve(&s).await;
    let dir = s.cli.root.path().join(STATE_DIR).join("warden/grants");
    let file = dir.join(&grant).join("grant.json");
    let record: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let socket = PathBuf::from(record["socket"].as_str().unwrap());
    assert_eq!(socket.parent(), Some(socket_dir(&s.cli).as_path()));
    fs::write(&file, "{").unwrap();

    let revoked = s.cli.run(&["revoke", &grant]);
    // The CLI does not know the agent's process, so it leaves it running.
    let pid = i32::try_from(record["pid"].as_i64().unwrap()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();

    let said = String::from_utf8(revoked.stderr).unwrap();
    assert_eq!(revoked.status.code(), Some(1), "{said}");
    assert!(said.contains("the broker revoked the grant"), "{said}");
    assert!(said.contains("holds no key"), "{said}");
    assert!(!socket.exists() && !dir.join(&grant).exists(), "{said}");
    let live = s.broker.state().requests.active_grants().await.unwrap();
    assert_eq!(live.ids().count(), 0, "the grant is still live");
}

/// A grant that cannot be installed once approved is of no use to anyone, as its
/// key is gone: the command revokes it and names it.
#[tokio::test(flavor = "multi_thread")]
async fn grant_that_cannot_be_installed_is_revoked() {
    let s = setup().await;
    let mut child = KillOnDrop(Some(spawn_request(&s.cli, TARGET)));
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    let (mut stderr, mut said) = read_until_waiting(&mut child).await;
    assert!(said.contains("waiting for approval"), "{said}");

    // The directory goes bad while the owner decides.
    let sockets = socket_dir(&s.cli);
    if sockets.exists() {
        fs::remove_dir(&sockets).unwrap();
    }
    fs::write(&sockets, b"").unwrap();
    approve(&s.broker, &token).await;

    let out = tokio::task::spawn_blocking(move || child.take().wait_with_output())
        .await
        .unwrap()
        .unwrap();
    stderr.read_to_string(&mut said).unwrap();
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert!(said.contains(sockets.to_str().unwrap()), "{said}");
    let (_, rest) = said.split_once("; grant ").unwrap();
    let (grant, rest) = rest.split_once(' ').unwrap();
    assert!(rest.contains("was revoked"), "{said}");
    let live = s.broker.state().requests.active_grants().await.unwrap();
    assert_eq!(live.ids().count(), 0, "a grant is still live");
    // The id named is the grant's: the broker knows it, as no longer live.
    let again = s.cli.run(&["request", "collect", grant]);
    assert_eq!(again.status.code(), Some(5));
}

/// `warden request ssh` keeps its key only in memory, so a run that is killed
/// takes it along. The grant is real and nothing can use it: the CLI says so,
/// stores nothing, and the grant can be ended.
#[tokio::test(flavor = "multi_thread")]
async fn killed_runs_ssh_grant_cannot_be_collected_and_can_be_revoked() {
    let s = setup().await;
    let mut child = spawn_request(&s.cli, TARGET);
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    child.kill().unwrap();
    child.wait().unwrap();

    let status = |cli: &Cli| String::from_utf8(cli.run(&["status"]).stdout).unwrap();
    let listed = status(&s.cli);
    assert!(
        listed.contains(&format!("@{TARGET} for 15m  request ")),
        "{listed}"
    );

    approve(&s.broker, &token).await;
    let listed = status(&s.cli);
    let (_, line) = listed.split_once("broker grants:\n").unwrap();
    assert!(line.contains("so is its key"), "{listed}");
    let (_, rest) = line.split_once("grant ").unwrap();
    let grant = rest.split_whitespace().next().unwrap();

    let collected = s.cli.run(&["request", "collect", grant]);
    let stderr = String::from_utf8(collected.stderr).unwrap();
    assert_eq!(collected.status.code(), Some(5), "{stderr}");
    assert!(
        stderr.contains("kept only in that run's memory"),
        "{stderr}"
    );
    assert_eq!(collected.stdout, [] as [u8; 0]);
    assert_eq!(s.cli.files_containing(grant), [] as [PathBuf; 0]);
    let ssh = s.cli.run(&["ssh", TARGET, "--", "echo", "ok"]);
    assert_eq!(ssh.status.code(), Some(5));

    let revoked = s.cli.run(&["revoke", grant]);
    assert_eq!(revoked.status.code(), Some(0));
    assert!(!status(&s.cli).contains(grant));
}
