//! The SSH relay end to end: real OpenSSH clients (and a russh client where
//! a test needs protocol-level control) log in to the broker's relay with
//! an approved ephemeral key, and the relay logs in to a throwaway,
//! unprivileged `sshd` target with the target item's credential.
//!
//! Password targets need the current user's real password (see
//! `testkit::sshd`), which only Linux CI provides: the password variants
//! are compiled on Linux only. Key targets run everywhere.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use getrandom::{SysRng, rand_core::UnwrapErr};
use russh::client::{self, AuthResult};
use russh::keys::PrivateKeyWithHashAlg;
use russh::{ChannelMsg, Sig};
use serde_json::Value;
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use warden_broker::policy::{Listing, RelayCredential, SshMode, SshTarget};
use warden_broker::relay::{Buffers, RelayLimits};
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::sshd::{Sshd, SshdLogin, current_user};
use warden_broker::testkit::wait::{self, HANG};
use warden_broker_proto::{
    Access, AgentName, CreateRequest, Goal, Id, TargetName, UnixUser, Window,
};
use zeroize::Zeroizing;

mod credentials;
mod flow;
mod limits;
mod serve;
mod session;
mod start;
mod stuck_target;
mod target_checks;
mod teardown;

const TARGET: &str = "nas";

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

fn openssh_private(key: &PrivateKey) -> Zeroizing<String> {
    key.to_openssh(LineEnding::LF).unwrap()
}

/// Target `nas` in relay mode, served by `sshd` for the current user.
fn nas(sshd: &Sshd) -> SshTarget {
    nas_pinned(sshd, sshd.host_key().clone())
}

fn nas_pinned(sshd: &Sshd, host_key: PublicKey) -> SshTarget {
    SshTarget {
        name: TargetName::try_from(TARGET.to_owned()).unwrap(),
        host: "127.0.0.1".to_owned(),
        port: sshd.port(),
        mode: SshMode::Relay,
        users: vec![UnixUser::try_from(current_user()).unwrap()],
        host_keys: vec![host_key],
        listing: Listing::Full,
    }
}

/// A broker whose relay target `nas` is an `sshd` logging in the current
/// user with a fresh key, and whose relay listens on loopback.
pub(crate) struct Setup {
    pub(crate) broker: TestBroker,
    sshd: Sshd,
    relay: SocketAddr,
    /// The relay target's onward login key (the credential).
    onward: PrivateKey,
}

pub(crate) async fn key_target() -> Setup {
    key_target_with(&RelayLimits::default()).await
}

/// The default limits without the pause before answering each refused
/// login, for the tests that are refused many times: the pause slows down
/// guessing keys, which they do not test, and adds a second per refusal.
/// Without the pause, refusals come back to back while the server still
/// holds the permits of the connections just closed, so the limits on
/// connections before login, which they do not test either, are raised.
fn without_refusal_pause() -> RelayLimits {
    RelayLimits {
        auth_rejection_time: Duration::ZERO,
        max_unauthenticated: 1000,
        max_unauthenticated_per_ip: 1000,
        ..RelayLimits::default()
    }
}

/// How often the sessions of these tests are checked for progress where they end for
/// making none, instead of every 250 ms.
const WATCH_EVERY: Duration = Duration::from_millis(5);

/// A 32nd of what the relay holds of a session by default, in the same proportions, so
/// that a session runs against full windows and queues with that much less data.
fn small_buffers() -> Buffers {
    let usual = Buffers::default();
    Buffers {
        agent_window: usual.agent_window / 32,
        upstream: usual.upstream / 32,
        target_window: usual.target_window / 32,
        downstream: usual.downstream / 32,
    }
}

/// The default limits for a test that passes time ([`pass_until`]) with the database at
/// hand: without the periodic check of the grants, whose query would be cut off by the
/// passing, and count as failed.
fn without_grant_checks() -> RelayLimits {
    RelayLimits {
        grant_check_every: Duration::from_hours(1),
        ..RelayLimits::default()
    }
}

/// Let `limit` pass for the timers of this runtime, which has one thread, until `done`
/// holds, then wait for `done`.
///
/// What `limit` ends is measured by the caller with [`tokio::time::Instant`]. Time passes in
/// steps, each half of what is left and the last a 32nd of `limit`. Between them real time
/// goes on for a moment, so that what ends before `limit`, even shortly, is seen to: `done`
/// then holds with less than `limit` on the caller's clock.
async fn pass_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let halves = [2, 4, 8, 16, 32].map(|part| limit / part);
    for step in halves.into_iter().chain([limit / 32]) {
        for _ in 0..5 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        wait::pass(step).await;
    }
    wait::until(what, done).await;
}

async fn key_target_with(limits: &RelayLimits) -> Setup {
    key_target_on(TestBroker::new().await, limits).await
}

/// Like [`key_target`], with at most `sessions` sessions per grant per day.
async fn key_target_daily(sessions: u32, limits: &RelayLimits) -> Setup {
    key_target_on(
        TestBroker::with_relay_sessions_per_day(sessions).await,
        limits,
    )
    .await
}

/// How long a session the relay ends by force gets to close gracefully in
/// these tests (1 s in production). A held command never answers the
/// relay's close, so every forced end waits this long before the
/// connections are cut; no test here depends on the wait itself.
const FORCED_CLOSE_WAIT: Duration = Duration::from_millis(20);

async fn key_target_on(broker: TestBroker, limits: &RelayLimits) -> Setup {
    key_target_started(broker, limits, Sshd::start).await
}

/// Like [`key_target_on`], with the `sshd` that `start` starts for a login.
async fn key_target_started(
    broker: TestBroker,
    limits: &RelayLimits,
    start: impl FnOnce(&SshdLogin) -> Sshd,
) -> Setup {
    let limits = RelayLimits {
        forced_close_wait: FORCED_CLOSE_WAIT,
        ..*limits
    };
    let onward = random_key();
    let sshd = start(&SshdLogin::Key(onward.public_key().clone()));
    broker
        .backend
        .set_relay_target(nas(&sshd), RelayCredential::Key(openssh_private(&onward)));
    let relay = broker.spawn_relay_with(limits).await;
    Setup {
        broker,
        sshd,
        relay,
        onward,
    }
}

#[cfg(target_os = "linux")]
async fn password_target() -> (TestBroker, Sshd, SocketAddr, Zeroizing<String>) {
    let broker = TestBroker::new().await;
    let password = warden_broker::testkit::sshd::login_password();
    let sshd = Sshd::start(&SshdLogin::Password);
    broker
        .backend
        .set_relay_target(nas(&sshd), RelayCredential::Password(password.clone()));
    let relay = broker.spawn_relay().await;
    (broker, sshd, relay, password)
}

/// An agent holding an approved relay grant for `nas`.
pub(crate) struct Agent {
    pub(crate) key: PrivateKey,
    pub(crate) grant_id: Id,
}

pub(crate) async fn approved_agent(broker: &TestBroker, name: &str) -> Agent {
    approved_agent_for(broker, name, TARGET).await
}

/// Like [`approved_agent`], with a grant for `target`.
async fn approved_agent_for(broker: &TestBroker, name: &str, target: &str) -> Agent {
    broker.add_agent(name).await;
    let key = random_key();
    let request = CreateRequest {
        session: None,
        link: None,
        goal: Goal::try_from("relay test".to_owned()).unwrap(),
        access: Access::Ssh {
            target: TargetName::try_from(target.to_owned()).unwrap(),
            user: UnixUser::try_from(current_user()).unwrap(),
            public_key: key.public_key().to_openssh().unwrap(),
        },
        window: Window::M15,
    };
    let (_, token) = broker.create_request(name, request).await;
    let approved = broker.approve(&token, Window::M15).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    // Agents made at once can each have taken the doorbell of the other, and approved its
    // request. This one's grant is then there once the other is done too.
    let name = AgentName::try_from(name.to_owned()).unwrap();
    let grants = wait::within_hang("the grant of the agent", async {
        loop {
            let grants = broker.state().requests.grants_for(&name).await.unwrap();
            if !grants.is_empty() {
                return grants;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(grants.len(), 1);
    Agent {
        key,
        grant_id: grants[0].grant.grant_id.clone(),
    }
}

/// The OpenSSH client, hardened like `warden ssh`: no config, only the
/// given key, the relay's host key pinned.
struct OpenSsh {
    dir: TempDir,
    relay: SocketAddr,
}

impl OpenSsh {
    fn new(broker: &TestBroker, relay: SocketAddr, key: &PrivateKey) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("wrcli")
            .tempdir_in("/tmp")
            .unwrap();
        write_private(&dir.path().join("id"), &openssh_private(key));
        let host_key = &broker.state().requests.relay().unwrap().host_key;
        write_private(
            &dir.path().join("known_hosts"),
            &format!("[127.0.0.1]:{} {host_key}\n", relay.port()),
        );
        Self { dir, relay }
    }

    fn command(&self, user: &str, extra: &[&str], remote: &[&str]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("ssh");
        cmd.arg("-F")
            .arg("/dev/null")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("IdentityAgent=none")
            .arg("-o")
            .arg(format!(
                "IdentityFile={}",
                self.dir.path().join("id").display()
            ))
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                self.dir.path().join("known_hosts").display()
            ))
            .arg("-o")
            .arg("GlobalKnownHostsFile=/dev/null")
            .arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg("ConnectTimeout=10")
            .arg("-p")
            .arg(self.relay.port().to_string())
            .arg("-l")
            .arg(user)
            .args(extra)
            .arg("127.0.0.1")
            .arg("--")
            .args(remote)
            .kill_on_drop(true);
        cmd
    }

    async fn run_as(&self, user: &str, extra: &[&str], remote: &[&str], stdin: &[u8]) -> Output {
        let mut child = self
            .command(user, extra, remote)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Written while the output is read, so neither pipe can fill up and
        // stall the other.
        let mut input = child.stdin.take().unwrap();
        let stdin = stdin.to_vec();
        let writer = tokio::spawn(async move {
            // ssh may exit (and close its stdin) before reading it all.
            let _ = input.write_all(&stdin).await;
        });
        let out = wait::within_hang("ssh finished", child.wait_with_output())
            .await
            .unwrap();
        writer.await.unwrap();
        out
    }

    async fn run(&self, remote: &[&str]) -> Output {
        self.run_as(TARGET, &[], remote, b"").await
    }
}

fn write_private(path: &Path, contents: &str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(contents.as_bytes()).unwrap();
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Audit entries (their `event` objects), oldest first.
async fn audit_events(broker: &TestBroker) -> Vec<Value> {
    broker
        .audit_entries()
        .await
        .iter()
        .map(|entry| entry["event"].clone())
        .collect()
}

async fn events_of(broker: &TestBroker, kind: &str) -> Vec<Value> {
    audit_events(broker)
        .await
        .into_iter()
        .filter(|e| e["type"] == kind)
        .collect()
}

/// Wait until the audit log holds `count` entries of `kind`.
async fn await_events(broker: &TestBroker, kind: &str, count: usize) -> Vec<Value> {
    broker.wait_for_audit_kind(kind, count).await
}

/// Every query of the grants waits until this is over, with no limit of its own. The
/// audit log still works.
async fn lock_grants(broker: &TestBroker) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = broker.state().pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE grants IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// Every connection of the broker's pool, so that a query now waits for one
/// (sqlx's 30 s acquire timeout), as on a hung disk. Each is waited for, so
/// none is left free however busy the pool was.
async fn take_every_connection(
    broker: &TestBroker,
) -> Vec<sqlx::pool::PoolConnection<sqlx::Postgres>> {
    let pool = &broker.state().pool;
    let mut held = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        held.push(
            wait::within_hang("a connection of the pool", pool.acquire())
                .await
                .unwrap(),
        );
    }
    held
}

/// Number of connections `sshd` has seen.
fn sshd_connections(sshd: &Sshd) -> usize {
    sshd.log().matches("Connection from 127.0.0.1").count()
}

// --- russh client, for protocol-level checks -------------------------------

/// Accepts only the relay's host key.
struct Client {
    host_key: PublicKey,
}

impl client::Handler for Client {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        std::future::ready(Ok(matches!(
            key,
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } if key.key_data() == self.host_key.key_data()
        )))
    }
}

fn russh_key(key: &PrivateKey) -> PrivateKeyWithHashAlg {
    let key = PrivateKey::from_openssh(openssh_private(key).as_str()).unwrap();
    PrivateKeyWithHashAlg::new(Arc::new(key), None)
}

pub(crate) struct Connected {
    handle: client::Handle<Client>,
}

/// Connect to the relay, without logging in yet.
async fn connect(broker: &TestBroker, relay: SocketAddr) -> Connected {
    connect_over(broker, TcpStream::connect(relay).await.unwrap()).await
}

/// [`connect`] over `socket`, already connected to the relay.
async fn connect_over(broker: &TestBroker, socket: TcpStream) -> Connected {
    // As OpenSSH does. Small messages would wait for the answer to the one before.
    socket.set_nodelay(true).unwrap();
    let host_key =
        PublicKey::from_openssh(&broker.state().requests.relay().unwrap().host_key).unwrap();
    // The post-quantum key exchange takes most of the time of a login in a test build. The
    // OpenSSH client of these tests, and the relay as a client, do that one.
    let usual = russh::Preferred::DEFAULT;
    let kex = usual.kex.iter().copied();
    let classical = kex.filter(|name| *name != russh::kex::MLKEM768X25519_SHA256);
    let config = client::Config {
        preferred: russh::Preferred {
            kex: classical.collect(),
            ..usual.clone()
        },
        ..client::Config::default()
    };
    let connecting = Box::pin(client::connect_stream(
        Arc::new(config),
        socket,
        Client { host_key },
    ));
    let handle = wait::within_hang("connecting to the relay", connecting).await;
    Connected {
        handle: handle.unwrap(),
    }
}

/// Connect and log in to target `user` with `key`.
async fn login(broker: &TestBroker, relay: SocketAddr, user: &str, key: &PrivateKey) -> Connected {
    log_in(connect(broker, relay).await, user, key).await
}

/// Log in to target `user` with `key` over `c`.
async fn log_in(mut c: Connected, user: &str, key: &PrivateKey) -> Connected {
    let logging_in = Box::pin(c.handle.authenticate_publickey(user, russh_key(key)));
    let auth = wait::within_hang("logging in to the relay", logging_in).await;
    assert!(matches!(auth, Ok(AuthResult::Success)), "{auth:?}");
    c
}

/// Run `command` in a session of its own from this process, which starts no `ssh`. For what
/// does not depend on the client.
async fn run_here(s: &Setup, key: &PrivateKey, command: &str) -> Collected {
    run_here_on(s, TARGET, key, command).await
}

/// Like [`run_here`], on `target`.
async fn run_here_on(s: &Setup, target: &str, key: &PrivateKey, command: &str) -> Collected {
    let c = login(&s.broker, s.relay, target, key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    collect(&mut channel).await
}

/// What came back on a session channel until it closed.
#[derive(Debug, Default)]
struct Collected {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    exit_signal: Option<Sig>,
}

async fn collect(channel: &mut russh::Channel<client::Msg>) -> Collected {
    let mut out = Collected::default();
    let deadline = tokio::time::Instant::now() + HANG;
    while let Ok(Some(msg)) = tokio::time::timeout_at(deadline, channel.wait()).await {
        match msg {
            ChannelMsg::Data { data } => out.stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => out.stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => out.exit_status = Some(exit_status),
            ChannelMsg::ExitSignal { signal_name, .. } => out.exit_signal = Some(signal_name),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    out
}

/// The next reply (success or failure) to a channel request.
async fn reply(channel: &mut russh::Channel<client::Msg>) -> bool {
    reply_keeping_stderr(channel, &mut Vec::new()).await
}

/// Like [`reply`], keeping stderr that arrives meanwhile in `stderr`.
async fn reply_keeping_stderr(
    channel: &mut russh::Channel<client::Msg>,
    stderr: &mut Vec<u8>,
) -> bool {
    loop {
        match tokio::time::timeout(HANG, channel.wait())
            .await
            .expect("a reply")
        {
            Some(ChannelMsg::Success) => return true,
            Some(ChannelMsg::Failure) => return false,
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => stderr.extend_from_slice(&data),
            Some(_) => {}
            None => panic!("channel closed before replying"),
        }
    }
}

/// A session holding the relay open until its channel is dropped.
pub(crate) async fn hold_session(
    s: &Setup,
    key: &PrivateKey,
) -> (Connected, russh::Channel<client::Msg>) {
    let c = login(&s.broker, s.relay, TARGET, key).await;
    let opening = c.handle.channel_open_session();
    let mut channel = wait::within_hang("opening a session", opening)
        .await
        .unwrap();
    channel.exec(true, s.sshd.hold_command()).await.unwrap();
    assert!(reply(&mut channel).await);
    (c, channel)
}

fn too_many(out: &Output, what: &str) {
    assert_eq!(out.status.code(), Some(255), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(what), "{}", text(&out.stderr));
}

/// Every `relay_session_started` has exactly one `relay_session_ended`
/// for its grant (sessions of one grant end in any order), waiting for
/// ends still being written.
async fn assert_each_start_ended(broker: &TestBroker) {
    let tally = async |kind| {
        let mut per_grant = std::collections::BTreeMap::<String, usize>::new();
        for event in events_of(broker, kind).await {
            *per_grant
                .entry(event["grant_id"].as_str().unwrap().to_owned())
                .or_default() += 1;
        }
        per_grant
    };
    let deadline = Instant::now() + HANG;
    loop {
        let (started, ended) = (
            tally("relay_session_started").await,
            tally("relay_session_ended").await,
        );
        for (grant, n) in &ended {
            assert!(
                started.get(grant).is_some_and(|s| n <= s),
                "more ends than starts for {grant}: {:?}",
                audit_events(broker).await
            );
        }
        if started == ended {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "started {started:?}, ended {ended:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
