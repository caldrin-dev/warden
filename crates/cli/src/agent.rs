//! Per-grant `ssh-agent` lifecycle and the grant's local metadata.
//!
//! Each grant gets its own directory `<state>/grants/<grant_id>` (0700)
//! holding `grant.json` and `known_hosts` (0600, no secrets), and its own
//! `ssh-agent` listening on a socket in a short private directory (see
//! `socket_dir`; Unix socket paths are limited to 104 bytes on macOS). The
//! grant's private key exists only in this process's memory and then in that
//! agent's memory.

mod process;

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use ssh_key::{Certificate, PrivateKey, PublicKey};
use warden_broker_proto::{Id, TargetName, UnixUser};

use crate::ssh::quote_path;
use crate::ssh_agent::{AgentClient, NewIdentity};

/// Longest Unix socket path, NUL excluded, accepted everywhere (macOS
/// `sun_path` holds 104 bytes; Linux 108).
const MAX_SOCKET_PATH: usize = 103;

/// How many characters of a grant's id its socket is named after.
const SOCKET_ID_LEN: usize = 12;

/// Name of the grant metadata file.
pub(crate) const GRANT_FILE: &str = "grant.json";

/// How long an agent that cannot be stopped has to forget its keys.
const FORGET_LIMIT: Duration = Duration::from_secs(1);

/// A running per-grant `ssh-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAgent {
    /// `<state>/grants/<grant_id>`, mode 0700.
    pub dir: PathBuf,
    /// The agent's socket.
    pub socket: PathBuf,
    /// The agent's process id.
    pub pid: u32,
}

/// How a grant reaches its target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// Straight to the target, which trusts the grant's certificate.
    /// Records written before relay grants existed have no route and are
    /// direct.
    #[default]
    Direct,
    /// Through the broker's relay, logging in as the target's name with the
    /// grant's plain key; the relay logs in to the target as the user.
    Relay,
}

/// What `grant.json` records about a grant. Holds no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// Grant identifier.
    pub grant_id: Id,
    /// Target name the grant was requested for.
    pub target: TargetName,
    /// How ssh reaches the target.
    #[serde(default)]
    pub route: Route,
    /// Host to connect to, from the grant: the target's, or the relay's.
    pub host: String,
    /// Port to connect to.
    pub port: u16,
    /// Unix account the grant logs in to on the target.
    pub user: UnixUser,
    /// End of validity, Unix seconds.
    pub not_after: i64,
    /// The agent's socket.
    pub socket: PathBuf,
    /// The agent's process id.
    pub pid: u32,
}

/// Create `dir` (and parents) if needed and make sure it is a real
/// directory owned by us with mode 0700.
///
/// # Errors
/// If it cannot be created, is not a directory, or belongs to someone else.
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))?;
    let meta =
        fs::symlink_metadata(dir).with_context(|| format!("cannot inspect {}", dir.display()))?;
    ensure!(meta.is_dir(), "{} is not a directory", dir.display());
    ensure!(
        meta.uid() == rustix::process::getuid().as_raw(),
        "{} is owned by another user",
        dir.display()
    );
    if meta.mode() & 0o777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict {}", dir.display()))?;
    }
    Ok(())
}

/// Write `contents` to a new file `path` with mode 0600, atomically: they
/// go to a temporary file in the same directory, which is synced and then
/// renamed to `path` only if nothing is there yet. A reader therefore sees
/// either no file or the whole file. If `path` already holds exactly
/// `contents`, there is nothing to do.
///
/// # Errors
/// If `path` holds other contents or the file cannot be written.
pub fn write_new_private(path: &Path, contents: &[u8]) -> Result<()> {
    let (dir, temp) = temp_beside(path)?;
    let written = write_temp(&temp, contents).and_then(|()| publish(&temp, path, dir, contents));
    if written.is_err() {
        // Best effort: the temporary file may not exist, and the error that
        // matters is the one being returned.
        let _ = fs::remove_file(&temp);
    }
    written
}

/// The directory holding `path`, and a fresh temporary file name in it,
/// `.<name>.<random>.tmp`, for writing `path` atomically.
///
/// # Errors
/// If `path` has no file name.
pub fn temp_beside(path: &Path) -> Result<(&Path, PathBuf)> {
    let name = path
        .file_name()
        .with_context(|| format!("{} is not a file path", path.display()))?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = dir.join(format!(".{}.{}.tmp", name.to_string_lossy(), Id::random()));
    Ok((dir, temp))
}

/// Create `temp` (0600, which must not exist) holding `contents`, synced.
/// `create_new` never follows a symlink at `temp`.
///
/// # Errors
/// If `temp` exists or cannot be written.
pub fn write_temp(temp: &Path, contents: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)
        .with_context(|| format!("cannot create {}", temp.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", temp.display()))
}

/// Rename `temp` to `path` unless `path` exists, and sync `dir`, which
/// holds both. An existing `path` with the same contents counts as written.
fn publish(temp: &Path, path: &Path, dir: &Path, contents: &[u8]) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    match renameat_with(CWD, temp, CWD, path, RenameFlags::NOREPLACE) {
        Ok(()) => fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("cannot sync {}", dir.display())),
        Err(rustix::io::Errno::EXIST) => {
            fs::remove_file(temp).with_context(|| format!("cannot remove {}", temp.display()))?;
            let existing =
                fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
            ensure!(
                existing == contents,
                "{} already exists with other contents",
                path.display()
            );
            Ok(())
        }
        Err(e) => Err(std::io::Error::from(e))
            .with_context(|| format!("cannot create {}", path.display())),
    }
}

/// The CLI's state directory: `$XDG_STATE_HOME/warden` when set, otherwise
/// the platform's state directory (Linux `~/.local/state/warden`) or data
/// directory (macOS `~/Library/Application Support/warden`). Created 0700.
///
/// # Errors
/// If no location is known or it cannot be created privately.
pub fn state_dir() -> Result<PathBuf> {
    let dir = state_dir_path()?;
    private_dir(&dir)?;
    Ok(dir)
}

/// Where [`state_dir`] is, without creating or changing anything: for
/// readers that must not touch the disk.
///
/// # Errors
/// If no state directory can be determined.
pub fn state_dir_path() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME").map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => dir,
        _ => dirs::state_dir()
            .or_else(dirs::data_dir)
            .context("cannot determine a state directory")?,
    };
    Ok(base.join("warden"))
}

/// `<state>/grants`, created 0700.
///
/// # Errors
/// As [`state_dir`].
pub fn grants_dir() -> Result<PathBuf> {
    let dir = state_dir()?.join("grants");
    private_dir(&dir)?;
    Ok(dir)
}

/// Where agent sockets go, without creating or changing anything. On macOS,
/// where `$TMPDIR` is private to the user, `$TMPDIR/warden-<uid>`. Elsewhere
/// `/tmp` is shared, so that another user could take the name first, and
/// systemd removes `$XDG_RUNTIME_DIR` at logout, with the sockets of live
/// grants: `sockets` in the state directory. Only if that path is too long for
/// a socket, `$XDG_RUNTIME_DIR/warden`, when the variable names a directory
/// only this user can write to.
///
/// # Errors
/// As [`state_dir_path`].
pub(crate) fn socket_dir() -> Result<PathBuf> {
    let private_temp = cfg!(target_os = "macos").then(std::env::temp_dir);
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    Ok(choose_socket_dir(
        private_temp.as_deref(),
        &state_dir_path()?,
        runtime.as_deref(),
    ))
}

/// [`socket_dir`] for the given temporary directory (when it is private to the
/// user), state directory and `$XDG_RUNTIME_DIR`.
fn choose_socket_dir(private_temp: Option<&Path>, state: &Path, runtime: Option<&Path>) -> PathBuf {
    if let Some(temp) = private_temp {
        return sockets_in_temp(temp);
    }
    let in_state = sockets_in_state(state);
    match runtime {
        Some(runtime) if !holds_socket_paths(&in_state) && is_own_dir(runtime) => {
            sockets_in_runtime(runtime)
        }
        _ => in_state,
    }
}

/// Every directory the socket of a grant made here can be in, whichever version
/// of the CLI made it: the ones [`socket_dir`] chooses from, and
/// `$TMPDIR/warden-<uid>`, which older versions used on every system.
///
/// # Errors
/// As [`state_dir_path`].
fn known_socket_dirs() -> Result<Vec<PathBuf>> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    Ok(own_socket_dirs(
        &std::env::temp_dir(),
        &state_dir_path()?,
        runtime.as_deref(),
    ))
}

/// [`known_socket_dirs`] for the given temporary directory, state directory and
/// `$XDG_RUNTIME_DIR`. The temporary directory can be shared, so a directory that
/// is missing, or that another user can write to, is left out.
fn own_socket_dirs(temp: &Path, state: &Path, runtime: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = vec![sockets_in_state(state), sockets_in_temp(temp)];
    dirs.extend(runtime.map(sockets_in_runtime));
    dirs.retain(|dir| is_own_dir(dir));
    dirs
}

fn sockets_in_state(state: &Path) -> PathBuf {
    state.join("sockets")
}

fn sockets_in_runtime(runtime: &Path) -> PathBuf {
    runtime.join("warden")
}

fn sockets_in_temp(temp: &Path) -> PathBuf {
    temp.join(format!("warden-{}", rustix::process::getuid().as_raw()))
}

/// Whether the path of a socket in `sockets` is short enough: every one is
/// named `<SOCKET_ID_LEN characters>.sock`.
fn holds_socket_paths(sockets: &Path) -> bool {
    sockets.as_os_str().len() + "/".len() + SOCKET_ID_LEN + ".sock".len() <= MAX_SOCKET_PATH
}

/// Whether `dir` is the absolute path of a directory that belongs to this user
/// and that no other user can write to.
pub(crate) fn is_own_dir(dir: &Path) -> bool {
    dir.is_absolute()
        && fs::metadata(dir).is_ok_and(|meta| {
            meta.is_dir()
                && meta.uid() == rustix::process::getuid().as_raw()
                && meta.mode() & 0o022 == 0
        })
}

/// Socket path for `grant_id` under `sockets`.
fn socket_path(sockets: &Path, grant_id: &Id) -> Result<PathBuf> {
    let socket = sockets.join(format!("{}.sock", &grant_id.as_str()[..SOCKET_ID_LEN]));
    ensure!(
        socket.as_os_str().len() <= MAX_SOCKET_PATH,
        "agent socket path {} is longer than {MAX_SOCKET_PATH} bytes; set {} to a shorter \
         directory of your own that no other user can write to",
        socket.display(),
        if cfg!(target_os = "macos") {
            "TMPDIR"
        } else {
            "XDG_RUNTIME_DIR"
        }
    );
    Ok(socket)
}

/// Create and check the directories an SSH grant needs here, and look for
/// `ssh-agent`, before the owner is asked for one: a problem found after the
/// approval would waste it.
///
/// # Errors
/// If a directory cannot be used, or gives paths a socket or ssh cannot take, or
/// `ssh-agent` cannot be run.
pub fn prepare() -> Result<()> {
    prepare_in(&grants_dir()?, &socket_dir()?)?;
    // Without a pid, `-k` starts and stops nothing: it exits with an error of
    // its own, which is as good a sign that the program is there.
    Command::new("ssh-agent")
        .arg("-k")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_AGENT_PID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("cannot run ssh-agent, which is part of OpenSSH")?;
    Ok(())
}

fn prepare_in(grants: &Path, sockets: &Path) -> Result<()> {
    private_dir(grants)?;
    private_dir(sockets)?;
    // Every grant id has the same length and safe characters: one stands for all.
    let id = Id::random();
    let known_hosts = grants.join(id.as_str()).join("known_hosts");
    quote_path("IdentityAgent", &socket_path(sockets, &id)?)?;
    quote_path("UserKnownHostsFile", &known_hosts)?;
    Ok(())
}

/// Start a per-grant agent: `ssh-agent -s -a <socket> -t <secs>`.
///
/// # Errors
/// If the directories cannot be prepared or the agent does not start.
pub fn start(grant_id: &Id, lifetime: Duration) -> Result<GrantAgent> {
    start_in(&grants_dir()?, &socket_dir()?, grant_id, lifetime)
}

fn start_in(
    grants: &Path,
    sockets: &Path,
    grant_id: &Id,
    lifetime: Duration,
) -> Result<GrantAgent> {
    let secs = lifetime_secs(lifetime)?;
    prepare_in(grants, sockets)?;
    let dir = grants.join(grant_id.as_str());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("cannot create {}", dir.display()))?;
    let socket = socket_path(sockets, grant_id)?;
    // `process::is_agent_command` knows the agent by these arguments.
    let out = Command::new("ssh-agent")
        .arg("-s")
        .arg("-a")
        .arg(&socket)
        .arg("-t")
        .arg(secs.to_string())
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_AGENT_PID")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("cannot run ssh-agent")?;
    if !out.status.success() {
        let _ = fs::remove_dir(&dir);
        bail!(
            "ssh-agent failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let pid = String::from_utf8(out.stdout)
        .ok()
        .and_then(|s| parse_agent_pid(&s))
        .ok_or_else(|| anyhow!("cannot read SSH_AGENT_PID from ssh-agent output"))?;
    Ok(GrantAgent { dir, socket, pid })
}

/// The pid in `ssh-agent -s` output (`SSH_AGENT_PID=1234; export …`).
fn parse_agent_pid(output: &str) -> Option<u32> {
    output.lines().find_map(|line| {
        line.strip_prefix("SSH_AGENT_PID=")?
            .split(';')
            .next()?
            .parse()
            .ok()
    })
}

fn lifetime_secs(lifetime: Duration) -> Result<u32> {
    let secs = u32::try_from(lifetime.as_secs()).context("grant lifetime out of range")?;
    ensure!(secs > 0, "grant has already ended");
    Ok(secs)
}

/// Add `key` with its certificate `cert` to `agent`, constrained to
/// `lifetime` (on top of the agent's own default lifetime).
///
/// # Errors
/// If `key` is not Ed25519, does not match `cert`, or the agent refuses.
pub async fn add_cert(
    agent: &GrantAgent,
    key: &PrivateKey,
    cert: &Certificate,
    lifetime: Duration,
) -> Result<()> {
    let secs = lifetime_secs(lifetime)?;
    ensure!(
        cert.public_key() == key.public_key().key_data(),
        "certificate is not for this request's key"
    );
    let key = key
        .key_data()
        .ed25519()
        .ok_or_else(|| anyhow!("only Ed25519 keys are supported"))?;
    add_identity(
        agent,
        NewIdentity::Certificate {
            key,
            certificate: cert,
        },
        secs,
    )
    .await
}

/// Add `key` alone (no certificate) to `agent`, constrained to `lifetime`:
/// the relay accepts it because it is the key bound to the approved request.
///
/// # Errors
/// If `key` is not Ed25519 or the agent refuses.
pub async fn add_key(agent: &GrantAgent, key: &PrivateKey, lifetime: Duration) -> Result<()> {
    let secs = lifetime_secs(lifetime)?;
    let key = key
        .key_data()
        .ed25519()
        .ok_or_else(|| anyhow!("only Ed25519 keys are supported"))?;
    add_identity(agent, NewIdentity::Key(key), secs).await
}

/// Add `identity` to `agent` with a lifetime of `secs`.
async fn add_identity(agent: &GrantAgent, identity: NewIdentity<'_>, secs: u32) -> Result<()> {
    let stream = tokio::net::UnixStream::connect(&agent.socket)
        .await
        .with_context(|| format!("cannot connect to ssh-agent at {}", agent.socket.display()))?;
    AgentClient::new(stream)
        .add_constrained(identity, "warden grant", secs)
        .await
        .map_err(|e| anyhow!("ssh-agent refused the key: {e}"))
}

/// True if `host` is safe to hand to ssh and to write into `known_hosts`:
/// a DNS name or IP address, never starting with `-`.
#[must_use]
pub fn is_safe_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// Write `<dir>/known_hosts` (0600) pinning `keys` for `host:port`. Lines
/// are `host key` on port 22 and `[host]:port key` otherwise. Every key is
/// parsed and re-encoded, so markers, comments or extra lines from the server
/// never reach the file.
///
/// # Errors
/// If the host or a key is invalid, there are no keys, or the file cannot be
/// written.
pub fn write_known_hosts(dir: &Path, host: &str, port: u16, keys: &[String]) -> Result<PathBuf> {
    ensure!(
        is_safe_host(host),
        "grant host {host:?} is not a valid host name"
    );
    ensure!(!keys.is_empty(), "grant has no host keys");
    let pattern = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };
    let mut contents = String::new();
    for raw in keys {
        let mut key = PublicKey::from_openssh(raw)
            .map_err(|e| anyhow!("grant has an invalid host key: {e}"))?;
        key.set_comment("");
        let line = key
            .to_openssh()
            .map_err(|e| anyhow!("cannot encode host key: {e}"))?;
        contents.push_str(&pattern);
        contents.push(' ');
        contents.push_str(line.trim_end());
        contents.push('\n');
    }
    let path = dir.join("known_hosts");
    write_new_private(&path, contents.as_bytes())?;
    Ok(path)
}

/// Write `<agent.dir>/grant.json` (0600).
///
/// # Errors
/// If the file cannot be written.
pub fn record(agent: &GrantAgent, record: &GrantRecord) -> Result<()> {
    write_new_private(
        &agent.dir.join(GRANT_FILE),
        &serde_json::to_vec_pretty(record)?,
    )
}

/// Every grant directory under `grants` with its record, or the error that
/// prevented reading it.
#[must_use]
pub fn load_grants(grants: &Path) -> Vec<(PathBuf, Result<GrantRecord>)> {
    let Ok(entries) = fs::read_dir(grants) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| {
            let dir = e.path();
            let record = load_record(&dir);
            (dir, record)
        })
        .collect()
}

/// The record in the grant directory `dir`.
fn load_record(dir: &Path) -> Result<GrantRecord> {
    let path = dir.join(GRANT_FILE);
    let raw = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&raw).context("invalid grant.json")
}

/// Stop the agent behind `socket`/`pid` and remove the socket. While an agent
/// answers on the socket, that is `ssh-agent -k`. Otherwise the agent has ended,
/// or lost its socket and still runs, with its pid perhaps taken by another
/// process: [`process::stop`] signals only that agent.
///
/// Returns whether the agent is known to have ended or been told to. It is not
/// when `pid` is not that agent and `socket` cannot be tried, as in a sandbox.
fn kill(socket: &Path, pid: u32) -> Result<bool> {
    let ended = if is_listening(socket) {
        let status = Command::new("ssh-agent")
            .arg("-k")
            .env("SSH_AGENT_PID", pid.to_string())
            .env("SSH_AUTH_SOCK", socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("cannot run ssh-agent -k")?;
        ensure!(status.success(), "ssh-agent -k failed ({status})");
        true
    } else {
        process::stop(pid, socket)? || is_gone(socket)
    };
    match fs::remove_file(socket) {
        Ok(()) => Ok(ended),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ended),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", socket.display())),
    }
}

/// Whether an agent answers on `socket`.
fn is_listening(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

/// Whether no agent listens on `socket` any more.
pub(crate) fn is_gone(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_err_and(|e| means_gone(&e))
}

/// Whether `e`, from connecting to an agent's socket, means that no agent listens
/// there. Any other failure, such as a sandbox that refuses the connection, says
/// nothing about the agent: the grant can still be live for other processes.
fn means_gone(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    matches!(e.kind(), ConnectionRefused | NotFound)
}

/// Stop a grant's agent and delete its directory.
///
/// # Errors
/// If the agent cannot be stopped or the directory removed.
pub fn discard(dir: &Path, socket: &Path, pid: u32) -> Result<()> {
    kill(socket, pid)?;
    fs::remove_dir_all(dir).with_context(|| format!("cannot remove {}", dir.display()))
}

/// Remove the grant `grant_id` from this machine: stop its agent, and delete its
/// socket and directory. Returns whether this machine held it.
///
/// Only the record says which process the agent is. When it cannot be read, or the
/// agent does not stop, no process is signalled on a guess: the agent is told to
/// forget its keys, and its socket and directory go all the same.
///
/// # Errors
/// If the agent may still run, or something could not be deleted. The rest is
/// removed even so, and the error says what is left.
pub async fn discard_grant(grant_id: &Id) -> Result<bool> {
    discard_grant_in(&grants_dir()?, &known_socket_dirs()?, grant_id).await
}

/// [`discard_grant`] for the given directories. A grant whose record cannot be
/// read has its socket looked for in each of `socket_dirs`.
async fn discard_grant_in(grants: &Path, socket_dirs: &[PathBuf], grant_id: &Id) -> Result<bool> {
    let dir = grants.join(grant_id.as_str());
    if !dir.exists() {
        return Ok(false);
    }
    let stopped = match load_record(&dir) {
        Ok(rec) => match kill(&rec.socket, rec.pid) {
            Ok(true) => Ok(()),
            Ok(false) => Err(anyhow!(
                "its ssh-agent could not be reached at {}, and may keep the key until the \
                 grant's end",
                rec.socket.display()
            )),
            Err(e) => Err(anyhow!("{e:#}; {}", disarm(&[rec.socket]).await)),
        },
        Err(e) => {
            // No agent listens at a path too long for a socket.
            let sockets: Vec<PathBuf> = socket_dirs
                .iter()
                .filter_map(|sockets| socket_path(sockets, grant_id).ok())
                .collect();
            Err(anyhow!("{e:#}; {}", disarm(&sockets).await))
        }
    };
    let deleted =
        fs::remove_dir_all(&dir).with_context(|| format!("cannot remove {}", dir.display()));
    match (stopped, deleted) {
        (Ok(()), Ok(())) => Ok(true),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(stopped), Err(deleted)) => Err(anyhow!("{stopped:#}; {deleted:#}")),
    }
}

/// Make a grant's agent, which could not be stopped, useless: on whichever of
/// `sockets` it listens, it forgets its keys and loses its socket. Returns what may
/// be left of it, for an error to say.
async fn disarm(sockets: &[PathBuf]) -> String {
    let mut left = Vec::new();
    for socket in sockets {
        left.extend(forget_keys(socket).await);
    }
    if left.is_empty() {
        left.push(
            "no ssh-agent answers for it, but one whose socket was removed or is in another \
             directory would keep the key until the grant's end"
                .to_owned(),
        );
    }
    for socket in sockets {
        match fs::remove_file(socket) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                left.push(format!("cannot remove {}: {e}", socket.display()));
            }
            _ => {}
        }
    }
    left.join("; ")
}

/// Make the agent on `socket` forget its keys. Returns what may be left of it, or
/// `None` when no agent listens there.
async fn forget_keys(socket: &Path) -> Option<String> {
    let forget = async {
        let stream = match tokio::net::UnixStream::connect(socket).await {
            Ok(stream) => stream,
            Err(e) if means_gone(&e) => return Ok(false),
            Err(e) => return Err(e).context("cannot connect to it"),
        };
        AgentClient::new(stream).remove_all().await?;
        Ok::<_, anyhow::Error>(true)
    };
    match tokio::time::timeout(FORGET_LIMIT, forget).await {
        Ok(Ok(true)) => Some("its ssh-agent may still run, but holds no key".to_owned()),
        Ok(Ok(false)) => None,
        Ok(Err(e)) => Some(format!(
            "its ssh-agent may keep the key until the grant's end: {e:#}"
        )),
        Err(_) => Some(
            "its ssh-agent does not answer, and may keep the key until the grant's end".to_owned(),
        ),
    }
}

/// How old an abandoned temporary file must be before it is removed: far
/// longer than any write takes, so another CLI mid-write is never affected.
const STALE_TEMP_AGE: Duration = Duration::from_mins(10);

/// Remove the temporary files of [`write_new_private`] in `dir` that were
/// last written at least ten minutes before `now` (Unix seconds): left by
/// a CLI that crashed between creating one and renaming it. Fresher ones
/// may belong to a write in progress and stay, as does everything else.
///
/// # Errors
/// If `dir` cannot be listed or a stale file cannot be removed; every one
/// is still attempted.
pub fn remove_stale_temps(dir: &Path, now: i64) -> Result<()> {
    let cutoff = UNIX_EPOCH + Duration::from_secs(u64::try_from(now).unwrap_or(0));
    let mut failures = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("cannot read {}", dir.display()))?
        .flatten()
    {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // `file_type` does not follow symlinks: only regular files qualify.
        let is_temp = name.starts_with('.') && name.ends_with(".tmp");
        if !is_temp || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let Ok(modified) = entry.metadata().and_then(|m| m.modified()) else {
            continue;
        };
        if modified
            .checked_add(STALE_TEMP_AGE)
            .is_some_and(|ripe| ripe <= cutoff)
        {
            match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => failures.push(format!("{}: {e}", entry.path().display())),
            }
        }
    }
    ensure!(
        failures.is_empty(),
        "cannot remove stale temporary files: {}",
        failures.join("; ")
    );
    Ok(())
}

/// Stop the agents of grants ended by `now` and delete their directories;
/// remove stale temporary files beside the live grants and in the grants
/// directory.
///
/// # Errors
/// If the state directory is unusable or some grant cannot be cleaned up;
/// every grant is still attempted.
pub fn cleanup_expired(now: i64) -> Result<()> {
    cleanup_expired_in(&grants_dir()?, now)
}

fn cleanup_expired_in(grants: &Path, now: i64) -> Result<()> {
    let mut failures = Vec::new();
    for (dir, record) in load_grants(grants) {
        let outcome = match record {
            Ok(rec) if rec.not_after <= now => discard(&dir, &rec.socket, rec.pid),
            Ok(_) => remove_stale_temps(&dir, now),
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            failures.push(format!(
                "{}: {e:#}",
                dir.file_name().map_or_else(
                    || dir.display().to_string(),
                    |n| OsStr::to_string_lossy(n).into_owned()
                )
            ));
        }
    }
    if let Err(e) = remove_stale_temps(grants, now) {
        failures.push(format!("{e:#}"));
    }
    ensure!(
        failures.is_empty(),
        "cannot clean up grants: {}",
        failures.join("; ")
    );
    Ok(())
}

#[cfg(test)]
mod tests;
