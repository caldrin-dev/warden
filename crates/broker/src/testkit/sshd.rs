//! A throwaway, unprivileged OpenSSH `sshd` on a loopback port, as the
//! target of relayed sessions: it logs in only the current user, with a
//! public key or (on Linux) the user's password.
//!
//! Password login needs the user's real password, checked through PAM:
//! an unprivileged `sshd` cannot read the shadow file itself, but PAM's
//! `unix_chkpwd` helper verifies the calling user's own password. CI sets
//! a random password on its runner account and passes it in
//! [`LOGIN_PASSWORD_VAR`]. On macOS an unprivileged `sshd` cannot check
//! passwords at all, so password targets exist only on Linux.
//!
//! It accepts the environment variables `LANG`, `LC_*` and `EVIL` from
//! clients, so tests can tell what the relay passes on, and allows no
//! forwarding of its own.
//!
//! The home directory of its sessions is an empty one, so that a login shell runs none of the
//! user's own start files: they are not what is tested, and can take most of a second.

use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use getrandom::{SysRng, rand_core::UnwrapErr};
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};
use tempfile::TempDir;

use crate::test_wait::HANG;

/// Where OpenSSH's server is expected.
pub const SSHD: &str = "/usr/sbin/sshd";

/// Environment variable holding the current user's login password, for
/// password targets (Linux only).
pub const LOGIN_PASSWORD_VAR: &str = "WARDEN_TEST_LOGIN_PASSWORD";

/// How the `sshd` lets the current user log in.
#[derive(Debug, Clone)]
pub enum SshdLogin {
    /// With this public key only.
    Key(PublicKey),
    /// With a user certificate signed by this throwaway CA, for one principal.
    Certificate(PublicKey, String),
    /// With the user's password only (Linux; see the module docs).
    #[cfg(target_os = "linux")]
    Password,
}

/// A host key type an `sshd` can be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyType {
    /// `ssh-ed25519`.
    Ed25519,
    /// `ecdsa-sha2-nistp256`.
    EcdsaP256,
    /// `ssh-rsa` (2048 bits), signing with SHA-2. Always the same key: to make one takes
    /// up to a second.
    Rsa,
}

impl HostKeyType {
    /// Write a key of this type to `path`, a new one unless it is RSA, and return its
    /// public half. OpenSSH handles the RSA and ECDSA keys, never the test code.
    ///
    /// # Panics
    /// If the file exists, or `ssh-keygen` is missing or fails.
    #[must_use]
    pub fn write_key(self, path: &Path) -> PublicKey {
        let keygen = |args: &[&str]| {
            let made = Command::new("ssh-keygen")
                .args(args)
                .arg("-f")
                .arg(path)
                .stdin(Stdio::null())
                .stderr(Stdio::inherit())
                .output()
                .expect("run ssh-keygen");
            assert!(made.status.success(), "ssh-keygen failed for {self:?}");
            String::from_utf8(made.stdout).expect("ssh-keygen prints UTF-8")
        };
        let public = match self {
            Self::Ed25519 => {
                let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
                    .expect("make a host key");
                let text = key.to_openssh(LineEnding::LF).expect("encode a host key");
                write_private(path, &text);
                return key.public_key().clone();
            }
            Self::EcdsaP256 => {
                keygen(&["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-C", ""]);
                fs::read_to_string(path.with_extension("pub")).expect("read host key")
            }
            Self::Rsa => {
                let pem = str::from_utf8(super::github_app::RSA2048_PKCS8).expect("a PEM file");
                write_private(path, pem);
                keygen(&["-y"])
            }
        };
        PublicKey::from_openssh(public.trim()).expect("parse host key")
    }
}

/// A port where each connection gets an `sshd` of its own (`sshd -i`), killed on drop. A
/// process that it started for the login ends with its connection.
///
/// `sshd` starts a new process for each connection also where it listens itself. Here it does
/// not have to be waited for, no port has to be found for it, and its small writes go out at
/// once: for a command without a terminal it leaves them to Nagle's algorithm, where each can
/// wait 40 ms for the other side to acknowledge the one before.
struct PerConnection {
    port: u16,
    stop: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

/// Killed and waited for on drop, also when the thread that has them panics.
struct Running(Vec<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        for child in &mut self.0 {
            // One that has ended by itself is as good as killed.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl PerConnection {
    /// With the configuration at `config`, logging to `log`.
    fn start(config: PathBuf, log: PathBuf) -> Self {
        let listener = if crate::test_wait::LAB_S.load(Ordering::SeqCst) > 0 {
            let l = crate::test_wait::lab_listener(&crate::test_wait::LAB_S).into_std().unwrap();
            l.set_nonblocking(false).unwrap(); l
        } else { TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback port") };
        let port = listener.local_addr().expect("the bound address").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let accepting = std::thread::spawn(move || {
            let mut running = Running(Vec::new());
            for socket in listener.incoming() {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let socket = match socket {
                    // The client left before its turn.
                    Err(e) if e.kind() == ErrorKind::ConnectionAborted => continue,
                    socket => socket.expect("accept a connection for sshd"),
                };
                running.0.retain_mut(|child: &mut Child| {
                    child.try_wait().expect("the status of an sshd").is_none()
                });
                running.0.push(serve(socket, &config, &log));
            }
        });
        Self {
            port,
            stop,
            accepting: Some(accepting),
        }
    }
}

impl Drop for PerConnection {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wakes the thread, which otherwise waits for a connection. One that failed has ended.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        let ended = self.accepting.take().map(JoinHandle::join);
        assert!(
            std::thread::panicking() || !matches!(ended, Some(Err(_))),
            "the sshd of a connection failed"
        );
    }
}

/// An `sshd` for the connection `socket` alone.
fn serve(socket: TcpStream, config: &Path, log: &Path) -> Child {
    // The client may have left.
    let _ = socket.set_nodelay(true);
    let output = socket.try_clone().expect("a second handle of a socket");
    Command::new(SSHD)
        .arg("-i")
        .arg("-E")
        .arg(log)
        .arg("-f")
        .arg(config)
        .stdin(OwnedFd::from(socket))
        .stdout(OwnedFd::from(output))
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {SSHD}: {e}"))
}

/// An `sshd` that takes connections, killed on drop.
pub struct Sshd {
    server: PerConnection,
    host_keys: Vec<PublicKey>,
    log: PathBuf,
    /// The `AuthorizedKeysFile` of a key login.
    authorized_keys: Option<PathBuf>,
    dir: TempDir,
    hold: std::sync::OnceLock<fs::File>,
}

impl Sshd {
    /// Start an `sshd` for the current user that accepts only `login`, with
    /// an Ed25519 host key.
    ///
    /// # Panics
    /// If `sshd` is missing.
    #[must_use]
    pub fn start(login: &SshdLogin) -> Self {
        Self::start_with(login, &[HostKeyType::Ed25519])
    }

    /// Like [`Sshd::start`], with a host key of each type in `host_keys`.
    ///
    /// # Panics
    /// If `sshd` is missing, or `ssh-keygen` is missing or fails.
    #[must_use]
    pub fn start_with(login: &SshdLogin, host_keys: &[HostKeyType]) -> Self {
        Self::configured(login, host_keys, "")
    }

    /// Like [`Sshd::start`], talking only `cipher`, by its OpenSSH name.
    ///
    /// # Panics
    /// As [`Sshd::start`]. With a `cipher` that it does not know, it takes no connection.
    #[must_use]
    pub fn start_with_cipher(login: &SshdLogin, cipher: &str) -> Self {
        let only = format!("Ciphers {cipher}\n");
        Self::configured(login, &[HostKeyType::Ed25519], &only)
    }

    /// Like [`Sshd::start_with`], with the lines `more` in its configuration.
    fn configured(login: &SshdLogin, host_keys: &[HostKeyType], more: &str) -> Self {
        assert!(!host_keys.is_empty(), "an sshd needs a host key");
        assert!(
            Path::new(SSHD).exists(),
            "{SSHD} not found: the relay tests need OpenSSH's sshd \
             (on Debian/Ubuntu: apt-get install openssh-server)"
        );
        // Short path under /tmp: sshd refuses overlong socket and file paths
        // on some systems, and macOS's per-user TMPDIR is long.
        let dir = tempfile::Builder::new()
            .prefix("wrsshd")
            .tempdir_in("/tmp")
            .expect("sshd temp dir");
        let mut config = String::from(
            "PidFile none\nListenAddress 127.0.0.1\nStrictModes no\n\
             LogLevel VERBOSE\nKbdInteractiveAuthentication no\n\
             AllowTcpForwarding no\nX11Forwarding no\nAllowAgentForwarding no\n\
             AcceptEnv LANG LC_* EVIL\n",
        );
        config.push_str(more);
        let home = dir.path().join("home");
        fs::create_dir(&home).expect("create a home directory");
        // Without one, zsh asks a new user what to put in it.
        write_private(&home.join(".zshrc"), "");
        writeln!(config, "SetEnv HOME={}", home.display())
            .expect("writing to a String cannot fail");
        let mut public_keys = Vec::new();
        for (i, kind) in host_keys.iter().enumerate() {
            let path = dir.path().join(format!("host_key_{i}"));
            public_keys.push(kind.write_key(&path));
            writeln!(config, "HostKey {}", path.display())
                .expect("writing to a String cannot fail");
        }
        let authorized_keys = match login {
            SshdLogin::Key(key) | SshdLogin::Certificate(key, _) => {
                let authorized = dir.path().join("authorized_keys");
                let prefix = if let SshdLogin::Certificate(_, principal) = login {
                    format!("cert-authority,principals=\"{principal}\" ")
                } else {
                    String::new()
                };
                write_private(
                    &authorized,
                    &format!("{prefix}{}\n", key.to_openssh().expect("encode login key")),
                );
                writeln!(
                    config,
                    "AuthorizedKeysFile {}\nPasswordAuthentication no\n\
                     AuthenticationMethods publickey",
                    authorized.display()
                )
                .expect("writing to a String cannot fail");
                if cfg!(target_os = "linux") {
                    config.push_str("UsePAM no\n");
                }
                Some(authorized)
            }
            #[cfg(target_os = "linux")]
            SshdLogin::Password => {
                config.push_str(
                    "AuthorizedKeysFile none\nPasswordAuthentication yes\nUsePAM yes\n\
                     AuthenticationMethods password\n",
                );
                None
            }
        };
        let config_path = dir.path().join("sshd_config");
        write_private(&config_path, &config);
        let log = dir.path().join("sshd.log");

        let server = PerConnection::start(config_path, log.clone());
        Self {
            server,
            host_keys: public_keys,
            log,
            authorized_keys,
            dir,
            hold: std::sync::OnceLock::new(),
        }
    }

    /// A remote command that stays silent without consuming SSH input.
    /// Disconnecting SSH can leave a non-PTY process alive. The kernel
    /// releases this lock even if the test process is killed. A command
    /// starting after that can take the lock immediately or sees no file.
    ///
    /// # Panics
    /// If the private file cannot be created or locked.
    #[must_use]
    pub fn hold_command(&self) -> String {
        let path = self.dir.path().join("hold");
        self.hold.get_or_init(|| {
            let file = fs::File::create_new(&path).expect("create SSH hold file");
            file.lock().expect("hold SSH commands until teardown");
            file
        });
        // Python exposes flock on both macOS and Linux. The path contains
        // only /tmp, the generated alphanumeric name and a literal file name.
        format!(
            "exec /usr/bin/python3 -ISc 'import fcntl,sys; fcntl.flock(open(sys.argv[1]),fcntl.LOCK_SH)' '{}'",
            path.display()
        )
    }

    /// The loopback port it listens on.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.server.port
    }

    /// Its first host public key.
    ///
    /// # Panics
    /// Never: an `sshd` is started with at least one host key.
    #[must_use]
    pub fn host_key(&self) -> &PublicKey {
        self.host_keys.first().expect("at least one host key")
    }

    /// Its host public keys, in the order they were asked for.
    #[must_use]
    pub fn host_keys(&self) -> &[PublicKey] {
        &self.host_keys
    }

    /// From the next login on, accept only `key` (as when a target's login
    /// key is rotated). The file is replaced whole, so `sshd` never reads a
    /// partly written one.
    ///
    /// # Panics
    /// If it was started with `SshdLogin::Password` (Linux only) or the file cannot be
    /// replaced.
    pub fn authorize_only(&self, key: &PublicKey) {
        let authorized = self.authorized_keys.as_ref().expect("a key login sshd");
        let next = authorized.with_extension("next");
        // Left over from an earlier rotation only if that one failed.
        let _ = fs::remove_file(&next);
        write_private(
            &next,
            &format!("{}\n", key.to_openssh().expect("encode login key")),
        );
        fs::rename(&next, authorized).expect("replace authorized_keys");
    }

    /// Everything it has logged so far (`LogLevel VERBOSE`).
    #[must_use]
    pub fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

/// The user this process runs as: the only user an unprivileged `sshd`
/// can log in.
///
/// # Panics
/// If `id -un` fails.
#[must_use]
pub fn current_user() -> String {
    static USER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let user = USER.get_or_init(|| {
        let out = Command::new("id").arg("-un").output().expect("run id -un");
        assert!(out.status.success(), "id -un failed");
        let name = String::from_utf8(out.stdout).expect("user name is UTF-8");
        name.trim().to_owned()
    });
    user.clone()
}

/// The current user's login password, from [`LOGIN_PASSWORD_VAR`].
///
/// # Panics
/// If the variable is unset: password targets cannot be tested without it,
/// and the test must fail rather than pass without checking anything.
#[cfg(target_os = "linux")]
#[must_use]
pub fn login_password() -> zeroize::Zeroizing<String> {
    match std::env::var(LOGIN_PASSWORD_VAR) {
        Ok(password) if !password.is_empty() => zeroize::Zeroizing::new(password),
        _ => panic!(
            "{LOGIN_PASSWORD_VAR} is unset: password-target relay tests log in to a \
             throwaway sshd as the current user and need that user's password \
             (CI sets a random one on its runner account)"
        ),
    }
}

/// Start `sshd` in the foreground with the configuration at `config`, on a
/// free loopback port, logging to `log`. Returns once it says itself that it
/// listens, with the port. The caller kills it.
///
/// # Panics
/// If `sshd` cannot be started, exits for another reason than a taken port,
/// does not listen in time, or every port tried was taken.
#[must_use]
pub fn spawn_listening(config: &Path, log: &Path) -> (Child, u16) {
    spawn_on(config, log, std::iter::repeat_with(free_port).take(5))
}

/// [`spawn_listening`] on the first of `ports` that `sshd` can bind.
///
/// `sshd` has to be told its port, so another process can take a free one
/// before `sshd` binds it. Its own log tells the two apart: connecting to the
/// port would reach whoever took it.
fn spawn_on(config: &Path, log: &Path, ports: impl IntoIterator<Item = u16>) -> (Child, u16) {
    let said = || fs::read_to_string(log).unwrap_or_default();
    for port in ports {
        // `-E` appends: only what this attempt says may count.
        if let Err(e) = fs::remove_file(log) {
            assert_eq!(e.kind(), ErrorKind::NotFound, "remove the sshd log: {e}");
        }
        let mut child = Command::new(SSHD)
            .arg("-D")
            .arg("-E")
            .arg(log)
            .arg("-f")
            .arg(config)
            .arg("-p")
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {SSHD}: {e}"));
        let deadline = Instant::now() + HANG;
        loop {
            if said().contains("Server listening on") {
                return (child, port);
            }
            if let Some(status) = child.try_wait().expect("sshd status") {
                let said = said();
                assert!(
                    said.contains("Address already in use"),
                    "sshd exited early with {status}: {said}"
                );
                break;
            }
            if Instant::now() >= deadline {
                // Best effort: the panic below is what matters.
                let _ = child.kill();
                let _ = child.wait();
                panic!("sshd did not start listening: {}", said());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    panic!("every port tried for sshd was taken: {}", said());
}

/// A port that was free just now. Only for [`spawn_listening`], which copes
/// with another process taking it first.
fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .expect("free loopback port")
        .port()
}

fn write_private(path: &Path, contents: &str) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("create fixture file");
    file.write_all(contents.as_bytes())
        .expect("write fixture file");
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::{Sshd, SshdLogin, free_port, spawn_on};

    #[test]
    fn sshd_moves_on_from_a_taken_port() {
        let key = ssh_key::PrivateKey::random(
            &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
            ssh_key::Algorithm::Ed25519,
        )
        .expect("generate a login key");
        // A second sshd with the first one's configuration, offered another
        // server's port before a free one.
        let first = Sshd::start(&SshdLogin::Key(key.public_key().clone()));
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback port");
        let taken = other.local_addr().expect("the bound address").port();
        let (mut child, port) = spawn_on(
            &first.log.with_file_name("sshd_config"),
            &first.log.with_file_name("second.log"),
            [taken, free_port()],
        );
        child.kill().expect("kill the second sshd");
        child.wait().expect("reap the second sshd");
        assert_ne!(port, taken);
    }
}
