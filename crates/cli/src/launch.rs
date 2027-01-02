//! macOS ingress for exactly one trusted-launcher child. The child may
//! exec the selected client, but cannot fork, pass sockets, or contact a
//! different relay. A private port by itself does not identify a caller.

use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::fs::{Dir, Mode, OFlags, open};
use rustix::process::{Pid, getsid, setsid};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::timeout;

mod aws;
mod broker;
mod call;
mod caller;
mod lease;
mod node;
mod open_files;
mod provider;
mod supervisor;
mod tls;
mod upload;
pub(super) use supervisor::{Options, enrolled, enrolled_tools, run};

// Re-exec before the runtime opens descriptors. Running this entry point
// directly confers no authority. Only the supervisor retains a Child handle.
const BOOTSTRAP: &str = "--internal-client-bootstrap";
const CHILD: &str = "--internal-isolated-client";
const PROFILE: &str = r#"
(version 1)
(deny default)
(allow sysctl-read)
(allow file-read* file-map-executable
    (literal "/")
    (subpath "/System/Library")
    (subpath "/usr/lib")
    (subpath "/usr/share")
    (subpath "/private/preboot/Cryptexes")
    (subpath "/private/var/db/dyld")
    (literal "/private/etc/ssl/openssl.cnf")
    (literal (param "TRUST"))
    (literal (param "INPUT"))
    (literal "/dev/null")
    (literal "/dev/random")
    (literal "/dev/urandom")
    (literal (param "CLIENT")))
(allow process-exec (literal (param "CLIENT")))
(allow network-outbound (remote tcp4 (param "RELAY")))
"#;

pub(super) fn early_entry() -> Option<ExitCode> {
    let result = match std::env::args_os().nth(1)?.to_str()? {
        BOOTSTRAP => bootstrap(),
        CHILD => isolate(),
        _ => return None,
    };
    if result.is_err() {
        crate::tell("warden: cannot isolate client");
    }
    Some(ExitCode::FAILURE)
}

/// macOS can leave an inheritable socket open after resolving the broker.
/// Replace only this child, preserving the PID tracked by the supervisor.
/// The new image still checks every descriptor before starting the client.
///
/// It gets the limit on open files that the launcher was started with, which is the first
/// argument. That is for this step alone: neither the new image nor the client is given it.
fn bootstrap() -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    use nix::libc::{POSIX_SPAWN_CLOEXEC_DEFAULT, POSIX_SPAWN_SETEXEC};
    use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags, posix_spawn};

    let limit = std::env::args_os().nth(2);
    let limit = limit.context("missing limit on open files")?;
    let limit = limit.to_str().context("invalid limit on open files")?;
    limit.parse::<open_files::SoftLimit>()?.apply()?;
    let mut attr = PosixSpawnAttr::init()?;
    attr.set_flags(PosixSpawnFlags::from_bits_retain(
        POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT,
    ))?;
    let mut actions = PosixSpawnFileActions::init()?;
    for fd in 0..=2 {
        actions.add_dup2(fd, fd)?;
    }
    let exe = std::env::current_exe()?;
    let mut args = vec![
        CString::new(exe.as_os_str().as_bytes())?,
        CString::new(CHILD)?,
    ];
    for arg in std::env::args_os().skip(3) {
        args.push(CString::new(arg.as_bytes())?);
    }
    std::env::var_os("WARDEN_LAUNCH_INPUT").context("missing launch input")?;
    let mut env = Vec::new();
    for name in ["WARDEN_LAUNCH_INPUT", aws::CONFIG_VAR, aws::REGION_VAR] {
        if let Some(value) = std::env::var_os(name) {
            let mut set = OsString::from(format!("{name}="));
            set.push(value);
            env.push(CString::new(set.as_bytes())?);
        }
    }
    posix_spawn(exe.as_path(), &actions, &attr, &args, &env)?;
    anyhow::bail!("client re-exec returned")
}

fn isolate() -> Result<()> {
    let mut args = std::env::args_os().skip(2);
    let port: u16 = args
        .next()
        .and_then(|v| v.to_str()?.parse().ok())
        .context("missing port")?;
    ensure!(port != 0, "invalid port");
    let trust = Path::new(&args.next().context("missing launch certificate")?).canonicalize()?;
    let mut certificate = OsString::from("TRUST=");
    certificate.push(&trust);
    let mut input = OsString::from("INPUT=");
    input.push(std::env::var_os("WARDEN_LAUNCH_INPUT").unwrap_or_else(|| "/dev/null".into()));
    let tailnet = args.next().context("missing tailnet")?;
    let tailnet = tailnet.to_str().context("invalid tailnet")?;
    let tailnet = Some(tailnet).filter(|name| !name.is_empty());
    let account = args.next().context("missing account argument")?;
    let account = account.to_str().context("invalid account")?;
    let client = args.next().context("missing client")?;
    let entry = Path::new(&client).canonicalize()?;
    let mut command = std::process::Command::new("/usr/bin/sandbox-exec");
    let mut profile = PROFILE.to_owned();
    let runtime = if account.is_empty() {
        None
    } else {
        node::runtime(&entry, &mut command, &mut profile)?
    };
    let executable = runtime.as_ref().unwrap_or(&entry);
    let config = std::env::var_os(aws::CONFIG_VAR);
    let environment = if let Some(config) = config {
        let config = Path::new(&config).canonicalize()?;
        aws::sandbox(&entry, &config, &mut command, &mut profile)?;
        let region = std::env::var(aws::REGION_VAR).ok();
        aws::environment(port, &trust, &config, region.as_deref())
    } else if account.is_empty() {
        provider::environment(tailnet, port, &trust)
    } else {
        provider::cloudflare(account, port, &trust)
    };
    let mut binding = OsString::from("CLIENT=");
    binding.push(executable);
    setsid()?;
    check_descriptors()?;
    command.env_clear().envs(environment).current_dir("/");
    if runtime.is_some() {
        node::build_directory(&entry, &mut command, &mut profile)?;
    }
    Err(command
        .arg("-D")
        .arg(binding)
        .arg("-D")
        .arg(certificate)
        .arg("-D")
        .arg(input)
        .arg("-D")
        .arg(format!("RELAY=localhost:{port}"))
        .arg("-p")
        .arg(profile)
        .arg(executable)
        .args(runtime.as_ref().map(|_| &entry))
        .args(args)
        .exec()
        .into())
}

/// The supervisor recreates standard streams. Reject even an accidental
/// inherited network, Unix domain or workspace descriptor.
fn check_descriptors() -> Result<()> {
    let entries = Dir::new(open(
        "/dev/fd",
        OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )?)?;
    let own = entries.fd()?.as_raw_fd();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        if !matches!(name, "." | ".." | "0" | "1" | "2") {
            ensure!(
                name.parse::<i32>()? == own,
                "unexpected inherited descriptor"
            );
        }
    }
    Ok(())
}

pub(super) struct Launch {
    listener: TcpListener,
    child: Child,
    tls: std::sync::Arc<tls::Endpoint>,
    workspace: Option<tempfile::TempDir>,
    /// The configuration of a tool for AWS.
    _config: Option<tempfile::NamedTempFile>,
}

/// Where the calls of a tool go: to a Nomad cluster, unless something else is said here.
pub(super) struct To<'a> {
    origin: &'a url::Url,
    tailnet: Option<&'a str>,
    account: Option<&'a str>,
    aws: Option<&'a aws::Session>,
}

impl Launch {
    /// Start `client`, whose calls go to `to`.
    pub(super) async fn spawn(
        client: &Path,
        To {
            origin,
            tailnet,
            account,
            aws,
        }: To<'_>,
        input: &Path,
        project: Option<&Path>,
        stdin: Stdio,
        args: impl FnOnce(SocketAddr) -> Vec<String>,
    ) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let local = listener.local_addr()?;
        let tls = tls::Endpoint::new(origin)?;
        let mut command_line = args(local);
        let staged = if let Some(project) = project {
            ensure!(
                account.is_some(),
                "--input-dir requires a Cloudflare launch"
            );
            Some(node::snapshot(client, project)?)
        } else if account.is_some() {
            node::stage(client, input, &mut command_line)?
        } else {
            None
        };
        let input = staged.as_ref().map_or(input, |(_, path)| path.as_path());
        let config = aws.map(|_| aws::config()).transpose()?;
        let region = aws.and_then(|session| session.region.as_ref());
        let limit = open_files::lower()?;
        let child = Command::new(std::env::current_exe()?)
            .env_clear()
            .env("WARDEN_LAUNCH_INPUT", input)
            .envs(config.as_ref().map(|file| (aws::CONFIG_VAR, file.path())))
            .envs(region.map(|region| (aws::REGION_VAR, region)))
            .current_dir("/")
            .arg(BOOTSTRAP)
            .arg(limit.to_string())
            .arg(local.port().to_string())
            .arg(tls.certificate())
            .arg(tailnet.unwrap_or_default())
            .arg(account.unwrap_or_default())
            .arg(client)
            .args(command_line)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self {
            listener,
            child,
            tls: std::sync::Arc::new(tls),
            workspace: staged.map(|(dir, _)| dir),
            _config: config,
        })
    }

    pub(super) fn is_live(&mut self) -> Result<bool> {
        if self.child.try_wait()?.is_some() {
            return Ok(false);
        }
        let pid = Pid::from_raw(self.child.id().context("client ended")?.try_into()?)
            .context("invalid pid")?;
        Ok(getsid(Some(pid))? == pid)
    }

    pub(super) async fn accept_authenticated(&mut self) -> Result<TcpStream> {
        loop {
            let socket = tokio::select! {
                result = self.listener.accept() => result?.0,
                _ = self.child.wait() => anyhow::bail!("client exited before connecting"),
            };
            if self.owns(&socket).await? {
                return Ok(socket);
            }
        }
    }

    /// Hold both the accepted descriptor and the unreaped child handle
    /// throughout. After looking up the client, verify *this fd* is still
    /// established, so a disconnected client's tuple cannot be recycled.
    async fn owns(&mut self, socket: &TcpStream) -> Result<bool> {
        let local = self.listener.local_addr()?;
        let peer = socket.peer_addr()?;
        ensure!(
            socket.local_addr()? == local && peer.ip().is_loopback() && self.is_live()?,
            "invalid launch connection"
        );
        let connection = Connection {
            listener: local,
            peer,
            client: self.child.id().context("client ended")?,
            server: std::process::id(),
            fd: socket.as_raw_fd(),
        };
        let owned = connection.belongs_to_client(inspect).await?;
        ensure!(self.is_live()?, "client exited during inspection");
        Ok(owned)
    }
}

struct Connection {
    listener: SocketAddr,
    peer: SocketAddr,
    client: u32,
    server: u32,
    fd: i32,
}

impl Connection {
    // Query the same listener port for both the positive and negative
    // controls. Only a verified different endpoint counts as a refusal.
    async fn belongs_to_client(
        &self,
        query: impl AsyncFn(u32, Option<i32>, SocketAddr) -> Result<std::process::Output>,
    ) -> Result<bool> {
        let child = query(self.client, None, self.listener).await?;
        let child_peers = observed_peers(&child, self.client, None, self.listener)?;
        let fd = Some(self.fd);
        let server = query(self.server, fd, self.listener).await?;
        let server_peers = observed_peers(&server, self.server, fd, self.listener)?;
        ensure!(server_peers.as_slice() == [self.peer], "connection changed");
        Ok(child_peers.contains(&self.peer))
    }
}

async fn inspect(pid: u32, fd: Option<i32>, listener: SocketAddr) -> Result<std::process::Output> {
    let fd = fd.map(|fd| format!("-d{fd}"));
    let narrow: Vec<&str> = std::iter::once("-sTCP:ESTABLISHED")
        .chain(fd.as_deref())
        .collect();
    lsof(pid, listener, &narrow).await
}

/// The sockets of `pid` at the port of `listener`, among those that `narrow` selects.
async fn lsof(pid: u32, listener: SocketAddr, narrow: &[&str]) -> Result<std::process::Output> {
    let mut cmd = Command::new("/usr/sbin/lsof");
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .args(["-anP", "-p"])
        .arg(pid.to_string())
        .arg(format!("-i4TCP@127.0.0.1:{}", listener.port()))
        .args(narrow)
        .arg("-Fpfn");
    Ok(timeout(Duration::from_secs(2), cmd.output()).await??)
}

fn observed_peers(
    output: &std::process::Output,
    pid: u32,
    fd: Option<i32>,
    listener: SocketAddr,
) -> Result<Vec<SocketAddr>> {
    ensure!(
        output.status.success() && output.stderr.is_empty(),
        "socket inspection failed"
    );
    let fields = std::str::from_utf8(&output.stdout)?;
    let mut lines = fields.lines();
    ensure!(
        lines.next() == Some(format!("p{pid}").as_str()),
        "unverified socket owner"
    );
    let mut descriptors = std::collections::HashSet::new();
    let mut peers = Vec::new();
    while let Some(line) = lines.next() {
        let descriptor = line
            .strip_prefix('f')
            .context("missing descriptor")?
            .parse::<i32>()?;
        ensure!(
            descriptor >= 0
                && descriptors.insert(descriptor)
                && fd.is_none_or(|expected| descriptor == expected),
            "unverified socket descriptor"
        );
        let (from, to) = lines
            .next()
            .and_then(|s| s.strip_prefix('n')?.split_once("->"))
            .context("missing socket endpoints")?;
        let (bound, remote) = if fd.is_some() { (from, to) } else { (to, from) };
        let peer: SocketAddr = remote.parse()?;
        ensure!(
            !peers.contains(&peer)
                && bound == listener.to_string()
                && peer.ip() == listener.ip()
                && peer.port() != 0
                && peer != listener,
            "ambiguous socket endpoints"
        );
        peers.push(peer);
    }
    ensure!(!peers.is_empty(), "missing socket observation");
    Ok(peers)
}

pub(super) async fn check() -> Result<()> {
    tokio::try_join!(
        check_route(tls::Route::Direct),
        check_route(tls::Route::Tunnel)
    )?;
    Ok(())
}

async fn check_route(route: tls::Route) -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let origin = url::Url::parse("https://check.invalid/")?;
        let mut launch = Launch::spawn(
            Path::new("/usr/bin/curl"),
            To {
                origin: &origin,
                tailnet: None,
                account: None,
                aws: None,
            },
            Path::new("/dev/null"),
            None,
            Stdio::null(),
            |local| {
                let mut args = vec![
                    "-q".into(),
                    "--fail".into(),
                    "--max-time".into(),
                    "4".into(),
                ];
                if matches!(route, tls::Route::Direct) {
                    args.extend(["--noproxy".into(), "*".into(), format!("https://{local}/")]);
                } else {
                    args.push(origin.to_string());
                }
                args
            },
        )
        .await?;
        let client = launch.accept_authenticated().await?;
        let outsider = TcpStream::connect(launch.listener.local_addr()?).await?;
        let (other, _) = launch.listener.accept().await?;
        ensure!(
            other.peer_addr()? == outsider.local_addr()? && !launch.owns(&other).await?,
            "cannot distinguish an unrelated caller"
        );
        launch.tls.open(client, route).await?.check().await?;
        ensure!(
            launch.child.wait().await?.success(),
            "sandboxed request failed"
        );
        Ok(())
    })
    .await
    .context("local proxy check timed out")?
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    #[tokio::test]
    async fn failed_or_ambiguous_inspections_cannot_pass_the_negative_control() {
        let outsider = super::Connection {
            listener: "127.0.0.1:9000".parse().unwrap(),
            peer: "127.0.0.1:9002".parse().unwrap(),
            client: 41,
            server: 40,
            fd: 6,
        };
        let valid = "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9000\n";
        let server = "p40\nf6\nn127.0.0.1:9000->127.0.0.1:9002\n";
        for (status, stdout, stderr, reply) in [
            (256, valid, "", server),
            (0, valid, "warning", server),
            (0, "", "", server),
            (0, "p41\nf5\nnmalformed\n", "", server),
            (
                0,
                "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9000\nf5\nn127.0.0.1:9002->127.0.0.1:9000\n",
                "",
                server,
            ),
            (
                0,
                "p41\nf5\nn127.0.0.1:9002->127.0.0.1:9000\nf6\nn127.0.0.1:9002->127.0.0.1:9000\n",
                "",
                server,
            ),
            (
                0,
                "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9000\nf6\n",
                "",
                server,
            ),
            (0, "p42\nf5\nn127.0.0.1:9001->127.0.0.1:9000\n", "", server),
            (0, "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9002\n", "", server),
            (0, valid, "", ""),
            (0, valid, "", "p40\nf7\nn127.0.0.1:9000->127.0.0.1:9002\n"),
            (0, valid, "", "p40\nf6\nn127.0.0.1:9000->127.0.0.1:9001\n"),
        ] {
            let query = async |pid, _, _| {
                let (code, data, warning) = if pid == 41 {
                    (status, stdout, stderr)
                } else {
                    (0, reply, "")
                };
                Ok(Output {
                    status: ExitStatus::from_raw(code),
                    stdout: data.as_bytes().to_vec(),
                    stderr: warning.as_bytes().to_vec(),
                })
            };
            assert!(outsider.belongs_to_client(query).await.is_err());
        }
    }
}
