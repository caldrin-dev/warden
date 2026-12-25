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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::timeout;

// Re-exec before the runtime opens descriptors. Running this entry point
// directly confers no authority. Only the supervisor retains a Child handle.
pub(super) const CHILD: &str = "--internal-isolated-client";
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
    (literal "/private/etc/ssl/cert.pem")
    (literal "/dev/null")
    (literal "/dev/random")
    (literal "/dev/urandom")
    (literal (param "CLIENT")))
(allow process-exec (literal (param "CLIENT")))
(allow network-outbound (remote tcp4 (param "RELAY")))
"#;

pub(super) fn enter() -> ExitCode {
    if isolate().is_err() {
        crate::tell("warden: cannot isolate client");
    }
    ExitCode::FAILURE
}

fn isolate() -> Result<()> {
    let mut args = std::env::args_os().skip(2);
    let port: u16 = args
        .next()
        .and_then(|v| v.to_str()?.parse().ok())
        .context("missing port")?;
    ensure!(port != 0, "invalid port");
    let client = args.next().context("missing client")?;
    let executable = Path::new(&client).canonicalize()?;
    let mut binding = OsString::from("CLIENT=");
    binding.push(&executable);
    let addr = format!("http://127.0.0.1:{port}");
    setsid()?;
    check_descriptors()?;
    Err(std::process::Command::new("/usr/bin/sandbox-exec")
        .env_clear()
        .env("NOMAD_ADDR", &addr)
        .env("NOMAD_CACERT", "/private/etc/ssl/cert.pem")
        .env("HTTP_PROXY", &addr)
        .env("HTTPS_PROXY", &addr)
        .env("http_proxy", &addr)
        .env("https_proxy", &addr)
        .current_dir("/")
        .arg("-D")
        .arg(binding)
        .arg("-D")
        .arg(format!("RELAY=localhost:{port}"))
        .arg("-p")
        .arg(PROFILE)
        .arg(executable)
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
}

impl Launch {
    pub(super) async fn spawn(client: &Path, args: &[&str]) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let child = Command::new(std::env::current_exe()?)
            .env_clear()
            .current_dir("/")
            .arg(CHILD)
            .arg(listener.local_addr()?.port().to_string())
            .arg(client)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self { listener, child })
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
        if socket.local_addr()? != local || !peer.ip().is_loopback() || !self.is_live()? {
            return Ok(false);
        }
        let client = self.child.id().context("client ended")?;
        Ok(established(client, None, peer, local).await?
            && established(std::process::id(), Some(socket.as_raw_fd()), local, peer).await?
            && self.is_live()?)
    }
}

async fn established(pid: u32, fd: Option<i32>, from: SocketAddr, to: SocketAddr) -> Result<bool> {
    let mut cmd = Command::new("/usr/sbin/lsof");
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .args(["-anP", "-p"])
        .arg(pid.to_string())
        .arg(format!("-i4TCP@127.0.0.1:{}", from.port()))
        .args(["-sTCP:ESTABLISHED", "-Fpfn"]);
    if let Some(fd) = fd {
        cmd.arg("-d").arg(fd.to_string());
    }
    let output = timeout(Duration::from_secs(2), cmd.output()).await??;
    if !output.status.success() || !output.stderr.is_empty() {
        return Ok(false);
    }
    let fields = std::str::from_utf8(&output.stdout)?;
    let mut lines = fields.lines();
    let process = lines.next();
    let descriptor = lines
        .next()
        .and_then(|s| s.strip_prefix('f')?.parse::<i32>().ok());
    Ok(process == Some(format!("p{pid}").as_str())
        && descriptor.is_some_and(|n| n >= 0 && fd.is_none_or(|expected| n == expected))
        && lines.next() == Some(format!("n{from}->{to}").as_str())
        && lines.next().is_none())
}

pub(super) async fn check() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut launch = Launch::spawn(
            Path::new("/usr/bin/curl"),
            &["-q", "--fail", "--max-time", "4", "http://check.invalid/"],
        )
        .await?;
        let mut client = launch.accept_authenticated().await?;
        let outsider = TcpStream::connect(launch.listener.local_addr()?).await?;
        let (other, _) = launch.listener.accept().await?;
        ensure!(
            other.peer_addr()? == outsider.local_addr()? && !launch.owns(&other).await?,
            "cannot distinguish an unrelated caller"
        );
        let mut method = [0u8; 4];
        client.read_exact(&mut method).await?;
        ensure!(&method == b"GET ", "unexpected proxy request");
        client
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await?;
        ensure!(
            launch.child.wait().await?.success(),
            "sandboxed request failed"
        );
        Ok(())
    })
    .await
    .context("local proxy check timed out")?
}
