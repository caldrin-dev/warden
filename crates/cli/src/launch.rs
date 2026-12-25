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
        ensure!(
            socket.local_addr()? == local && peer.ip().is_loopback() && self.is_live()?,
            "invalid launch connection"
        );
        let client = self.child.id().context("client ended")?;
        // Query the same listener port for both the positive and negative
        // controls. Only a verified different endpoint counts as a refusal.
        let child_peer = established(client, None, local).await?;
        let server_peer = established(std::process::id(), Some(socket.as_raw_fd()), local).await?;
        ensure!(server_peer == peer && self.is_live()?, "connection changed");
        Ok(child_peer == peer)
    }
}

async fn established(pid: u32, fd: Option<i32>, listener: SocketAddr) -> Result<SocketAddr> {
    let mut cmd = Command::new("/usr/sbin/lsof");
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .args(["-anP", "-p"])
        .arg(pid.to_string())
        .arg(format!("-i4TCP@127.0.0.1:{}", listener.port()))
        .args(["-sTCP:ESTABLISHED", "-Fpfn"]);
    if let Some(fd) = fd {
        cmd.arg("-d").arg(fd.to_string());
    }
    let output = timeout(Duration::from_secs(2), cmd.output()).await??;
    observed_peer(&output, pid, fd, listener)
}

fn observed_peer(
    output: &std::process::Output,
    pid: u32,
    fd: Option<i32>,
    listener: SocketAddr,
) -> Result<SocketAddr> {
    ensure!(
        output.status.success() && output.stderr.is_empty(),
        "socket inspection failed"
    );
    let fields = std::str::from_utf8(&output.stdout)?;
    let mut lines = fields.lines();
    let process = lines.next();
    let descriptor = lines
        .next()
        .and_then(|s| s.strip_prefix('f')?.parse::<i32>().ok());
    ensure!(
        process == Some(format!("p{pid}").as_str())
            && descriptor.is_some_and(|n| n >= 0 && fd.is_none_or(|expected| n == expected)),
        "unverified socket owner"
    );
    let (from, to) = lines
        .next()
        .and_then(|s| s.strip_prefix('n')?.split_once("->"))
        .context("missing socket endpoints")?;
    let (bound, remote) = if fd.is_some() { (from, to) } else { (to, from) };
    let peer: SocketAddr = remote.parse()?;
    ensure!(
        lines.next().is_none()
            && bound == listener.to_string()
            && peer.ip() == listener.ip()
            && peer.port() != 0
            && peer != listener,
        "ambiguous socket endpoints"
    );
    Ok(peer)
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

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    #[test]
    fn failed_or_ambiguous_inspections_cannot_pass_the_negative_control() {
        let listener = "127.0.0.1:9000".parse().unwrap();
        let valid = "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9000\n";
        for (status, stdout, stderr) in [
            (256, valid, ""),
            (0, valid, "warning"),
            (0, "", ""),
            (0, "p41\nf5\nnmalformed\n", ""),
            (0, "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9000\nf6\n", ""),
            (0, "p42\nf5\nn127.0.0.1:9001->127.0.0.1:9000\n", ""),
            (0, "p41\nf5\nn127.0.0.1:9001->127.0.0.1:9002\n", ""),
        ] {
            let output = Output {
                status: ExitStatus::from_raw(status),
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
            };
            assert!(super::observed_peer(&output, 41, None, listener).is_err());
        }
    }
}
