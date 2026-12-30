//! Use real macOS process and socket ownership checks. No account, broker,
//! remote service, secret, or global proxy settings are needed.

use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;

const WARDEN: &str = env!("CARGO_BIN_EXE_warden");

// warden-wnic.23: macOS can leave an inheritable resolver socket open.
#[tokio::test]
async fn proxy_launch_after_hostname_lookup() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    use rustix::io::{FdFlags, fcntl_setfd};

    let mut addresses = tokio::net::lookup_host(("localhost", 443)).await.unwrap();
    assert!(addresses.next().is_some());
    // Exercise the same boundary even when the resolver uses close-on-exec.
    let (mut socket, mut peer) = UnixStream::pair().unwrap();
    fcntl_setfd(&socket, FdFlags::empty()).unwrap();
    let direct = Command::new(WARDEN)
        .env_clear()
        .args([
            "--internal-isolated-client",
            "1",
            "/dev/null",
            "",
            "",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(1));
    let check = Command::new(WARDEN)
        .env_clear()
        .args(["doctor", "--proxy"])
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");
    socket.write_all(b"x").unwrap();
    let mut byte = [0];
    peer.read_exact(&mut byte).unwrap();
    assert_eq!(&byte, b"x");
}

#[test]
fn concurrent_checks_isolate_their_own_http_clients() {
    let children = [(); 2].map(|()| {
        Command::new(WARDEN)
            .env_clear()
            .args(["doctor", "--proxy"])
            .spawn()
            .unwrap()
    });
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
}

#[test]
fn stock_client_cannot_use_an_unrelated_loopback_port() {
    let own = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let status = Command::new(WARDEN)
        .env_clear()
        .arg("--internal-isolated-client")
        .arg(own.local_addr().unwrap().port().to_string())
        .arg("/private/etc/ssl/cert.pem")
        // It goes to no tailnet.
        .arg("")
        // Nor to Cloudflare.
        .arg("")
        .args(["/usr/bin/curl", "-q", "--noproxy", "*", "--max-time", "1"])
        .arg(format!("http://{}/", other.local_addr().unwrap()))
        .status()
        .unwrap();
    // curl's connection failure. A failed launch is a different error.
    assert_eq!(status.code(), Some(7));
    other.set_nonblocking(true).unwrap();
    assert_eq!(
        other.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
