//! Use real macOS process and socket ownership checks. No account, broker,
//! remote service, secret, or global proxy settings are needed.

use std::net::{Ipv4Addr, TcpListener};
use std::process::{Command, Output};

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

/// Start the step before the isolated client with `limit`, in a process with the soft and hard
/// limits `own` on open files. The client prints its own limits.
fn limited(own: (&str, &str), limit: &str) -> Output {
    const LIMITED: &str = r#"ulimit -S -n "$1" && ulimit -H -n "$2" && shift 2 && exec "$@""#;
    Command::new("/bin/sh")
        .env_clear()
        .env("WARDEN_LAUNCH_INPUT", "/dev/null")
        .args(["-c", LIMITED, "sh", own.0, own.1, WARDEN])
        .args(["--internal-client-bootstrap", limit])
        .args(["1", "/dev/null", "", ""])
        .args(["/bin/bash", "-c", "ulimit -S -n; ulimit -H -n; echo $#"])
        .output()
        .unwrap()
}

#[test]
fn a_client_gets_exactly_the_limit_on_open_files_that_it_is_due() {
    // Raised and lowered, up to the hard limit.
    for (own, limit) in [("256", "255"), ("256", "256"), ("256", "5003")] {
        let client = limited((own, "5003"), limit);
        assert!(client.status.success(), "{client:?}");
        let said = String::from_utf8(client.stdout).unwrap();
        assert_eq!(said, format!("{limit}\n5003\n0\n"));
    }
}

#[test]
fn no_client_starts_without_the_limit_on_open_files_that_it_is_due() {
    for limit in ["5004", "unlimited", "", "-1", "many"] {
        let client = limited(("256", "5003"), limit);
        assert_eq!(client.status.code(), Some(1), "{limit:?}: {client:?}");
        assert!(client.stdout.is_empty(), "{limit:?}: {client:?}");
        let said = String::from_utf8(client.stderr).unwrap();
        assert!(said.contains("cannot isolate client"), "{limit:?}: {said}");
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
