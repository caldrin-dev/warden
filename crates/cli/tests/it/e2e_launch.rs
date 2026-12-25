//! Use real macOS process and socket ownership checks. No account, broker,
//! remote service, secret, or global proxy settings are needed.

use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;

const WARDEN: &str = env!("CARGO_BIN_EXE_warden");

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
