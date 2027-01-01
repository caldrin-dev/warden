//! `warden login --server-key`, with the real binary against a TLS server of the test.

use ssh_key::{Algorithm, HashAlg};
use warden_broker::test_keys::random_key;
use warden_broker::testkit::{Keyed, KeyedServer};

use super::{SignedCli, text};

#[tokio::test(flavor = "multi_thread")]
async fn a_login_stores_the_pin_and_every_later_call_checks_it() {
    let mut server = KeyedServer::start(Keyed::Honest).await;
    let key = random_key(Algorithm::Ed25519);
    let cli = SignedCli::new(&key);
    let config = cli.root.path().join("config/warden/config.toml");
    let stored = || std::fs::read_to_string(&config).unwrap();
    let pinned = format!("server_key = \"{}\"", server.key);
    let url = server.url.clone();
    let login = |extra: &[&str]| {
        cli.command()
            .args(["login", "--server", url.as_str(), "--agent", "e2e"])
            .arg("--ssh-key")
            .arg(&cli.public_key)
            .args(extra)
            .output()
            .unwrap()
    };

    let out = login(&["--server-key", &server.key]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(stored().contains(&pinned), "{}", stored());
    for asked in ["GET /v1/info HTTP/1.1", "GET /v1/grants HTTP/1.1"] {
        assert_eq!(server.request().await.unwrap(), asked);
    }
    assert!(text(&out.stderr).contains(&key.fingerprint(HashAlg::Sha256).to_string()));

    // A second login keeps the pin, and so accepts the certificate again.
    let out = login(&[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(stored().contains(&pinned), "{}", stored());
    for asked in ["GET /v1/info HTTP/1.1", "GET /v1/grants HTTP/1.1"] {
        assert_eq!(server.request().await.unwrap(), asked);
    }

    // Another pin is refused by the server's key, and the stored one stays.
    let out = login(&["--server-key", &"ab".repeat(32)]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("server_key"),
        "{}",
        text(&out.stderr)
    );
    assert!(stored().contains(&pinned), "{}", stored());

    assert_eq!(server.request().await, None);

    // A malformed pin is refused as it is read, and nothing is asked.
    let out = login(&["--server-key", "abc"]);
    assert_eq!(out.status.code(), Some(64), "{}", text(&out.stderr));
}
