//! Disposable loopback sshd, fresh test-generated keys and inert commands.
use super::{CREATE, approve, configure, decision, intent, use_once};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::json;
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use warden_broker::{
    policy::{Listing, RelayCredential, SshMode, SshTarget},
    requests::{Clock as _, SystemClock},
    ssh_ca,
    testkit::{
        TestBroker,
        sshd::{Sshd, SshdLogin, current_user},
    },
};
use warden_broker_proto::{TargetName, UnixUser};

async fn cancel_handshake(
    stalled: tokio::net::TcpListener,
    b: &TestBroker,
    key: &str,
    starting: &serde_json::Value,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (mut socket, _) = tokio::time::timeout(warden_broker::test_wait::HANG, stalled.accept())
        .await
        .unwrap()
        .unwrap();
    let mut hello = [0; 4];
    socket.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"SSH-");
    socket.write_all(b"SSH-2.0-fixture\r\n").await.unwrap();
    let mut byte = [0];
    while socket.read_exact(&mut byte).await.is_ok() && byte[0] != b'\n' {}
    // The client has handed off to the key exchange task.
    socket.read_exact(&mut hello).await.unwrap();
    assert_eq!(decision(b, key, starting, "revoke").await.status, 200);
    let mut rest = Vec::new();
    let end = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.read_to_end(&mut rest),
    )
    .await;
    assert!(end.is_ok(), "open after revocation");
}

#[tokio::test]
async fn broker_logs_in_to_pinned_relay_and_certificate_hosts_without_exporting_keys() {
    for mode in [SshMode::Relay, SshMode::Cert] {
        let b = TestBroker::new().await;
        let key = b.add_delegate("controller").await;
        let name = TargetName::try_from("build".to_owned()).unwrap();
        let user = UnixUser::try_from(current_user()).unwrap();
        let ephemeral = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let login = match mode {
            SshMode::Relay => SshdLogin::Key(ephemeral.public_key().clone()),
            SshMode::Cert => SshdLogin::Certificate(
                b.backend.ca_public_key().clone(),
                ssh_ca::principal(&name, &user),
            ),
        };
        let sshd = Sshd::start(&login);
        let mut target = SshTarget {
            name: name.clone(),
            host: "127.0.0.1".into(),
            port: sshd.port(),
            mode,
            users: vec![user.clone()],
            host_keys: vec![sshd.host_key().clone()],
            listing: Listing::Full,
        };
        let set = |target: SshTarget| match mode {
            SshMode::Relay => b.backend.set_relay_target(
                target,
                RelayCredential::Key(ephemeral.to_openssh(LineEnding::LF).unwrap()),
            ),
            SshMode::Cert => b.backend.set_target(target),
        };
        set(target.clone());
        // The external OpenSSH verifier checks its own clock. Issue the
        // disposable certificate against that epoch and then pin all times.
        b.clock.set(SystemClock.now());
        let action = json!({"kind":"ssh","target":name,"user":user});
        configure(&b, std::slice::from_ref(&action)).await.unwrap();
        let command = br#"{"command":"cat; printf diagnostic >&2; exit 9","stdin_b64":"aW5wdXQ="}"#;
        let mut wrong_user = intent(&b, 1, action.clone(), command);
        wrong_user["action"]["user"] = json!("root");
        assert_eq!(b.api_post_json(&key, CREATE, &wrong_user).await.status, 403);
        let approved = approve(&b, &key, &intent(&b, 2, action.clone(), command)).await;
        assert_eq!(
            use_once(&b, &key, &approved, b"changed command")
                .await
                .status,
            403
        );
        let out = use_once(&b, &key, &approved, command).await;
        assert_eq!(out.status, 200, "{mode:?} {}", out.body);
        super::assert_outcome(&b, &approved, "ssh_exit_9").await;
        assert_eq!(
            out.json(),
            json!({"status":9,"stdout_b64":STANDARD.encode("input"),"stderr_b64":STANDARD.encode("diagnostic")})
        );
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let path = marker.to_str().unwrap().replace('\'', "'\\''");
        let command_to_hold = format!("printf ready > '{path}' && {}", sshd.hold_command());
        let held = json!({"command":command_to_hold}).to_string();
        let running = approve(&b, &key, &intent(&b, 5, action.clone(), held.as_bytes())).await;
        let revoke = async {
            warden_broker::test_wait::until("remote command started", || marker.is_file()).await;
            assert_eq!(decision(&b, &key, &running, "revoke").await.status, 200);
        };
        let (out, ()) = tokio::join!(use_once(&b, &key, &running, held.as_bytes()), revoke);
        assert_eq!(out.status, 410);
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut negotiating = target.clone();
        negotiating.port = stalled.local_addr().unwrap().port();
        set(negotiating);
        let starting = approve(&b, &key, &intent(&b, 6, action.clone(), command)).await;
        let cancel = cancel_handshake(stalled, &b, &key, &starting);
        let (reply, ()) = tokio::join!(use_once(&b, &key, &starting, command), cancel);
        assert_eq!(reply.status, 410);
        set(target.clone());
        let moved = approve(&b, &key, &intent(&b, 3, action.clone(), command)).await;
        target.host_keys = vec![ephemeral.public_key().clone()];
        set(target);
        assert_eq!(use_once(&b, &key, &moved, command).await.status, 403);
        let mismatch = approve(&b, &key, &intent(&b, 4, action, command)).await;
        assert_eq!(use_once(&b, &key, &mismatch, command).await.status, 503);
        let audit = serde_json::to_string(&b.audit_entries().await).unwrap();
        assert!(!audit.contains("printf diagnostic") && !audit.contains("PRIVATE KEY"));
        assert!(audit.contains("ssh build "));
    }
}
