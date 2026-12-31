use std::{
    io::Write as _,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::Stdio,
};

use serde_json::{Value, json};
use ssh_key::Algorithm;
use tokio::{process::Command, time::timeout};
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker_proto::launch::Register;

use super::{
    CREDENTIAL, HANG, HttpsUpstream, Scenario, SignedCli, approved, now, script_result, setup,
    wait_for_registration,
};

fn enroll(cli: &SignedCli, binary: &Path) {
    let path = cli.config_path().with_file_name("launch.toml");
    let profile = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        path,
        format!("controller = '{}'\n{profile}", binary.display()),
    )
    .unwrap();
}

fn frame() -> Value {
    json!({
        "session":"11111111111111111111111111111111",
        "generation":"22222222222222222222222222222222",
        "project":"33333333333333333333333333333333",
        "operation":{"transport":"http","method":"GET","path_and_query":"/v1/jobs","headers":[],"body_b64":""}
    })
}

fn channel(data: &Value) -> (Stdio, UnixStream) {
    let (mut peer, socket) = UnixStream::pair().unwrap();
    let bytes = serde_json::to_vec(data).unwrap();
    peer.write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
        .unwrap();
    peer.write_all(&bytes).unwrap();
    (Stdio::from(OwnedFd::from(socket)), peer)
}

fn command(cli: &SignedCli, checkout: &Path, data: &Value) -> (Command, UnixStream) {
    let (socket, peer) = channel(data);
    let mut cmd = Command::from(cli.command());
    cmd.current_dir(checkout)
        .stdin(socket)
        .kill_on_drop(true)
        .args([
            "launch",
            "--managed",
            "--goal",
            "list jobs",
            "--input",
            "query",
            "--",
            "curl",
            "-q",
            "-fsS",
            "-H",
            "Accept:",
            "-H",
        ])
        .arg(format!(
            "@{}",
            checkout.join("query").canonicalize().unwrap().display()
        ))
        .arg("https://cluster.invalid/v1/jobs");
    (cmd, peer)
}

#[tokio::test]
async fn managed_launch_refuses_two_valid_sources_of_upfront_approval() {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let dir = setup(&cli, &broker);
    enroll(
        &cli,
        &std::env::current_exe().unwrap().canonicalize().unwrap(),
    );
    let data = frame();
    std::fs::write(dir.join("operation.json"), data["operation"].to_string()).unwrap();
    let (socket, _peer) = channel(&data);
    let result = Command::from(cli.command())
        .current_dir(&dir)
        .stdin(socket)
        .args([
            "request",
            "launch",
            "--managed",
            "--goal",
            "list jobs",
            "--operation",
            "operation.json",
            "--",
            "curl",
            "https://cluster.invalid/v1/jobs",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(broker.received().is_empty());
}

#[tokio::test]
async fn controller_parent_cannot_forward_another_process_socket() {
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    };
    use std::{
        io::{IoSlice, IoSliceMut},
        mem::MaybeUninit,
        os::fd::AsFd,
    };
    // Another process supplies a valid frame and keeps the writing end.
    // The enrolled parent receives only the launcher's socket.
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    if std::env::var_os("WARDEN_TEST_SOCKET_CREATOR").is_some() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let bytes = serde_json::to_vec(&frame()).unwrap();
        b.write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
            .unwrap();
        b.write_all(&bytes).unwrap();
        let fds = [a.as_fd()];
        let mut buffer = SendAncillaryBuffer::new(&mut space);
        assert!(buffer.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            std::io::stdin(),
            &[IoSlice::new(b"x")],
            &mut buffer,
            SendFlags::empty(),
        )
        .unwrap();
        std::io::Read::read_exact(&mut std::io::stdin(), &mut [0]).unwrap();
        return;
    }
    let binary = std::env::current_exe().unwrap().canonicalize().unwrap();
    let (mut parent, child) = UnixStream::pair().unwrap();
    let output = Command::new(&binary)
        .arg("controller_parent_cannot_forward_another_process_socket")
        .env("WARDEN_TEST_SOCKET_CREATOR", "1")
        .stdin(Stdio::from(OwnedFd::from(child)))
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut buffer = RecvAncillaryBuffer::new(&mut space);
    recvmsg(
        &parent,
        &mut [IoSliceMut::new(&mut [0])],
        &mut buffer,
        RecvFlags::empty(),
    )
    .unwrap();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = buffer.drain().next() else {
        panic!("missing socket pair")
    };
    let socket = fds.next().unwrap();
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let dir = setup(&cli, &broker);
    enroll(&cli, &binary);
    let result = Command::from(cli.command())
        .current_dir(&dir)
        .stdin(Stdio::from(socket))
        .args([
            "launch",
            "--managed",
            "--goal",
            "list jobs",
            "--",
            "curl",
            "https://cluster.invalid/v1/jobs",
        ])
        .output()
        .await
        .unwrap();
    parent.write_all(b"x").unwrap();
    assert!(output.wait_with_output().await.unwrap().status.success());
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("wrong controller peer"),
        "{result:?}"
    );
    assert!(broker.received().is_empty());
}

#[tokio::test]
async fn invalid_controller_cannot_register_or_fall_back_to_standalone() {
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let broker = HttpsUpstream::start().await;
    let dir = setup(&cli, &broker);
    std::fs::write(dir.join("query"), "User-Agent:\n").unwrap();
    let path = cli.config_path().with_file_name("launch.toml");
    let base = std::fs::read_to_string(&path).unwrap();
    for controller in [None, Some(Path::new("/usr/bin/curl"))] {
        if let Some(binary) = controller {
            enroll(&cli, binary);
        }
        let (mut cmd, _peer) = command(&cli, &dir, &frame());
        assert_eq!(cmd.output().await.unwrap().status.code(), Some(1));
        assert!(broker.received().is_empty());
    }
    std::fs::write(&path, base).unwrap();
    enroll(
        &cli,
        &std::env::current_exe().unwrap().canonicalize().unwrap(),
    );
    let mut standalone = super::launch_command(&cli, &dir, Scenario::OnDemand);
    assert_eq!(standalone.output().await.unwrap().status.code(), Some(1));
    for (field, value) in [
        ("session", json!("22222222222222222222222222222222")),
        ("project", json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        ("generation", json!("bad")),
        ("approved", json!(true)),
        ("operation", json!({})),
    ] {
        let mut data = frame();
        data[field] = value;
        let (mut cmd, _peer) = command(&cli, &dir, &data);
        assert_eq!(cmd.output().await.unwrap().status.code(), Some(1));
        assert!(broker.received().is_empty());
    }
    for extra in [false, true] {
        let (mut cmd, mut peer) = command(&cli, &dir, &frame());
        if extra {
            peer.write_all(b"x").unwrap();
        } else {
            drop(peer);
        }
        assert_eq!(cmd.output().await.unwrap().status.code(), Some(1));
        assert!(broker.received().is_empty());
    }
    let (mut cmd, _peer) = command(&cli, &dir, &frame());
    let (mut sender, receiver) = UnixStream::pair().unwrap();
    sender.write_all(&2_097_153u32.to_be_bytes()).unwrap();
    let result = cmd
        .stdin(Stdio::from(OwnedFd::from(receiver)))
        .output()
        .await
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("too large"));
    assert!(broker.received().is_empty());
}

#[derive(PartialEq)]
enum Case {
    Disconnect,
    Changed,
    Upfront,
    OnDemand,
}

#[tokio::test]
async fn scoped_controller_cancels_on_disconnect_and_reuses_only_the_session() {
    let key = warden_broker::test_keys::random_key(Algorithm::Ed25519);
    let mut last = None;
    for case in [
        Case::Disconnect,
        Case::Changed,
        Case::Upfront,
        Case::OnDemand,
    ] {
        let cli = SignedCli::new(&key);
        let broker = HttpsUpstream::start().await;
        let dir = setup(&cli, &broker);
        enroll(
            &cli,
            &std::env::current_exe().unwrap().canonicalize().unwrap(),
        );
        std::fs::write(dir.join("query"), "User-Agent:\n").unwrap();
        let gate = Gate::new();
        let end = now() + 300;
        broker.script_route(
            "/v1/launch/register",
            Scripted::with_body(
                200,
                json!({"origin":"https://cluster.invalid","end_before":end,"credential":CREDENTIAL.as_str()}).to_string(),
            )
            .held_by(&gate),
        );
        let mut data = frame();
        if case == Case::Changed {
            data["operation"]["path_and_query"] = json!("/v1/jobs?namespace=changed");
        } else if case == Case::OnDemand {
            data.as_object_mut().unwrap().remove("operation");
        }
        let (mut cmd, peer) = command(&cli, &dir, &data);
        let output = cmd.output();
        tokio::pin!(output);
        let request = tokio::select! {
            result = &mut output => panic!("controller failed: {:?}", result.unwrap()),
            req = timeout(HANG,wait_for_registration(&broker))=>req.unwrap(),
        };
        let registration: Register = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(
            registration.session.as_str(),
            "ca5ef2ffc4173de5a185eb308c6e531c"
        );
        assert_ne!(
            last.replace(registration.generation.clone()),
            Some(registration.generation.clone())
        );
        if case == Case::Disconnect {
            broker.script_route(
                "/v1/launch/create",
                Scripted::status(200).held_by(&Gate::new()),
            );
            broker.script_route("/v1/launch/close", Scripted::status(204));
            gate.open();
            timeout(HANG, async {
                while broker.received().len() < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            drop(peer);
        } else {
            let scenario = if case == Case::Changed {
                Scenario::Changed
            } else {
                Scenario::OnDemand
            };
            script_result(&broker, scenario, &approved(registration, end, scenario));
            broker.script_route("/v1/launch/close", Scripted::status(204));
            gate.open();
        }
        let result = timeout(HANG, output).await.unwrap().unwrap();
        let requests = broker.received();
        assert_eq!(requests.last().unwrap().path_and_query, "/v1/launch/close");
        if matches!(case, Case::Disconnect | Case::Changed) {
            assert!(!result.status.success());
            assert_eq!(requests.len(), 3);
            assert_eq!(requests[1].path_and_query, "/v1/launch/create");
            if case == Case::Disconnect {
                assert!(String::from_utf8_lossy(&result.stderr).contains("disconnected"));
            } else {
                let posted: Value = serde_json::from_slice(&requests[1].body).unwrap();
                assert_eq!(
                    posted["request"]["path_and_query"],
                    "/v1/jobs?namespace=changed"
                );
            }
        } else {
            assert!(result.status.success(), "{result:?}");
            assert_eq!(result.stdout, b"[]");
            assert_eq!(requests.len(), 4);
        }
    }
}
