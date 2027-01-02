//! Sessions that work: shell and exec, window changes and signals, exit
//! status, refused forwarding and subsystems, and what is audited.

use russh::{ChannelMsg, Sig};
use serde_json::Value;
use std::process::Stdio;
use warden_broker::testkit::sshd::current_user;
use warden_broker::testkit::wait::{self, HANG};

#[cfg(target_os = "linux")]
use super::password_target;
use super::{
    Agent, OpenSsh, Setup, TARGET, approved_agent, await_events, collect, key_target, login, reply,
    reply_keeping_stderr, run_here, sshd_connections, text,
};

#[tokio::test(flavor = "multi_thread")]
async fn relay_works_with_key_target() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);

    // A command, one that reads stdin, an interactive shell on a pty and one that
    // prints variables, at once.
    let (out, fed, shell, environment) = tokio::join!(
        ssh.run(&["echo", "ok"]),
        ssh.run_as(TARGET, &[], &["cat; echo done >&2"], b"hello relay\n"),
        ssh.run_as(TARGET, &["-tt"], &[], b"echo shell-$((40+2)); exit 3\n"),
        ssh.run_as(
            TARGET,
            &["-o", "SetEnv=LANG=C LC_TIME=C EVIL=1"],
            &["echo \"${LANG:-unset}/${LC_TIME:-unset}/${EVIL:-unset}\""],
            b"",
        ),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "ok\n");

    // stdin reaches the target and its EOF ends `cat`; stderr comes back.
    let out = fed;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "hello relay\n");
    assert!(text(&out.stderr).contains("done"), "{}", text(&out.stderr));

    let out = shell;
    assert!(
        text(&out.stdout).contains("shell-42"),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(3), "stderr: {}", text(&out.stderr));

    // Only LANG, LC_* and TERM are passed on.
    let out = environment;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "C/C/unset\n");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn relay_shell_and_exec_work_with_password_target() {
    let (broker, sshd, relay, _password) = password_target().await;
    let agent = approved_agent(&broker, "bot").await;
    let ssh = OpenSsh::new(&broker, relay, &agent.key);

    let (out, shell) = tokio::join!(
        ssh.run(&["echo", "ok"]),
        ssh.run_as(TARGET, &["-tt"], &[], b"echo shell-$((40+2)); exit 4\n"),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "ok\n");

    let out = shell;
    assert!(
        text(&out.stdout).contains("shell-42"),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(4), "stderr: {}", text(&out.stderr));
    let accepted = sshd.log().matches("Accepted password").count();
    assert_eq!(accepted, 2, "{}", sshd.log());
}

#[tokio::test(flavor = "multi_thread")]
async fn window_change_and_signals_are_forwarded() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    tokio::join!(
        Box::pin(window_change_is_forwarded(&s, &agent)),
        Box::pin(signal_is_forwarded(&s, &agent)),
    );
}

async fn window_change_is_forwarded(s: &Setup, agent: &Agent) {
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    assert!(reply(&mut channel).await);
    // The size, once the target sees another than the one asked for with the
    // pty: once the window change has reached it.
    channel
        .exec(
            true,
            "while [ \"$(stty size)\" = '24 80' ]; do sleep 0.01; done; stty size",
        )
        .await
        .unwrap();
    assert!(reply(&mut channel).await);
    channel.window_change(132, 50, 0, 0).await.unwrap();
    let out = collect(&mut channel).await;
    assert!(
        text(&out.stdout).contains("50 132"),
        "{}",
        text(&out.stdout)
    );
}

async fn signal_is_forwarded(s: &Setup, agent: &Agent) {
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel
        .exec(
            true,
            // Just past `HANG`, so that a failed test leaves no `sleep`
            // behind for long.
            format!(
                "trap 'echo got-term; kill $!; exit 9' TERM; \
                 sleep {} >/dev/null 2>&1 & echo trapped; wait",
                HANG.as_secs() + 1
            ),
        )
        .await
        .unwrap();
    assert!(reply(&mut channel).await);
    // Signalled once the trap is set, which the shell says. The trap ends
    // the `sleep`, which holds none of the session's output either, so
    // that the session ends with the shell.
    let mut seen = Vec::new();
    while !text(&seen).contains("trapped\n") {
        match wait::within_hang("the trap set", channel.wait()).await {
            Some(ChannelMsg::Data { data }) => seen.extend_from_slice(&data),
            Some(_) => {}
            None => panic!("channel closed before the trap was set"),
        }
    }
    channel.signal(Sig::TERM).await.unwrap();
    let out = collect(&mut channel).await;
    assert!(text(&out.stdout).contains("got-term"), "{out:?}");
    assert_eq!(out.exit_status, Some(9), "{out:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarding_and_subsystems_refused() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;

    // -R: remote port forwarding.
    assert!(c.handle.tcpip_forward("127.0.0.1", 0).await.is_err());
    // -L: a direct-tcpip channel, here aimed at the target itself.
    let direct = c
        .handle
        .channel_open_direct_tcpip("127.0.0.1", u32::from(s.sshd.port()), "127.0.0.1", 40000)
        .await;
    assert!(direct.is_err());

    let mut channel = c.handle.channel_open_session().await.unwrap();
    // One session channel per connection.
    assert!(c.handle.channel_open_session().await.is_err());
    // sftp and any other subsystem, X11 and agent forwarding.
    let mut stderr = Vec::new();
    channel.request_subsystem(true, "sftp").await.unwrap();
    assert!(!reply_keeping_stderr(&mut channel, &mut stderr).await);
    channel
        .request_x11(true, false, "MIT-MAGIC-COOKIE-1", "00", 0)
        .await
        .unwrap();
    assert!(!reply_keeping_stderr(&mut channel, &mut stderr).await);
    channel.agent_forward(true).await.unwrap();
    assert!(!reply_keeping_stderr(&mut channel, &mut stderr).await);

    // The session itself is unaffected.
    channel.exec(true, "echo still-ok").await.unwrap();
    assert!(reply_keeping_stderr(&mut channel, &mut stderr).await);
    let out = collect(&mut channel).await;
    assert_eq!(text(&out.stdout), "still-ok\n");
    assert_eq!(out.exit_status, Some(0));
    stderr.extend_from_slice(&out.stderr);
    let stderr = text(&stderr);
    for notice in [
        "warden relay: port forwarding is not allowed",
        "warden relay: subsystems (such as sftp) are not allowed",
        "warden relay: X11 forwarding is not allowed",
        "warden relay: agent forwarding is not allowed",
    ] {
        assert!(stderr.contains(notice), "{notice}: {stderr}");
    }

    // The OpenSSH client reports a refused sftp subsystem.
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let mut cmd = ssh.command(TARGET, &["-s"], &["sftp"]);
    let out = cmd.stdin(Stdio::null()).output().await.unwrap();
    assert_ne!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr).contains("subsystem request failed"),
        "{}",
        text(&out.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn exit_status_propagates() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    // A command killed by a signal reports the signal.
    let killed = async {
        let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
        let mut channel = c.handle.channel_open_session().await.unwrap();
        channel.exec(true, "kill -TERM $$").await.unwrap();
        assert!(reply(&mut channel).await);
        collect(&mut channel).await
    };
    let (exited, killed) = tokio::join!(ssh.run(&["exit", "7"]), killed);
    assert_eq!(exited.status.code(), Some(7), "{}", text(&exited.stderr));
    assert!(matches!(killed.exit_signal, Some(Sig::TERM)), "{killed:?}");
    assert_eq!(killed.exit_status, None, "{killed:?}");

    let ended = await_events(&s.broker, "relay_session_ended", 2).await;
    // Either may have ended first.
    let of_exited: Vec<_> = ended.iter().filter(|e| e["exit_status"] == 7).collect();
    assert_eq!(of_exited.len(), 1, "{ended:?}");
    assert_eq!(of_exited[0]["reason"], "exited");
}

#[tokio::test(flavor = "multi_thread")]
async fn session_audited_start_before_bytes_and_end() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);

    // The log is read while the command runs on the target: the start entry is already
    // there, the end entry is not.
    let dir = tempfile::tempdir().unwrap();
    let (running, go) = (dir.path().join("running"), dir.path().join("go"));
    let command = format!(
        "cat >/dev/null; cd '{}'; touch running; until [ -e go ]; do sleep 0.01; done; echo done",
        dir.path().display()
    );
    let arguments = [command.as_str()];
    let (out, seen) = tokio::join!(ssh.run_as(TARGET, &[], &arguments, b"12345"), async {
        wait::until("the command running", || running.exists()).await;
        let seen = warden_broker::testkit::audit_text(&s.broker.state().pool).await;
        std::fs::write(&go, "").unwrap();
        seen
    });
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let started: Vec<Value> = seen
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["event"].clone())
        .filter(|e| e["type"] == "relay_session_started")
        .collect();
    assert_eq!(started.len(), 1, "{seen}");
    assert_eq!(started[0]["grant_id"], agent.grant_id.as_str());
    assert_eq!(started[0]["target"], TARGET);
    assert_eq!(started[0]["user"], current_user());
    assert_eq!(started[0]["command"], command);
    assert!(!seen.contains("relay_session_ended"), "{seen}");

    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(ended[0]["grant_id"], agent.grant_id.as_str());
    assert_eq!(ended[0]["reason"], "exited");
    assert_eq!(ended[0]["exit_status"], 0);
    assert_eq!(ended[0]["bytes_to_target"], 5);
    assert_eq!(
        ended[0]["bytes_from_target"],
        u64::try_from(out.stdout.len() + out.stderr.len()).unwrap()
    );

    // A shell session is audited without a command, and a long command is
    // cut to 200 characters.
    let long = format!("true {}", "x".repeat(300));
    let (shell, cut) = tokio::join!(
        ssh.run_as(TARGET, &["-tt"], &[], b"exit 0\n"),
        run_here(&s, &agent.key, &long),
    );
    assert_eq!(shell.status.code(), Some(0), "{}", text(&shell.stderr));
    assert_eq!(cut.exit_status, Some(0), "{cut:?}");
    let mut started = await_events(&s.broker, "relay_session_started", 3).await;
    // Either may have started first.
    started[1..].sort_by_key(|event| !event["command"].is_null());
    assert!(started[1]["command"].is_null());
    let cut = started[2]["command"].as_str().unwrap();
    assert_eq!(cut.chars().count(), 201);
    assert!(cut.ends_with('…'));

    // If the start cannot be recorded, as another writer holds the write lock for longer
    // than an append waits, nothing reaches the target. The ends of the sessions before are
    // recorded first: one still to come would wait for the lock as long as usual.
    await_events(&s.broker, "relay_session_ended", 3).await;
    let before = sshd_connections(&s.sshd);
    let holder = warden_broker::testkit::hold_write_lock(&s.broker.state().pool).await;
    let soon = warden_broker::testkit::give_up_on_the_lock_soon();
    let out = run_here(&s, &agent.key, "echo unrecorded").await;
    holder.rollback().await.unwrap();
    drop(soon);
    assert_ne!(out.exit_status, Some(0));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert!(
        text(&out.stderr).contains("warden relay: the session could not be recorded"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(sshd_connections(&s.sshd), before, "{}", s.sshd.log());
}
