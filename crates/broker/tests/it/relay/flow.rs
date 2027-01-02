//! Data through a session: large transfers, slow and wedged readers, an
//! agent that leaves or stays, and each session ended exactly once.

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use russh::ChannelMsg;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use warden_broker::policy::RelayCredential;
use warden_broker::relay::RelayLimits;
use warden_broker::testkit::wait::{self, HANG};

use super::{
    Agent, OpenSsh, Setup, TARGET, WATCH_EVERY, approved_agent, assert_each_start_ended,
    audit_events, await_events, collect, connect_with_window, events_of, key_target,
    key_target_with, log_in, login, nas, nas_pinned, openssh_private, pass_until, random_key,
    reply, run_here, small_buffers, text, too_many, without_grant_checks,
};

/// The default limits for a session that stops making progress: with small buffers, which
/// are soon full, and frequent checks. A connection that is held up takes no close and no
/// goodbye, so it is cut after that wait: 30 ms here instead of 2 s.
fn soon_held() -> RelayLimits {
    RelayLimits {
        close_wait: Duration::from_millis(30),
        goodbye_wait: Duration::from_millis(30),
        watch_every: WATCH_EVERY,
        buffers: small_buffers(),
        ..RelayLimits::default()
    }
}

/// Send `payload` through `cat` with OpenSSH, and expect it back.
async fn echo_with_openssh(s: &Setup, agent: &Agent, payload: &[u8]) {
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let out = ssh.run_as(TARGET, &[], &["cat"], payload).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(out.stdout.len(), payload.len());
    // Not `assert_eq`, which would print both.
    assert!(out.stdout == payload, "other bytes came back");
}

/// The same from this process, with a window of 64 KiB instead of OpenSSH's 2 MiB.
async fn echo_from_here(s: &Setup, agent: &Agent, payload: &[u8]) {
    let socket = TcpStream::connect(s.relay).await.unwrap();
    let c = connect_with_window(&s.broker, socket, 64 * 1024).await;
    let c = log_in(c, TARGET, &agent.key).await;
    let channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, "cat").await.unwrap();
    let (mut output, input) = channel.split();
    let send = async {
        input.data(payload).await.unwrap();
        input.eof().await.unwrap();
    };
    let receive = async {
        let (mut stdout, mut status) = (Vec::with_capacity(payload.len()), None);
        while let Some(msg) = output.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
        (stdout, status)
    };
    let echoed = async { tokio::join!(send, receive).1 };
    let (stdout, status) = wait::within_hang("the echo", echoed).await;
    assert_eq!((stdout.len(), status), (payload.len(), Some(0)));
    assert!(stdout == payload, "other bytes came back");
}

#[tokio::test(flavor = "multi_thread")]
async fn large_transfers_both_ways() {
    const MIB: usize = 1024 * 1024;
    // All eight log in at once, from one address.
    let s = key_target_with(&RelayLimits {
        max_unauthenticated_per_ip: 10,
        buffers: small_buffers(),
        ..RelayLimits::default()
    })
    .await;
    let agents: [Agent; 2] = tokio::join!(
        approved_agent(&s.broker, "bot"),
        approved_agent(&s.broker, "other"),
    )
    .into();
    // Eight sessions at once (four per grant), each sending incompressible bytes
    // up through `cat` and reading them back: both directions of every session
    // run against full windows and queues at the same time, which is when the two
    // connections could stall each other. One that fits whole into the windows,
    // queues and pipes on the way could not stall. The relay holds 0.44 MiB (its
    // two windows and two queues) and OpenSSH 2 MiB at each end, so a session of
    // OpenSSH's client sends 5 MiB. One is enough for each grant: the others have
    // a client with a small window, and send 3.5 MiB. How large the queue of output
    // must be by default is a unit test of the relay's loop.
    let sizes = [5 * MIB, 7 * MIB / 2, 7 * MIB / 2, 7 * MIB / 2];
    let mut random = vec![0_u8; 5 * MIB + 8];
    getrandom::fill(&mut random).unwrap();
    let session = async |i: usize| {
        let agent = &agents[i % 2];
        // From a place of its own, so that bytes of another session would be seen.
        let payload = &random[i..i + sizes[i / 2]];
        if i < 2 {
            echo_with_openssh(&s, agent, payload).await;
        } else {
            echo_from_here(&s, agent, payload).await;
        }
    };
    tokio::join!(
        session(0),
        session(1),
        session(2),
        session(3),
        session(4),
        session(5),
        session(6),
        session(7),
    );
    let mut moved = Vec::new();
    for ended in await_events(&s.broker, "relay_session_ended", 8).await {
        assert_eq!(ended["reason"], "exited");
        assert_eq!(ended["bytes_to_target"], ended["bytes_from_target"]);
        moved.push(usize::try_from(ended["bytes_to_target"].as_u64().unwrap()).unwrap());
    }
    moved.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(moved, [0, 1, 2, 3, 4, 5, 6, 7].map(|i| sizes[i / 2]));
    assert_each_start_ended(&s.broker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_agent_gets_the_end_of_its_output() {
    const SIZE: usize = 1024 * 1024;
    // Far below the default wedge timeout, for a short pause past it below.
    const WEDGE: Duration = Duration::from_millis(20);
    let s = key_target_with(&RelayLimits {
        wedge_timeout: WEDGE,
        watch_every: WATCH_EVERY,
        ..RelayLimits::default()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    // Less than the client's window: the relay hands all of it over, with
    // the exit status and the close, and its session is over. The agent
    // takes its output only well after that, as over a slow link or with a
    // busy reader.
    let child = ssh
        .command(TARGET, &[], &["head", "-c", &SIZE.to_string(), "/dev/zero"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(ended[0]["reason"], "exited", "{ended:?}");
    // The agent being late is what is tested, so this is a pause and not a
    // wait on a condition: there is nothing for it to wait for. A relay that
    // hung up once the session was over would do so at once, well within it.
    // Twice the wedge timeout, so the pause is clearly past it.
    tokio::time::sleep(WEDGE.saturating_mul(2)).await;

    // It still gets every byte and the exit status, not a hang-up.
    let out = wait::within_hang("ssh finished", child.wait_with_output())
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(out.stdout.len(), SIZE);
    assert_each_start_ended(&s.broker).await;
}

#[tokio::test]
async fn agent_that_stays_after_its_session_is_hung_up() {
    const STALL: Duration = Duration::from_secs(10);
    let s = key_target_with(&RelayLimits {
        stall_timeout: STALL,
        max_sessions_per_grant: 1,
        ..without_grant_checks()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    // The session is over after this, and the agent's time to leave starts.
    let starting = tokio::time::Instant::now();
    channel.exec(true, "echo ok").await.unwrap();
    assert!(reply(&mut channel).await);
    let out = collect(&mut channel).await;
    assert_eq!(
        (text(&out.stdout).as_str(), out.exit_status),
        ("ok\n", Some(0))
    );
    await_events(&s.broker, "relay_session_ended", 1).await;

    // The session is over but the agent stays: until it is hung up, it
    // keeps its place.
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    too_many(
        &ssh.run(&["true"]).await,
        "warden relay: too many sessions for this grant",
    );
    pass_until("the relay hung up", STALL, || c.handle.is_closed()).await;
    assert!(starting.elapsed() >= STALL, "{:?}", starting.elapsed());
    let deadline = Instant::now() + HANG;
    loop {
        let out = ssh.run(&["echo", "ok"]).await;
        if out.status.success() {
            assert_eq!(text(&out.stdout), "ok\n");
            break;
        }
        assert!(Instant::now() < deadline, "{}", text(&out.stderr));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_each_start_ended(&s.broker).await;
}

/// How much input an agent has got rid of so far, in MiB.
struct Fed(Arc<AtomicUsize>);

impl Fed {
    fn mib(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// An agent running `cat` on the target that feeds it input and never reads
/// the output (see [`feed_until_held`]).
async fn wedge(
    s: &Setup,
    ssh: &OpenSsh,
) -> (tokio::process::Child, tokio::process::ChildStdout, Fed) {
    feed_until_held(s, ssh, &["cat"]).await
}

/// An agent running `remote` on the target that never reads the output and
/// goes on feeding input, up to 96 MiB, until its input stops being accepted
/// or `ssh` is gone. Returns the ssh child, its unread stdout and what it fed.
///
/// A pause in the feed proves nothing: `ssh` takes nothing beyond its stdin
/// pipe until it has logged in, however long that takes, and less than a
/// window of input would all reach it, leaving no data held anywhere. So the
/// feed runs by itself, whatever this returns, and the data ends up held.
/// This returns once much of the input has reached the target and then, for 50 ms,
/// nothing moves: no input is taken from the agent, and no byte is delivered
/// either way. That is usually the input being held; a test must wait for what
/// follows from that, not assume it has happened.
async fn feed_until_held(
    s: &Setup,
    ssh: &OpenSsh,
    remote: &[&str],
) -> (tokio::process::Child, tokio::process::ChildStdout, Fed) {
    let mut child = ssh
        .command(TARGET, &[], remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let fed = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let fed = Arc::clone(&fed);
        async move {
            let chunk = vec![0_u8; 1 << 20];
            while fed.load(Ordering::Acquire) < 96 {
                if input.write_all(&chunk).await.is_err() {
                    return;
                }
                fed.fetch_add(1, Ordering::AcqRel);
            }
            // Stdin stays open, as a stuck agent's would.
            std::future::pending::<()>().await;
        }
    });
    let deadline = Instant::now() + HANG;
    let (mut seen, mut since) = ((0, Vec::new()), Instant::now());
    while !feeder.is_finished() {
        let now = (fed.load(Ordering::Acquire), s.broker.live_relay_bytes());
        // An OpenSSH target takes 2 MiB before it holds back what it does not read.
        let reached = now.1.iter().any(|(to_target, _)| *to_target >= 1 << 20);
        if now != seen || !reached {
            (seen, since) = (now, Instant::now());
        } else if since.elapsed() >= Duration::from_millis(50) {
            break;
        }
        assert!(Instant::now() < deadline, "the agent never got to feed");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    (child, stdout, Fed(fed))
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_disconnect_ends_wedged_session() {
    let s = key_target_with(&RelayLimits {
        agent_left_grace: Duration::from_millis(20),
        ..soon_held()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let (mut child, stdout, _) = wedge(&s, &ssh).await;
    child.kill().await.unwrap();
    drop(stdout);
    let gone = Instant::now();
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    // Either the agent leaving or the wedge itself ends the session (the
    // wedge may have done so already).
    let reason = ended[0]["reason"].as_str().unwrap();
    assert!(
        reason == "client closed" || reason == "flow control: both directions held up",
        "{reason} after {:?}",
        gone.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_disconnect_with_stalled_target_ends_quickly() {
    // The default limits of the watchdog: a stall would take 60 s, and with
    // nothing coming back from the target a wedge is never seen.
    let s = key_target_with(&RelayLimits {
        agent_left_grace: Duration::from_millis(20),
        ..soon_held()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    // The command ignores stdin: the agent's input fills the target's
    // window, the relay's queue and the agent's window, and stops there.
    let (mut child, stdout, fed) = feed_until_held(&s, &ssh, &[&s.sshd.hold_command()]).await;
    assert!(fed.mib() < 32, "{} MiB accepted", fed.mib());
    // Still running: nothing but the agent leaving ends it, which the reason
    // below shows.
    assert!(
        events_of(&s.broker, "relay_session_ended").await.is_empty(),
        "{:?}",
        audit_events(&s.broker).await
    );
    child.kill().await.unwrap();
    drop(stdout);
    let gone = Instant::now();
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(
        ended[0]["reason"],
        "client closed",
        "after {:?}",
        gone.elapsed()
    );
    assert_each_start_ended(&s.broker).await;
    assert_eq!(events_of(&s.broker, "relay_session_ended").await.len(), 1);
}

/// A session whose input has been held for longer than the agent-left
/// grace, ended by the relay with `end`: the reason on record is the one the
/// relay gave, not the agent leaving because the relay cut it.
async fn held_session_ended_by_relay(end: impl AsyncFnOnce(&Setup, &Agent), reason: &str) {
    // Far below the default, for a short pause past it below.
    const GRACE: Duration = Duration::from_millis(20);
    let s = key_target_with(&RelayLimits {
        agent_left_grace: GRACE,
        ..soon_held()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let (_child, _stdout, fed) = feed_until_held(&s, &ssh, &[&s.sshd.hold_command()]).await;
    assert!(fed.mib() < 32, "{} MiB accepted", fed.mib());
    // Held for longer than the grace is the case tested, so this is a pause
    // and not a wait on a condition.
    tokio::time::sleep(GRACE.saturating_mul(2)).await;
    assert!(
        events_of(&s.broker, "relay_session_ended").await.is_empty(),
        "{:?}",
        audit_events(&s.broker).await
    );
    end(&s, &agent).await;
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(
        ended[0]["reason"],
        reason,
        "{:?}",
        audit_events(&s.broker).await
    );
    wait::within_hang("the relay stopping", s.broker.stop_relay()).await;
    assert_eq!(events_of(&s.broker, "relay_session_ended").await.len(), 1);
    assert_each_start_ended(&s.broker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_relay_wins_over_the_agent_leaving() {
    held_session_ended_by_relay(
        async |s, _| {
            wait::within_hang("the relay stopping", s.broker.stop_relay()).await;
        },
        "relay shutting down",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_wins_over_the_agent_leaving() {
    held_session_ended_by_relay(
        async |s, agent| {
            s.broker
                .state()
                .requests
                .revoke_grant(&agent.grant_id, "owner")
                .await
                .unwrap();
        },
        "revoked",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_relay_completes_with_wedged_session() {
    // The wedge is left in place (no wedge timeout) for the stop to meet.
    let s = key_target_with(&RelayLimits {
        wedge_timeout: Duration::from_secs(600),
        ..soon_held()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let (_child, _stdout, _) = wedge(&s, &ssh).await;
    wait::within_hang("the relay stopping", s.broker.stop_relay()).await;
    let ended = events_of(&s.broker, "relay_session_ended").await;
    assert_eq!(ended.len(), 1, "{:?}", audit_events(&s.broker).await);
    assert_eq!(ended[0]["reason"], "relay shutting down");
    assert_each_start_ended(&s.broker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_not_reading_output_ends_session() {
    // The wedge watchdog is kept out of the way: this is the stall rule. The agent
    // sends no input, so only its output can stall, however slow the target is.
    let s = key_target_with(&RelayLimits {
        stall_timeout: Duration::from_millis(50),
        wedge_timeout: Duration::from_secs(600),
        ..soon_held()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let mut child = ssh
        .command(TARGET, &[], &["cat", "/dev/zero"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Both stay open and unused, as a stuck agent's would.
    let _input = child.stdin.take().unwrap();
    let _stdout = child.stdout.take().unwrap();
    // The stuck output ends the session, while the agent is still there.
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(
        ended[0]["reason"], "flow control: output to the agent not drained",
        "{}",
        ended[0]
    );
    // And the agent's connection is closed.
    let status = wait::within_hang("ssh exited", child.wait()).await.unwrap();
    assert!(!status.success());
    assert_each_start_ended(&s.broker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_feeding_input_and_not_reading_output_is_held_back() {
    // `cat` stops reading once its output is held, so the output usually stalls
    // first. On a busy machine the target can also stop reading for the timeout
    // before that, which is a stalled input. Which of two stalls is reported when the
    // output is held first is a unit test of the watchdog.
    let s = key_target_with(&RelayLimits {
        stall_timeout: Duration::from_millis(50),
        wedge_timeout: Duration::from_secs(600),
        ..soon_held()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let (mut child, _stdout, fed) = wedge(&s, &ssh).await;
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert!(
        [
            "flow control: output to the agent not drained",
            "flow control: input to the target not drained",
        ]
        .contains(&ended[0]["reason"].as_str().unwrap()),
        "{}",
        ended[0]
    );
    // The agent's input was held back by its window once the queues were
    // full: well short of the 96 MiB it tried to send. What it got rid of
    // sat in the relay's two queues (2 MiB and 8 MiB), the SSH windows and
    // socket buffers on both connections, and `cat`.
    assert!(fed.mib() < 32, "{} MiB accepted", fed.mib());
    // And the agent's connection is closed.
    let status = wait::within_hang("ssh exited", child.wait()).await.unwrap();
    assert!(!status.success());
    assert_each_start_ended(&s.broker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pty_full_environment_and_window_changes_fit_before_start() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    assert!(reply(&mut channel).await);
    // The most variables the relay passes on (16), each answered.
    for i in 0..16 {
        channel
            .set_env(true, format!("LC_V{}", char::from(b'A' + i)), "C")
            .await
            .unwrap();
        assert!(reply(&mut channel).await, "variable {i}");
    }
    // A 17th is refused, but the session goes on.
    channel.set_env(true, "LANG", "C").await.unwrap();
    assert!(!reply(&mut channel).await);
    for cols in [90, 100, 110, 120, 132] {
        channel.window_change(cols, 40, 0, 0).await.unwrap();
    }
    channel.exec(true, "stty size").await.unwrap();
    assert!(reply(&mut channel).await);
    let out = collect(&mut channel).await;
    assert!(text(&out.stdout).contains("40 132"), "{out:?}");
    assert_eq!(out.exit_status, Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_started_session_has_exactly_one_end() {
    let s = key_target_with(&RelayLimits {
        stall_timeout: Duration::from_millis(100),
        ..soon_held()
    })
    .await;
    let (agent, last) = tokio::join!(
        approved_agent(&s.broker, "bot"),
        approved_agent(&s.broker, "last"),
    );
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    // A command that exits, one killed by a signal, a session the agent
    // leaves mid-way, one that stalls, a refused onward login, a host key
    // mismatch, and one the relay stops in the middle of. That one has a grant
    // of its own, as the first four are all that one grant may have at once.
    // Kept, as its files go with it, which `ssh` reads once it runs.
    let last = OpenSsh::new(&s.broker, s.relay, &last.key);
    let mut held = last
        .command(TARGET, &[], &[&s.sshd.hold_command()])
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let leaves = async {
        let mut leaving = ssh
            .command(TARGET, &[], &[&s.sshd.hold_command()])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        await_events(&s.broker, "relay_session_started", 5).await;
        leaving.kill().await.unwrap();
    };
    let (_, _, (), (mut stalled, _stdout, _)) = tokio::join!(
        run_here(&s, &agent.key, "echo ok"),
        run_here(&s, &agent.key, "kill -TERM $$"),
        leaves,
        wedge(&s, &ssh),
    );
    await_events(&s.broker, "relay_session_ended", 4).await;
    stalled.kill().await.unwrap();
    s.broker.backend.set_relay_target(
        nas(&s.sshd),
        RelayCredential::Key(openssh_private(&random_key())),
    );
    run_here(&s, &agent.key, "true").await;
    // A host key mismatch needs a grant approved for the wrong pin: one
    // whose pin changed since approval is refused before connecting.
    s.broker.backend.set_relay_target(
        nas_pinned(&s.sshd, random_key().public_key().clone()),
        RelayCredential::Key(openssh_private(&s.onward)),
    );
    let mispinned = approved_agent(&s.broker, "other").await;
    run_here(&s, &mispinned.key, "true").await;
    await_events(&s.broker, "relay_session_ended", 6).await;
    assert_eq!(s.broker.live_relay_bytes().len(), 1, "one left to stop");
    s.broker.stop_relay().await;
    let _ = held.kill().await;
    assert_each_start_ended(&s.broker).await;
    assert_eq!(events_of(&s.broker, "relay_session_ended").await.len(), 7);
}
