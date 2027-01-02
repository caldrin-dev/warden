//! The live sessions listing, and the limits on sessions and on
//! connections logging in.

use std::time::{Duration, Instant};

use russh::{ChannelMsg, Disconnect};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use warden_broker::relay::{Pace, RelayLimits};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::wait::{self, HANG};

use super::{
    OpenSsh, Setup, TARGET, WATCH_EVERY, approved_agent, assert_each_start_ended, await_events,
    collect, connect, connect_over, events_of, hold_session, key_target, key_target_daily,
    key_target_with, log_in, login, pass_until, random_key, reply, run_here, russh_key, text,
    too_many, without_grant_checks, without_refusal_pause,
};

#[tokio::test(flavor = "multi_thread")]
async fn snapshot_counts_bytes() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, "cat").await.unwrap();
    assert!(reply(&mut channel).await);
    assert_eq!(s.broker.live_relay_bytes().len(), 1);

    channel.data(&b"hello"[..]).await.unwrap();
    let mut echoed = 0;
    while echoed < 5 {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => echoed += data.len(),
            Some(_) => {}
            None => panic!("the session ended before echoing"),
        }
    }
    // The echo was delivered to the agent, so both counts are final.
    assert_eq!(s.broker.live_relay_bytes(), vec![(5, 5)]);

    channel.close().await.unwrap();
    await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(s.broker.live_relay_bytes(), [] as [(u64, u64); 0]);
}

/// What the tests here lower.
#[test]
fn thirty_refused_sessions_a_minute_are_written_one_by_one() {
    assert_eq!(RelayLimits::default().session_refusals_per_minute, 30);
}

/// A session's last activity stays while nothing moves and follows the bytes
/// that move, by the broker's clock.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_tracks_last_activity() {
    let s = key_target_with(&RelayLimits {
        watch_every: WATCH_EVERY,
        ..RelayLimits::default()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, "cat").await.unwrap();
    assert!(reply(&mut channel).await);
    let started = s.broker.clock.now();
    assert_eq!(s.broker.live_relay_last_activity(), vec![started]);

    s.broker.clock.advance(100);
    assert_eq!(s.broker.live_relay_last_activity(), vec![started]);

    channel.data(&b"hello"[..]).await.unwrap();
    // The watchdog notes it at its next check.
    wait::until("the last activity moved", || {
        s.broker.live_relay_last_activity() == vec![started + 100]
    })
    .await;

    channel.close().await.unwrap();
    await_events(&s.broker, "relay_session_ended", 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrency_limits_enforced() {
    let s = key_target_with(&RelayLimits {
        max_sessions: 5,
        ..RelayLimits::default()
    })
    .await;
    let (a, b) = tokio::join!(
        approved_agent(&s.broker, "a"),
        approved_agent(&s.broker, "b"),
    );

    // 4 sessions per grant.
    let session = || hold_session(&s, &a.key);
    let (first, second, third, fourth) = tokio::join!(session(), session(), session(), session());
    let mut held = vec![first, second, third, fourth];
    let ssh_a = OpenSsh::new(&s.broker, s.relay, &a.key);
    // 5 overall (configured): a gets no fifth, whoever has it, and b gets one, then none.
    let fifth = ["true"];
    let (refused, of_b) = tokio::join!(ssh_a.run(&fifth), hold_session(&s, &b.key));
    too_many(&refused, "warden relay: too many sessions for this grant");
    held.push(of_b);
    let ssh_b = OpenSsh::new(&s.broker, s.relay, &b.key);
    too_many(
        &ssh_b.run(&["true"]).await,
        "warden relay: too many relay sessions",
    );
    let refused = await_events(&s.broker, "relay_session_refused", 2).await;
    for (event, agent, reason) in [
        (&refused[0], &a, "session limit of the grant"),
        (&refused[1], &b, "session limit of the relay"),
    ] {
        assert_eq!(event["grant_id"], agent.grant_id.as_str());
        assert_eq!(event["reason"], reason);
    }

    // Ending a session frees its place.
    let (c, channel) = held.remove(0);
    drop(channel);
    c.handle
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    let deadline = Instant::now() + HANG;
    loop {
        let out = ssh_b.run(&["echo", "ok"]).await;
        if out.status.success() {
            assert_eq!(text(&out.stdout), "ok\n");
            break;
        }
        assert!(Instant::now() < deadline, "{}", text(&out.stderr));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(held);
}

#[tokio::test]
async fn unauthenticated_connections_limited_and_timed_out() {
    const LOGIN: Duration = Duration::from_secs(10);
    let s = key_target_with(&RelayLimits {
        max_unauthenticated_per_ip: 2,
        auth_timeout: LOGIN,
        goodbye_wait: Duration::from_millis(50),
        ..without_grant_checks()
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;

    // Two stalled connections take this address's pre-login places: one
    // says nothing, the other stops after the version exchange.
    let began = tokio::time::Instant::now();
    let mut silent = Vec::new();
    for version in [None, Some(b"SSH-2.0-stalled\r\n")] {
        let mut conn = TcpStream::connect(s.relay).await.unwrap();
        let mut banner = [0_u8; 8];
        conn.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-");
        if let Some(version) = version {
            conn.write_all(version).await.unwrap();
        }
        silent.push(conn);
    }
    // A third is closed at once, without a banner.
    let mut third = TcpStream::connect(s.relay).await.unwrap();
    let mut buf = [0_u8; 64];
    // Closed with nothing read: a connection let in, at once or once a place
    // is free, would read the banner.
    let n = wait::within_hang("the third connection closed", third.read(&mut buf))
        .await
        .unwrap_or(0);
    assert_eq!(n, 0);

    // The stalled ones are cut off after the login timeout and the goodbye
    // wait, and not before ...
    let mut closing = tokio::task::JoinSet::new();
    for mut conn in silent {
        closing.spawn(async move { conn.read_to_end(&mut Vec::new()).await.ok() });
    }
    let mut closed = 0;
    pass_until("closed after the login timeout", LOGIN, || {
        closed += usize::from(closing.try_join_next().is_some());
        assert!(closed == 0 || began.elapsed() >= LOGIN);
        closed == 2
    })
    .await;
    // ... which frees their places.
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let mut channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, "echo ok").await.unwrap();
    assert!(reply(&mut channel).await);
    assert_eq!(text(&collect(&mut channel).await.stdout), "ok\n");
}

/// The default limits, with one connection that does not log in at once from an address
/// and then one every `every`.
fn paced(every: Duration) -> RelayLimits {
    RelayLimits {
        unauthenticated_pace_per_ip: Pace { burst: 1, every },
        ..RelayLimits::default()
    }
}

/// A connection that had its turn (the relay sent its banner) and leaves without
/// logging in.
async fn leave_without_login(relay: std::net::SocketAddr) {
    let mut conn = TcpStream::connect(relay).await.unwrap();
    let mut banner = [0_u8; 8];
    wait::within_hang("the relay's banner", conn.read_exact(&mut banner))
        .await
        .unwrap();
    assert_eq!(&banner, b"SSH-2.0-");
}

/// Were a login to count, the second would wait for an hour.
#[tokio::test(flavor = "multi_thread")]
async fn logins_do_not_count_towards_the_pace() {
    let s = key_target_with(&paced(Duration::from_hours(1))).await;
    let agent = approved_agent(&s.broker, "bot").await;
    for _ in 0..3 {
        let logging_in = login(&s.broker, s.relay, TARGET, &agent.key);
        drop(wait::within_hang("a login", logging_in).await);
    }
}

/// A login after the wait for its turn has the whole login timeout, here shorter than
/// the wait.
#[tokio::test]
async fn a_login_that_waited_for_its_turn_is_not_timed_out() {
    let every = Duration::from_secs(4);
    let s = key_target_with(&RelayLimits {
        auth_timeout: Duration::from_secs(3),
        grant_check_every: Duration::from_hours(1),
        ..paced(every)
    })
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let began = tokio::time::Instant::now();
    leave_without_login(s.relay).await;
    let socket = TcpStream::connect(s.relay).await.unwrap();
    // The relay sends its banner at the turn of a connection, and nothing before.
    let turn = tokio::spawn(async move {
        assert_eq!(socket.peek(&mut [0]).await.unwrap(), 1);
        (socket, began.elapsed())
    });
    pass_until("its turn", every, || turn.is_finished()).await;
    let (socket, waited) = turn.await.unwrap();
    assert!(waited >= every, "had its turn after {waited:?}");
    let c = connect_over(&s.broker, socket).await;
    log_in(c, TARGET, &agent.key).await;
}

/// Connections that wait for their turn neither hold up a stopping relay nor get the
/// SSH library's attention.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_connections_that_wait_for_their_turn() {
    let s = key_target_with(&paced(Duration::from_hours(1))).await;
    leave_without_login(s.relay).await;
    let mut waiting = TcpStream::connect(s.relay).await.unwrap();
    waiting.write_all(b"SSH-2.0-waiting\r\n").await.unwrap();
    wait::within_hang("the relay stopped", s.broker.stop_relay()).await;
    let mut read = Vec::new();
    // Closed or reset, without a banner.
    let _ = wait::within_hang("the connection closed", waiting.read_to_end(&mut read)).await;
    assert_eq!(text(&read), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_live_sessions_audited() {
    let s = key_target().await;
    let agent = approved_agent(&s.broker, "bot").await;
    let (_c, mut channel) = hold_session(&s, &agent.key).await;
    s.broker.stop_relay().await;
    let out = collect(&mut channel).await;
    assert_eq!(out.exit_status, None);
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(ended[0]["reason"], "relay shutting down");
    assert_each_start_ended(&s.broker).await;
}

const SESSION_LIMIT_MESSAGE: &str =
    "this grant reached its daily limit of sessions; new sessions fail until 00:00 UTC";

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_grant_stops_at_its_daily_session_limit_and_the_owner_hears_once() {
    let s = key_target_daily(2, &RelayLimits::default()).await;
    // A grant of its own, made a minute before a UTC midnight: it lasts past the
    // start of the next day, which its window could not otherwise reach.
    let now = s.broker.clock.now();
    s.broker.clock.advance(86_400 - 60 - now.rem_euclid(86_400));
    let (agent, other) = tokio::join!(
        approved_agent(&s.broker, "late"),
        approved_agent(&s.broker, "other"),
    );
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    let two_sessions = async || {
        let (one, two) = tokio::join!(
            run_here(&s, &agent.key, "echo ok"),
            run_here(&s, &agent.key, "echo ok"),
        );
        for out in [one, two] {
            assert_eq!(text(&out.stdout), "ok\n", "{}", text(&out.stderr));
        }
    };
    let refused_here = async || {
        let out = run_here(&s, &agent.key, "echo ok").await;
        assert_eq!(out.exit_status, Some(255), "{out:?}");
    };
    two_sessions().await;

    let out = ssh.run(&["echo", "ok"]).await;
    assert_ne!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr).contains(SESSION_LIMIT_MESSAGE),
        "{}",
        text(&out.stderr)
    );
    let bell = s.broker.capture.next().await;
    assert_eq!(bell.title, "warden: late reached its relay session limit");
    assert!(
        bell.message.contains("It opened 2 sessions to nas today"),
        "{}",
        bell.message
    );
    refused_here().await;
    let reached = await_events(&s.broker, "relay_session_limit_reached", 1).await;
    assert_eq!(reached.len(), 1, "once a day");
    assert_eq!(reached[0]["grant_id"], agent.grant_id.as_str());
    assert_eq!(reached[0]["limit"], 2);
    // Refused sessions are in the log, and none of them started.
    assert_eq!(events_of(&s.broker, "relay_session_started").await.len(), 2);
    let refused = events_of(&s.broker, "relay_session_refused").await;
    assert_eq!(refused.len(), 2);
    assert_eq!(refused[0]["reason"], "daily_limit");

    // Per grant: another agent's sessions go on.
    let theirs = run_here(&s, &other.key, "echo ok").await;
    assert_eq!(text(&theirs.stdout), "ok\n", "{}", text(&theirs.stderr));

    // The next UTC day starts again, and can be told about again.
    s.broker.clock.advance(120);
    two_sessions().await;
    refused_here().await;
    await_events(&s.broker, "relay_session_limit_reached", 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_sessions_at_the_daily_limit_pass_exactly_the_limit() {
    let s = key_target_daily(
        3,
        &RelayLimits {
            max_sessions_per_grant: 8,
            ..RelayLimits::default()
        },
    )
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let session = || run_here(&s, &agent.key, "echo ok");
    let outs = tokio::join!(session(), session(), session(), session(), session());
    let outs = [outs.0, outs.1, outs.2, outs.3, outs.4];
    let ok = outs.iter().filter(|o| text(&o.stdout) == "ok\n").count();
    assert_eq!(ok, 3);
    assert_eq!(events_of(&s.broker, "relay_session_started").await.len(), 3);
    let refused = events_of(&s.broker, "relay_session_refused").await;
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().all(|e| e["reason"] == "daily_limit"));
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_sessions_beyond_the_allowance_are_counted() {
    const WRITTEN: u32 = 5;
    // Seven at a time, which the other limits must not refuse.
    let s = key_target_daily(
        1,
        &RelayLimits {
            max_sessions_per_grant: 16,
            max_unauthenticated_per_ip: 10,
            session_refusals_per_minute: WRITTEN,
            ..RelayLimits::default()
        },
    )
    .await;
    let agent = approved_agent(&s.broker, "bot").await;
    let out = run_here(&s, &agent.key, "echo ok").await;
    assert_eq!(text(&out.stdout), "ok\n", "{}", text(&out.stderr));
    let refused = async |s: &Setup| {
        let out = run_here(s, &agent.key, "echo ok").await;
        assert_eq!(out.exit_status, Some(255), "{out:?}");
    };
    tokio::join!(
        refused(&s),
        refused(&s),
        refused(&s),
        refused(&s),
        refused(&s),
        refused(&s),
        refused(&s),
    );
    assert_eq!(
        events_of(&s.broker, "relay_session_refused").await.len(),
        usize::try_from(WRITTEN).unwrap()
    );
    assert_eq!(
        events_of(&s.broker, "relay_sessions_refused_held").await,
        [] as [serde_json::Value; 0]
    );
    s.broker.state().requests.flush_refusals(true).await;
    let held = events_of(&s.broker, "relay_sessions_refused_held").await;
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0]["grant_id"], agent.grant_id.as_str());
    assert_eq!(held[0]["count"], 7 - WRITTEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_logins_from_one_address_are_counted_beyond_five_a_minute() {
    let s = key_target_with(&without_refusal_pause()).await;
    for _ in 0..7 {
        let mut c = connect(&s.broker, s.relay).await;
        let auth = c
            .handle
            .authenticate_publickey(TARGET, russh_key(&random_key()))
            .await
            .unwrap();
        assert!(!matches!(auth, russh::client::AuthResult::Success));
        c.handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await
            .unwrap();
    }
    // Stopping the relay returns once every connection has ended and is
    // recorded or held.
    wait::within_hang("the relay stopping", s.broker.stop_relay()).await;
    assert_eq!(events_of(&s.broker, "relay_login_refused").await.len(), 5);
    assert_eq!(
        events_of(&s.broker, "relay_logins_refused_held").await,
        [] as [serde_json::Value; 0]
    );
    s.broker.state().requests.flush_refusals(true).await;
    let held = events_of(&s.broker, "relay_logins_refused_held").await;
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0]["peers"], 1);
    assert_eq!(held[0]["connections"], 2);
    assert_eq!(held[0]["attempts"], 2);
}
