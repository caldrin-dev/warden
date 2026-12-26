//! A target that accepts the login, then stops in the middle of a key exchange
//! instead of answering the command. The SSH library handles nothing during a key
//! exchange, not even its own end, so only cutting the connection ends it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::server::{self, Auth, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use warden_broker::policy::RelayCredential;
use warden_broker::testkit::wait;

use super::{
    Setup, TARGET, approved_agent, await_events, key_target, login, nas_pinned, openssh_private,
    random_key,
};

/// Well before the 90 s and more that the relay's keepalives take to give up on a
/// target.
const CUT_WITHIN: Duration = Duration::from_secs(45);

/// What the target sends before it asks for new keys.
const REKEY_AFTER: usize = 64 * 1024;

struct Target {
    /// Raised once the command came: nothing more reaches the target.
    stuck: Arc<AtomicBool>,
}

impl server::Handler for Target {
    type Error = russh::Error;

    fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send {
        std::future::ready(Ok(Auth::Accept))
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    fn exec_request(
        &mut self,
        channel: ChannelId,
        _command: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.stuck.store(true, Ordering::SeqCst);
        std::future::ready(session.data(channel, vec![b'.'; 2 * REKEY_AFTER]))
    }
}

/// Make the relay's target one that gets stuck, for one connection. The first result
/// resolves once the relay has answered the target's request for new keys, the second
/// once the relay's connection to the target is closed.
async fn stuck_target(s: &Setup) -> (oneshot::Receiver<()>, oneshot::Receiver<()>) {
    let host_key = random_key();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut target = nas_pinned(&s.sshd, host_key.public_key().clone());
    target.port = listener.local_addr().unwrap().port();
    s.broker
        .backend
        .set_relay_target(target, RelayCredential::Key(openssh_private(&s.onward)));
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        limits: russh::Limits::new(REKEY_AFTER, 1 << 30, Duration::from_hours(1)),
        ..server::Config::default()
    });
    let (in_exchange_tx, in_exchange) = oneshot::channel();
    let (closed_tx, closed) = oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (mut from_relay, mut to_relay) = socket.into_split();
        let (server_end, relay_end) = tokio::io::duplex(1 << 20);
        let (mut from_server, mut to_server) = tokio::io::split(relay_end);
        let stuck = Arc::new(AtomicBool::new(false));
        let handler = Target {
            stuck: Arc::clone(&stuck),
        };
        tokio::spawn(async move {
            if let Ok(session) = server::run_stream(config, server_end, handler).await {
                let _ = session.await;
            }
        });
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_server, &mut to_relay).await;
            // Kept open: only the relay closes this connection.
            std::future::pending::<()>().await;
        });
        let mut in_exchange_tx = Some(in_exchange_tx);
        let mut buffer = vec![0_u8; 32 * 1024];
        while let Ok(read @ 1..) = from_relay.read(&mut buffer).await {
            if stuck.load(Ordering::SeqCst) {
                if let Some(tx) = in_exchange_tx.take() {
                    let _ = tx.send(());
                }
            } else {
                to_server.write_all(&buffer[..read]).await.unwrap();
            }
        }
        let _ = closed_tx.send(());
    });
    (in_exchange, closed)
}

async fn assert_cut(closed: oneshot::Receiver<()>) {
    tokio::time::timeout(CUT_WITHIN, closed)
        .await
        .expect("the connection to the target is still open")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_while_the_target_starts_the_session_cuts_its_connection() {
    let s = key_target().await;
    let (in_exchange, closed) = stuck_target(&s).await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, "true").await.unwrap();
    wait::within_hang("the key exchange", in_exchange)
        .await
        .unwrap();
    s.broker
        .state()
        .requests
        .revoke_grant(&agent.grant_id, "owner")
        .await
        .unwrap();
    assert_cut(closed).await;
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(ended[0]["reason"], "revoked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_does_not_start_the_session_in_time_is_cut_off() {
    let s = super::key_target_with(&warden_broker::relay::RelayLimits {
        onward_timeout: Duration::from_millis(750),
        ..Default::default()
    })
    .await;
    let (in_exchange, closed) = stuck_target(&s).await;
    let agent = approved_agent(&s.broker, "bot").await;
    let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
    let channel = c.handle.channel_open_session().await.unwrap();
    channel.exec(true, "true").await.unwrap();
    wait::within_hang("the key exchange", in_exchange)
        .await
        .unwrap();
    assert_cut(closed).await;
    let ended = await_events(&s.broker, "relay_session_ended", 1).await;
    assert_eq!(ended[0]["reason"], "target refused the session");
}
