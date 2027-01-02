//! Serving a router on a listener, with a cap on its open connections and a
//! time limit on reading each request's headers.
//!
//! The agent API and the approval UI run in one process and share its file
//! descriptors. Each listener has its own cap, so connections to the agent API
//! cannot use up what the approval UI needs to let the owner decide and
//! revoke. A connection beyond the cap is closed as soon as it is accepted.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tower::Layer as _;

/// Upgraded streams retain their slot and stop with the listener.
#[derive(Clone)]
pub(crate) struct Connection {
    _slot: Arc<tokio::sync::OwnedSemaphorePermit>,
    pub(crate) stopping: watch::Receiver<bool>,
}

/// Most connections the agent API listener holds open at once. Behind
/// Tailscale Serve each request in flight is one connection, and an agent holds
/// at most [`crate::load::MAX_WAITS_PER_AGENT`] long-polls. A few agents stay far
/// below this, but the two caps do not compose for many: 16 agents each at that
/// many waits fill it, and idle keep-alive connections count until the header
/// read timeout closes them. A full listener refuses new connections, so it
/// fails closed, and the approval UI has its own cap. With [`APPROVAL_CONNECTIONS`] and the
/// default relay and proxy limits, the process stays within the usual limit of
/// 1024 open files.
pub const API_CONNECTIONS: usize = 256;

/// Most connections the approval UI listener holds open at once: the owner's
/// browsers need a handful.
pub const APPROVAL_CONNECTIONS: usize = 64;

/// How long a connection may take to send a request's headers, counted from
/// when the broker starts waiting for them, so also how long an idle
/// keep-alive connection is kept. Longer than the 90 s after which Go's HTTP
/// client, as used by reverse proxies such as Tailscale Serve, drops its idle
/// connections, so that the proxy usually drops them first.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Most connections of users that the control socket holds open at once.
const CONTROL_CONNECTIONS: usize = 16;

/// The places on the control socket that only root gets, so that a user's process that holds
/// all the others does not shut it out.
const CONTROL_RESERVED: usize = 4;

/// What a listener accepts: a connection, and who is at its other end.
pub trait Accept: Send {
    /// The connection.
    type Io: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// Who made it. This is put into the extensions of each request.
    type Peer: Clone + Send + Sync + 'static;

    /// Wait for the next connection.
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Io, Self::Peer)>> + Send;

    /// Whether this peer may use the reserved connections.
    fn is_reserved(peer: &Self::Peer) -> bool;
}

impl Accept for TcpListener {
    type Io = TcpStream;
    type Peer = SocketAddr;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        Self::accept(self).await
    }

    fn is_reserved(_peer: &SocketAddr) -> bool {
        false
    }
}

/// How a listener is served.
#[derive(Debug, Clone, Copy)]
pub struct ServeLimits {
    /// Most connections open at once; more are closed when accepted.
    pub max_connections: usize,
    /// Connections beyond those, only for the peers that the listener reserves them for.
    pub reserved: usize,
    /// Longest time to receive a request's headers.
    pub header_read_timeout: Duration,
}

impl ServeLimits {
    /// The agent API listener's limits.
    pub const API: Self = Self {
        max_connections: API_CONNECTIONS,
        reserved: 0,
        header_read_timeout: HEADER_READ_TIMEOUT,
    };

    /// The approval UI listener's limits.
    pub const APPROVAL: Self = Self {
        max_connections: APPROVAL_CONNECTIONS,
        reserved: 0,
        header_read_timeout: HEADER_READ_TIMEOUT,
    };

    /// The limits of the standalone mode's control socket.
    pub(crate) const CONTROL: Self = Self {
        max_connections: CONTROL_CONNECTIONS,
        reserved: CONTROL_RESERVED,
        header_read_timeout: Duration::from_secs(5),
    };
}

/// Serve `router` over HTTP/1 on `listener` within `limits` until `shutdown`
/// completes, then stop accepting, let the open connections finish their
/// requests and return. Dropping the future closes every connection.
///
/// `name` names the listener in logs. A failed accept is logged and
/// accepting goes on.
pub async fn serve<L: Accept>(
    name: &'static str,
    mut listener: L,
    router: Router,
    limits: ServeLimits,
    shutdown: impl Future<Output = ()>,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let reserved = Arc::new(Semaphore::new(limits.reserved));
    let (stop, stopping) = watch::channel(false);
    let mut connections = JoinSet::new();
    // Whether the cap has been logged as reached since the last connection
    // accepted below it: once per episode, not once per connection. One in a
    // reserved place is not below it.
    let mut saturated = false;
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        accept_failed(name, &e).await;
                        continue;
                    }
                };
                let taken = match Arc::clone(&slots).try_acquire_owned() {
                    Ok(slot) => {
                        saturated = false;
                        Ok(slot)
                    }
                    Err(_) if L::is_reserved(&peer) => Arc::clone(&reserved).try_acquire_owned(),
                    Err(full) => Err(full),
                };
                let Ok(slot) = taken else {
                    if !saturated {
                        tracing::warn!(
                            listener = name,
                            max = limits.max_connections,
                            "connection cap reached; closing new connections"
                        );
                        saturated = true;
                    }
                    drop(stream);
                    continue;
                };
                let connection=Connection { _slot: Arc::new(slot), stopping: stopping.clone() };
                let known = axum::Extension(peer).layer(router.clone());
                let service = TowerToHyperService::new(axum::Extension(connection).layer(known));
                let mut stopping = stopping.clone();
                connections.spawn(async move {
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(limits.header_read_timeout);
                    let conn = builder.serve_connection(TokioIo::new(stream), service).with_upgrades();
                    let mut conn = std::pin::pin!(conn);
                    // A connection error only ends that connection.
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = stopping.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    // A send error means no connection is left to tell.
    let _ = stop.send(true);
    while connections.join_next().await.is_some() {}
}

/// After a failed accept: go on at once if only that connection failed;
/// otherwise (out of file descriptors, for one) log it and pause, so the loop
/// does not spin while the condition lasts.
async fn accept_failed(name: &'static str, e: &io::Error) {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return;
    }
    tracing::error!(listener = name, error = %e, "accepting a connection failed");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[cfg(test)]
mod tests;
