//! Tests of the places that a listener keeps for some callers.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::mpsc;

use super::{Accept, ServeLimits, serve};
use crate::test_wait::within_hang;

#[derive(Clone, Copy, PartialEq)]
enum Who {
    Root,
    User,
}

/// A listener whose callers say who they are.
struct Callers(mpsc::UnboundedReceiver<(DuplexStream, Who)>);

impl Accept for Callers {
    type Io = DuplexStream;
    type Peer = Who;

    async fn accept(&mut self) -> io::Result<(DuplexStream, Who)> {
        match self.0.recv().await {
            Some(caller) => Ok(caller),
            None => std::future::pending().await,
        }
    }

    fn is_reserved(peer: &Who) -> bool {
        *peer == Who::Root
    }
}

/// The far side of a served listener.
struct Served(mpsc::UnboundedSender<(DuplexStream, Who)>);

impl Served {
    /// Serve with `limits`, but that no connection of the test ends by being idle.
    fn with(limits: ServeLimits) -> Self {
        let (callers, accepted) = mpsc::unbounded_channel();
        let router = Router::new().route("/ok", get(|| async { "served" }));
        let limits = ServeLimits {
            header_read_timeout: Duration::from_hours(1),
            ..limits
        };
        let never = std::future::pending();
        tokio::spawn(serve("test", Callers(accepted), router, limits, never));
        Self(callers)
    }

    fn connect(&self, who: Who) -> DuplexStream {
        let (near, far) = tokio::io::duplex(4096);
        self.0.send((far, who)).unwrap();
        near
    }

    /// A new connection that was served, and is kept open, or none if it was closed.
    async fn ask(&self, who: Who) -> Option<DuplexStream> {
        let mut stream = self.connect(who);
        // The write fails if the connection is closed already.
        let _ = stream
            .write_all(b"GET /ok HTTP/1.1\r\nHost: test\r\n\r\n")
            .await;
        let mut answer = Vec::new();
        within_hang("an answer or the end", async {
            loop {
                let mut part = [0; 256];
                let read = stream.read(&mut part).await.unwrap_or(0);
                answer.extend_from_slice(&part[..read]);
                if read == 0 || answer.ends_with(b"served") {
                    break;
                }
            }
        })
        .await;
        (!answer.is_empty()).then_some(stream)
    }
}

#[tokio::test]
async fn users_cannot_take_roots_places() {
    let served = Served::with(ServeLimits::CONTROL);
    let idle: Vec<_> = (0..16).map(|_| served.connect(Who::User)).collect();
    assert!(served.ask(Who::User).await.is_none(), "a 17th user");
    let mut roots = Vec::new();
    for place in 1..=4 {
        let root = served.ask(Who::Root).await;
        roots.push(root.unwrap_or_else(|| panic!("root's place {place}")));
    }
    assert!(served.ask(Who::Root).await.is_none(), "a 5th root");
    drop(idle);
}

/// Root's own places stay free for when users hold the others.
#[tokio::test]
async fn root_takes_a_common_place_while_one_is_free() {
    let served = Served::with(ServeLimits {
        max_connections: 1,
        reserved: 1,
        ..ServeLimits::CONTROL
    });
    let first = served.ask(Who::Root).await;
    assert!(first.is_some());
    assert!(served.ask(Who::User).await.is_none());
    assert!(served.ask(Who::Root).await.is_some());
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// How often the log says that the places are taken.
    fn says_full(&self) -> usize {
        let log = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        log.matches("connection cap reached").count()
    }
}

/// Root in one of its own places does not mean that the others are free again.
#[tokio::test]
async fn the_log_says_once_that_the_places_are_taken() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .finish();
    // The test runtime is single-threaded, so the server runs under this subscriber too.
    let _guard = tracing::subscriber::set_default(subscriber);
    let served = Served::with(ServeLimits {
        max_connections: 1,
        reserved: 1,
        ..ServeLimits::CONTROL
    });
    let first = served.ask(Who::User).await.unwrap();
    assert!(served.ask(Who::User).await.is_none());
    assert_eq!(log.says_full(), 1);
    let _root = served.ask(Who::Root).await.unwrap();
    assert!(served.ask(Who::User).await.is_none());
    assert_eq!(log.says_full(), 1);

    drop(first);
    let _next = within_hang("a free place", async {
        loop {
            if let Some(stream) = served.ask(Who::User).await {
                break stream;
            }
        }
    })
    .await;
    assert!(served.ask(Who::User).await.is_none());
    assert_eq!(log.says_full(), 2);
}

/// A listener that keeps no place closes whoever comes once it is full.
#[tokio::test]
async fn the_other_listeners_keep_no_place() {
    assert_eq!(ServeLimits::API.reserved, 0);
    assert_eq!(ServeLimits::APPROVAL.reserved, 0);
    let served = Served::with(ServeLimits {
        max_connections: 1,
        reserved: 0,
        ..ServeLimits::API
    });
    let _first = served.ask(Who::User).await.unwrap();
    assert!(served.ask(Who::Root).await.is_none());
}
