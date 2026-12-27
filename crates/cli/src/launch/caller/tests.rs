use std::sync::Arc;

use futures_util::FutureExt as _;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

use super::{Caller, Sent};

/// Unread data can hide the end of the connection, so the end of the tool must be enough.
#[tokio::test]
async fn a_tool_that_ended_has_left_whatever_its_connection_shows() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _open = TcpStream::connect(address).await.unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let (exit, exited) = watch::channel(false);
    let caller = Arc::new(Caller::new(&socket, std::process::id(), exited).unwrap());
    let sent = Sent::default();
    sent.begin(&caller);
    assert!(!caller.left().await.unwrap());
    assert!(caller.gone().now_or_never().is_none());
    assert!(!sent.look().await);
    assert!(sent.left_behind().is_none());

    exit.send_replace(true);
    assert!(caller.left().await.unwrap());
    assert!(caller.gone().now_or_never().is_some());
    // The look that refuses the next call also has the end of the launch name this one.
    assert!(sent.look().await);
    assert!(sent.left_behind().is_some());
}
