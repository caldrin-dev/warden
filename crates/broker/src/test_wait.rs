//! Waiting in tests on a condition rather than for a fixed time.
//!
//! A test waits for what must happen, and returns as soon as it has. The only
//! time limit is [`HANG`], a guard against a test that would otherwise hang
//! forever: it is far longer than anything should take, even on a machine busy
//! with other builds, so reaching it means the awaited thing never happens.

use std::future::Future;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Longest a test waits for something that must happen before it fails.
pub const HANG: Duration = Duration::from_secs(120);

/// How often [`until`] checks its condition.
const POLL: Duration = Duration::from_millis(2);

/// Lab.
pub static LAB_FAULT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Lab: socket buffers of the sshd's side, and of the relay's side to agents.
pub static LAB_S: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Lab.
pub static LAB_R: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Lab: a listener whose connections have small buffers, if `of` says so.
pub fn lab_listener(of: &std::sync::atomic::AtomicU32) -> tokio::net::TcpListener {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    let n = of.load(std::sync::atomic::Ordering::SeqCst);
    if n > 0 { s.set_recv_buffer_size(n).unwrap(); s.set_send_buffer_size(n).unwrap(); }
    s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    s.listen(128).unwrap()
}

/// Wait until `done` holds, checking it every few milliseconds.
///
/// # Panics
/// If it still does not hold after [`HANG`], with `what` in the message.
pub async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(HANG, async {
        while !done() {
            tokio::time::sleep(POLL).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "never happened within {HANG:?}: {what}");
}

/// Wait for `future` to finish and return its output.
///
/// # Panics
/// If it has not finished after [`HANG`], with `what` in the message.
pub async fn within_hang<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(HANG, future)
        .await
        .unwrap_or_else(|_elapsed| panic!("did not finish within {HANG:?}: {what}"))
}

/// Let `time` pass at once for every timer of this runtime: whoever has waited since before
/// this call, for no longer than `time`, has given up when this returns. The limits that the
/// database sets itself go on as they were. Call it once what must run into its limit hangs,
/// and nothing else is under way that has one: that would run into it too.
///
/// # Panics
/// On a runtime with several threads, whose time cannot be moved.
#[cfg(feature = "testkit")]
pub async fn pass(time: Duration) {
    tokio::time::pause();
    // Timers have a resolution of a millisecond.
    tokio::time::advance(time + Duration::from_millis(2)).await;
    tokio::time::resume();
    // Each lets every task that is ready run: those whose timer is over, then whoever waited
    // for them.
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
}

/// Wait until a server accepts connections on the Unix socket at `path`. The
/// path alone is not enough: it appears at `bind`, before `listen`, and a
/// connection made in between is refused.
///
/// # Panics
/// If none does within [`HANG`], with `what` in the message.
pub async fn for_listener(what: &str, path: &Path) {
    until(what, || UnixStream::connect(path).is_ok()).await;
}

#[cfg(test)]
mod tests {
    use std::future::{Future as _, poll_fn};
    use std::os::unix::net::UnixListener;
    use std::pin::pin;
    use std::task::Poll;

    use super::for_listener;

    /// The socket's path appears at `bind`, before anything listens on it, so
    /// the path alone does not say that a connection will be taken.
    #[tokio::test]
    async fn a_socket_path_without_a_listener_is_not_ready() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        // Dropping a listener leaves its path behind.
        drop(UnixListener::bind(&path).unwrap());
        let mut waiting = pin!(for_listener("a listener", &path));
        let first = poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "ready with nothing listening");

        std::fs::remove_file(&path).unwrap();
        let _listener = UnixListener::bind(&path).unwrap();
        waiting.await;
    }
}
