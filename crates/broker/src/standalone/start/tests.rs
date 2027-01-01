//! Tests of the start, and of callers that do not behave. The service here is refused at once,
//! as it is told that another user runs the database, so it needs none.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use super::{changed, found, run};
use crate::config::Standalone;
use crate::standalone::state::Reason;
use crate::test_wait::{HANG, until, within_hang};

#[test]
fn each_change_of_reason_is_logged_once() {
    let mut last = None;
    for (now, is_new) in [
        (Reason::DatabaseUnreachable, true),
        (Reason::DatabaseUnreachable, false),
        (Reason::DatabaseUnreachable, false),
        (Reason::DatabaseOlder, true),
        (Reason::DatabaseUnreachable, true),
    ] {
        assert_eq!(changed(&mut last, now), is_new, "{now:?}");
        assert_eq!(last, Some(now));
    }
}

/// A server that takes the connection and never answers is given up, and tried again.
#[tokio::test(start_paused = true)]
async fn a_database_that_never_answers_is_not_reached() {
    let kept = within_hang("the look", found(std::future::pending())).await;
    assert_eq!(kept.err().unwrap().by, Reason::DatabaseUnreachable);
}

/// The server's errors name users and databases, which the log of this mode does not.
#[tokio::test]
async fn the_log_names_no_user_of_a_refused_login() {
    let error = anyhow::anyhow!(sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "the user warden_service of the database somewhere",
    )));
    let kept = found(std::future::ready(Err(error))).await.err().unwrap();
    assert!(kept.why.contains("permission denied"), "{}", kept.why);
    assert!(!kept.why.contains("warden_service"), "{}", kept.why);
}

/// A service of the test, in this process.
struct Service {
    _dir: TempDir,
    socket: PathBuf,
    stop: oneshot::Sender<()>,
    ended: JoinHandle<anyhow::Result<()>>,
}

impl Service {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let socket = path.join("control.sock");
        let settings = Standalone {
            control_socket: socket.clone(),
            database_uid: rustix::process::geteuid().as_raw() + 1,
            warnings: Vec::new(),
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let ended = tokio::spawn(run(settings, async {
            let _ = stopped.await;
        }));
        until("the control socket", || socket.exists()).await;
        Self {
            _dir: dir,
            socket,
            stop,
            ended,
        }
    }

    async fn connect(&self) -> UnixStream {
        UnixStream::connect(&self.socket).await.unwrap()
    }

    /// Stop it, and see that it ends well and takes its socket away.
    async fn stop(self) {
        self.stop.send(()).unwrap();
        within_hang("the end of the service", self.ended)
            .await
            .unwrap()
            .unwrap();
        assert!(!self.socket.exists());
    }
}

/// All that the service sends until it closes the connection. A connection that it closes with
/// bytes unread can end in an error.
async fn read_to_end(stream: &mut UnixStream) -> String {
    let mut answer = Vec::new();
    let _ = within_hang("the end", stream.read_to_end(&mut answer)).await;
    String::from_utf8(answer).unwrap()
}

/// The paused clock moves only while every task waits, so the time that passes is the limit.
#[tokio::test(start_paused = true)]
async fn a_caller_that_does_not_finish_its_headers_is_closed_after_5_seconds() {
    let service = Service::start().await;
    let started = Instant::now();
    let mut slow = service.connect().await;
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: w\r\n")
        .await
        .unwrap();
    let answer = read_to_end(&mut slow).await;
    assert!(!answer.contains("200 OK"), "{answer}");
    let took = started.elapsed();
    assert!(
        (Duration::from_secs(5)..Duration::from_secs(6)).contains(&took),
        "{took:?}"
    );
    service.stop().await;
}

#[tokio::test]
async fn a_request_that_is_no_http_or_too_large_is_refused() {
    let service = Service::start().await;
    let too_large = format!(
        "GET /healthz HTTP/1.1\r\nHost: w\r\nX-Large: {}\r\n\r\n",
        "a".repeat(1024 * 1024)
    );
    for bad in ["\0\u{1}not http\r\n\r\n", &too_large] {
        let mut stream = service.connect().await;
        let (mut from, mut to) = stream.split();
        let mut answer = Vec::new();
        // The service stops reading what is too large, so the write can fail.
        let (_, _) = within_hang("the refusal", async {
            tokio::join!(to.write_all(bad.as_bytes()), from.read_to_end(&mut answer))
        })
        .await;
        let answer = String::from_utf8(answer).unwrap();
        assert!(!answer.contains("200 OK"), "{answer}");
    }
    let mut good = service.connect().await;
    good.write_all(b"GET /healthz HTTP/1.1\r\nHost: w\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let answer = read_to_end(&mut good).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(answer.ends_with("ok"), "{answer}");
    service.stop().await;
}

/// A body that is announced and never comes holds up nothing: no handler reads one.
#[tokio::test(start_paused = true)]
async fn a_body_that_never_comes_is_not_waited_for() {
    let service = Service::start().await;
    let started = Instant::now();
    let mut stream = service.connect().await;
    stream
        .write_all(b"POST /v1/status HTTP/1.1\r\nHost: w\r\nContent-Length: 1000000000\r\n\r\n")
        .await
        .unwrap();
    let answer = read_to_end(&mut stream).await;
    assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
    assert!(
        answer.contains(r#"{"error":"method not allowed"}"#),
        "{answer}"
    );
    assert!(answer.contains("cache-control: no-store"), "{answer}");
    assert!(started.elapsed() < Duration::from_secs(6));
    service.stop().await;
}

/// A caller that sends requests and reads no answer must not keep the service from stopping.
#[tokio::test(start_paused = true)]
async fn a_caller_that_reads_nothing_does_not_hold_up_the_stop() {
    let service = Service::start().await;
    let mut stream = service.connect().await;
    let request = b"GET /v1/status HTTP/1.1\r\nHost: w\r\n\r\n";
    // Until the service can write no more, and so reads no more.
    while timeout(Duration::from_secs(1), stream.write_all(request))
        .await
        .is_ok()
    {}
    let started = Instant::now();
    service.stop().await;
    assert!(started.elapsed() < HANG);
    drop(stream);
}
