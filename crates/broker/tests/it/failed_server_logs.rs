//! A server that fails is in the log at once, before the work under way is waited for.
//! nextest gives it a process of its own, which it needs: `tracing` decides once per
//! log statement, for the whole process, whether anything listens.

use std::io;
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use tokio::sync::{oneshot, watch};
use warden_broker::shutdown::serve_until;
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::wait::within_hang;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_failed_server_is_logged_before_the_wait_for_the_rest() {
    let logs = Logs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let logs = logs.clone();
            move || logs.clone()
        })
        .with_ansi(false)
        .finish();
    // The test runtime is single-threaded, so all of it runs under this subscriber.
    let _guard = tracing::subscriber::set_default(subscriber);
    let broker = TestBroker::new().await;
    let (stop, mut stopping) = watch::channel(false);
    let (tell, seen) = oneshot::channel();
    // The sweeper is waited for: what the log holds when it is told to stop is what the
    // log held before the wait.
    let sweeper = tokio::spawn(async move {
        stopping.changed().await.unwrap();
        tell.send(logs.text()).unwrap();
    });
    let failed = async { Result::<()>::Err(anyhow!("lost the port").context("SSH relay")) };
    let requests = &broker.state().requests;
    let stopped = serve_until(std::future::pending(), &stop, failed, sweeper, requests);
    let stopped = within_hang("the stop", stopped).await;
    let error = stopped.served.unwrap_err();
    assert_eq!(format!("{error:#}"), "SSH relay: lost the port");
    let log = seen.await.unwrap();
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("SSH relay: lost the port"), "{log}");
}
