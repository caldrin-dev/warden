//! A live grant whose stored request cannot be read is still listed, and the log
//! names the grant without the request. In a test binary of its own, with this as
//! its only test: `tracing` decides once per log statement, for the whole process,
//! whether anything listens, and other tests running beside this one would make that
//! decision for it.

use std::io;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;

/// A stored body that is JSON but no request: a parser's error would quote it.
const UNREADABLE: &str = "\"words-the-agent-wrote\"";

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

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
async fn an_unreadable_stored_request_hides_no_grant_and_stays_out_of_the_logs() {
    let logs = Logs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let logs = logs.clone();
            move || logs.clone()
        })
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    // The test runtime is single-threaded, so all of it runs under this subscriber.
    let _guard = tracing::subscriber::set_default(subscriber);

    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let mut requests = Vec::new();
    for request in [
        TestBroker::pi_request("restart the job", Window::M15),
        TestBroker::commit_signing_request("sign my commits", Window::M15),
    ] {
        let (created, token) = broker.create_request("bot", request).await;
        let approved = broker.approve(&token, Window::M15).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        requests.push(created.id);
    }
    sqlx::query("UPDATE requests SET body = ? WHERE id = ?")
        .bind(UNREADABLE)
        .bind(requests[0].as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();

    let listed = broker.api_get(&key, "/v1/grants").await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let listed = listed.json();
    let grants = listed.as_array().unwrap();
    assert_eq!(grants.len(), 2, "{listed}");
    let signing = |grant: &&serde_json::Value| grant["access"]["kind"] == "commit_signing";
    let unreadable = grants.iter().find(|g| !signing(g)).unwrap();
    assert!(unreadable.get("goal").is_none(), "{unreadable}");
    assert!(unreadable.get("session").is_none(), "{unreadable}");
    let readable = grants.iter().find(signing).unwrap();
    assert_eq!(readable["goal"], "sign my commits");

    let written = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let id = unreadable["grant_id"].as_str().unwrap();
    assert!(
        written
            .lines()
            .any(|line| line.contains("WARN") && line.contains(id)),
        "{written}"
    );
    assert!(!written.contains("words-the-agent-wrote"), "{written}");
}
