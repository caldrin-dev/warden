//! What the logs say of a call that is handed over. nextest gives this a process of its own, which
//! it needs: `tracing` decides once per log statement, for the whole process, whether anything
//! listens.

use std::io;
use std::sync::{Arc, Mutex};

use super::*;

/// In the title of an issue.
const TITLE: &str = "words-of-the-app";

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
async fn neither_the_call_nor_a_credential_is_logged() {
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

    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue(TITLE);
    let shown = launch.asking(&broker, &payload).await;

    let sent = approved(&broker, &launch, &payload).await;
    let other = use_call(&broker, &launch, &sent, &issue("words-of-another")).await;
    refused(&other, StatusCode::BAD_REQUEST, "invalid");
    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "\"words-of-github\""));
    let answer = use_call(&broker, &launch, &sent, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    let unsent = approved(&broker, &launch, &payload).await;
    upstream.script_github_token(Scripted::with_body(422, "\"words-of-github\""));
    let answer = use_call(&broker, &launch, &unsent, &payload).await;
    refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");

    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    // It does listen: the refusal of the mint is there, with the app.
    let app = launcher.id().await;
    let mint = logged.lines().find(|line| line.contains("launcher's call"));
    assert!(mint.unwrap().contains(app.as_str()));
    let authorization =
        launch.call("GET", "/", &json!({})).headers()[header::AUTHORIZATION].clone();
    let credential = authorization.to_str().unwrap().rsplit(' ').next().unwrap();
    for (what, hidden) in [
        ("the call", TITLE),
        ("the bytes", payload["body_b64"].as_str().unwrap()),
        ("another call", "words-of-another"),
        ("the answer", "words-of-github"),
        ("the hash", shown.digest.as_str()),
        ("what was minted", MINTED),
        ("what the launch holds", credential),
    ] {
        assert!(!logged.contains(hidden), "{what} is logged");
    }
}
