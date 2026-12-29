//! What the logs say of a call that is handed over. nextest gives each test a process of its own,
//! which these need: they take the logs of the whole process, of whatever thread.

use std::io;
use std::sync::{Arc, Mutex};

use super::hidden::{comments, node};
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

impl Logs {
    /// All that this process logs from here on, at any level.
    fn of_this_process() -> Self {
        let logs = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer({
                let logs = logs.clone();
                move || logs.clone()
            })
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[tokio::test]
async fn neither_the_call_nor_a_credential_is_logged() {
    let logs = Logs::of_this_process();
    // The broker redacts an answer on another thread.
    let elsewhere = std::thread::spawn(|| tracing::info!("said-elsewhere"));
    elsewhere.join().unwrap();
    assert!(logs.text().contains("said-elsewhere"));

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

    let logged = logs.text();
    // It does listen: the refusal of the mint is there, with the app and the operation.
    let app = launcher.id().await;
    let mint = logged
        .lines()
        .find(|line| line.contains("minting"))
        .unwrap();
    assert!(mint.contains(app.as_str()));
    assert!(mint.contains(unsent.as_str()));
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

/// An approval stays usable after bytes that do not make its call, so an app can hand such over
/// for as long as it lasts: that fills neither the logs nor the audit log.
#[tokio::test]
async fn other_bytes_again_and_again_are_logged_once() {
    let logs = Logs::of_this_process();
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let app = launcher.id().await;
    let payload = issue(TITLE);
    let operation = approved(&broker, &launch, &payload).await;

    for _ in 0..5 {
        let answer = use_call(&broker, &launch, &operation, &issue("words-of-another")).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }

    let logged = logs.text();
    let what = "the bytes that a launcher handed over do not make the call that was approved";
    let lines: Vec<_> = logged.lines().filter(|line| line.contains(what)).collect();
    let [line] = lines[..] else {
        panic!("logged {} times", lines.len());
    };
    for part in ["WARN", app.as_str(), operation.as_str()] {
        assert!(line.contains(part), "{line}");
    }
    let entries = broker.audit_events("calls_refused").await;
    let [entry] = &entries[..] else {
        panic!("{} entries", entries.len());
    };
    assert_eq!(entry["mismatched"], 1, "{entry}");

    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// An app that lies, or a credential that is not what was asked for, is worth a look of the
/// operator, who learns which app and which operation it was.
#[tokio::test]
async fn a_check_that_refuses_a_call_is_logged_with_its_app_and_operation() {
    let logs = Logs::of_this_process();
    let (broker, upstream) = at_github(10).await;
    let rights = ["issues:write", "pull_requests:read"];
    let (launcher, launch) = launcher(&broker, "desk-app", &rights).await;
    let app = launcher.id().await;
    let right = [("issues", "write"), ("pull_requests", "read")];
    upstream.script_route("/graphql", node("I_one", "example/other"));
    for (what, granted, handed, code) in [
        (
            "the bytes that a launcher handed over do not make the call that was approved",
            &right[..],
            issue(TITLE),
            "invalid",
        ),
        (
            "the credential for a launcher's call is not the one that was approved",
            &right[..1],
            comments(),
            "not_sent",
        ),
        (
            "what a launcher's call names is not in the approved repository",
            &right[..],
            comments(),
            "not_sent",
        ),
    ] {
        let asked = launch.asking(&broker, &comments()).await;
        let operation = approved_as(&broker, &launch, &asked).await;
        upstream.clear_github_tokens();
        mints(&broker, &upstream, granted);
        let before = logs.text().len();
        let answer = use_call(&broker, &launch, &operation, &handed).await;
        assert_eq!(answer.json()["code"], code, "{what}: {}", answer.body);

        let logged = logs.text().split_off(before);
        let lines: Vec<_> = logged.lines().filter(|line| line.contains(what)).collect();
        let [line] = lines[..] else {
            panic!("logged {} times: {what}", lines.len());
        };
        for part in ["WARN", app.as_str(), operation.as_str()] {
            assert!(line.contains(part), "{line}");
        }
        for hidden in [asked.digest.as_str(), TITLE, "I_one", MINTED] {
            assert!(!line.contains(hidden), "{what}: it says more");
        }
    }
}
