//! The owner is told when the audit log is refused because it was cut, replaced or
//! changed: by a running server, and by one that does not start on it.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use warden_broker::audit::{AuditEvent, AuditLog, verify};
use warden_broker::notify::Doorbell;
use warden_broker::store;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Id;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const DAY: i64 = 86_400;
const HOUR: i64 = 3_600;

/// A broker whose log has a few entries, and that log.
async fn broker() -> (TestBroker, String) {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    for _ in 0..3 {
        broker.state().audit.append(denied()).await.unwrap();
    }
    let whole = std::fs::read_to_string(broker.audit_path()).unwrap();
    (broker, whole)
}

fn denied() -> AuditEvent {
    AuditEvent::Denied { id: Id::random() }
}

/// `log` without its last entry.
fn cut(log: &str) -> String {
    let lines: Vec<&str> = log.split_inclusive('\n').collect();
    lines[..lines.len() - 1].concat()
}

fn write(broker: &TestBroker, log: &str) {
    std::fs::write(broker.audit_path(), log).unwrap();
}

async fn rung_after_check(broker: &TestBroker) -> usize {
    broker.state().requests.check_audit_log().await;
    broker.capture.rung().len()
}

/// Neither the agent nor the entries are named: the text is fixed.
fn assert_says_what_stopped(bell: &Doorbell) {
    let Doorbell {
        title,
        message,
        url,
    } = bell;
    assert!(title.contains("audit log refused"), "{bell:?}");
    for part in [
        "has stopped",
        "Revoking still works",
        "tampered",
        "server's log",
        "warden-server doctor",
        "docs/deployment.md",
    ] {
        assert!(message.contains(part), "{part}: {bell:?}");
    }
    assert!(!message.contains("bot"), "{bell:?}");
    assert_eq!(url.path(), "/grants");
}

/// No agent asks for anything here: the sweep alone finds the cut.
#[tokio::test]
async fn the_sweep_tells_the_owner_that_the_log_was_cut() {
    let (broker, whole) = broker().await;
    write(&broker, &cut(&whole));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        broker.state().requests.clone(),
        Duration::from_secs(3600),
        stopped,
    ));
    assert_says_what_stopped(&broker.capture.next().await);
    stop.send(true).unwrap();
    sweeper.await.unwrap();
    // Looking at the log does not change it.
    let left = std::fs::read_to_string(broker.audit_path()).unwrap();
    assert_eq!(left, cut(&whole));
}

#[tokio::test]
async fn the_owner_is_told_once_a_day_while_it_lasts_and_again_when_it_comes_back() {
    let (broker, whole) = broker().await;
    assert_eq!(rung_after_check(&broker).await, 0, "a whole log");
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1, "it begins");
    broker.clock.advance(DAY - 1);
    assert_eq!(rung_after_check(&broker).await, 1, "within the day");
    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 2, "it still lasts");

    // Put back: entries are taken again, and nothing more is said.
    write(&broker, &whole);
    assert_eq!(rung_after_check(&broker).await, 2);
    broker.state().audit.append(denied()).await.unwrap();
    verify(broker.audit_path()).unwrap();
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 2);

    // Another cut is news, though it is within a day of the last notice.
    write(&broker, &whole);
    assert_eq!(rung_after_check(&broker).await, 3);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 3, "told of this one");
}

/// A log that comes and goes cannot flood the owner, nor keep them from being told.
#[tokio::test]
async fn a_log_that_comes_and_goes_is_told_once_an_hour() {
    let (broker, whole) = broker().await;
    for _ in 0..3 {
        write(&broker, &cut(&whole));
        assert_eq!(rung_after_check(&broker).await, 1);
        write(&broker, &whole);
        assert_eq!(rung_after_check(&broker).await, 1);
    }
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 2);
}

/// Changing the database, as whoever changed the log can, does not silence it.
#[tokio::test]
async fn a_running_server_does_not_ask_the_database_whether_the_owner_was_told() {
    let (broker, whole) = broker().await;
    sqlx::query("INSERT INTO audit_refusal (id, tried_at, delivered) VALUES (1, ?, 1)")
        .bind(broker.state().clock.now())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1);
    sqlx::query("DROP TABLE audit_refusal")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    broker.clock.advance(DAY);
    assert_eq!(rung_after_check(&broker).await, 2);
}

/// A lock held by another process, or an entry too long, says nothing of the log.
#[tokio::test]
async fn a_log_that_is_only_busy_is_not_reported() {
    let (broker, _) = broker().await;
    broker
        .state()
        .audit
        .set_lock_wait(Duration::from_millis(1))
        .await;
    let held = std::fs::File::open(broker.audit_path()).unwrap();
    held.lock().unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    drop(held);
    broker.state().audit.append(denied()).await.unwrap();
}

/// What another process added is followed, and a cut of that is still found.
#[tokio::test]
async fn entries_of_another_process_are_followed() {
    let (broker, _) = broker().await;
    let other = AuditLog::open_with_database(broker.audit_path(), &broker.state().pool)
        .await
        .unwrap();
    other.append(denied()).await.unwrap();
    let whole = std::fs::read_to_string(broker.audit_path()).unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// A server's files in a directory, with a log that was cut.
struct Refused {
    dir: tempfile::TempDir,
    notifier: MockServer,
}

impl Refused {
    async fn new(notifier_answers: u16) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
        let audit = AuditLog::open_with_database(&log, &pool).await.unwrap();
        for _ in 0..3 {
            audit.append(denied()).await.unwrap();
        }
        drop(audit);
        pool.close().await;
        let whole = std::fs::read_to_string(&log).unwrap();
        std::fs::write(&log, cut(&whole)).unwrap();
        let notifier = MockServer::start().await;
        Mock::given(path("/topic"))
            .respond_with(ResponseTemplate::new(notifier_answers))
            .mount(&notifier)
            .await;
        Self { dir, notifier }
    }

    fn path(&self, name: &str) -> String {
        Path::new(self.dir.path()).join(name).display().to_string()
    }

    /// Start the server, which does not stay up.
    fn start(&self) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden-server"));
        cmd.env_clear()
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
            .env("WARDEN_DB_PATH", self.path("warden.db"))
            .env("WARDEN_AUDIT_PATH", self.path("audit.jsonl"))
            .env("WARDEN_AUDIENCE_PATH", self.path("audience"))
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "owner@example.com")
            .env("WARDEN_OP_CONNECT_URL", self.notifier.uri())
            .env("WARDEN_OP_CONNECT_TOKEN", "unused-connect-token")
            .env("WARDEN_NOTIFY", "ntfy")
            .env(
                "WARDEN_NOTIFY_NTFY_URL",
                format!("{}/topic", self.notifier.uri()),
            )
            .env("WARDEN_API_LISTEN", "127.0.0.1:0")
            .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
            .arg("serve")
            .stdin(Stdio::null());
        let output = cmd.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{said}");
        assert!(said.contains("does not hold entry 3"), "{said}");
        output
    }

    /// The bodies of the notices sent so far.
    async fn sent(&self) -> Vec<String> {
        let requests = self.notifier.received_requests().await.unwrap();
        requests
            .iter()
            .map(|r| String::from_utf8(r.body.clone()).unwrap())
            .collect()
    }

    async fn move_notice_back(&self, secs: i64) {
        let pool = store::open(Path::new(&self.path("warden.db")))
            .await
            .unwrap();
        sqlx::query("UPDATE audit_refusal SET tried_at = tried_at - ?")
            .bind(secs)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_start_tells_the_owner_once_a_day() {
    let server = Refused::new(200).await;
    server.start();
    let sent = server.sent().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].contains("tampered"), "{sent:?}");
    // Restarted over and over, as a supervisor does.
    server.start();
    server.move_notice_back(HOUR).await;
    server.start();
    assert_eq!(server.sent().await.len(), 1);
    server.move_notice_back(DAY).await;
    server.start();
    assert_eq!(server.sent().await.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notice_no_channel_took_at_start_is_tried_again_after_an_hour() {
    let server = Refused::new(503).await;
    server.start();
    server.start();
    assert_eq!(server.sent().await.len(), 1);
    server.move_notice_back(HOUR).await;
    server.start();
    assert_eq!(server.sent().await.len(), 2);
}

/// A server that starts clears what one that did not start left behind, so that the
/// next refusal is news, and doctor does not report an old one.
#[tokio::test]
async fn a_whole_log_clears_what_the_database_holds() {
    let (broker, _) = broker().await;
    let pool = broker.state().pool.clone();
    sqlx::query("INSERT INTO audit_refusal (id, tried_at, delivered) VALUES (1, 5, 1)")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_refusal")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
