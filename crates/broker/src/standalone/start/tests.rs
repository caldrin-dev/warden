//! Tests of the start, and of callers that do not behave. The service that those meet is refused
//! at once, as it is told that another user runs the database, so it needs none.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{AssertSqlSafe, ConnectOptions as _, Connection as _, PgConnection};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use warden_broker_proto::Id;

use super::{Kept, changed, claim, close, found, look_again, open_log, run};
use crate::audit::AuditError;
use crate::config::Standalone;
use crate::lease::SETTLE_MS;
use crate::standalone::administrator::Administrator;
use crate::standalone::keys::KeysError;
use crate::standalone::state::Reason;
use crate::store::standalone::prepare::prepare;
use crate::store::standalone::start_over::start_over;
use crate::store::standalone::{RoleName, look};
use crate::store::{Deployment, fixture};
use crate::test_wait::{HANG, until, within_hang};

#[test]
fn what_keeps_the_keys_away_is_told_apart_without_names() {
    let id = Id::random();
    let named = || sqlx::Error::Protocol("role \"somebody\"".to_owned());
    let full = io::Error::new(io::ErrorKind::StorageFull, "/somewhere");
    for (error, by) in [
        (KeysError::Refused("a text".into()), Reason::KeysRefused),
        (KeysError::Lost("a text"), Reason::KeysRefused),
        (KeysError::Restored, Reason::DatabaseRestored),
        (
            KeysError::Audit(AuditError::Refused("an entry is gone".to_owned())),
            Reason::AuditRefused,
        ),
        (KeysError::Unknown(id.clone()), Reason::KeysRefused),
        (KeysError::Database(named()), Reason::DatabaseUnreachable),
        (
            KeysError::Audit(AuditError::Database(named())),
            Reason::AuditUnreadable,
        ),
        (
            KeysError::Audit(AuditError::Unwritable("role \"somebody\"".to_owned())),
            Reason::AuditUnreadable,
        ),
        (KeysError::Files(full), Reason::StateUnwritable),
    ] {
        let is_unknown = matches!(error, KeysError::Unknown(_));
        let kept = Kept::from(error);
        assert_eq!(kept.by, by, "{}", kept.why);
        assert!(!kept.why.contains("some"), "{}", kept.why);
        assert_eq!(kept.why.contains(id.as_str()), is_unknown, "{}", kept.why);
    }
}

#[test]
fn each_change_of_reason_or_cause_is_logged_once() {
    let mut last = None;
    for (by, why, is_new) in [
        (Reason::DatabaseUnreachable, "connection refused", true),
        (Reason::DatabaseUnreachable, "connection refused", false),
        (Reason::DatabaseUnreachable, "code 42501", true),
        (Reason::DatabaseUnreachable, "code 42501", false),
        (Reason::AuditUnreadable, "code 42501", true),
        (Reason::AuditUnreadable, "code 42501", false),
        (Reason::DatabaseUnreachable, "connection refused", true),
    ] {
        let now = Kept {
            by,
            why: why.to_owned(),
        };
        assert_eq!(changed(&mut last, &now), is_new, "{now:?}");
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
    let error = anyhow::anyhow!(sqlx::Error::Io(io::Error::new(
        io::ErrorKind::PermissionDenied,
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
            state_dir: path.join("state"),
            control_socket: socket.clone(),
            database_uid: rustix::process::geteuid().as_raw() + 1,
            warnings: Vec::new(),
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let ended = tokio::spawn(run(settings, never_lost, async {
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

/// A database of its own that this program prepared, to which this process then connects, and a
/// session on it.
async fn prepared() -> (PgConnection, RoleName, Deployment) {
    let name = format!("own_{}", Id::random());
    let options = PgConnectOptions::new().ssl_mode(PgSslMode::Disable);
    let mut shared = options.connect().await.unwrap();
    let role = format!("run_{name}");
    for sql in [
        format!("CREATE DATABASE {name}"),
        format!("CREATE ROLE {role} LOGIN"),
    ] {
        change(&mut shared, sql).await;
    }
    shared.close().await.unwrap();
    fixture::connect_with(options.clone().database(&name));
    let role = role.parse().unwrap();
    prepare(&role, Some(&Administrator::Root)).await.unwrap();
    let deployment = found(look()).await.ok().unwrap();
    let conn = options.database(&name).connect().await.unwrap();
    (conn, role, deployment)
}

/// Run `sql`, which a test writes with names of its own.
async fn change(conn: &mut PgConnection, sql: String) {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(conn)
        .await
        .unwrap();
}

/// What a service reports that finds `deployment`, when `sql` is run just before it takes the
/// lease, which is free again afterwards.
async fn reported(conn: &mut PgConnection, deployment: &Deployment, sql: String) -> Reason {
    let between = async || change(&mut *conn, sql).await;
    let kept = within_hang("the claim", claim(deployment, never_lost, between)).await;
    let reason = kept.err().unwrap().by;
    is_free(conn, deployment).await;
    reason
}

/// It ends the process, as the real one does. A panic would end only the task that watches the
/// lease, and the test would pass.
fn never_lost() {
    eprintln!("the lease was lost");
    std::process::abort();
}

/// Wait until another session, `conn`, gets the lock of `deployment`, and let it go again.
async fn is_free(conn: &mut PgConnection, deployment: &Deployment) {
    within_hang("the free lock", async {
        loop {
            let taken: bool =
                sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 1))")
                    .bind(deployment.schema())
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap();
            if taken {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    change(conn, "SELECT pg_advisory_unlock_all()".to_owned()).await;
}

#[tokio::test]
async fn a_migration_just_before_the_lease_is_seen() {
    let _sooner = SETTLE_MS.lower(0);
    let (mut conn, _, deployment) = prepared().await;
    let schema = deployment.schema();
    let set = |version: i64| {
        format!(
            "ALTER TABLE {schema}.broker_identity \
                 DROP CONSTRAINT IF EXISTS broker_identity_version_check; \
             UPDATE {schema}.broker_identity SET version = {version}"
        )
    };
    let version: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT version FROM {schema}.broker_identity"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    // The pool then has to open another connection for the lease, which finds no table.
    let without_the_pools =
        fixture::end_sessions("datname = current_database() AND pid <> pg_backend_pid()");
    for (now, reason) in [
        (version + 1, Reason::DatabaseNewer),
        (version - 1, Reason::DatabaseOlder),
    ] {
        for then in ["", &without_the_pools] {
            let sql = format!("{}; {then}", set(now));
            assert_eq!(reported(&mut conn, &deployment, sql).await, reason);
            change(&mut conn, set(version)).await;
        }
    }
    // Nothing else kept it.
    let claimed = claim(&deployment, never_lost, async || {}).await;
    let (pool, lease) = claimed.ok().unwrap();
    close(&pool).await;
    drop(lease);
    is_free(&mut conn, &deployment).await;

    let renamed = format!("ALTER SCHEMA {schema} RENAME TO warden_moved");
    assert_eq!(
        reported(&mut conn, &deployment, renamed).await,
        Reason::DatabaseRefused
    );
}

/// The service looks again, and then finds the new one.
#[tokio::test]
async fn starting_over_just_before_the_lease_is_seen() {
    let _sooner = SETTLE_MS.lower(0);
    let (mut conn, role, deployment) = prepared().await;
    let between = async || {
        start_over(deployment.id(), &role, None, None)
            .await
            .unwrap();
    };
    let claimed = claim(&deployment, never_lost, between);
    let kept = within_hang("the claim", claimed).await.err().unwrap();
    assert_eq!(kept.by, Reason::DatabaseUnreachable);
    assert!(kept.why.contains("another deployment"), "{}", kept.why);
    is_free(&mut conn, &deployment).await;
    assert_ne!(found(look()).await.ok().unwrap(), deployment);
}

/// A query of each look at the rights fails, as it can at any moment. That is no refusal, which
/// would stay until the service is started again.
#[tokio::test]
async fn a_database_that_fails_while_the_rights_are_read_is_tried_again() {
    let _sooner = SETTLE_MS.lower(0);
    let (mut conn, role, deployment) = prepared().await;
    let options = PgConnectOptions::new().ssl_mode(PgSslMode::Disable);
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    fixture::connect_with(options.database(&name).username(&role.to_string()));
    let claimed = claim(&deployment, never_lost, async || {}).await;
    let (pool, _lease) = claimed.ok().unwrap();
    let (audit, _opened) = watch::channel(None);
    for (catalog, why) in [
        // Only the first look reads this one, and only the second the other.
        ("pg_auth_members", "the rights of the service's role"),
        ("pg_rewrite", "code 42501"),
    ] {
        change(
            &mut conn,
            format!("REVOKE SELECT ON pg_catalog.{catalog} FROM PUBLIC"),
        )
        .await;
        let kept = within_hang("the looks", open_log(&deployment, &pool, &audit)).await;
        let kept = kept.err().unwrap();
        assert_eq!(kept.by, Reason::DatabaseUnreachable, "{catalog}");
        assert!(kept.why.contains(why), "{catalog}: {}", kept.why);
        change(
            &mut conn,
            format!("GRANT SELECT ON pg_catalog.{catalog} TO PUBLIC"),
        )
        .await;
    }
    let opened = within_hang("the looks", open_log(&deployment, &pool, &audit)).await;
    assert!(opened.is_ok());
}

/// A step failed, and the database is as it was: it is tried again, and the log says what failed.
#[tokio::test]
async fn a_failure_that_the_database_does_not_explain_is_tried_again() {
    let (_, _, deployment) = prepared().await;
    let kept = look_again(&deployment, "the session was lost".to_owned()).await;
    assert_eq!(kept.by, Reason::DatabaseUnreachable);
    assert_eq!(kept.why, "the session was lost");
}
