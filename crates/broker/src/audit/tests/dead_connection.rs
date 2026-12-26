//! Connections that die without an error, which no limit of the database can end.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Barrier;

use super::*;

/// The text of the statement at which a connection dies, once.
pub(super) type DiesAt = Arc<Mutex<Option<&'static str>>>;

/// Pass on what `client` and the database at `server` send, until `client` sends the
/// statement `dies_at`. From then on nothing is passed on or answered. The database sees
/// its end closed once `client` closes its own.
async fn relay(mut client: UnixStream, server: PathBuf, dies_at: DiesAt) {
    let mut server = UnixStream::connect(server).await.unwrap();
    let (mut asked, mut answered) = (vec![0; 65_536], vec![0; 65_536]);
    loop {
        tokio::select! {
            read = client.read(&mut asked) => {
                let Ok(read @ 1..) = read else { return };
                let has_died = {
                    let mut dies_at = dies_at.lock().unwrap();
                    let text = String::from_utf8_lossy(&asked[..read]);
                    dies_at.take_if(|statement| text.contains(*statement)).is_some()
                };
                if has_died {
                    while matches!(client.read(&mut asked).await, Ok(1..)) {}
                    return;
                }
                server.write_all(&asked[..read]).await.unwrap();
            }
            read = server.read(&mut answered) => {
                let Ok(read @ 1..) = read else { return };
                if client.write_all(&answered[..read]).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A pool on the schema of `pool` with one connection, which goes through [`relay`] on a
/// socket in `dir`.
pub(super) async fn through_relay(pool: &PgPool, dir: &Path, dies_at: &DiesAt) -> PgPool {
    let options = pool.connect_options();
    let name = format!(".s.PGSQL.{}", options.get_port());
    let server = options
        .get_socket()
        .map_or_else(|| PathBuf::from(options.get_host()), Clone::clone)
        .join(&name);
    let listener = UnixListener::bind(dir.join(&name)).unwrap();
    let dies_at = Arc::clone(dies_at);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(relay(client, server.clone(), Arc::clone(&dies_at)));
        }
    });
    let schema: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(pool)
        .await
        .unwrap();
    let options = (*options)
        .clone()
        .socket(dir)
        .options([("search_path", schema)])
        // Each statement is sent with its text.
        .statement_cache_capacity(0);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap()
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Append,
    /// An append that is refused, and so rolled back.
    Refused,
    Check,
    CheckEnd,
}

/// The result of `work`, whose connection dies as `dies_at` says. Once those of all that share
/// `all_dead` are dead, the longest time that warden waits for an answer passes at once.
pub(super) fn outlast<T>(
    dies_at: &DiesAt,
    all_dead: &Barrier,
    work: impl Future<Output = T>,
) -> impl Future<Output = T> {
    // Boxed before the `async` block: the future of a test holds this one by value.
    let work = Box::pin(work);
    async move {
        let passing = async {
            let is_dead = || dies_at.lock().unwrap().is_none();
            crate::test_wait::until("the connection dying", is_dead).await;
            if all_dead.wait().await.is_leader() {
                crate::test_wait::pass(STATEMENT_WAIT + GRACE).await;
            }
        };
        in_time(async { tokio::join!(work, passing).0 }).await
    }
}

/// Do `step` on a connection that dies at `statement`. It gives up, and the next append
/// works although the pool has room for one connection only.
async fn gives_up(step: Step, statement: &'static str, all_dead: Arc<Barrier>) {
    let (_dir, pool, log) = log().await;
    log.append(denied()).await.unwrap();
    // A short path: that of a socket has a small limit.
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let dies_at = DiesAt::default();
    let relayed = through_relay(&pool, sockets.path(), &dies_at).await;
    let log = AuditLog::open(&relayed).await.unwrap();
    *dies_at.lock().unwrap() = Some(statement);
    let found = outlast(&dies_at, &all_dead, async {
        match step {
            Step::Append => log.append(denied()).await,
            Step::Refused => {
                log.set_max_line(10);
                log.append(denied()).await
            }
            Step::Check => log.check().await,
            Step::CheckEnd => log.check_end().await,
        }
    })
    .await;
    assert!(dies_at.lock().unwrap().is_none(), "{statement} was sent");
    let is_expected = match step {
        Step::Refused => matches!(found, Err(AuditError::EntryTooLarge { .. })),
        Step::Append if statement == "COMMIT" => matches!(found, Err(AuditError::CommitUnknown)),
        _ => matches!(found, Err(AuditError::Late)),
    };
    assert!(is_expected, "{step:?} at {statement}: {found:?}");

    log.set_max_line(MAX_LINE_BYTES);
    log.append(denied()).await.unwrap();
    log.check_end().await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 2, "{statement}");
}

#[tokio::test]
async fn a_connection_that_dies_silently_holds_up_neither_the_log_nor_its_check() {
    let steps = [
        (Step::Append, "BEGIN"),
        (Step::Append, "pg_advisory_xact_lock"),
        (Step::Append, "statement_timeout"),
        (Step::Append, "LEFT JOIN audit_head"),
        (Step::Append, "INSERT INTO audit_entries"),
        (Step::Append, "INSERT INTO audit_head"),
        (Step::Append, "COMMIT"),
        (Step::Refused, "ROLLBACK"),
        (Step::Check, "BEGIN ISOLATION"),
        (Step::Check, "statement_timeout"),
        (Step::Check, "SELECT seq, hash FROM audit_head"),
        (Step::CheckEnd, "statement_timeout"),
        (Step::CheckEnd, "LEFT JOIN audit_head"),
    ];
    let all_dead = Arc::new(Barrier::new(steps.len()));
    // Boxed, as each is large.
    let all = steps.map(|(step, statement)| {
        tokio::spawn(Box::pin(gives_up(step, statement, Arc::clone(&all_dead))))
    });
    for one in all {
        one.await.unwrap();
    }
}
