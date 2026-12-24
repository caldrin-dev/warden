//! A server that cannot open its database stays up, tells the owner after some minutes
//! and starts once it can, but never where a new start would refuse to, nor on a new
//! database.

use std::cell::Cell;
use std::fs::{self, Permissions};
use std::io::{self, BufRead as _, BufReader};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::{Connection as _, SqliteConnection, SqlitePool};
use warden_broker::config::Config;
use warden_broker::requests::Teller;
use warden_broker::server_cli::{Wait, open_database_or_tell};
use warden_broker::store;
use warden_broker::testkit::{CapturingNotifier, ManualClock};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// How long the database cannot be opened before the owner is told.
const PATIENCE: u64 = 300;
/// How long the server waits between two tries.
const TRY_AGAIN: u64 = 15;

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

const SETTINGS: [(&str, &str); 8] = [
    ("WARDEN_PUBLIC_URL", "https://warden.example.ts.net"),
    ("WARDEN_OWNER_LOGIN", "owner@example.com"),
    ("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9"),
    ("WARDEN_OP_CONNECT_TOKEN", "unused"),
    ("WARDEN_NOTIFY", "ntfy"),
    ("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden"),
    ("WARDEN_API_LISTEN", "127.0.0.1:0"),
    ("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0"),
];

/// The start of a server, with waits that take no time.
struct Start {
    dir: tempfile::TempDir,
    owner: CapturingNotifier,
    /// Seconds that each try after the first takes.
    try_takes: u64,
}

impl Start {
    /// With a data directory, which has no database yet, and a backup of one that has an
    /// agent.
    async fn new() -> Self {
        let start = Self {
            dir: tempfile::tempdir().unwrap(),
            owner: CapturingNotifier::new(),
            try_takes: 0,
        };
        start.make_directory(0o700);
        let backup = store::open(&start.path("backup.db")).await.unwrap();
        sqlx::query("INSERT INTO agents (name, key_hash, created_at) VALUES ('bot', 'h', 1)")
            .execute(&backup)
            .await
            .unwrap();
        backup.close().await;
        start
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn database(&self) -> PathBuf {
        self.path("data/warden.db")
    }

    fn make_directory(&self, mode: u32) {
        fs::create_dir(self.path("data")).unwrap();
        fs::set_permissions(self.path("data"), Permissions::from_mode(mode)).unwrap();
    }

    /// Put something that is no database in its place.
    fn damage(&self) {
        let damaged = "not a database, but long enough".repeat(64);
        fs::write(self.database(), damaged).unwrap();
    }

    /// Put the backup in place.
    fn restore(&self) {
        fs::copy(self.path("backup.db"), self.database()).unwrap();
    }

    /// Open the database as it is, without what `store::open` does to it.
    async fn connect(&self) -> SqliteConnection {
        let options = SqliteConnectOptions::new()
            .filename(self.database())
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);
        SqliteConnection::connect_with(&options).await.unwrap()
    }

    /// Make a database that lacks the last migration.
    async fn before_last_migration(&self) -> SqliteConnection {
        let mut database = self.connect().await;
        let before = MIGRATIONS.iter().nth_back(1).unwrap().version;
        MIGRATIONS.run_to(before, &mut database).await.unwrap();
        database
    }

    fn settings(&self) -> Vec<(&'static str, String)> {
        let paths = [
            ("WARDEN_DB_PATH", "data/warden.db"),
            ("WARDEN_AUDIT_PATH", "audit.jsonl"),
            ("WARDEN_AUDIENCE_PATH", "audience"),
        ];
        let paths = paths.map(|(name, file)| (name, self.path(file).to_str().unwrap().to_owned()));
        let others = SETTINGS.map(|(name, value)| (name, value.to_owned()));
        paths.into_iter().chain(others).collect()
    }

    /// Start, calling `meanwhile` at each wait with the seconds since the start. Returns
    /// the error, if the server gave up.
    async fn run(&self, meanwhile: impl AsyncFn(u64)) -> Result<SqlitePool, String> {
        let settings = self.settings();
        let config = Config::from_lookup(|variable| {
            let (_, value) = settings.iter().find(|(name, _)| *name == variable)?;
            Some(value.clone())
        })
        .unwrap();
        let teller = Teller {
            notifier: &self.owner,
            public_url: &config.public_url,
            clock: &ManualClock::new(1_800_000_000),
        };
        let now = Cell::new(0);
        let pause = async |wait: Wait| {
            meanwhile(now.get()).await;
            now.set(now.get() + wait.duration().as_secs() + self.try_takes);
        };
        let elapsed = || Duration::from_secs(now.get());
        open_database_or_tell(&config, teller, pause, elapsed)
            .await
            .map_err(|e| format!("{e:#}"))
    }

    /// Start, which must not wait.
    async fn run_at_once(&self) -> Result<SqlitePool, String> {
        self.run(async |now| panic!("waited at {now}")).await
    }

    fn told(&self) -> usize {
        self.owner.rung().len()
    }
}

async fn assert_migrated(pool: &SqlitePool) {
    let applied: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(applied, MIGRATIONS.iter().next_back().unwrap().version);
}

/// The database is the backup, not a new one.
async fn assert_restored(pool: &SqlitePool) {
    let agents: Vec<String> = sqlx::query_scalar("SELECT name FROM agents")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(agents, ["bot"]);
}

#[tokio::test]
async fn the_owner_is_told_after_some_minutes_and_then_daily_until_it_opens() {
    let start = Start::new().await;
    start.damage();
    let opened = start
        .run(async |now| {
            let due = [PATIENCE, PATIENCE + DAY];
            let expected = due.iter().filter(|due| now >= **due).count();
            assert_eq!(start.told(), expected, "{now}");
            if now == PATIENCE + DAY {
                start.restore();
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
    let bell = &start.owner.rung()[0];
    assert_eq!(bell.title, "warden: not started, database unavailable");
    assert!(bell.message.contains("disk may be full"), "{bell:?}");
    assert_eq!(bell.url.path(), "/grants");
}

/// A locked database takes seconds to say so.
#[tokio::test]
async fn the_time_the_tries_take_counts() {
    let mut start = Start::new().await;
    start.try_takes = TRY_AGAIN;
    start.damage();
    let opened = start
        .run(async |now| {
            assert_eq!(start.told(), usize::from(now >= PATIENCE), "{now}");
            if now >= PATIENCE {
                start.restore();
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

#[tokio::test]
async fn a_short_trouble_is_not_told() {
    let start = Start::new().await;
    start.damage();
    let opened = start
        .run(async |now| {
            if now == PATIENCE - TRY_AGAIN {
                start.restore();
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
    assert_eq!(start.told(), 0);
}

#[tokio::test]
async fn a_notice_no_channel_took_is_tried_again_after_an_hour() {
    let start = Start::new().await;
    start.damage();
    start.owner.set_outage(true);
    let opened = start
        .run(async |now| {
            assert_eq!(start.told(), usize::from(now >= PATIENCE + HOUR), "{now}");
            if now == PATIENCE {
                start.owner.set_outage(false);
            } else if now == PATIENCE + HOUR {
                start.restore();
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

#[tokio::test]
async fn a_directory_others_can_write_to_is_refused_when_it_appears_later() {
    let start = Start::new().await;
    fs::remove_dir(start.path("data")).unwrap();
    let opened = start
        .run(async |now| {
            assert_eq!(now, 0, "the server did not check the directory again");
            start.make_directory(0o777);
            fs::write(start.path("data/foreign"), "").unwrap();
            start.restore();
        })
        .await;
    let error = opened.expect_err("the server refuses the directory");
    assert!(error.contains("mode 0777"), "{error}");
}

/// What the server logs, to count the warnings about its data directory.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    /// How many warnings said that others can list the directory, and how many that it
    /// could not be checked.
    fn directory_warnings(&self) -> [usize; 2] {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        [
            "others can list the data directory",
            "could not check the data directory's mode",
        ]
        .map(|warning| text.matches(warning).count())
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
async fn a_directory_warning_is_logged_again_only_when_it_changes() {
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
    let start = Start::new().await;
    start.damage();
    // With a file that is not its own, warden does not change the directory's mode.
    fs::write(start.path("data/foreign"), "").unwrap();
    let set_mode =
        |mode| fs::set_permissions(start.path("data"), Permissions::from_mode(mode)).unwrap();
    set_mode(0o755);
    let opened = start
        .run(async |now| {
            let (expected, change): (_, &dyn Fn()) = match now {
                0 => ([1, 0], &|| {}),
                15 => ([1, 0], &|| set_mode(0o700)),
                // Nothing to warn about: that is a change too.
                30 => ([1, 0], &|| set_mode(0o755)),
                45 => ([2, 0], &|| {
                    fs::rename(start.path("data"), start.path("away")).unwrap();
                }),
                60 => ([2, 1], &|| {}),
                75 => ([2, 1], &|| {
                    fs::rename(start.path("away"), start.path("data")).unwrap();
                }),
                90 => ([3, 1], &|| start.restore()),
                _ => panic!("the server did not open the backup"),
            };
            assert_eq!(logs.directory_warnings(), expected, "{now}");
            change();
        })
        .await;
    assert_restored(&opened.unwrap()).await;
    assert_eq!(logs.directory_warnings(), [3, 1]);
}

#[tokio::test]
async fn the_first_try_creates_the_database() {
    let start = Start::new().await;
    assert_migrated(&start.run_at_once().await.unwrap()).await;
}

#[tokio::test]
async fn no_database_is_created_where_one_was_moved_away() {
    let start = Start::new().await;
    start.damage();
    let opened = start
        .run(async |now| match now {
            0 => fs::remove_file(start.database()).unwrap(),
            15 => {
                assert!(!start.database().exists());
                // As at the beginning of a copy.
                fs::write(start.database(), "").unwrap();
            }
            30 => {
                assert_eq!(fs::read(start.database()).unwrap(), b"");
                start.restore();
            }
            _ => panic!("the server did not open the backup"),
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

/// As when its volume is mounted late.
#[tokio::test]
async fn no_database_is_created_in_a_directory_that_appears_later() {
    let start = Start::new().await;
    fs::remove_dir(start.path("data")).unwrap();
    let opened = start
        .run(async |now| match now {
            0 => start.make_directory(0o700),
            15 => {
                assert!(!start.database().exists());
                start.restore();
            }
            _ => panic!("the server did not open the backup"),
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

#[tokio::test]
async fn a_path_that_is_no_file_stops_the_server_at_once() {
    let start = Start::new().await;
    symlink(start.path("backup.db"), start.database()).unwrap();
    let error = start.run_at_once().await.unwrap_err();
    assert!(error.contains("is a symbolic link"), "{error}");
    fs::remove_file(start.database()).unwrap();
    fs::create_dir(start.database()).unwrap();
    let error = start.run_at_once().await.unwrap_err();
    assert!(error.contains("is not a regular file"), "{error}");
}

/// Waiting does not help there, and whoever changed the version is looking.
#[tokio::test]
async fn the_database_of_a_later_version_stops_the_server_at_once() {
    let start = Start::new().await;
    start.restore();
    let mut database = start.connect().await;
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (9999, 'later', TRUE, x'00', 0)",
    )
    .execute(&mut database)
    .await
    .unwrap();
    database.close().await.unwrap();
    let error = start.run_at_once().await.unwrap_err();
    for said in [
        "a later version of warden has used this database",
        "restore the whole data directory",
        "applying database migrations",
    ] {
        assert!(error.contains(said), "{error}");
    }
    assert_eq!(start.told(), 0);
}

#[tokio::test]
async fn a_migration_waits_for_a_lock() {
    let start = Start::new().await;
    let mut other = start.before_last_migration().await;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut other)
        .await
        .unwrap();
    // Closed at the first wait, which releases the lock.
    let other = Cell::new(Some(other));
    let opened = start
        .run(async |_| other.take().unwrap().close().await.unwrap())
        .await;
    assert_migrated(&opened.unwrap()).await;
}

#[tokio::test]
async fn a_migration_waits_for_a_file_that_can_be_written() {
    let start = Start::new().await;
    let database = start.before_last_migration().await;
    database.close().await.unwrap();
    // Of the files next to it too: SQLite made them read-only like the database.
    let set_mode = |mode| {
        for file in fs::read_dir(start.path("data")).unwrap() {
            fs::set_permissions(file.unwrap().path(), Permissions::from_mode(mode)).unwrap();
        }
    };
    set_mode(0o400);
    let opened = start
        .run(async |now| {
            assert_eq!(now, 0, "the server did not open the file");
            set_mode(0o600);
        })
        .await;
    assert_migrated(&opened.unwrap()).await;
}

#[tokio::test]
async fn a_damaged_list_of_migrations_is_waited_for() {
    let start = Start::new().await;
    start.restore();
    let mut database = start.connect().await;
    let (page, size): (i64, i64) = sqlx::query_as(
        "SELECT rootpage, page_size FROM sqlite_master, pragma_page_size \
         WHERE name = '_sqlx_migrations'",
    )
    .fetch_one(&mut database)
    .await
    .unwrap();
    database.close().await.unwrap();
    let (page, size) = (
        usize::try_from(page).unwrap(),
        usize::try_from(size).unwrap(),
    );
    let mut bytes = fs::read(start.database()).unwrap();
    bytes[(page - 1) * size..page * size].fill(0xff);
    fs::write(start.database(), bytes).unwrap();
    let opened = start.run(async |_| start.restore()).await;
    assert_restored(&opened.unwrap()).await;
}

/// It ends the server and leaves nothing of itself, so that it can be applied once its
/// cause is gone.
#[tokio::test]
async fn a_failed_migration_leaves_nothing_half_applied() {
    let start = Start::new().await;
    let mut database = start.before_last_migration().await;
    // The last change of the last migration fails, after its first ones.
    sqlx::query("CREATE TABLE trimmed_approvals (request_id TEXT)")
        .execute(&mut database)
        .await
        .unwrap();
    let error = start.run_at_once().await.unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    // Fails if one of the first changes stayed, as this adds the same columns.
    sqlx::raw_sql(
        "ALTER TABLE requests ADD COLUMN accepts_partial INTEGER; \
         ALTER TABLE requests DROP COLUMN accepts_partial; \
         ALTER TABLE github_permissions ADD COLUMN left_out TEXT; \
         ALTER TABLE github_permissions DROP COLUMN left_out; \
         DROP TABLE trimmed_approvals",
    )
    .execute(&mut database)
    .await
    .unwrap();
    database.close().await.unwrap();
    assert_migrated(&start.run_at_once().await.unwrap()).await;
}

/// The process itself stays up, says why, and stops as told.
#[tokio::test]
async fn the_server_stays_up_until_it_is_stopped() {
    let start = Start::new().await;
    start.damage();
    let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
        .env_clear()
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .envs(start.settings())
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stdout.take().unwrap()).lines();
    let said = log.find(|line| line.as_ref().unwrap().contains("cannot open its database"));
    let pid = i32::try_from(child.id()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let status = child.wait().unwrap();
    let said = said.expect("the server exited").unwrap();
    assert!(said.contains("file is not a database"), "{said}");
    assert!(status.success(), "{status}");
}
