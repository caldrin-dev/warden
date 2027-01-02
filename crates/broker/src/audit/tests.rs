use warden_broker_proto::Id;

use super::file::read_entries;
use super::*;
use crate::requests::FAR_FUTURE;
use crate::store;

pub(crate) mod dead_connection;
mod ended;

/// Verify the JSON lines `text`.
fn read(text: &str) -> Result<KnownEntry, AuditError> {
    read_entries(text.as_bytes(), |_, _| Ok(()))
}

/// Pins the exact stored format and hash of one line: changing either
/// breaks verification of every existing log.
#[test]
fn canonical_line_golden() {
    let event = AuditEvent::Denied {
        id: Id::try_from("00112233445566778899aabbccddeeff".to_owned()).unwrap(),
        app: None,
    };
    let (json, entry) = encode_line(
        &KnownEntry::genesis(),
        &event,
        1_800_000_000,
        max_line_bytes(),
    )
    .unwrap();
    assert_eq!(
        json,
        r#"{"seq":1,"ts":1800000000,"prev":"0000000000000000000000000000000000000000000000000000000000000000","event":{"type":"denied","id":"00112233445566778899aabbccddeeff"},"hash":"c6eb8215a82f820edf38173bbbf9328156ba10a3caabedf2713f026a5a726c68"}"#
    );
    // Independently: printf '%s\n%s' <64 zeros> '{"seq":1,"ts":1800000000,"event":{…}}' | shasum -a 256
    assert_eq!(
        entry.hash,
        "c6eb8215a82f820edf38173bbbf9328156ba10a3caabedf2713f026a5a726c68"
    );
    assert_eq!(read(&format!("{json}\n")).unwrap(), entry);
}

/// A log written by 0.12.0 holds mints with no repository. It must still open,
/// verify and re-serialise to the same bytes after the upgrade.
#[test]
fn a_v0_12_0_github_token_minted_line_still_verifies() {
    let event_json = r#"{"type":"github_token_minted","grant_id":"00112233445566778899aabbccddeeff","agent":"build-agent","installation_id":42,"permissions":["contents:write"],"expires_at":1800003600}"#;
    let event: AuditEvent = serde_json::from_str(event_json).unwrap();
    assert_eq!(serde_json::to_string(&event).unwrap(), event_json);
    let (json, entry) = encode_line(
        &KnownEntry::genesis(),
        &event,
        1_800_000_000,
        max_line_bytes(),
    )
    .unwrap();
    assert_eq!(read(&format!("{json}\n")).unwrap(), entry);
}

#[test]
fn unknown_fields_are_rejected_on_parse() {
    let event = r#"{"type":"denied","id":"00112233445566778899aabbccddeeff","note":"x"}"#;
    assert!(serde_json::from_str::<AuditEvent>(event).is_err());
    let line = format!(
        r#"{{"seq":1,"ts":0,"prev":"{GENESIS}","event":{{"type":"denied","id":"00112233445566778899aabbccddeeff"}},"hash":"","note":"x"}}"#
    );
    assert!(serde_json::from_str::<Line>(&line).is_err());
}

struct At(i64);

impl Clock for At {
    fn now(&self) -> i64 {
        self.0
    }
}

#[test]
fn an_unusable_clock_dates_no_entry() {
    assert_eq!(entry_time(&At(5)).unwrap(), 5);
    assert!(matches!(
        entry_time(&At(FAR_FUTURE)),
        Err(AuditError::Clock)
    ));
}

async fn log() -> (tempfile::TempDir, PgPool, AuditLog) {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    (dir, pool, log)
}

fn denied() -> AuditEvent {
    AuditEvent::Denied {
        id: Id::random(),
        app: None,
    }
}

/// The log works again with the clock.
#[tokio::test]
async fn an_unusable_clock_adds_no_entry() {
    let (_dir, pool, log) = log().await;
    log.append(denied()).await.unwrap();
    log.set_clock(Arc::new(At(FAR_FUTURE)));
    for _ in 0..2 {
        let got = log.append(denied()).await;
        assert!(matches!(got, Err(AuditError::Clock)), "{got:?}");
        assert_eq!(verify(&pool).await.unwrap().seq, 1);
    }
    log.set_clock(Arc::new(At(5)));
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 2);
}

/// What the tests of the longest line lower it to. The database keeps one of this length as it
/// keeps one of 16 MiB, in parts beside its row, and reading it refills every buffer.
const SHORT_LINE: u64 = 256 * 1024;

/// An `Error` event whose line after `last`, dated 5, is exactly `bytes` long.
fn error_event_of_line_len(last: &KnownEntry, bytes: usize) -> AuditEvent {
    let event = |message: String| AuditEvent::Error {
        context: "test".to_owned(),
        message,
    };
    let (empty, _) = encode_line(last, &event(String::new()), 5, max_line_bytes()).unwrap();
    event("x".repeat(bytes - empty.len()))
}

#[tokio::test]
async fn an_entry_longer_than_the_log_can_read_back_is_refused_unwritten() {
    let _shorter = MAX_LINE_BYTES.lower(SHORT_LINE);
    let (_dir, pool, log) = log().await;
    log.set_clock(Arc::new(At(5)));
    log.append(denied()).await.unwrap();
    let before = verify(&pool).await.unwrap();

    let too_long = error_event_of_line_len(&before, max_line_bytes() + 1);
    assert!(matches!(
        log.append(too_long).await,
        Err(AuditError::EntryTooLarge { ref kind, bytes, .. })
            if kind == "error" && bytes == max_line_bytes() + 1
    ));
    // Nothing was written, and the log goes on.
    assert_eq!(verify(&pool).await.unwrap(), before);
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 2);
}

/// The bound is per line, not per log: an entry after the longest one is read too.
#[tokio::test]
async fn an_entry_exactly_as_long_as_the_bound_is_written_and_reads_back() {
    let _shorter = MAX_LINE_BYTES.lower(SHORT_LINE);
    let (dir, pool, log) = log().await;
    log.set_clock(Arc::new(At(5)));
    let longest = error_event_of_line_len(&KnownEntry::genesis(), max_line_bytes());
    log.append(longest).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 1);
    let stored: i32 = sqlx::query_scalar("SELECT octet_length(line) FROM audit_entries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(usize::try_from(stored).unwrap(), max_line_bytes());
    log.append(denied()).await.unwrap();
    let end = verify(&pool).await.unwrap();
    assert_eq!(end.seq, 2);

    let path = dir.path().join("export.jsonl");
    let mut out = tokio::fs::File::create(&path).await.unwrap();
    assert_eq!(export(&pool, &mut out).await.unwrap(), end);
    assert_eq!(verify_file(&path).unwrap(), end);
}

/// A small bound, set by the test, through [`AuditLog::append`] and its limits.
#[tokio::test]
async fn an_entry_exactly_as_long_as_a_set_bound_is_appended_and_a_longer_one_is_not() {
    const BOUND: usize = 4096;
    let (_dir, pool, log) = log().await;
    log.set_clock(Arc::new(At(5)));
    log.set_max_line(BOUND);
    let longest = error_event_of_line_len(&KnownEntry::genesis(), BOUND);
    log.append(longest).await.unwrap();
    let before = verify(&pool).await.unwrap();
    assert_eq!(before.seq, 1);

    let too_long = error_event_of_line_len(&before, BOUND + 1);
    assert!(matches!(
        log.append(too_long).await,
        Err(AuditError::EntryTooLarge { bytes, .. }) if bytes == BOUND + 1
    ));
    assert_eq!(verify(&pool).await.unwrap(), before);
}

/// Something else stored a row that warden could not have written. The bound is the real one
/// here, so the database takes and returns a line of 16 MiB.
#[tokio::test]
async fn a_stored_line_over_the_bound_is_refused() {
    let (_dir, pool, _log) = log().await;
    assert_eq!(max_line_bytes(), 16 * 1024 * 1024);
    sqlx::query("INSERT INTO audit_entries VALUES (1, repeat('a', 64), $1)")
        .bind("x".repeat(max_line_bytes() + 1))
        .execute(&pool)
        .await
        .unwrap();
    let refused = verify(&pool).await;
    assert!(
        matches!(&refused, Err(AuditError::Malformed { line: 1, reason })
            if reason.starts_with("longer than")),
        "{refused:?}"
    );
}

/// What an entry or the clock is refused for is not trouble with the log.
#[tokio::test]
async fn only_a_database_that_does_not_take_an_entry_is_reported() {
    let (_dir, pool, log) = log().await;
    log.set_max_line(10);
    log.append(denied()).await.unwrap_err();
    log.set_max_line(max_line_bytes());
    log.set_clock(Arc::new(At(FAR_FUTURE)));
    log.append(denied()).await.unwrap_err();
    log.set_clock(Arc::new(At(5)));
    log.check_end().await.unwrap();

    let writing = crate::testkit::hold_write_lock(&pool).await;
    let soon = crate::testkit::give_up_on_the_lock_soon();
    let late = log.append(denied()).await;
    assert!(matches!(late, Err(AuditError::LockTimeout)), "{late:?}");
    let found = log.check_end().await;
    assert!(matches!(found, Err(AuditError::Unwritable(_))), "{found:?}");
    writing.rollback().await.unwrap();
    drop(soon);
    log.check_end().await.unwrap();
    log.append(denied()).await.unwrap();
    log.check_end().await.unwrap();
}

/// Refuse each entry with the `SQLSTATE` `code`, at once or, as in [`hang_inserts`], in its
/// commit, until [`take_entries`].
async fn refuse_entries(pool: &PgPool, code: &str, when: &str) {
    let sql = format!(
        "CREATE OR REPLACE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'refused by the test' USING ERRCODE = '{code}'; END $$;
         CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON audit_entries {when}
             FOR EACH ROW EXECUTE FUNCTION refuse()"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

async fn take_entries(pool: &PgPool) {
    sqlx::raw_sql("DROP TRIGGER refuse ON audit_entries")
        .execute(pool)
        .await
        .unwrap();
}

/// What an entry that is rolled back cannot show to be over: a lack of resources, such as a
/// full disk, and what went wrong in a commit.
#[tokio::test]
async fn only_an_entry_ends_what_a_rolled_back_one_does_not_meet() {
    let (_dir, pool, log) = log().await;
    for (code, when) in [
        ("53100", ""),
        ("53400", ""),
        ("42501", "DEFERRABLE INITIALLY DEFERRED"),
    ] {
        refuse_entries(&pool, code, when).await;
        log.append(denied()).await.unwrap_err();
        take_entries(&pool).await;
        // Another failure since then says nothing of the first.
        refuse_entries(&pool, "42501", "").await;
        log.append(denied()).await.unwrap_err();
        take_entries(&pool).await;
        for _ in 0..2 {
            let found = log.check_end().await;
            assert!(
                matches!(found, Err(AuditError::Unwritable(_))),
                "{code}: {found:?}"
            );
        }
        let before = verify(&pool).await.unwrap().seq;
        log.append(denied()).await.unwrap();
        log.check_end().await.unwrap();
        assert_eq!(verify(&pool).await.unwrap().seq, before + 1);
    }
}

/// The disk may fill up after the entry that failed.
#[tokio::test]
async fn a_full_disk_that_only_the_check_meets_is_over_with_an_entry_too() {
    let (_dir, pool, log) = log().await;
    for code in ["42501", "53100"] {
        refuse_entries(&pool, code, "").await;
        if code == "42501" {
            log.append(denied()).await.unwrap_err();
        }
        log.check_end().await.unwrap_err();
        take_entries(&pool).await;
    }
    log.check_end().await.unwrap_err();
    log.append(denied()).await.unwrap();
    log.check_end().await.unwrap();
}

/// Nothing has to fail first, and a lack of resources is over once the next try meets none.
#[tokio::test]
async fn whether_the_log_takes_entries_is_found_without_one() {
    let (_dir, pool, log) = log().await;
    log.append(denied()).await.unwrap();
    let before = verify(&pool).await.unwrap();
    log.check_takes_entries().await.unwrap();
    for code in ["42501", "53100"] {
        refuse_entries(&pool, code, "").await;
        log.check_end().await.unwrap();
        for _ in 0..2 {
            let found = log.check_takes_entries().await;
            assert!(
                matches!(found, Err(AuditError::Database(_))),
                "{code}: {found:?}"
            );
        }
        take_entries(&pool).await;
        log.check_takes_entries().await.unwrap();
    }
    assert_eq!(verify(&pool).await.unwrap(), before);
}

/// Far less than the hour that a statement hangs for here.
const SHORT_STATEMENT: Duration = Duration::from_millis(100);

/// Make each insert of an entry hang, at once or, with `DEFERRABLE INITIALLY DEFERRED` as
/// `when`, in its commit, until [`end_the_hang`].
async fn hang_inserts(pool: &PgPool, when: &str) {
    let sql = format!(
        "CREATE SEQUENCE hung;
         CREATE FUNCTION hang() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM nextval('hung'); PERFORM pg_sleep(3600); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hang AFTER INSERT ON audit_entries {when}
             FOR EACH ROW EXECUTE FUNCTION hang()"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

/// Wait until an insert hangs. Others see at once what a sequence holds.
async fn until_hung(pool: &PgPool) {
    let has_hung = "SELECT is_called FROM hung";
    while !sqlx::query_scalar::<_, bool>(has_hung)
        .fetch_one(pool)
        .await
        .unwrap()
    {
        tokio::task::yield_now().await;
    }
}

/// End the sessions that hold the write lock, as a hung one does, and let inserts through.
async fn end_the_hang(pool: &PgPool) {
    let sql = "SELECT pg_terminate_backend(pid) FROM pg_locks, \
               (SELECT hashtextextended(current_schema(), 0) AS key) AS k \
               WHERE locktype = 'advisory' AND granted AND objsubid = 1 \
               AND ((classid::bigint << 32) | objid::bigint) = k.key";
    let drop_it = "DROP FUNCTION hang() CASCADE; DROP SEQUENCE hung";
    for sql in [sql, drop_it] {
        sqlx::raw_sql(sql).execute(pool).await.unwrap();
    }
}

async fn in_time<T>(work: impl Future<Output = T>) -> T {
    crate::test_wait::within_hang("the database giving up", work).await
}

/// One statement or commit that hangs must not hold back every later entry.
#[tokio::test]
async fn an_append_that_hangs_gives_up_and_the_log_goes_on() {
    let (_dir, pool, log) = log().await;
    log.append(denied()).await.unwrap();
    let mut written = 1;
    for (when, is_expected) in [
        (
            "",
            (|e| matches!(e, AuditError::Database(_))) as fn(&AuditError) -> bool,
        ),
        // Whether the commit was made is not known.
        ("DEFERRABLE INITIALLY DEFERRED", |e| {
            matches!(e, AuditError::CommitUnknown)
        }),
    ] {
        hang_inserts(&pool, when).await;
        let hung = if when.is_empty() {
            log.set_statement_wait(SHORT_STATEMENT);
            in_time(log.append(denied())).await
        } else {
            // The database does not end a commit. Only warden gives up, after this long.
            let passing = async {
                until_hung(&pool).await;
                crate::test_wait::pass(STATEMENT_WAIT + GRACE).await;
            };
            in_time(async { tokio::join!(log.append(denied()), passing).0 }).await
        };
        let hung = hung.unwrap_err();
        assert!(is_expected(&hung), "{when}: {hung:?}");
        let found = log.check_end().await;
        assert!(matches!(found, Err(AuditError::Unwritable(_))), "{found:?}");

        log.set_statement_wait(STATEMENT_WAIT);
        end_the_hang(&pool).await;
        log.append(denied()).await.unwrap();
        log.check_end().await.unwrap();
        written += 1;
        assert_eq!(verify(&pool).await.unwrap().seq, written);
    }
}

/// The short reads of a check give up too, but not the one of the whole log, which takes
/// as long as the log is.
#[tokio::test]
async fn a_check_gives_up_on_a_short_read_and_not_on_a_long_log() {
    let (_dir, pool, log) = log().await;
    for _ in 0..3 {
        log.append(denied()).await.unwrap();
    }
    log.set_statement_wait(SHORT_STATEMENT);
    let mut busy = pool.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE audit_head IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *busy)
        .await
        .unwrap();
    let (whole, end) = tokio::join!(in_time(log.check()), in_time(log.check_end()));
    for late in [whole, end] {
        assert!(matches!(late, Err(AuditError::Database(_))), "{late:?}");
    }
    busy.rollback().await.unwrap();

    // The rows together take longer than a whole statement may.
    sqlx::raw_sql(
        "ALTER TABLE audit_entries RENAME TO entries;
         CREATE VIEW audit_entries AS SELECT seq, hash, line FROM entries
             WHERE pg_sleep(0.05) IS NOT NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    in_time(log.check()).await.unwrap();
}

/// A log of 5,000 entries is over 100 times what a `BufReader` holds, so lines straddle
/// its refills many times over.
#[test]
fn a_file_is_read_whole_and_a_line_over_the_bound_refused() {
    const ENTRIES: u64 = 5_000;
    let mut text = String::new();
    let mut last = KnownEntry::genesis();
    for _ in 0..ENTRIES {
        let (line, next) = encode_line(&last, &denied(), 5, max_line_bytes()).unwrap();
        text.push_str(&line);
        text.push('\n');
        last = next;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, &text).unwrap();
    assert_eq!(verify_file(&path).unwrap(), last);

    text.push_str(&"x".repeat(max_line_bytes() + 1));
    text.push('\n');
    assert!(matches!(
        read(&text),
        Err(AuditError::Malformed { line, .. }) if line == ENTRIES + 1
    ));
}
