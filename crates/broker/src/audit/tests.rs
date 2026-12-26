use warden_broker_proto::Id;

use super::file::read_entries;
use super::*;
use crate::requests::FAR_FUTURE;
use crate::store;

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
    };
    let (json, entry) = encode_line(
        &KnownEntry::genesis(),
        &event,
        1_800_000_000,
        MAX_LINE_BYTES,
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
        MAX_LINE_BYTES,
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
    AuditEvent::Denied { id: Id::random() }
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

/// An `Error` event whose line after `last`, dated 5, is exactly `bytes` long.
fn error_event_of_line_len(last: &KnownEntry, bytes: usize) -> AuditEvent {
    let event = |message: String| AuditEvent::Error {
        context: "test".to_owned(),
        message,
    };
    let (empty, _) = encode_line(last, &event(String::new()), 5, MAX_LINE_BYTES).unwrap();
    event("x".repeat(bytes - empty.len()))
}

#[tokio::test]
async fn an_entry_longer_than_the_log_can_read_back_is_refused_unwritten() {
    let (_dir, pool, log) = log().await;
    log.set_clock(Arc::new(At(5)));
    log.append(denied()).await.unwrap();
    let before = verify(&pool).await.unwrap();

    let too_long = error_event_of_line_len(&before, MAX_LINE_BYTES + 1);
    assert!(matches!(
        log.append(too_long).await,
        Err(AuditError::EntryTooLarge { ref kind, bytes, .. })
            if kind == "error" && bytes == MAX_LINE_BYTES + 1
    ));
    // Nothing was written, and the log goes on.
    assert_eq!(verify(&pool).await.unwrap(), before);
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 2);
}

/// The bound is per line, not per log: an entry after one of 16 MiB is read too.
#[tokio::test]
async fn an_entry_exactly_as_long_as_the_bound_is_written_and_reads_back() {
    let (dir, pool, log) = log().await;
    log.set_clock(Arc::new(At(5)));
    let longest = error_event_of_line_len(&KnownEntry::genesis(), MAX_LINE_BYTES);
    log.append(longest).await.unwrap();
    assert_eq!(verify(&pool).await.unwrap().seq, 1);
    log.append(denied()).await.unwrap();
    let end = verify(&pool).await.unwrap();
    assert_eq!(end.seq, 2);

    let path = dir.path().join("export.jsonl");
    let mut out = tokio::fs::File::create(&path).await.unwrap();
    assert_eq!(export(&pool, &mut out).await.unwrap(), end);
    assert_eq!(verify_file(&path).unwrap(), end);
}

/// A log of 5,000 entries is over 100 times what a `BufReader` holds, so lines straddle
/// its refills many times over.
#[test]
fn a_file_is_read_whole_and_a_line_over_the_bound_refused() {
    const ENTRIES: u64 = 5_000;
    let mut text = String::new();
    let mut last = KnownEntry::genesis();
    for _ in 0..ENTRIES {
        let (line, next) = encode_line(&last, &denied(), 5, MAX_LINE_BYTES).unwrap();
        text.push_str(&line);
        text.push('\n');
        last = next;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, &text).unwrap();
    assert_eq!(verify_file(&path).unwrap(), last);

    text.push_str(&"x".repeat(MAX_LINE_BYTES + 1));
    text.push('\n');
    assert!(matches!(
        read(&text),
        Err(AuditError::Malformed { line, .. }) if line == ENTRIES + 1
    ));
}
