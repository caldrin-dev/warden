use warden_broker_proto::Id;

use super::*;
use crate::requests::FAR_FUTURE;

/// Pins the exact on-disk format and hash of one line: changing either
/// breaks verification of every existing log.
#[test]
fn canonical_line_golden() {
    let event = AuditEvent::Denied {
        id: Id::try_from("00112233445566778899aabbccddeeff".to_owned()).unwrap(),
    };
    let (seq, ts) = (1, 1_800_000_000);
    let hash = compute_hash(
        GENESIS,
        &Body {
            seq,
            ts,
            event: &event,
        },
    )
    .unwrap();
    let line = Line {
        seq,
        ts,
        prev: GENESIS.to_owned(),
        event,
        hash,
    };
    let json = serde_json::to_string(&line).unwrap();
    assert_eq!(
        json,
        r#"{"seq":1,"ts":1800000000,"prev":"0000000000000000000000000000000000000000000000000000000000000000","event":{"type":"denied","id":"00112233445566778899aabbccddeeff"},"hash":"c6eb8215a82f820edf38173bbbf9328156ba10a3caabedf2713f026a5a726c68"}"#
    );
    // Independently: printf '%s\n%s' <64 zeros> '{"seq":1,"ts":1800000000,"event":{…}}' | shasum -a 256
    assert_eq!(
        line.hash,
        "c6eb8215a82f820edf38173bbbf9328156ba10a3caabedf2713f026a5a726c68"
    );
    let mut head = Head::genesis();
    open::verify_lines(
        &mut format!("{json}\n").as_bytes(),
        &mut head,
        &mut Search::new(None),
    )
    .unwrap();
    assert_eq!((head.seq, head.hash), (1, line.hash));
}

/// A log written by 0.12.0 holds mints with no repository. It must still open,
/// verify and re-serialise to the same bytes after the upgrade.
#[test]
fn a_v0_12_0_github_token_minted_line_still_verifies() {
    let event_json = r#"{"type":"github_token_minted","grant_id":"00112233445566778899aabbccddeeff","agent":"build-agent","installation_id":42,"permissions":["contents:write"],"expires_at":1800003600}"#;
    let event: AuditEvent = serde_json::from_str(event_json).unwrap();
    assert_eq!(serde_json::to_string(&event).unwrap(), event_json);
    let (seq, ts) = (1, 1_800_000_000);
    let hash = compute_hash(
        GENESIS,
        &Body {
            seq,
            ts,
            event: &event,
        },
    )
    .unwrap();
    let line = Line {
        seq,
        ts,
        prev: GENESIS.to_owned(),
        event,
        hash: hash.clone(),
    };
    let text = format!("{}\n", serde_json::to_string(&line).unwrap());
    let mut head = Head::genesis();
    open::verify_lines(&mut text.as_bytes(), &mut head, &mut Search::new(None)).unwrap();
    assert_eq!((head.seq, head.hash), (1, hash));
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

#[tokio::test]
async fn append_after_write_error_is_poisoned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, "").unwrap();
    // A read-only handle makes every write fail without any test hook in production code.
    let read_only = std::fs::File::open(&path).unwrap();
    let log = AuditLog::from_parts(read_only, path.clone(), Head::genesis());
    let event = || AuditEvent::Denied { id: Id::random() };

    assert!(matches!(log.append(event()).await, Err(AuditError::Io(_))));
    assert!(matches!(
        log.append(event()).await,
        Err(AuditError::Poisoned)
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
}

struct At(i64);

impl Clock for At {
    fn now(&self) -> i64 {
        self.0
    }
}

/// Cutting a torn line and recording that go together: without a date for the
/// record the file stays as it is, and the log works again with the clock.
#[tokio::test]
async fn an_unusable_clock_leaves_a_torn_line_for_later() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    let event = || AuditEvent::Denied { id: Id::random() };
    log.append(event()).await.unwrap();
    let mut torn = std::fs::read_to_string(&path).unwrap();
    torn.push_str("{\"seq\":2,");
    std::fs::write(&path, &torn).unwrap();

    log.set_clock(Arc::new(At(FAR_FUTURE))).await;
    for _ in 0..2 {
        let got = log.append(event()).await;
        assert!(matches!(got, Err(AuditError::Clock)), "{got:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), torn);
    }

    log.set_clock(Arc::new(At(5))).await;
    log.append(event()).await.unwrap();
    // The first entry, the record of the cut and the new entry.
    assert_eq!(open::verify(&path).unwrap(), 3);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("discarded torn tail"), "{text}");
}

#[test]
fn an_unusable_clock_dates_no_entry() {
    assert_eq!(entry_time(&At(5)).unwrap(), 5);
    assert!(matches!(
        entry_time(&At(FAR_FUTURE)),
        Err(AuditError::Clock)
    ));
}

/// An `Error` event whose line after `head` is exactly `bytes` long,
/// newline excluded, when written with the current clock.
fn error_event_of_line_len(head: &Head, bytes: usize) -> AuditEvent {
    let event = |message: String| AuditEvent::Error {
        context: "test".to_owned(),
        message,
    };
    let line = Line {
        seq: head.seq + 1,
        ts: SystemClock.now(),
        prev: head.hash.clone(),
        event: event(String::new()),
        hash: GENESIS.to_owned(),
    };
    let empty = serde_json::to_vec(&line).unwrap().len();
    event("x".repeat(bytes - empty))
}

#[tokio::test]
async fn an_entry_longer_than_the_log_can_read_back_is_refused_unwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    log.append(AuditEvent::Denied { id: Id::random() })
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let head = log.state.lock().await.head.clone();

    let too_long = error_event_of_line_len(&head, MAX_LINE_BYTES + 1);
    assert!(matches!(
        log.append(too_long).await,
        Err(AuditError::EntryTooLarge { ref kind, bytes, .. })
            if kind == "error" && bytes == MAX_LINE_BYTES + 1
    ));
    // Not a byte was written, and the log is not poisoned.
    assert_eq!(std::fs::read(&path).unwrap(), before);
    log.append(AuditEvent::Denied { id: Id::random() })
        .await
        .unwrap();
    assert_eq!(open::verify(&path).unwrap(), 2);
    drop(log);
    AuditLog::open(&path).await.unwrap();
}

/// A file mounted on its own is still found at its path after the host deleted
/// it, as the one open: only its link count tells.
#[test]
fn a_deleted_file_is_not_the_log_even_if_its_path_still_leads_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, "").unwrap();
    let file = File::open(&path).unwrap();
    let at_path = file.metadata().unwrap();
    assert!(is_still_at_path(&file.metadata().unwrap(), &at_path));

    std::fs::remove_file(&path).unwrap();
    let at_path = file.metadata().unwrap();
    assert!(!is_still_at_path(&file.metadata().unwrap(), &at_path));
}

#[tokio::test]
async fn an_entry_exactly_as_long_as_the_bound_is_written_and_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();

    let longest = error_event_of_line_len(&Head::genesis(), MAX_LINE_BYTES);
    log.append(longest).await.unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        len_u64(MAX_LINE_BYTES) + 1
    );
    assert_eq!(open::verify(&path).unwrap(), 1);

    // The bound is per line, not per file: the log is now over 16 MiB, and an
    // entry after it must still be read and verified. A reader capped at
    // `MAX_LINE_BYTES` for the whole file would stop after the first line and
    // succeed without ever seeing the second.
    log.append(AuditEvent::Denied { id: Id::random() })
        .await
        .unwrap();
    assert_eq!(open::verify(&path).unwrap(), 2);
    let expected = log.state.lock().await.head.clone();
    assert_eq!(expected.seq, 2);
    drop(log);
    let reopened = AuditLog::open(&path).await.unwrap();
    let head = reopened.state.lock().await.head.clone();
    assert_eq!(
        (head.seq, head.hash, head.len),
        (expected.seq, expected.hash, expected.len)
    );
}
