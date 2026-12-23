//! Integration tests for the hash-chained audit log.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use warden_broker::audit::{AuditError, AuditEvent, AuditLog, verify};
use warden_broker::audit_throttle::{Allowance, Summary};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::{AgentName, Id};

fn denied() -> AuditEvent {
    AuditEvent::Denied { id: Id::random() }
}

fn agent_added(name: &str) -> AuditEvent {
    AuditEvent::AgentAdded {
        agent: name.to_owned().try_into().expect("valid agent name"),
    }
}

async fn three_lines(path: &std::path::Path) {
    let log = AuditLog::open(path).await.unwrap();
    log.append(agent_added("alpha")).await.unwrap();
    log.append(AuditEvent::Error {
        context: "ctx".to_owned(),
        message: "original text".to_owned(),
    })
    .await
    .unwrap();
    log.append(denied()).await.unwrap();
}

#[tokio::test]
async fn chain_verifies_after_appends() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    assert_eq!(verify(&path).unwrap(), 3);
}

#[tokio::test]
async fn resume_continues_chain_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 4);
}

#[tokio::test]
async fn tampered_line_detected_at_its_seq() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("original text"));
    fs::write(&path, text.replace("original text", "forged text!")).unwrap();
    assert!(matches!(
        verify(&path),
        Err(AuditError::BrokenChain { seq: 2 })
    ));
}

#[tokio::test]
async fn deleted_line_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let text = fs::read_to_string(&path).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, l)| l)
        .collect();
    fs::write(&path, format!("{}\n", kept.join("\n"))).unwrap();
    assert!(matches!(
        verify(&path),
        Err(AuditError::SeqGap {
            expected: 2,
            found: 3
        })
    ));
}

#[tokio::test]
async fn deleted_first_line_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let text = fs::read_to_string(&path).unwrap();
    let rest: Vec<&str> = text.lines().skip(1).collect();
    fs::write(&path, format!("{}\n", rest.join("\n"))).unwrap();
    assert!(matches!(
        verify(&path),
        Err(AuditError::SeqGap {
            expected: 1,
            found: 2
        })
    ));
}

#[tokio::test]
async fn wrong_genesis_prev_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let text = fs::read_to_string(&path).unwrap();
    let forged = text.replacen(&"0".repeat(64), &"1".repeat(64), 1);
    fs::write(&path, forged).unwrap();
    assert!(matches!(
        verify(&path),
        Err(AuditError::BrokenChain { seq: 1 })
    ));
}

#[test]
fn malformed_line_is_an_error_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    fs::write(&path, "not json\n").unwrap();
    assert!(matches!(
        verify(&path),
        Err(AuditError::Malformed { line: 1, .. })
    ));
}

#[tokio::test]
async fn open_refuses_a_broken_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    fs::write(&path, "garbage\n").unwrap();
    assert!(matches!(
        AuditLog::open(&path).await,
        Err(AuditError::Malformed { line: 1, .. })
    ));
}

#[tokio::test]
async fn file_mode_is_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    log.append(AuditEvent::AgentRevoked {
        agent: AgentName::try_from("alpha".to_owned()).unwrap(),
    })
    .await
    .unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn torn_partial_tail_is_truncated_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let intact = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{intact}{{\"seq\":4,\"ts\":1,\"pre")).unwrap();

    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();

    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with(&intact));
    assert!(!text.contains("\"pre\n"));
    // 3 original + repair record + new event.
    assert_eq!(verify(&path).unwrap(), 5);
    let repair = text.lines().nth(3).unwrap();
    assert!(
        repair.contains("discarded torn tail of 20 bytes (sha256 "),
        "{repair}"
    );
}

#[tokio::test]
async fn valid_tail_missing_newline_is_kept_and_terminated() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.trim_end_matches('\n')).unwrap();

    let log = AuditLog::open(&path).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 3);
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 4);
    assert!(fs::read_to_string(&path).unwrap().ends_with('\n'));
}

#[tokio::test]
async fn midfile_corruption_still_refuses_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.replace("original text", "forged text!")).unwrap();
    assert!(matches!(
        AuditLog::open(&path).await,
        Err(AuditError::BrokenChain { seq: 2 })
    ));
}

#[tokio::test]
async fn torn_tail_inside_multibyte_char_is_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    let intact = fs::read(&path).unwrap();
    let log = AuditLog::open(&path).await.unwrap();
    log.append(AuditEvent::Error {
        context: "ctx".to_owned(),
        message: "h\u{e9}llo".to_owned(),
    })
    .await
    .unwrap();
    drop(log);
    let mut bytes = fs::read(&path).unwrap();
    let cut = bytes.iter().position(|b| *b == 0xC3).unwrap() + 1;
    bytes.truncate(cut);
    assert!(std::str::from_utf8(&bytes).is_err());
    fs::write(&path, &bytes).unwrap();

    // verify reports the torn tail distinctly instead of an I/O error.
    assert!(matches!(
        verify(&path),
        Err(AuditError::UnterminatedTail { .. })
    ));

    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 5);
    let text = fs::read_to_string(&path).unwrap();
    let expected = cut - intact.len();
    assert!(
        text.lines()
            .nth(3)
            .unwrap()
            .contains(&format!("discarded torn tail of {expected} bytes (sha256 ")),
        "{text}"
    );
}

#[test]
fn invalid_utf8_in_complete_line_names_the_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    fs::write(&path, b"\xff\xfe\n").unwrap();
    assert!(matches!(
        verify(&path),
        Err(AuditError::Malformed { line: 1, .. })
    ));
}

fn event_types(path: &std::path::Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["event"]["type"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[tokio::test]
async fn two_logs_on_same_file_interleave_and_chain_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let a = std::sync::Arc::new(AuditLog::open(&path).await.unwrap());
    let b = std::sync::Arc::new(AuditLog::open(&path).await.unwrap());

    for _ in 0..3 {
        a.append(denied()).await.unwrap();
        b.append(denied()).await.unwrap();
    }
    assert_eq!(verify(&path).unwrap(), 6);

    let mut tasks = Vec::new();
    for log in [&a, &b] {
        for _ in 0..20 {
            let log = log.clone();
            tasks.push(tokio::spawn(async move { log.append(denied()).await }));
        }
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    // verify checks that seq runs 1..=n without gaps and every link holds.
    assert_eq!(verify(&path).unwrap(), 46);
}

#[tokio::test]
async fn append_resyncs_after_external_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let server = AuditLog::open(&path).await.unwrap();
    server.append(denied()).await.unwrap();

    // Another process (here: a second handle, then dropped) appends.
    {
        let admin = AuditLog::open(&path).await.unwrap();
        admin.append(agent_added("beta")).await.unwrap();
        admin.append(agent_added("gamma")).await.unwrap();
    }
    server.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 4);
    assert_eq!(
        event_types(&path),
        ["denied", "agent_added", "agent_added", "denied"]
    );
}

#[tokio::test]
async fn append_repairs_torn_tail_left_by_another_writer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let server = AuditLog::open(&path).await.unwrap();
    server.append(denied()).await.unwrap();

    // Another writer crashed half way through a line.
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    std::io::Write::write_all(&mut file, br#"{"seq":2,"ts":1,"prev":"ab"#).unwrap();
    drop(file);

    server.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 3);
    assert_eq!(event_types(&path), ["denied", "error", "denied"]);
}

#[tokio::test]
async fn append_keeps_valid_unterminated_line_from_another_writer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let server = AuditLog::open(&path).await.unwrap();
    server.append(denied()).await.unwrap();
    {
        let admin = AuditLog::open(&path).await.unwrap();
        admin.append(agent_added("beta")).await.unwrap();
    }
    // Strip the final newline, as if the writer died just before it.
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.trim_end_matches('\n')).unwrap();

    server.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 3);
    assert_eq!(event_types(&path), ["denied", "agent_added", "denied"]);
}

#[tokio::test]
async fn append_resyncs_when_last_line_exceeds_read_window() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let server = AuditLog::open(&path).await.unwrap();
    server.append(denied()).await.unwrap();
    {
        let admin = AuditLog::open(&path).await.unwrap();
        admin
            .append(AuditEvent::Error {
                context: "ctx".to_owned(),
                message: "x".repeat(20_000),
            })
            .await
            .unwrap();
    }
    server.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 3);
}

#[tokio::test]
async fn append_times_out_on_held_lock_without_poisoning() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    // A shorter wait than the real 5 s, which works the same way.
    let lock_wait = std::time::Duration::from_millis(200);
    log.set_lock_wait(lock_wait).await;
    let holder = fs::File::open(&path).unwrap();
    holder.lock().unwrap();

    let started = std::time::Instant::now();
    let appended = within_hang(
        "the append giving up on the held lock",
        log.append(denied()),
    )
    .await;
    assert!(matches!(appended, Err(AuditError::LockTimeout)));
    let waited = started.elapsed();
    assert!(waited >= lock_wait, "{waited:?}");

    holder.unlock().unwrap();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 1);
}

#[tokio::test]
async fn cancelled_append_does_not_poison() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();

    // Hold the file lock so the append's blocking write is parked waiting for
    // it; dropping the future then cancels it mid-flight deterministically.
    let holder = fs::File::open(&path).unwrap();
    holder.lock().unwrap();
    let cancelled =
        tokio::time::timeout(std::time::Duration::from_millis(200), log.append(denied())).await;
    assert!(
        cancelled.is_err(),
        "append finished while the lock was held"
    );
    holder.unlock().unwrap();

    log.append(denied()).await.unwrap();
    // The dropped append still completed; both lines are on the chain.
    assert_eq!(verify(&path).unwrap(), 2);
}

/// Rewrite line `n` (1-based) of the log at `path` with `edit`.
fn edit_line(path: &std::path::Path, n: usize, edit: impl Fn(&str) -> String) {
    let text = fs::read_to_string(path).unwrap();
    let lines: Vec<String> = text
        .lines()
        .enumerate()
        .map(|(i, l)| if i + 1 == n { edit(l) } else { l.to_owned() })
        .collect();
    fs::write(path, format!("{}\n", lines.join("\n"))).unwrap();
}

#[tokio::test]
async fn injected_unknown_field_fails_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    edit_line(&path, 2, |l| l.replacen('{', r#"{"note":"forged","#, 1));
    assert!(matches!(
        verify(&path),
        Err(AuditError::Malformed { line: 2, .. })
    ));
    assert!(matches!(
        AuditLog::open(&path).await,
        Err(AuditError::Malformed { line: 2, .. })
    ));
}

#[tokio::test]
async fn injected_unknown_event_field_fails_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    edit_line(&path, 2, |l| {
        l.replacen(
            r#""type":"error","#,
            r#""type":"error","note":"forged","#,
            1,
        )
    });
    assert!(matches!(
        verify(&path),
        Err(AuditError::Malformed { line: 2, .. })
    ));
}

#[tokio::test]
async fn respaced_json_fails_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    edit_line(&path, 2, |l| l.replacen(r#","ts":"#, r#", "ts": "#, 1));
    assert!(matches!(
        verify(&path),
        Err(AuditError::Malformed { line: 2, .. })
    ));
}

#[tokio::test]
async fn reordered_keys_fail_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    three_lines(&path).await;
    // Move "hash" to the front: same JSON object, different bytes.
    edit_line(&path, 2, |l| {
        let (rest, hash) = l.rsplit_once(r#","hash":"#).unwrap();
        format!(
            r#"{{"hash":{},{}}}"#,
            hash.trim_end_matches('}'),
            &rest[1..]
        )
    });
    assert!(matches!(
        verify(&path),
        Err(AuditError::Malformed { line: 2, .. })
    ));
}

/// The newest line is what the next entry chains to, so opening a log whose last
/// line was altered must not build on it, or add to the file. A writer that has it
/// open already stops as well.
#[tokio::test]
async fn a_log_whose_last_line_was_altered_takes_no_more_entries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    log.append(AuditEvent::Error {
        context: "ctx".to_owned(),
        message: "original text".to_owned(),
    })
    .await
    .unwrap();
    let forged = fs::read_to_string(&path)
        .unwrap()
        .replace("original text", "forged text!");
    fs::write(&path, &forged).unwrap();

    assert!(matches!(
        AuditLog::open(&path).await,
        Err(AuditError::BrokenChain { seq: 1 })
    ));
    assert!(matches!(
        log.append(denied()).await,
        Err(AuditError::BrokenChain { seq: 1 })
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), forged);
}

/// The first `n` lines of `log`.
fn first_lines(log: &[u8], n: usize) -> Vec<u8> {
    log.split_inclusive(|b| *b == b'\n')
        .take(n)
        .collect::<Vec<_>>()
        .concat()
}

/// The valid log that `start` becomes once `n` more entries are written to it.
async fn extended(start: &[u8], n: usize) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    fs::write(&path, start).unwrap();
    let log = AuditLog::open(&path).await.unwrap();
    for _ in 0..n {
        log.append(denied()).await.unwrap();
    }
    fs::read(&path).unwrap()
}

/// A writer that has the log open takes no entry once the log no longer holds what
/// it last read or wrote there, even if what is there now is a valid log on its own.
/// Putting the log back is enough for it to go on.
#[tokio::test]
async fn a_log_changed_behind_a_running_writer_takes_no_more_entries() {
    let good = extended(b"", 3).await;
    let same_length = extended(b"", 3).await;
    assert_eq!(same_length.len(), good.len());
    let changes = [
        ("emptied", Vec::new()),
        ("cut back one entry", first_lines(&good, 2)),
        (
            "cut inside the last entry",
            good[..good.len() - 10].to_vec(),
        ),
        ("another log of the same length", same_length),
        (
            "cut back, then written past its old length",
            extended(&first_lines(&good, 1), 4).await,
        ),
    ];
    for (name, changed) in changes {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        fs::write(&path, &good).unwrap();
        let log = AuditLog::open(&path).await.unwrap();
        fs::write(&path, &changed).unwrap();

        for _ in 0..2 {
            let got = log.append(denied()).await;
            assert!(
                matches!(got, Err(AuditError::PrefixChanged { .. })),
                "{name}: {got:?}"
            );
        }
        assert_eq!(fs::read(&path).unwrap(), changed, "{name}");

        fs::write(&path, &good).unwrap();
        log.append(denied()).await.unwrap();
        assert_eq!(verify(&path).unwrap(), 4, "{name}");
    }
}

/// Every entry another writer added is verified, not only the last of them.
#[tokio::test]
async fn an_altered_entry_from_another_writer_stops_a_running_writer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();
    {
        let admin = AuditLog::open(&path).await.unwrap();
        admin.append(agent_added("beta")).await.unwrap();
        admin.append(denied()).await.unwrap();
    }
    edit_line(&path, 2, |line| line.replace("beta", "zeta"));

    let got = log.append(denied()).await;
    assert!(
        matches!(got, Err(AuditError::BrokenChain { seq: 2 })),
        "{got:?}"
    );
}

/// A writer whose file was moved away or replaced must not go on writing to it, where
/// nobody looks.
#[tokio::test]
async fn a_log_moved_away_from_its_path_takes_no_more_entries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let moved = dir.path().join("audit.jsonl.1");
    three_lines(&path).await;
    let log = AuditLog::open(&path).await.unwrap();
    let good = fs::read(&path).unwrap();

    fs::rename(&path, &moved).unwrap();
    let got = log.append(denied()).await;
    assert!(matches!(got, Err(AuditError::Replaced)), "{got:?}");
    // Another file in its place, even with the same content, is not the one open.
    fs::write(&path, &good).unwrap();
    let got = log.append(denied()).await;
    assert!(matches!(got, Err(AuditError::Replaced)), "{got:?}");
    assert_eq!(fs::read(&path).unwrap(), good);
    assert_eq!(fs::read(&moved).unwrap(), good);

    fs::rename(&moved, &path).unwrap();
    log.append(denied()).await.unwrap();
    assert_eq!(verify(&path).unwrap(), 4);
}

/// A crash during the very first entry leaves no complete line to chain from: the
/// log starts over, on record.
#[tokio::test]
async fn a_torn_first_entry_is_discarded_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    fs::write(&path, "{\"seq\":1,\"ts\":1,\"pre").unwrap();

    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();

    assert_eq!(verify(&path).unwrap(), 2);
    let text = fs::read_to_string(&path).unwrap();
    let repair = text.lines().next().unwrap();
    assert!(
        repair.contains("discarded torn tail of 20 bytes (sha256 "),
        "{repair}"
    );
}

/// The very first entry, complete but for its newline, is an entry: it is kept.
#[tokio::test]
async fn a_first_entry_missing_only_its_newline_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();
    drop(log);
    let line = fs::read_to_string(&path).unwrap();
    fs::write(&path, line.trim_end()).unwrap();

    let log = AuditLog::open(&path).await.unwrap();
    log.append(denied()).await.unwrap();

    assert_eq!(verify(&path).unwrap(), 2);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with(&line));
    assert!(!text.contains("discarded torn tail"), "{text}");
}

/// A tail longer than what is read at a time is still found to be one, with or
/// without complete lines before it.
#[tokio::test]
async fn a_torn_tail_longer_than_the_read_window_is_discarded() {
    const TAIL: usize = 3 * 4096;
    for entries in [0, 3] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        if entries > 0 {
            three_lines(&path).await;
        }
        let intact = fs::read_to_string(&path).unwrap_or_default();
        fs::write(&path, format!("{intact}{}", "x".repeat(TAIL))).unwrap();

        let log = AuditLog::open(&path).await.unwrap();
        log.append(denied()).await.unwrap();

        // What was there, the repair record and the new entry.
        assert_eq!(verify(&path).unwrap(), entries + 2);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(&intact));
        assert!(text.contains(&format!("discarded torn tail of {TAIL} bytes")));
        assert!(!text.contains("xxx"), "{entries} entries");
    }
}

fn held_by_the_test(agent: AgentName, count: u64) -> AuditEvent {
    AuditEvent::ReleaseRefusalsHeld { agent, count }
}

#[tokio::test]
async fn shutdown_flushes_every_registered_throttle() {
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let throttle = requests.audit_throttles().throttle(
        "a test entry",
        Allowance {
            per_key: 1,
            overall: None,
        },
        Summary::PerKey(held_by_the_test),
    );
    let bot = AgentName::try_from("bot".to_owned()).unwrap();
    let now = broker.clock.now();
    for _ in 0..3 {
        throttle
            .record(&broker.state().audit, &bot, now, 1, denied())
            .await;
    }
    assert!(
        !broker
            .audit_types()
            .contains(&"release_refusals_held".to_owned())
    );
    // A sweep period no test waits for: only the shutdown can write the count.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        requests,
        std::time::Duration::from_secs(3600),
        stopped,
    ));
    stop.send(true).unwrap();
    sweeper.await.unwrap();
    let held = broker.audit_events("release_refusals_held");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["count"], 2);
}
