//! The lock on the log file, and reading and repairing its end.

use std::fs::{File, TryLockError};
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::{AuditError, AuditEvent, Body, Head, Line, compute_hash, len_u64, parse_canonical};

/// How long an append waits for another writer to release the file lock,
/// unless a test shortens it with [`AuditLog::set_lock_wait`](super::AuditLog::set_lock_wait).
pub(super) const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Longest pause between attempts to take the file lock.
const LOCK_BACKOFF_MAX: Duration = Duration::from_millis(50);

/// Bytes read from the end of the file per step when looking for the last line.
const TAIL_WINDOW: u64 = 4096;

/// An exclusive advisory lock on the log file, shared by every process and
/// every handle that appends to it. Released on drop.
pub(super) struct FileLock<'a>(&'a File);

impl<'a> FileLock<'a> {
    /// Take the lock, waiting at most [`LOCK_WAIT`] with a growing backoff.
    /// Blocking; call from a blocking thread.
    pub(super) fn acquire(file: &'a File) -> Result<Self, AuditError> {
        Self::acquire_within(file, LOCK_WAIT)
    }

    /// Take the lock, waiting at most `wait` with a growing backoff. Blocking;
    /// call from a blocking thread.
    pub(super) fn acquire_within(file: &'a File, wait: Duration) -> Result<Self, AuditError> {
        let deadline = Instant::now() + wait;
        let mut backoff = Duration::from_millis(1);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(AuditError::LockTimeout);
            }
            std::thread::sleep(backoff.min(deadline - now));
            backoff = (backoff * 2).min(LOCK_BACKOFF_MAX);
        }
    }
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.0.unlock() {
            tracing::error!(target: "warden_broker::audit", error = %e, "releasing the audit log lock failed");
        }
    }
}

/// Parse `raw` as a canonical line and check that its own hash matches its
/// content.
fn parse_link(raw: &[u8]) -> Result<Line, AuditError> {
    let line = parse_canonical(raw).map_err(|reason| AuditError::UnreadableLastLine { reason })?;
    let body = Body {
        seq: line.seq,
        ts: line.ts,
        event: &line.event,
    };
    if compute_hash(&line.prev, &body)? != line.hash {
        return Err(AuditError::BrokenChain { seq: line.seq });
    }
    Ok(line)
}

/// `tail` as the line following `head`, if it is exactly that.
fn next_link(tail: &[u8], head: &Head) -> Option<Line> {
    let line = parse_link(tail).ok()?;
    (line.seq == head.seq + 1 && line.prev == head.hash).then_some(line)
}

/// Repair an unterminated `tail` written after `head` by a writer that
/// crashed mid-append. A complete, valid next line is newline-terminated and
/// kept; anything else is truncated and an event describing it is returned
/// for the caller to record.
///
/// Works on raw bytes: a crash can cut a multi-byte UTF-8 character.
pub(super) fn repair_tail(
    file: &File,
    head: Head,
    tail: &[u8],
) -> Result<(Head, Option<AuditEvent>), AuditError> {
    if tail.is_empty() {
        return Ok((head, None));
    }
    if let Some(line) = next_link(tail, &head) {
        let mut writer = file;
        writer.write_all(b"\n")?;
        file.sync_data()?;
        let len = head.len + len_u64(tail.len()) + 1;
        return Ok((
            Head {
                seq: line.seq,
                hash: line.hash,
                len,
            },
            None,
        ));
    }
    let record = discard_tail(file, &head, len_u64(tail.len()), &Sha256::digest(tail))?;
    Ok((head, Some(record)))
}

/// Cut the file back to `head`, dropping a torn tail of `len` bytes whose
/// SHA-256 is `digest`, and return an event describing it for the caller to
/// record.
pub(super) fn discard_tail(
    file: &File,
    head: &Head,
    len: u64,
    digest: &[u8],
) -> Result<AuditEvent, AuditError> {
    file.set_len(head.len)?;
    file.sync_data()?;
    Ok(AuditEvent::Error {
        context: "audit".to_owned(),
        message: format!(
            "discarded torn tail of {len} bytes (sha256 {})",
            hex::encode(digest)
        ),
    })
}

/// Find the last newline-terminated line of a `len`-byte file by reading
/// backwards from the end, and return its chain position and the bytes after it.
pub(super) fn read_last_link(file: &File, len: u64) -> Result<(Head, Vec<u8>), AuditError> {
    let mut window = TAIL_WINDOW;
    loop {
        let start = len.saturating_sub(window);
        let size = usize::try_from(len - start)
            .map_err(|_| std::io::Error::other("audit log tail window exceeds memory"))?;
        let mut buf = vec![0_u8; size];
        file.read_exact_at(&mut buf, start)?;
        let Some(end) = buf.iter().rposition(|b| *b == b'\n') else {
            if start == 0 {
                return Ok((Head::genesis(), buf));
            }
            window = window.saturating_mul(2);
            continue;
        };
        let line_start = match buf[..end].iter().rposition(|b| *b == b'\n') {
            Some(i) => i + 1,
            None if start == 0 => 0,
            None => {
                window = window.saturating_mul(2);
                continue;
            }
        };
        let line = parse_link(&buf[line_start..end])?;
        let head = Head {
            seq: line.seq,
            hash: line.hash,
            len: start + len_u64(end) + 1,
        };
        return Ok((head, buf[end + 1..].to_vec()));
    }
}
