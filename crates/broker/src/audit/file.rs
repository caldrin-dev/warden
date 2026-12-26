//! Reading a chain from a file of JSON lines: an export, or the log that versions
//! before the database held it wrote. The file is never changed.
//!
//! One line is read at a time through a [`BufReader`], so memory stays flat whatever
//! the file's size.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use super::known::KnownEntry;
use super::{AuditError, MAX_LINE_BYTES, next_entry};

/// One read from [`read_line`].
enum Step {
    /// A complete line, its newline removed, is in the buffer.
    Line,
    /// A line longer than [`MAX_LINE_BYTES`].
    LongLine,
    /// The end of the file, after this many bytes with no newline.
    End(usize),
}

/// Read the next line of `reader` into `buf`, keeping at most
/// [`MAX_LINE_BYTES`] of it in memory.
fn read_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Step> {
    buf.clear();
    // One byte more than the longest line, for its newline.
    let limit = u64::try_from(MAX_LINE_BYTES).unwrap_or(u64::MAX) + 1;
    std::io::Read::take(&mut *reader, limit).read_until(b'\n', buf)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Step::Line);
    }
    if buf.len() > MAX_LINE_BYTES {
        return Ok(Step::LongLine);
    }
    Ok(Step::End(buf.len()))
}

/// Verify the chain in `reader`, showing each entry and its line to `each`, and return
/// the last one.
pub(super) fn read_entries<R: BufRead>(
    mut reader: R,
    mut each: impl FnMut(&KnownEntry, &[u8]) -> Result<(), AuditError>,
) -> Result<KnownEntry, AuditError> {
    let mut end = KnownEntry::genesis();
    let mut buf = Vec::new();
    loop {
        match read_line(&mut reader, &mut buf)? {
            Step::Line => {
                end = next_entry(&end, &buf)?;
                each(&end, &buf)?;
            }
            Step::LongLine => {
                return Err(AuditError::Malformed {
                    line: end.seq + 1,
                    reason: format!("longer than {MAX_LINE_BYTES} bytes"),
                });
            }
            Step::End(0) => return Ok(end),
            Step::End(bytes) => return Err(AuditError::UnterminatedTail { bytes }),
        }
    }
}

/// Verify the chain in the file at `path` and return its last entry. Nothing says here
/// whether entries were cut from its end: compare that entry with the one expected.
///
/// # Errors
/// An [`AuditError`] naming the line or sequence number at fault. A final line without
/// its newline is [`AuditError::UnterminatedTail`] once the lines before it verify.
pub fn verify_file(path: &Path) -> Result<KnownEntry, AuditError> {
    read_entries(BufReader::new(File::open(path)?), |_, _| Ok(()))
}
