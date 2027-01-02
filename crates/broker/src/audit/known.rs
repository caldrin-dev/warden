//! The last entry warden recorded, with which the log must end.
//!
//! A log cut at the end of an entry verifies on its own. So the number and hash of the
//! last entry are in `audit_head` too, stored in the transaction that adds the entry.
//! That catches rows lost by accident or by a partial restore. It is no defence against
//! an administrator of the database, who can change both.

use sqlx::PgConnection;

use super::{AuditError, GENESIS, parse_link};

/// An entry of the audit log: its number and its hash. Number 0, with 64 zeros, is
/// the start of a log with no entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownEntry {
    /// Its sequence number.
    pub seq: u64,
    /// Its hash, which covers every entry before it too.
    pub hash: String,
}

impl KnownEntry {
    /// The start of a log.
    pub(super) fn genesis() -> Self {
        Self {
            seq: 0,
            hash: GENESIS.to_owned(),
        }
    }

    /// From a row, whose checks keep the number from being negative.
    pub(super) fn stored(seq: i64, hash: String) -> Self {
        Self {
            seq: u64::try_from(seq).unwrap_or(0),
            hash,
        }
    }

    /// Check that a log that ends here ends with `known`.
    pub(super) fn is_end(&self, known: Self) -> Result<(), AuditError> {
        if *self == known {
            return Ok(());
        }
        Err(AuditError::KnownEntryMissing {
            known,
            last: self.seq,
        })
    }
}

/// `seq` as the database holds it.
pub(super) fn stored_seq(seq: u64) -> Result<i64, AuditError> {
    i64::try_from(seq).map_err(|e| AuditError::Database(sqlx::Error::Encode(Box::new(e))))
}

/// The last entry warden recorded, or `None` if it never recorded one. `prefix` is as for
/// [`read_chain`](super::check::read_chain).
pub(super) async fn recorded(
    conn: &mut PgConnection,
    prefix: &str,
) -> Result<Option<KnownEntry>, AuditError> {
    // The prefix holds only the name of a state schema, which needs no quoting.
    let row: Option<(i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT seq, hash FROM {prefix}audit_head WHERE id = 1"
    )))
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(seq, hash)| KnownEntry::stored(seq, hash)))
}

/// Store `entry` as the last one recorded.
pub(super) async fn record(conn: &mut PgConnection, entry: &KnownEntry) -> Result<(), AuditError> {
    sqlx::query(
        "INSERT INTO audit_head (id, seq, hash) VALUES (1, $1, $2) \
         ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash",
    )
    .bind(stored_seq(entry.seq)?)
    .bind(&entry.hash)
    .execute(conn)
    .await?;
    Ok(())
}

/// The last entry recorded and the last one in the log, each absent if there is none.
type Ends = (
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

/// The last entry of the log, after checking it against its own hash and against the
/// last entry recorded. One statement, so both are of the same moment.
pub(super) async fn last(conn: &mut PgConnection) -> Result<KnownEntry, AuditError> {
    let ends: Ends = sqlx::query_as(
        "SELECT h.seq, h.hash, e.seq, e.hash, e.line FROM (SELECT 1) AS one \
         LEFT JOIN audit_head h ON h.id = 1 \
         LEFT JOIN LATERAL (SELECT seq, hash, line FROM audit_entries \
                            ORDER BY seq DESC LIMIT 1) e ON TRUE",
    )
    .fetch_one(conn)
    .await?;
    let (known_seq, known_hash, seq, hash, line) = ends;
    let known = known_seq
        .zip(known_hash)
        .map_or_else(KnownEntry::genesis, |(seq, hash)| {
            KnownEntry::stored(seq, hash)
        });
    let last = match (seq, hash, line) {
        (Some(seq), Some(hash), Some(line)) => {
            let row = KnownEntry::stored(seq, hash);
            if parse_link(row.seq, line.as_bytes())? != row {
                return Err(AuditError::BrokenChain { seq: row.seq });
            }
            row
        }
        _ => KnownEntry::genesis(),
    };
    last.is_end(known)?;
    Ok(last)
}
