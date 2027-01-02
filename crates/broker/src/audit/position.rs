//! How far the log of a database has come. Kept outside of the database, it tells later whether
//! that was restored from an older copy.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::known::{self, KnownEntry};
use super::{AuditError, AuditEvent, GENESIS, checked, parse_canonical};

/// How far the log of a database has come. The JSON of the file `mark`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Position {
    /// The hash of entry 1, which says which log it is. That of [`KnownEntry::genesis`] if there
    /// is none.
    pub(crate) log: String,
    /// The last entry that is not a `start_refused`, number 0 if there is none. A program that
    /// does not start adds those, and a copy of the database from before them has lost nothing.
    pub(crate) seq: u64,
    /// Its hash.
    pub(crate) hash: String,
    /// The highest `id` in `unwritten_audit`, or 0.
    pub(crate) waiting: i64,
    /// Each log that the service saw in use before this one, as [`Self::log`] names it, oldest
    /// first. `audit accept` gave them up, so a database that has one of them is older, whatever
    /// the numbers say: those of two logs cannot be compared. Empty in what [`Self::read`] gives.
    pub(crate) former: Vec<String>,
}

/// The hash of entry 1, the number and the hash of the last entry that counts, and the highest
/// number of one that waits, each absent if there is none.
type Ends = (Option<String>, Option<i64>, Option<String>, Option<i64>);

impl Position {
    /// The position that `json` holds, or `None` if it is not one that [`Self::read`] and
    /// [`Self::after`] give.
    pub(crate) fn parse(json: &[u8]) -> Option<Self> {
        let position: Self = serde_json::from_slice(json).ok()?;
        let is_start = position.seq == 0;
        let former: HashSet<_> = position.former.iter().collect();
        let is_whole = is_hash(&position.log)
            && is_hash(&position.hash)
            && is_start == (position.hash == GENESIS)
            && (is_start || position.log != GENESIS)
            && known::stored_seq(position.seq).is_ok()
            && position.waiting >= 0
            && former.len() == position.former.len()
            && !former.contains(&position.log)
            && former.iter().all(|log| is_hash(log) && *log != GENESIS);
        is_whole.then_some(position)
    }

    /// This position of a database that holds `before`, to keep in its place: with the logs that
    /// `before` knows, and its own if that is not in use any more. None is ever left out.
    pub(crate) fn after(mut self, before: &Self) -> Self {
        self.former.clone_from(&before.former);
        if before.log != self.log && before.log != GENESIS {
            self.former.push(before.log.clone());
        }
        self
    }

    /// The position of the database on `conn`. In one statement, so that all of it is of one
    /// moment.
    pub(crate) async fn read(conn: &mut PgConnection) -> Result<Self, AuditError> {
        let (log, seq, hash, waiting): Ends = sqlx::query_as(
            "SELECT (SELECT hash FROM audit_entries WHERE seq = 1), e.seq, e.hash, \
                 (SELECT max(id) FROM unwritten_audit) \
             FROM (SELECT 1) AS one \
             LEFT JOIN LATERAL (SELECT seq, hash FROM audit_entries \
                 WHERE line::json #>> '{event,type}' IS DISTINCT FROM 'start_refused' \
                 ORDER BY seq DESC LIMIT 1) e ON TRUE",
        )
        .fetch_one(conn)
        .await?;
        let last = seq
            .zip(hash)
            .map_or_else(KnownEntry::genesis, |(seq, hash)| {
                KnownEntry::stored(seq, hash)
            });
        Ok(Self {
            log: log.unwrap_or_else(|| GENESIS.to_owned()),
            seq: last.seq,
            hash: last.hash,
            waiting: waiting.unwrap_or(0),
            former: Vec::new(),
        })
    }

    /// Whether the database on `conn` still holds all of it. It changes nothing. Call it in a
    /// transaction where nothing may change the log between two statements.
    pub(crate) async fn is_in(&self, conn: &mut PgConnection) -> Result<bool, AuditError> {
        Ok(self.is_in_the_log(&mut *conn).await? && self.has_waited(conn).await?)
    }

    async fn is_in_the_log(&self, conn: &mut PgConnection) -> Result<bool, AuditError> {
        let first: Option<(String, String)> =
            sqlx::query_as("SELECT hash, line FROM audit_entries WHERE seq = 1")
                .fetch_optional(&mut *conn)
                .await?;
        if let Some((first, _)) = &first
            && self.former.contains(first)
        {
            return Ok(false);
        }
        if self.seq == 0 {
            return Ok(true);
        }
        let Some((first, line)) = first else {
            return Ok(false);
        };
        if first != self.log {
            return self.was_accepted_in(&first, &line);
        }
        let hash: Option<String> =
            sqlx::query_scalar("SELECT hash FROM audit_entries WHERE seq = $1")
                .bind(known::stored_seq(self.seq)?)
                .fetch_optional(conn)
                .await?;
        Ok(hash.as_ref() == Some(&self.hash))
    }

    /// Whether the log whose entry 1 is `line`, with the hash `first`, was begun by an
    /// `audit accept` that gave up one which had come at least this far. The entry does not say
    /// which log that was. So this counts only for a log that is none of [`Self::former`].
    fn was_accepted_in(&self, first: &str, line: &str) -> Result<bool, AuditError> {
        let parsed = parse_canonical(1, line.as_bytes())?;
        let event = parsed.event.clone();
        if checked(parsed)?.hash != first {
            return Err(AuditError::BrokenChain { seq: 1 });
        }
        let AuditEvent::AuditLogAccepted {
            missing_seq,
            missing_hash,
            ..
        } = event
        else {
            return Ok(false);
        };
        Ok(missing_seq > self.seq || (missing_seq == self.seq && missing_hash == self.hash))
    }

    /// Whether `unwritten_audit` has given the number [`Self::waiting`] to an entry, and that one
    /// waits still or can have gone into the log since, which is the only way out of that table.
    /// Call this once [`Self::is_in_the_log`] holds.
    ///
    /// The sequence alone does not say so: after a crash it can be up to 32 numbers ahead of what
    /// it gave, and a copy of the database's files starts as after a crash. The service's role may
    /// use the sequence and not read it, so its number comes from a view, which has none before
    /// the first.
    async fn has_waited(&self, conn: &mut PgConnection) -> Result<bool, AuditError> {
        if self.waiting == 0 {
            return Ok(true);
        }
        let (last, waits): (Option<i64>, bool) = sqlx::query_as(
            "SELECT (SELECT last_value FROM pg_catalog.pg_sequences \
                 WHERE pg_catalog.format('%I.%I', schemaname, sequencename) \
                     = pg_catalog.pg_get_serial_sequence('unwritten_audit', 'id')), \
                 EXISTS (SELECT 1 FROM unwritten_audit WHERE id = $1)",
        )
        .bind(self.waiting)
        .fetch_one(&mut *conn)
        .await?;
        if last.unwrap_or(0) < self.waiting {
            return Ok(false);
        }
        if waits {
            return Ok(true);
        }
        let now = Self::read(conn).await?;
        let is_accepted_anew = self.seq > 0 && now.log != self.log;
        Ok(now.seq > self.seq || is_accepted_anew)
    }
}

fn is_hash(text: &str) -> bool {
    text.len() == GENESIS.len()
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{GENESIS, Position};

    #[test]
    fn only_what_was_read_from_a_log_is_a_position() {
        let (log, hash) = ("a1".repeat(32), "b2".repeat(32));
        let former = ["c3".repeat(32), "d4".repeat(32)];
        let whole = json!({"log": log, "seq": 7, "hash": hash, "waiting": 3, "former": former});
        let parse = |value: &Value| Position::parse(value.to_string().as_bytes());
        let position = parse(&whole).unwrap();
        assert_eq!(serde_json::to_value(&position).unwrap(), whole);
        for start in [GENESIS, &log] {
            let empty =
                json!({"log": start, "seq": 0, "hash": GENESIS, "waiting": 0, "former": []});
            assert!(parse(&empty).is_some(), "{empty}");
        }

        for (field, damaged) in [
            // Number 0 would be in every database.
            ("seq", json!(0)),
            ("seq", json!(-1)),
            ("seq", json!(u64::MAX)),
            ("seq", json!("7")),
            ("hash", json!(GENESIS)),
            ("hash", json!("b2")),
            ("hash", json!("B2".repeat(32))),
            ("log", json!(GENESIS)),
            ("log", json!("")),
            ("waiting", json!(-1)),
            ("waiting", Value::Null),
            ("former", Value::Null),
            ("former", json!([log])),
            ("former", json!([GENESIS])),
            ("former", json!(["c3"])),
            ("former", json!([former[0], former[1], former[0]])),
            ("more", json!(1)),
        ] {
            let mut other = whole.clone();
            other[field] = damaged;
            assert_eq!(parse(&other), None, "{other}");
        }
        let mut without = whole.clone();
        without.as_object_mut().unwrap().remove("former");
        assert_eq!(parse(&without), None, "{without}");
        let text = whole.to_string();
        for damaged in ["", "{}", "not JSON", &text[..text.len() - 1]] {
            assert_eq!(Position::parse(damaged.as_bytes()), None, "{damaged}");
        }
    }

    #[test]
    fn each_log_that_was_left_is_remembered() {
        let [first, second, third] = ["a1", "b2", "c3"].map(|part| part.repeat(32));
        let at = |log: &str, seq| Position {
            log: log.to_owned(),
            seq,
            hash: "d4".repeat(32),
            waiting: 0,
            former: Vec::new(),
        };
        let nothing_yet = Position {
            hash: GENESIS.to_owned(),
            ..at(GENESIS, 0)
        };
        let mut mark = at(&first, 1).after(&nothing_yet);
        assert_eq!(mark, at(&first, 1));
        for (log, seq, former) in [
            (&first, 9, &[][..]),
            (&second, 1, &[&first]),
            (&second, 2, &[&first]),
            (&third, 1, &[&first, &second]),
            (&third, 2, &[&first, &second]),
        ] {
            mark = at(log, seq).after(&mark);
            assert_eq!(mark.former.iter().collect::<Vec<_>>(), former);
            assert_eq!((&mark.log, mark.seq), (log, seq));
        }
    }
}
