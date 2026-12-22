-- The last audit log entry this database knows, updated after each entry is
-- written, so that a log cut at the end of an entry, emptied or restored from an
-- older copy is refused although it verifies on its own. The log may be ahead of
-- it, after a crash between the two writes, but must hold this entry.
--
-- Empty after the upgrade: the first process that opens the log verifies it and
-- stores its last entry here. `seq` 0 with 64 zeros is a log with no entry yet.
CREATE TABLE audit_head (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    seq  INTEGER NOT NULL CHECK (seq >= 0),
    hash TEXT NOT NULL
);
