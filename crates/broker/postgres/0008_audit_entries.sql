-- The audit chain, one row per entry. `line` is the canonical JSON line without its
-- newline, whose bytes the hash covers.
CREATE TABLE audit_entries (
    seq  BIGINT PRIMARY KEY CHECK (seq > 0),
    hash TEXT NOT NULL CHECK (hash ~ '^[a-f0-9]{64}$'),
    line TEXT NOT NULL
);
