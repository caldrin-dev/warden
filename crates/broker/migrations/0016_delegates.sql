-- Delegate approvers: apps the owner trusts to decide some pending requests.
-- A delegate holds a `wdd_` bearer token, of which only the lowercase hex
-- SHA-256 is stored. Revoked delegates keep their name and digest, so neither
-- can be reused. A delegate is never an agent: the two share no table.
CREATE TABLE delegates (
    name TEXT PRIMARY KEY,
    digest TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL,
    revoked INTEGER
);

-- What delegates did with a delegable request: when one first fetched it, when
-- it was escalated to the owner, when the doorbell rang, and which delegate
-- decided it.
CREATE TABLE delegate_requests (
    request_id TEXT PRIMARY KEY REFERENCES requests(id),
    fetched_at INTEGER,
    escalated_at INTEGER,
    rung_at INTEGER,
    decided_by TEXT REFERENCES delegates(name)
);
