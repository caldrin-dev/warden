-- What the owner was told of trouble with the audit log, one row for each kind: a log
-- that is refused because it was cut, replaced or changed, and one that cannot be
-- checked or written. A server reads it when it starts, so that one restarted over and
-- over does not tell the owner each time.
CREATE TABLE audit_notices (
    trouble   TEXT PRIMARY KEY CHECK (trouble IN ('refused', 'unavailable')),
    -- When the trouble that still lasts began, NULL once it is over.
    began_at  INTEGER,
    -- When the owner was last told, also of trouble that is over.
    tried_at  INTEGER,
    -- Whether a notification channel took that, for the trouble that still lasts.
    delivered INTEGER NOT NULL CHECK (delivered IN (0, 1))
);
