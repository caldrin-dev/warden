-- One row while the audit log is refused because it was cut, replaced or changed: when
-- the owner was last tried, and whether a notification channel took that notice. The
-- server deletes it once it finds the log whole. A server that does not start on such a
-- log reads it, so that one restarted over and over does not notify each time.
CREATE TABLE audit_refusal (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    tried_at  INTEGER NOT NULL,
    delivered INTEGER NOT NULL CHECK (delivered IN (0, 1))
);
