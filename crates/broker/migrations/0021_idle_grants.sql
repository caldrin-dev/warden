-- A GitHub token grant whose agent asks for no token under it ends by itself.

-- Seconds this database's broker has been running and sweeping. Never wall time.
CREATE TABLE broker_run_time (
  id   INTEGER PRIMARY KEY CHECK (id = 1),
  secs INTEGER NOT NULL CHECK (secs >= 0)
);
INSERT INTO broker_run_time (id, secs) VALUES (1, 0);

-- broker_run_time.secs when a GitHub grant's unused time began. NULL: not counted
-- yet, or used since the last check. The next check fills it in.
ALTER TABLE grants ADD COLUMN unused_from INTEGER;

-- How long a grant had been unused when it ended for that, in seconds of
-- broker_run_time. NULL for any other grant.
ALTER TABLE grants ADD COLUMN unused_secs INTEGER;
