-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0027 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0027 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0027 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 17) THEN
        RAISE EXCEPTION 'migration 0027 changed nothing: this database lacks migration 0026. Apply 0026 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 17) THEN
        RAISE EXCEPTION 'migration 0027 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- A rule for releases looks up every request of a release, whatever its status, and
    -- `one_pending` has only those that wait. A hash index, as the lookups are by the whole key
    -- and a key can be too long for a B-tree: one with many GitHub permissions is long. A
    -- request that a rule approves is never in `one_pending`, so nothing limits its key today.
    CREATE INDEX requests_dedupe_key ON requests USING hash (dedupe_key);

    -- Nothing but the version says that the index is there. Keep this last: version 18 says that
    -- all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 18;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 18);
END;
$migration$;
