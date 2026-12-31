-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0026 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0026 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0026 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 16) THEN
        RAISE EXCEPTION 'migration 0026 changed nothing: this database lacks migration 0025. Apply 0025 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 16) THEN
        RAISE EXCEPTION 'migration 0026 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- The calls of trusted apps that wait for the owner, or did, as the approval screen of the app is
    -- told of them. A call that waited before this migration has none: it ends with the broker.
    CREATE TABLE launch_asks (
        request_id TEXT PRIMARY KEY REFERENCES requests(id),
        launcher_app TEXT NOT NULL REFERENCES trusted_apps(id),
        -- When the broker rings by itself, unless the ask is acknowledged.
        ring_at BIGINT NOT NULL,
        -- When the approval screen first said that it has the ask.
        acknowledged_at BIGINT,
        -- When the broker rang.
        rung_at BIGINT,
        -- When it said that it has the end. It is not told of the request after that.
        end_acknowledged_at BIGINT
    );
    -- A stream reads only the latest of the ends that nobody acknowledged.
    CREATE INDEX launch_asks_open ON launch_asks (launcher_app, ring_at, request_id)
        WHERE end_acknowledged_at IS NULL;
    -- For each sweep. Also with the acknowledged ones, as those ring if the app loses its role.
    CREATE INDEX launch_asks_unrung ON launch_asks (ring_at) WHERE rung_at IS NULL;

    -- An earlier broker would store calls that no approval screen is told of, so it must not run on
    -- this database. It looks for the versions that it knows, and without one uses no table of this
    -- schema. Keep this last: version 17 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 17;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 17);
END;
$migration$;
