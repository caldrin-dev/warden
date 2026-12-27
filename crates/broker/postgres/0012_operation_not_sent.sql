-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0012 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0012 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0012 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 4) THEN
        RAISE EXCEPTION 'migration 0012 changed nothing: this database lacks migration 0011. Apply 0011 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 4) THEN
        RAISE EXCEPTION 'migration 0012 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- An approved call that was never sent, because the provider refused warden's own login:
    -- its approval was used, and it ends as `revoked` by `login refused`.
    ALTER TABLE proxy_operations
        -- The HTTP status that the provider answered the login with, if it did.
        ADD COLUMN login_status BIGINT CHECK (login_status BETWEEN 100 AND 999),
        DROP CONSTRAINT proxy_operations_ended_by_check,
        ADD CONSTRAINT proxy_operations_ended_by_check
            CHECK (ended_by IN ('owner','agent','launch closed','launch not renewed',
                                'agent revoked','broker restarted','caller timeout',
                                'automatic approval rule stopped','agent key changed',
                                'login refused')),
        DROP CONSTRAINT proxy_operations_ended,
        ADD CONSTRAINT proxy_operations_ended CHECK (
            stopped = (ended_by IS NOT NULL) AND (stopped OR phase <> 'revoked')
            AND (ended_by IS DISTINCT FROM 'login refused' OR phase = 'revoked')
            AND (login_status IS NULL OR ended_by IS NOT DISTINCT FROM 'login refused'));

    -- An earlier broker cannot read a call that ended so, so it must not run on this database.
    -- Keep this last: version 5 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 5;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 5);
END;
$migration$;
