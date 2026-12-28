-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0015 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0015 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0015 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 6) THEN
        RAISE EXCEPTION 'migration 0015 changed nothing: this database lacks migration 0014. Apply 0014 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 6) THEN
        RAISE EXCEPTION 'migration 0015 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- The Tailscale identity of each approved call to a tailnet: see `tailscale/children.rs`.
    CREATE TABLE tailscale_children (
        request_id TEXT PRIMARY KEY REFERENCES requests(id),
        -- The name of the target.
        target TEXT NOT NULL,
        -- Its ID at Tailscale, which is stored before warden asks for a token of it.
        child_id TEXT,
        -- The scope or the tag that the call needed and warden may not give, if that ended it.
        missing TEXT,
        noted_at BIGINT NOT NULL,
        -- Until when a token of it can work. Without it, there is no such token.
        token_until BIGINT,
        -- When to try again to delete it, as its call is over and Tailscale refused.
        delete_after BIGINT,
        -- When warden knew that there is none, or none any more.
        deleted_at BIGINT
    );

    -- An earlier broker would not delete the identities that this one left, nor say in History that
    -- the token of a call may still work, so it must not run on this database. It looks for the
    -- versions that it knows, and without one uses no table of this schema. Keep this last: version
    -- 7 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 7;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 7);
END;
$migration$;
