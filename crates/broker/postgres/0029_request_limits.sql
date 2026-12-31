-- The lease check and the version change must be in the same transaction as the new limits.
SET statement_timeout TO 0;
DO $migration$
BEGIN
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0029 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    SET LOCAL lock_timeout TO '30s';
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0029 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0029 again';
    END IF;
    IF EXISTS (SELECT FROM broker_identity WHERE version < 19) THEN
        RAISE EXCEPTION 'migration 0029 changed nothing: this database lacks migration 0028. Apply 0028 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 19) THEN
        RAISE EXCEPTION 'migration 0029 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that lost the lease may still be serving for four seconds. A new database
    -- has no identity yet and no broker to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- The service role reads this row. Only the schema owner sets the limits.
    CREATE TABLE request_limits (
        singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
        max_pending INTEGER NOT NULL DEFAULT 5 CHECK (max_pending BETWEEN 1 AND 256),
        max_new INTEGER NOT NULL DEFAULT 60 CHECK (max_new BETWEEN 1 AND 1024),
        window_secs INTEGER NOT NULL DEFAULT 60 CHECK (window_secs BETWEEN 60 AND 3600),
        mint_max_new INTEGER NOT NULL DEFAULT 10 CHECK (mint_max_new BETWEEN 1 AND 1024),
        mint_window_secs INTEGER NOT NULL DEFAULT 600 CHECK (mint_window_secs BETWEEN 60 AND 3600),
        CHECK (max_pending <= max_new)
    );
    INSERT INTO request_limits DEFAULT VALUES;

    -- An older broker would ignore the owner's limits.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 20;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 20);
END;
$migration$;
