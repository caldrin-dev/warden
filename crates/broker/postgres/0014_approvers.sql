-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0014 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0014 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0014 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 5) THEN
        RAISE EXCEPTION 'migration 0014 changed nothing: this database lacks migration 0012. Apply 0012 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 5) THEN
        RAISE EXCEPTION 'migration 0014 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- Apps that the owner trusts, each by its key. An agent never has the name or the key of one,
    -- which the broker checks, as the two are in different tables.
    CREATE TABLE trusted_apps (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        public_key TEXT NOT NULL,
        -- For ever: a removed key is never trusted again.
        key_fingerprint TEXT NOT NULL UNIQUE,
        created_at BIGINT NOT NULL,
        removed_at BIGINT
    );
    CREATE UNIQUE INDEX trusted_apps_name ON trusted_apps (name) WHERE removed_at IS NULL;
    -- What an app may do, and until when. Each row is one approval by the owner's passkey.
    CREATE TABLE trusted_app_roles (
        request_id TEXT PRIMARY KEY REFERENCES requests(id),
        app_id TEXT NOT NULL REFERENCES trusted_apps(id),
        role TEXT NOT NULL CHECK (role IN ('launcher','approval_screen')),
        passkey_id TEXT NOT NULL,
        approved_at BIGINT NOT NULL,
        ends_at BIGINT NOT NULL CHECK (ends_at > approved_at),
        -- When a later approval of the same role took its place, or the owner removed it.
        removed_at BIGINT
    );
    CREATE UNIQUE INDEX trusted_app_roles_live ON trusted_app_roles (app_id, role)
        WHERE removed_at IS NULL;

    -- An earlier broker cannot read a request to trust an app, nor the entry for its approval, so it
    -- must not run on this database. It looks for the versions that it knows, and without one uses no
    -- table of this schema. Keep this last: version 6 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 6;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 6);
END;
$migration$;
