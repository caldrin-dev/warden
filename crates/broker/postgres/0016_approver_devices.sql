-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0016 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0016 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0016 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 7) THEN
        RAISE EXCEPTION 'migration 0016 changed nothing: this database lacks migration 0015. Apply 0015 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 7) THEN
        RAISE EXCEPTION 'migration 0016 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- Phones whose key the owner confirmed with the passkey, each by that key.
    CREATE TABLE approver_devices (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind = 'phone'),
        label TEXT NOT NULL,
        -- 0x04, X and Y of a P-256 point. For ever: a removed key is never enrolled again.
        public_key BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key) = 65),
        -- Fingerprint of the receipt key the device learned. Another key ends the device.
        receipt_key TEXT NOT NULL,
        -- The app that carried the enrolment. Removing it does not remove the device.
        app_id TEXT NOT NULL REFERENCES trusted_apps(id),
        passkey_id TEXT NOT NULL,
        created_at BIGINT NOT NULL,
        removed_at BIGINT
    );

    -- An earlier broker cannot read the entry for an enrolment, so it must not run on this
    -- database. It looks for the versions that it knows, and without one uses no table of this
    -- schema. Keep this last: version 8 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 8;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 8);
END;
$migration$;
