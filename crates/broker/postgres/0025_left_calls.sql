-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0025 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0025 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0025 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 15) THEN
        RAISE EXCEPTION 'migration 0025 changed nothing: this database lacks migration 0023. Apply 0023 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 15) THEN
        RAISE EXCEPTION 'migration 0025 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- When the command behind the call of a trusted app stopped waiting, if the owner had not
    -- answered by then.
    ALTER TABLE requests ADD COLUMN left_at BIGINT;
    -- Set when the owner approves such a call for one time, having been shown all of it: what the
    -- approval becomes a pass for if the command leaves before it sends the call.
    ALTER TABLE requests ADD COLUMN pass_kind TEXT CHECK (pass_kind ~ '^[0-9a-f]{64}$');
    -- What the owner's approval of such a request, for one time, is worth: one more call of the same
    -- kind.
    CREATE TABLE launch_passes (
        request_id TEXT PRIMARY KEY REFERENCES requests(id),
        launcher_app TEXT NOT NULL REFERENCES trusted_apps(id),
        -- The launch that asked. The pass ends with it, and any launch of the session can use it.
        generation TEXT NOT NULL,
        session_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind ~ '^[0-9a-f]{64}$'),
        -- Who answered: `requests` does not keep the passkey, and the call that uses the pass must
        -- name one.
        passkey_id TEXT,
        approver_device_id TEXT REFERENCES approver_devices(id),
        ends_at BIGINT NOT NULL,
        -- The request of the call that used it.
        used_by TEXT UNIQUE REFERENCES requests(id),
        revoked_at BIGINT,
        CONSTRAINT launch_passes_approver CHECK (num_nonnulls(passkey_id, approver_device_id) = 1),
        -- One that a call used is over, and one that was ended covers no call.
        CONSTRAINT launch_passes_end CHECK (num_nonnulls(used_by, revoked_at) <= 1),
        CONSTRAINT launch_passes_later_call CHECK (used_by <> request_id)
    );
    CREATE INDEX launch_passes_open ON launch_passes (launcher_app, session_id, kind)
        WHERE used_by IS NULL AND revoked_at IS NULL;

    -- An earlier broker would approve a call that was left as one that can still be sent, so it must
    -- not run on this database. It looks for the versions that it knows, and without one uses no
    -- table of this schema. Keep this last: version 16 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 16;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 16);
END;
$migration$;
