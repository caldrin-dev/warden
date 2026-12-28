-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0017 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0017 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0017 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 8) THEN
        RAISE EXCEPTION 'migration 0017 changed nothing: this database lacks migration 0016. Apply 0016 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 8) THEN
        RAISE EXCEPTION 'migration 0017 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- What stands behind a rule and a call is a passkey or an approver device, never both and
    -- never neither. An app and an approver device are trusted by a passkey alone, so their tables
    -- have no such column.
    ALTER TABLE automatic_rule_versions ALTER COLUMN passkey_id DROP NOT NULL,
        ADD COLUMN approver_device_id TEXT REFERENCES approver_devices(id),
        ADD CONSTRAINT automatic_rule_versions_approver
            CHECK (num_nonnulls(passkey_id, approver_device_id) = 1);
    ALTER TABLE proxy_operations ALTER COLUMN passkey_id DROP NOT NULL,
        ADD COLUMN approver_device_id TEXT REFERENCES approver_devices(id),
        ADD CONSTRAINT proxy_operations_approver
            CHECK (num_nonnulls(passkey_id, approver_device_id) = 1);
    -- For History: the approver device that approved a request, or the app in which it was denied.
    -- A request that the owner decided with neither was decided on warden's own page.
    ALTER TABLE requests
        ADD COLUMN approver_device_id TEXT REFERENCES approver_devices(id),
        ADD COLUMN denied_app_id TEXT REFERENCES trusted_apps(id),
        ADD CONSTRAINT requests_decided_through
            CHECK (num_nonnulls(approver_device_id, denied_app_id) <= 1);

    -- An earlier broker cannot read a rule or an entry without a passkey, so it must not run on
    -- this database. It looks for the versions that it knows, and without one uses no table of this
    -- schema. Keep this last: version 9 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 9;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 9);
END;
$migration$;
