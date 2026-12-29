-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0021 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0021 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0021 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 12) THEN
        RAISE EXCEPTION 'migration 0021 changed nothing: this database lacks migration 0020. Apply 0020 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 12) THEN
        RAISE EXCEPTION 'migration 0021 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- The use of a call of a trusted app: `budget` is the limit that it counts for, and `used_at`
    -- when its approval was spent, which `changed` does not keep. `exit_status` is that of a
    -- command, whose `http_status` says only that it was answered. The operations of agents have
    -- none of the three.
    ALTER TABLE proxy_operations
        ADD COLUMN budget TEXT CHECK (budget IN ('github', 'api', 'ssh', 'commit')),
        ADD COLUMN used_at BIGINT,
        ADD COLUMN exit_status BIGINT,
        -- `not prepared` ends a call of a trusted app that was never sent for another reason than
        -- `login refused`: one of warden's checks refused it, or warden could not prepare it.
        -- `approver removed` ends one that was approved and not sent, once the approver device or
        -- the passkey that approved it is removed. No operation of an agent ends by that.
        DROP CONSTRAINT proxy_operations_ended_by_check,
        ADD CONSTRAINT proxy_operations_ended_by_check
            CHECK (ended_by IN ('owner','agent','launch closed','launch not renewed',
                                'agent revoked','broker restarted','caller timeout',
                                'automatic approval rule stopped','agent key changed',
                                'login refused','not prepared','approver removed')),
        DROP CONSTRAINT proxy_operations_ended,
        ADD CONSTRAINT proxy_operations_ended CHECK (
            stopped = (ended_by IS NOT NULL) AND (stopped OR phase <> 'revoked')
            AND (ended_by IS DISTINCT FROM 'login refused' OR phase = 'revoked')
            AND (ended_by IS DISTINCT FROM 'not prepared' OR phase = 'revoked')
            AND (ended_by IS DISTINCT FROM 'approver removed'
                 OR (phase = 'revoked' AND starts_with(principal, 'launcher:')))
            AND (login_status IS NULL OR ended_by IS NOT DISTINCT FROM 'login refused'));
    -- `nonce used` cancels the waiting call of a trusted app once another call by its nonce was
    -- approved. The rest is as 0010 has it.
    ALTER TABLE requests DROP CONSTRAINT requests_ended_by_check;
    ALTER TABLE requests ADD CONSTRAINT requests_ended_by_check CHECK (CASE status
        WHEN 'denied' THEN ended_by IS NOT NULL AND ended_by = 'owner'
        WHEN 'cancelled' THEN ended_by IS NOT NULL AND (ended_by IN
            ('agent','launch closed','launch not renewed','broker restarted','caller timeout')
            OR (ended_by = 'nonce used' AND launcher_app IS NOT NULL))
        WHEN 'expired' THEN ended_by IS NOT NULL AND ended_by IN ('no answer','no repositories named')
        WHEN 'revoked' THEN ended_by IS NULL OR ended_by = 'agent revoked'
        WHEN 'error' THEN ended_by IS NULL OR ended_by = 'not notified'
        ELSE ended_by IS NULL END);
    CREATE INDEX proxy_operations_budget ON proxy_operations (principal, budget, used_at) WHERE budget IS NOT NULL;

    -- An earlier broker would count no use and send past the limits, so it must not run on this
    -- database. It looks for the versions that it knows, and without one uses no table of this
    -- schema. Keep this last: version 13 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 13;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 13);
END;
$migration$;
