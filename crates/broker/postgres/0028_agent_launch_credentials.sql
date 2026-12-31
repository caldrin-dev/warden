-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0028 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0028 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0028 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 18) THEN
        RAISE EXCEPTION 'migration 0028 changed nothing: this database lacks migration 0027. Apply 0027 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 18) THEN
        RAISE EXCEPTION 'migration 0028 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- From launch protocol 3 on, the launch of an agent has a credential too, and its row says which
    -- key registered it: the credential is worth nothing once the agent has another. Neither is there
    -- for the earlier protocols, of which every call has a signature, and all rows that are here are
    -- of those. Rows of apps stay as they are.
    ALTER TABLE proxy_launches
        DROP CONSTRAINT proxy_launches_kind,
        ADD COLUMN key_fingerprint TEXT,
        ADD CONSTRAINT proxy_launches_kind CHECK (CASE WHEN launcher_app IS NULL
            THEN num_nulls(agent, repository, target, goal, origin, revision) = 0
                AND num_nonnulls(provider, project_label, session_label, is_open) = 0
                AND (credential_hash IS NOT NULL) = (protocol >= 3)
                AND (key_fingerprint IS NOT NULL) = (protocol >= 3)
            ELSE num_nonnulls(agent, repository, target, goal, origin, revision, key_fingerprint) = 0
                AND num_nulls(provider, project_label, session_label, credential_hash, is_open) = 0
            END);

    -- An earlier broker would take a launch with a credential for one that is called with signatures,
    -- so it must not run on this database. It looks for the versions that it knows, and without one
    -- uses no table of this schema. Keep this last: version 19 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 19;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 19);
END;
$migration$;
