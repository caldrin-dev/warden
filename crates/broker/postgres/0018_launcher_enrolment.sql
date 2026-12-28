-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0018 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0018 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0018 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 9) THEN
        RAISE EXCEPTION 'migration 0018 changed nothing: this database lacks migration 0017. Apply 0017 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 9) THEN
        RAISE EXCEPTION 'migration 0018 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- A row says what one launcher may ask for in a project. That of an agent has a target with its
    -- pinned origin, as before. That of a trusted app has one permission instead, and the ID that
    -- GitHub gives the repository if the permission is of GitHub. The app is named by its ID, as a
    -- removed app leaves its name free for another.
    ALTER TABLE proxy_launcher_policy
        ALTER COLUMN agent DROP NOT NULL, ALTER COLUMN fingerprint DROP NOT NULL,
        ALTER COLUMN target DROP NOT NULL, ALTER COLUMN origin DROP NOT NULL,
        ADD COLUMN launcher_app TEXT REFERENCES trusted_apps(id),
        ADD COLUMN repository_id BIGINT CHECK (repository_id > 0),
        ADD COLUMN permission TEXT,
        ADD CONSTRAINT proxy_launcher_policy_one_launcher CHECK (CASE WHEN launcher_app IS NULL
            THEN num_nulls(agent, fingerprint, target, origin) = 0
                AND num_nonnulls(repository_id, permission) = 0
            ELSE num_nonnulls(agent, fingerprint, target, origin) = 0
                AND permission IS NOT NULL END);
    CREATE UNIQUE INDEX proxy_launcher_policy_app
        ON proxy_launcher_policy (launcher_app, project, repository, permission)
        WHERE launcher_app IS NOT NULL;

    -- An earlier broker cannot read the entry for an enrolment, so it must not run on this database.
    -- It looks for the versions that it knows, and without one uses no table of this schema. Keep
    -- this last: version 10 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 10;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 10);
END;
$migration$;
