-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0019 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0019 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0019 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 10) THEN
        RAISE EXCEPTION 'migration 0019 changed nothing: this database lacks migration 0018. Apply 0018 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 10) THEN
        RAISE EXCEPTION 'migration 0019 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- A launch is of an agent, with the target that it may call, as before, or of a trusted app,
    -- with what the app says of its session. `principal` names either, as `proxy_operations` and
    -- `proxy_closed` do: an app by its ID, as a removed app leaves its name free for another.
    ALTER TABLE proxy_launches
        DROP CONSTRAINT proxy_launches_pkey,
        ALTER COLUMN agent DROP NOT NULL,
        ALTER COLUMN target DROP NOT NULL, ALTER COLUMN goal DROP NOT NULL,
        ALTER COLUMN origin DROP NOT NULL, ALTER COLUMN repository DROP NOT NULL,
        ALTER COLUMN revision DROP NOT NULL,
        ADD COLUMN launcher_app TEXT REFERENCES trusted_apps(id),
        ADD COLUMN principal TEXT GENERATED ALWAYS AS
            (CASE WHEN launcher_app IS NULL THEN 'agent:' || agent
                  ELSE 'launcher:' || launcher_app END) STORED NOT NULL,
        ADD COLUMN provider TEXT, ADD COLUMN project_label TEXT, ADD COLUMN session_label TEXT,
        -- The SHA-256 of what the launcher shows to call by this launch.
        ADD COLUMN credential_hash TEXT UNIQUE CHECK (credential_hash ~ '^[0-9a-f]{64}$'),
        -- Whether an app's launch is not in `proxy_closed`. Whatever puts it there unsets this too,
        -- so that an index can hold the launches that are left. It is only for finding those:
        -- whether a launch was closed is what `proxy_closed` says.
        ADD COLUMN is_open BOOLEAN,
        ADD CONSTRAINT proxy_launches_kind CHECK (CASE WHEN launcher_app IS NULL
            THEN num_nulls(agent, repository, target, goal, origin, revision) = 0
                AND num_nonnulls(provider, project_label, session_label, credential_hash, is_open) = 0
            ELSE num_nonnulls(agent, repository, target, goal, origin, revision) = 0
                AND num_nulls(provider, project_label, session_label, credential_hash, is_open) = 0
            END),
        ADD CONSTRAINT proxy_launches_pkey PRIMARY KEY (principal, generation),
        -- `warden launch` registers by these two. An app's row has no agent, so it is never equal
        -- to another here.
        ADD CONSTRAINT proxy_launches_of_agent UNIQUE (agent, generation);
    -- The launches of apps that were not closed, for the sweep, for the limit of an app and for the
    -- approval that gives it the role again: a few, among all that the apps ever had.
    CREATE INDEX proxy_launches_lease ON proxy_launches (principal, confirmed_before)
        WHERE is_open;
    -- How many launches an app registered of late, and what the session of one is of.
    CREATE INDEX proxy_launches_started ON proxy_launches (principal, started);
    CREATE INDEX proxy_launches_session ON proxy_launches (principal, session_id);

    -- An earlier broker takes every launch for an agent's, so it must not run on this database.
    -- It looks for the versions that it knows, and without one uses no table of this schema. Keep
    -- this last: version 11 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 11;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 11);
END;
$migration$;
