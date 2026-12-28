-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0020 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0020 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0020 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 11) THEN
        RAISE EXCEPTION 'migration 0020 changed nothing: this database lacks migration 0019. Apply 0019 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 11) THEN
        RAISE EXCEPTION 'migration 0020 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- A request is of an agent, as before, or it is a call that a trusted app asks for. That has
    -- the ID of the app in `launcher_app`, and `launcher:` and the ID in `agent`, as the operations
    -- name it. No agent has such a name, so nothing that looks for the requests of an agent finds
    -- one of an app, whatever the app is called. `agent_ref` is the agent alone, which must exist.
    -- Making it writes the whole table again.
    ALTER TABLE requests DROP CONSTRAINT requests_agent_fkey,
        ADD COLUMN launcher_app TEXT REFERENCES trusted_apps(id),
        ADD COLUMN agent_ref TEXT GENERATED ALWAYS AS (CASE WHEN launcher_app IS NULL THEN agent END) STORED REFERENCES agents(name),
        -- `call_nonce` names the call for its app. `call_description` tells whether a repeated nonce
        -- is for the same call: the SHA-256 of the whole canonical `CreateCall`, which is the
        -- generation, the nonce, the repository, the call with its query and its body, and the
        -- digest.
        ADD COLUMN call_nonce TEXT, ADD COLUMN call_description TEXT,
        ADD CONSTRAINT requests_call CHECK (num_nonnulls(call_nonce, call_description, launcher_app) IN (0, 3)),
        ADD CONSTRAINT requests_of_launcher CHECK (launcher_app IS NULL OR agent = 'launcher:' || launcher_app),
        -- Only an app asks for a call, and for nothing else. A body that cannot be read passes, so
        -- that its request can still end.
        ADD CONSTRAINT requests_call_kind CHECK (CASE WHEN json_valid(body) THEN (body::jsonb #>> '{access,kind}' IS NOT DISTINCT FROM 'call') = (launcher_app IS NOT NULL) ELSE true END);
    CREATE UNIQUE INDEX requests_call_nonce ON requests (launcher_app, call_nonce) WHERE call_nonce IS NOT NULL;
    CREATE INDEX requests_of_app ON requests (launcher_app, created_at) WHERE launcher_app IS NOT NULL;
    -- History can be searched for the repository of such a call too.
    CREATE OR REPLACE VIEW request_repository_names AS
        SELECT id AS request_id, jsonb_array_elements_text(body::jsonb #> '{access,repositories}') AS repository
        FROM requests WHERE body::jsonb #>> '{access,kind}' = 'github_token'
        UNION ALL
        SELECT id, body::jsonb #>> '{access,repository}' FROM requests
        WHERE body::jsonb #>> '{access,kind}' IN ('release', 'operation', 'permission', 'call');

    -- An earlier broker cannot read a request for such a call, so it must not run on this database.
    -- It looks for the versions that it knows, and without one uses no table of this schema. Keep
    -- this last: version 12 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 12;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 12);
END;
$migration$;
