-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock and the view go by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. One of 0.37.0 would serve on
    -- after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0011 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 3) THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: this database lacks migration 0010. Apply 0010 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 3) THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- Requests that an agent made together, which the owner decides on one page. Each is an
    -- ordinary request with its own link. All are NULL for a request made alone.
    ALTER TABLE requests
        ADD COLUMN set_id TEXT,
        -- Its place in the set, from 0. The first one counts for all in the limit on new requests.
        ADD COLUMN set_position BIGINT,
        -- The hash of the token in the link to the page of the set, the same for all of it.
        ADD COLUMN set_token_hash TEXT,
        -- Whether a rule approved it, or the policy refused it, when it was asked for with others.
        -- It never waited in their set, and the place of the set in the limit on new requests
        -- counts for it.
        ADD COLUMN counted_by_set BOOLEAN NOT NULL DEFAULT FALSE,
        ADD CONSTRAINT requests_set_check CHECK (CASE WHEN set_id IS NULL
            THEN set_position IS NULL AND set_token_hash IS NULL
            ELSE set_position IS NOT NULL AND set_position BETWEEN 0 AND 19
                AND set_token_hash IS NOT NULL END);
    CREATE UNIQUE INDEX requests_set ON requests (set_id, set_position) WHERE set_id IS NOT NULL;
    CREATE INDEX requests_set_token ON requests (set_token_hash) WHERE set_token_hash IS NOT NULL;

    -- The owner can approve a permission that an agent asks for before any call needs it. That
    -- saves a rule, and gives no grant and no operation. The broker takes a row without both as
    -- damaged unless its request asks for such a permission.
    ALTER TABLE automatic_decisions
        DROP CONSTRAINT automatic_decisions_for_one,
        ADD CONSTRAINT automatic_decisions_for_one CHECK (grant_id IS NULL OR operation IS NULL);
    -- To find these rows of a rule among a million of its calls.
    CREATE INDEX automatic_decisions_ahead ON automatic_decisions (rule_id)
        WHERE grant_id IS NULL AND operation IS NULL;
    -- History can be searched for the repository of such a request too.
    CREATE OR REPLACE VIEW request_repository_names AS
        SELECT id AS request_id, jsonb_array_elements_text(body::jsonb #> '{access,repositories}') AS repository
        FROM requests WHERE body::jsonb #>> '{access,kind}' = 'github_token'
        UNION ALL
        SELECT id, body::jsonb #>> '{access,repository}' FROM requests
        WHERE body::jsonb #>> '{access,kind}' IN ('release', 'operation', 'permission');

    -- 0.37.0 cannot read a request for such a permission, nor the entry for its approval, so it
    -- must not run on this database. It looks for version 1, 2 or 3, and without it uses no table
    -- of this schema. Keep this last: version 4 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 4;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 4);
END;
$migration$;
