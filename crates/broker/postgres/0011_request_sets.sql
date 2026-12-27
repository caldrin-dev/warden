-- All of this file is one statement, so that it is applied whole or not at all, however it is run.
DO $migration$
BEGIN
    -- The columns go by the first schema of the search path.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 3) THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: this database lacks migration 0010. Apply 0010 first';
    ELSIF EXISTS (SELECT FROM pg_attribute WHERE attname = 'set_id' AND NOT attisdropped
                  AND attrelid = to_regclass(quote_ident(current_schema()) || '.requests')) THEN
        RAISE EXCEPTION 'migration 0011 changed nothing: it is already applied to this database';
    END IF;

    -- Requests that an agent made together, which the owner decides on one page. Each is an
    -- ordinary request with its own link, so 0.37.0 reads and decides them one by one, and the
    -- version of the state stays 3. All are NULL for a request made alone.
    ALTER TABLE requests
        ADD COLUMN set_id TEXT,
        -- Its place in the set, from 0. The first one counts for all in the limit on new requests.
        ADD COLUMN set_position BIGINT,
        -- The hash of the token in the link to the page of the set, the same for all of it.
        ADD COLUMN set_token_hash TEXT,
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
END;
$migration$;
