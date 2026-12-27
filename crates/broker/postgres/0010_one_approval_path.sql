-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run. In here, a query whose result nobody needs is a PERFORM.
DO $migration$
BEGIN
    -- The lock and the views go by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0010 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database: long enough for a query that ends by itself,
    -- and it does not wait for ever for a session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0010 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0010 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 2) THEN
        RAISE EXCEPTION 'migration 0010 changed nothing: this database lacks migration 0009. Apply 0009 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 2) THEN
        RAISE EXCEPTION 'migration 0010 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

-- Whether a client has waited on the request with a long poll. Such a request ends once nobody
-- waits for it any more. A broker that starts reads this to begin that time again.
ALTER TABLE requests ADD COLUMN listened BOOLEAN NOT NULL DEFAULT false;

-- What ended a request that was not approved, in the words of `EndedBy`, which are also those of
-- `proxy_operations.ended_by`. Earlier brokers ended a request in one way for each status, but
-- for one that names no repositories, unless its time was over: then nobody had answered it.
ALTER TABLE requests ADD COLUMN ended_by TEXT;
UPDATE requests SET ended_by = CASE status
        WHEN 'denied' THEN 'owner'
        WHEN 'cancelled' THEN 'agent'
        WHEN 'expired' THEN CASE
            WHEN NOT json_valid(body) THEN 'no answer'
            WHEN json_extract(body, '$.access.kind') = 'github_token'
             AND COALESCE(json_array_length(body, '$.access.repositories'), 0) = 0
             AND decided_at < expires_at
            THEN 'no repositories named' ELSE 'no answer' END
        WHEN 'revoked' THEN 'agent revoked'
        WHEN 'error' THEN 'not notified' END
    WHERE status IN ('denied','cancelled','expired')
       OR (status = 'revoked' AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.request_id = requests.id)
           AND NOT EXISTS (SELECT 1 FROM automatic_decisions d WHERE d.request_id = requests.id))
       OR (status = 'error' AND starts_with(error, 'could not notify the owner: '));
ALTER TABLE requests ADD CONSTRAINT requests_ended_by_check CHECK (CASE status
    WHEN 'denied' THEN ended_by IS NOT NULL AND ended_by = 'owner'
    WHEN 'cancelled' THEN ended_by IS NOT NULL AND ended_by IN
        ('agent','launch closed','launch not renewed','broker restarted','caller timeout')
    WHEN 'expired' THEN ended_by IS NOT NULL AND ended_by IN ('no answer','no repositories named')
    -- Without it, what the request gave was revoked, or it failed otherwise.
    WHEN 'revoked' THEN ended_by IS NULL OR ended_by = 'agent revoked'
    WHEN 'error' THEN ended_by IS NULL OR ended_by = 'not notified'
    ELSE ended_by IS NULL END);

-- A Nomad operation is an ordinary request. A ledger row is made by its approval, so it has
-- no undecided phase. No operation outlives a restart of the broker, which holds its bytes in
-- memory only, and the audit log keeps what became of the earlier ones.
ALTER TABLE proxy_operations DROP COLUMN rule_id;
DROP TABLE proxy_rules;
DELETE FROM proxy_operations;
ALTER TABLE proxy_operations
    DROP CONSTRAINT proxy_operations_phase_check,
    DROP CONSTRAINT proxy_operations_check,
    ALTER COLUMN passkey_id SET NOT NULL,
    ADD CONSTRAINT proxy_operations_phase_check
        CHECK (phase IN ('approved','consumed','completed','revoked')),
    ADD COLUMN request_id TEXT UNIQUE REFERENCES requests(id),
    ADD COLUMN live_until BIGINT NOT NULL,
    -- Whether it is the plan of a deployment, whose approval covers the steps after it.
    ADD COLUMN deployment BOOLEAN NOT NULL,
    -- The HTTP status that the provider answered, if it did. The plan of a deployment keeps it
    -- when the deployment is ended after it.
    ADD COLUMN http_status BIGINT CHECK (http_status BETWEEN 100 AND 999),
    ADD CONSTRAINT proxy_operations_answered CHECK (CASE phase
        WHEN 'completed' THEN http_status IS NOT NULL
        WHEN 'revoked' THEN http_status IS NULL
            OR (deployment AND ended_by IN ('owner','agent revoked','broker restarted',
                                            'automatic approval rule stopped','agent key changed'))
        ELSE http_status IS NULL END),
    -- Who or what stopped it. Nothing changes it after that, so `changed` is then the time.
    ADD COLUMN ended_by TEXT
        CHECK (ended_by IN ('owner','agent','launch closed','launch not renewed',
                            'agent revoked','broker restarted','caller timeout',
                            'automatic approval rule stopped','agent key changed')),
    ADD CONSTRAINT proxy_operations_ended CHECK (
        stopped = (ended_by IS NOT NULL) AND (stopped OR phase <> 'revoked')),
    -- Only a step that the broker derives from an approved deployment has no request.
    ADD CONSTRAINT proxy_operations_origin CHECK ((request_id IS NULL) = (parent IS NOT NULL));
-- The sweep looks here for the live calls of launches whose lease is over. One whose time ran
-- out stays, as nothing stops it any more.
CREATE INDEX proxy_operations_running ON proxy_operations (live_until)
    WHERE phase IN ('approved','consumed') AND NOT stopped;
-- Whether the launcher renews its lease (2) or its operations end with the first one (1).
ALTER TABLE proxy_launches ADD COLUMN protocol BIGINT NOT NULL DEFAULT 1;
-- Its index goes with it. An operation counts against the limits as its request does.
ALTER TABLE automatic_checks DROP COLUMN proxy_operation, DROP COLUMN proxy_deadline;
-- History can be searched for the repository of an operation too.
CREATE OR REPLACE VIEW request_repository_names AS
    SELECT id AS request_id, jsonb_array_elements_text(body::jsonb #> '{access,repositories}') AS repository
    FROM requests WHERE body::jsonb #>> '{access,kind}' = 'github_token'
    UNION ALL
    SELECT id, body::jsonb #>> '{access,repository}' FROM requests
    WHERE body::jsonb #>> '{access,kind}' IN ('release', 'operation');

-- A rule can approve an operation, which gives no grant.
ALTER TABLE automatic_decisions
    ALTER COLUMN grant_id DROP NOT NULL,
    ADD COLUMN operation TEXT UNIQUE REFERENCES proxy_operations(operation),
    ADD CONSTRAINT automatic_decisions_for_one CHECK ((grant_id IS NULL) <> (operation IS NULL));

-- Automatic approval rules of agents with a bearer key. `rule_identity` is what a rule is bound
-- to. For a bearer key it is a hash of its own over the stored hash, so that pages, rules and the
-- audit log never show the stored one.
CREATE OR REPLACE VIEW agent_identities AS
SELECT name, created_at, revoked_at,
       CASE WHEN key_hash = 'device:' || name THEN 'device' ELSE auth_kind END AS auth_kind,
       CASE WHEN key_hash = 'device:' || name THEN key_hash ELSE key_fingerprint END AS key_fingerprint,
       CASE WHEN key_hash = 'device:' || name THEN key_hash
            WHEN auth_kind = 'bearer' THEN 'token:' || rtrim(encode(sha256(convert_to(
                'warden bearer rule identity v1:' || key_hash, 'UTF8')), 'base64'), '=')
            ELSE key_fingerprint END AS rule_identity
FROM agents;

-- A bearer key that is replaced stops the agent's rules, as a signing key does.
DROP TRIGGER automatic_agent_key_changed ON agents;
CREATE TRIGGER automatic_agent_key_changed AFTER UPDATE OF key_hash, key_fingerprint ON agents
FOR EACH ROW WHEN (OLD.key_hash IS DISTINCT FROM NEW.key_hash
                OR OLD.key_fingerprint IS DISTINCT FROM NEW.key_fingerprint)
EXECUTE FUNCTION invalidate_agent_rules();

-- How often a rule was used for a call on the UTC day `use_day`, and the last day on which
-- warden tried to tell the owner that it reached its limit. The same columns as in `grants`.
ALTER TABLE automatic_rules
    ADD COLUMN use_day BIGINT,
    ADD COLUMN use_count BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN use_limit_noticed_day BIGINT;
-- All requests but the calls that a rule approved, of which there can be a million. The limit on
-- an agent's new requests, the status of a call and History read it, with the same words. A call
-- of a rule adds nothing to it. The order is that of History. The other readers look at a short
-- time only, in which the agents make few requests.
CREATE INDEX requests_counted ON requests (created_at DESC, id DESC)
    WHERE (starts_with(approval_token_hash, 'automatic:')
           AND starts_with(dedupe_key, agent || '|operation|')) IS NOT TRUE;
-- Tells the planner how few requests that index holds. Without it, PostgreSQL takes an index on
-- all of them and leaves out the calls of rules one by one.
CREATE STATISTICS requests_of_rules_stats
    ON (starts_with(approval_token_hash, 'automatic:')
        AND starts_with(dedupe_key, agent || '|operation|')) FROM requests;
-- With `proxy_operations_running`, every operation that can still do something or did not end
-- with an answer, for Access and History. An ordinary call adds nothing to it.
CREATE INDEX proxy_operations_stopped_or_deployment ON proxy_operations (live_until)
    WHERE stopped OR deployment;

    -- Keep this last: version 3 says that all of the above is done. 0.36.0 looks for version 1
    -- or 2, and without it uses no table of this schema.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 3;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 3);
END;
$migration$;
