-- Whether a client has waited on the request with a long poll. Such a request ends once nobody
-- waits for it any more. A broker that starts reads this to begin that time again.
ALTER TABLE requests ADD COLUMN listened BOOLEAN NOT NULL DEFAULT false;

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
    -- Only a step that the broker derives from an approved deployment has no request.
    ADD CONSTRAINT proxy_operations_origin CHECK ((request_id IS NULL) = (parent IS NOT NULL));
-- The sweep looks here for the calls of launches whose lease is over.
CREATE INDEX proxy_operations_running ON proxy_operations (principal, generation)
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
