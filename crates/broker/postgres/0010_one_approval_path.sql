-- Whether a client has waited on the request with a long poll. Such a request ends once nobody
-- waits for it any more. A broker that starts reads this to begin that time again.
ALTER TABLE requests ADD COLUMN listened BOOLEAN NOT NULL DEFAULT false;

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
