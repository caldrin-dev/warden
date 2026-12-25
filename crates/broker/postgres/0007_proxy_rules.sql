CREATE TABLE proxy_rules (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL UNIQUE REFERENCES proxy_operations(operation),
    signature TEXT NOT NULL,
    variable_signature TEXT,
    published BOOLEAN NOT NULL DEFAULT FALSE,
    label TEXT NOT NULL,
    starts BIGINT NOT NULL,
    ends BIGINT NOT NULL CHECK (ends > starts AND ends <= starts + 86400),
    remaining INTEGER NOT NULL CHECK (remaining BETWEEN 0 AND 100),
    stopped BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX proxy_rules_lookup ON proxy_rules(signature) WHERE NOT stopped;
CREATE INDEX proxy_rules_variations ON proxy_rules(variable_signature) WHERE NOT stopped;
ALTER TABLE proxy_operations ADD COLUMN rule_id TEXT REFERENCES proxy_rules(id);
