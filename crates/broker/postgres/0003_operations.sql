-- Install once in the broker state schema, in the same transaction as the upgrade.
-- The durable consumed state means the outcome is uncertain until completion.
CREATE TABLE proxy_operations (
    operation TEXT PRIMARY KEY,
    nonce TEXT NOT NULL UNIQUE,
    principal TEXT NOT NULL,
    generation TEXT NOT NULL,
    revision BIGINT NOT NULL,
    envelope BYTEA NOT NULL CHECK (octet_length(envelope) <= 4096),
    digest TEXT NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    phase TEXT NOT NULL CHECK (phase IN ('pending','approving','approved','consumed','completed','cancelled','denied','revoked')),
    stopped BOOLEAN NOT NULL DEFAULT false,
    changed BIGINT NOT NULL,
    passkey_id TEXT,
    CHECK (phase NOT IN ('approving','approved','consumed','completed') OR passkey_id IS NOT NULL)
);
CREATE INDEX proxy_launch ON proxy_operations (principal, generation);
CREATE TABLE proxy_closed (
    principal TEXT NOT NULL,
    generation TEXT NOT NULL,
    PRIMARY KEY (principal, generation)
);
