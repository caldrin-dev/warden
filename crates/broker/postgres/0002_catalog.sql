CREATE SCHEMA warden_catalog;
REVOKE ALL ON SCHEMA warden_catalog FROM PUBLIC;
CREATE TABLE warden_catalog.changes (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    actor text NOT NULL DEFAULT session_user,
    previous text,
    revision text NOT NULL CHECK (revision ~ '^[a-f0-9]{64}$'),
    changed text[] NOT NULL
);
CREATE TABLE warden_catalog.entries (
    item_id TEXT PRIMARY KEY CHECK (item_id ~ '^[a-zA-Z0-9]+$'),
    vault_id TEXT NOT NULL CHECK (vault_id ~ '^[a-zA-Z0-9]+$'),
    kind TEXT NOT NULL CHECK (kind IN ('warden:aws','warden:aws-target','warden:ssh-target','warden:api-secret','warden:nomad',
        'warden:ssh-ca','warden:commit-signing','warden:github-app',
        'warden:github-release-app','warden:release-signing')),
    name TEXT NOT NULL,
    policy JSONB NOT NULL CHECK (jsonb_typeof(policy) = 'object'),
    UNIQUE (kind, name)
);
CREATE TABLE warden_catalog.bindings (
    item_id TEXT NOT NULL REFERENCES warden_catalog.entries(item_id),
    slot TEXT NOT NULL CHECK (slot IN ('access_key_id','secret_access_key','password','private_key','credential','jwt_key','identity_pem')),
    field_id TEXT NOT NULL CHECK (field_id ~ '^[a-zA-Z0-9_-]+$'),
    field_type TEXT NOT NULL,
    PRIMARY KEY (item_id, slot),
    UNIQUE (item_id, field_id)
);
