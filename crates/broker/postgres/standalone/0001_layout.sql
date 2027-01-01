CREATE SCHEMA warden_standalone;
REVOKE ALL ON SCHEMA warden_standalone FROM PUBLIC;
-- The version of this schema, and how many files of the catalog's series are applied. Those
-- files leave the state version as it is, so nothing else says it.
CREATE TABLE warden_standalone.layout (
    version INTEGER NOT NULL,
    catalog INTEGER NOT NULL,
    -- 'root', or the public key of the root helper: 65 bytes of a P-256 point, in base64.
    administrator TEXT NOT NULL
        CHECK (administrator = 'root' OR administrator ~ '^[A-Za-z0-9+/]{87}=$')
);
CREATE TABLE warden_standalone.deployments (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    made_at BIGINT NOT NULL,
    started_over_at BIGINT
);
-- One deployment is in use.
CREATE UNIQUE INDEX deployments_in_use ON warden_standalone.deployments ((true))
    WHERE started_over_at IS NULL;
CREATE TABLE warden_standalone.service_keys (
    deployment TEXT PRIMARY KEY REFERENCES warden_standalone.deployments (id),
    receipt_key TEXT NOT NULL,
    listener_key TEXT NOT NULL,
    made_at BIGINT NOT NULL
);
