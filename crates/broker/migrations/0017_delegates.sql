-- Delegate approvers: apps the owner trusts to decide some pending requests.
-- A delegate holds a `wdd_` bearer token, of which only the lowercase hex
-- SHA-256 is stored. Revoked delegates keep their name and digest, so neither
-- can be reused. A delegate is never an agent: the two share no table.
CREATE TABLE delegates (
    name TEXT PRIMARY KEY,
    digest TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL,
    revoked INTEGER
);

-- Explicit operator policy, empty on upgrade. This table cannot be edited
-- through the controller API. Any change revokes the previous generation.
CREATE TABLE delegate_limits (
    delegate TEXT PRIMARY KEY REFERENCES delegates(name),
    policy TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision > 0)
);

-- No foreign key to ordinary agent grants. Even an authorized native use
-- must pass the controller check and consume the exact nonce once.
CREATE TABLE native_requests (
    delegate TEXT NOT NULL REFERENCES delegates(name),
    nonce TEXT NOT NULL,
    generation TEXT NOT NULL,
    revision INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    destination TEXT NOT NULL,
    budget TEXT,
    used INTEGER,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','approved','denied','canceled','revoked','consumed','expired')),
    changed INTEGER NOT NULL,
    PRIMARY KEY (delegate, nonce)
);
CREATE INDEX native_expiry ON native_requests(expires);
CREATE INDEX native_list ON native_requests(delegate,state,expires);
CREATE INDEX native_generation ON native_requests(delegate,generation);
CREATE INDEX native_budget ON native_requests(delegate,budget,used);
CREATE INDEX native_created ON native_requests(delegate,created);

CREATE TABLE native_launches (
    delegate TEXT NOT NULL REFERENCES delegates(name),
    generation TEXT NOT NULL,
    session TEXT NOT NULL,
    project TEXT NOT NULL,
    provider TEXT NOT NULL,
    PRIMARY KEY(delegate,generation)
);

-- A cancellation may arrive before a delayed create. A closed generation
-- cannot be reused, even across broker restarts.
CREATE TABLE native_closed (
    delegate TEXT NOT NULL REFERENCES delegates(name),
    generation TEXT NOT NULL,
    closed INTEGER NOT NULL,
    PRIMARY KEY (delegate,generation)
);
