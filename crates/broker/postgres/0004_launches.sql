-- The offline operator owns launcher policy. Replace rows, never reuse revisions.
CREATE TABLE proxy_launcher_policy (
    revision BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    agent TEXT NOT NULL REFERENCES agents(name),
    fingerprint TEXT NOT NULL,
    project TEXT NOT NULL,
    repository TEXT NOT NULL,
    target TEXT NOT NULL,
    origin TEXT NOT NULL,
    UNIQUE (agent, project, repository, target)
);

-- No foreign key into replaceable policy. Its removal must take immediate effect.
CREATE TABLE proxy_launches (
    agent TEXT NOT NULL REFERENCES agents(name),
    generation TEXT NOT NULL,
    session_id TEXT NOT NULL,
    project TEXT NOT NULL,
    repository TEXT NOT NULL,
    target TEXT NOT NULL,
    goal TEXT NOT NULL,
    revision BIGINT NOT NULL,
    origin TEXT NOT NULL,
    started BIGINT NOT NULL,
    end_before BIGINT NOT NULL,
    confirmed_before BIGINT NOT NULL DEFAULT 0 CHECK (confirmed_before <= end_before),
    PRIMARY KEY (agent, generation),
    CHECK (started > 0 AND started < end_before)
);
