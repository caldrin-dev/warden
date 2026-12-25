-- A launcher counts against the same durable limits as other requests.
ALTER TABLE automatic_checks
    ADD COLUMN proxy_operation TEXT,
    ADD COLUMN proxy_deadline BIGINT;
CREATE INDEX automatic_checks_proxy_pending ON automatic_checks(agent, proxy_deadline)
    WHERE proxy_deadline IS NOT NULL;
