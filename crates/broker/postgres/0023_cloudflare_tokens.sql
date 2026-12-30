-- Pending revocations contain only public token IDs. A NULL ID means a
-- create may have reached Cloudflare without an answer. Expiry bounds it.
SET statement_timeout TO 0;
DO $migration$
BEGIN
    SET LOCAL lock_timeout TO '30s';
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL
       OR NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0023 requires the state schema first and a stopped broker';
    END IF;
    IF EXISTS (SELECT FROM broker_identity WHERE version <> 14) THEN
        RAISE EXCEPTION 'migration 0023 requires migration 0022 and can only be applied once';
    END IF;
    PERFORM pg_sleep(5) FROM broker_identity;
    CREATE TABLE cloudflare_tokens (
        operation TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        account TEXT NOT NULL CHECK (account ~ '^[0-9a-f]{32}$'),
        token_id TEXT CHECK (token_id ~ '^[0-9a-f]{32}$'),
        expires_at BIGINT NOT NULL,
        retry_at BIGINT NOT NULL
    );
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 15;
    ALTER TABLE broker_identity ADD CONSTRAINT broker_identity_version_check CHECK (version = 15);
END;
$migration$;
