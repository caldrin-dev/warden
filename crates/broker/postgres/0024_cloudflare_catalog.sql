-- Apply as catalog owner after 0013, where a Connect catalog exists.
DO $migration$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='warden_catalog' AND c.relname='entries') THEN
        RETURN;
    END IF;
    SET LOCAL lock_timeout TO '30s';
    ALTER TABLE warden_catalog.entries
        DROP CONSTRAINT entries_kind_check,
        ADD CONSTRAINT entries_kind_check CHECK (kind IN ('warden:aws','warden:aws-target',
            'warden:ssh-target','warden:api-secret','warden:nomad','warden:ssh-ca',
            'warden:commit-signing','warden:github-app','warden:github-release-app',
            'warden:release-signing','warden:issuer','warden:tailscale','warden:cloudflare'));
END;
$migration$;
