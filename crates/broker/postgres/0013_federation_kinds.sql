-- The policy catalog can also hold warden's own issuer and the tailnets that it signs in to. This
-- changes the schema `warden_catalog`, not the state schema, so no version says that it is applied.
-- It does nothing where there is no catalog, as with the local backend, or where the catalog knows
-- the two kinds already, so it can be applied again.
DO $migration$
DECLARE
    -- Without the rights that a name like `warden_catalog.entries` takes.
    catalog_entries CONSTANT OID := (SELECT c.oid FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'warden_catalog' AND c.relname = 'entries');
BEGIN
    IF catalog_entries IS NULL OR EXISTS (SELECT FROM pg_constraint
        WHERE conrelid = catalog_entries AND conname = 'entries_kind_check'
            AND strpos(pg_get_constraintdef(oid), '''warden:issuer''') > 0) THEN
        RETURN;
    END IF;
    -- So that it does not wait for ever for a session that was left open.
    SET LOCAL lock_timeout TO '30s';
    ALTER TABLE warden_catalog.entries
        DROP CONSTRAINT entries_kind_check,
        ADD CONSTRAINT entries_kind_check CHECK (kind IN ('warden:aws','warden:aws-target',
            'warden:ssh-target','warden:api-secret','warden:nomad','warden:ssh-ca',
            'warden:commit-signing','warden:github-app','warden:github-release-app',
            'warden:release-signing','warden:issuer','warden:tailscale'));
END;
$migration$;
