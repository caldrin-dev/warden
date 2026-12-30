-- A limit of the role or the database would cut off the wait below. It counts from the start of a
-- statement, so only a statement before the block can lift it.
SET statement_timeout TO 0;
-- All the rest of this file is one statement, so that it is applied whole or not at all, however it
-- is run.
DO $migration$
BEGIN
    -- The lock goes by the first schema of the search path, the tables by any.
    IF to_regclass(quote_ident(current_schema()) || '.broker_identity') IS NULL THEN
        RAISE EXCEPTION 'migration 0022 changed nothing: put the state schema, which WARDEN_DEPLOYMENT names before its colon, first on the search path';
    END IF;
    -- In place of a limit of the role or the database, so that it does not wait for ever for a
    -- session that was left open.
    SET LOCAL lock_timeout TO '30s';
    -- A broker holds this lock for as long as it runs: see `lease.rs`. An earlier one would serve
    -- on after this, as it looks at the version only when it connects.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 1)) THEN
        RAISE EXCEPTION 'migration 0022 changed nothing: a broker, or a command that needs it stopped, is running on this database. Stop it, then apply 0022 again';
    END IF;
    -- A database that is being made has no row yet.
    IF EXISTS (SELECT FROM broker_identity WHERE version < 13) THEN
        RAISE EXCEPTION 'migration 0022 changed nothing: this database lacks migration 0021. Apply 0021 first';
    ELSIF EXISTS (SELECT FROM broker_identity WHERE version > 13) THEN
        RAISE EXCEPTION 'migration 0022 changed nothing: it is already applied to this database';
    END IF;
    -- A broker that just lost the lock can run for 4 s more. A database that is being made has
    -- no broker, and no row to wait for.
    PERFORM pg_sleep(5) FROM broker_identity;

    -- The rule for the calls of a trusted app names the app by its ID in `launcher_app`. `agent` is
    -- then `launcher:` and that ID, as in `requests`, which is the name of no agent, so nothing that
    -- looks for the rules of an agent finds it. `agent_ref` keeps the reference to the agent of
    -- every other rule.
    ALTER TABLE automatic_rules
        DROP CONSTRAINT automatic_rules_agent_fkey,
        ADD COLUMN launcher_app TEXT REFERENCES trusted_apps(id),
        ADD COLUMN agent_ref TEXT
            GENERATED ALWAYS AS (CASE WHEN launcher_app IS NULL THEN agent END) STORED
            REFERENCES agents(name),
        ADD CONSTRAINT automatic_rules_of_app
            CHECK (launcher_app IS NULL OR agent = 'launcher:' || launcher_app);
    CREATE INDEX automatic_rules_app ON automatic_rules (launcher_app)
        WHERE state = 'enabled' AND launcher_app IS NOT NULL;
    CREATE OR REPLACE VIEW current_automatic_rules AS
        SELECT r.id, r.agent, r.repository, r.extras, r.revision, r.state, r.generation,
               r.file_limit, v.scope, r.launcher_app
        FROM automatic_rules r
        LEFT JOIN automatic_rule_versions v ON v.rule_id = r.id AND v.revision = r.revision;

    -- An earlier broker cannot read these rules, so it must not run on this database. It looks for
    -- the versions that it knows, and without one uses no table of this schema. Keep this last:
    -- version 14 says that all of the above is done.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 14;
    ALTER TABLE broker_identity
        ADD CONSTRAINT broker_identity_version_check CHECK (version = 14);
END;
$migration$;
