# PostgreSQL migration rehearsal

The two importers stage data. Neither command starts the broker or changes
its storage configuration. Never remove fields from the vault while an
existing broker still needs them. Do not use a staging database for traffic.

## Isolation

Use a fresh, private UTF-8 database with byte ordering. Restrict connections
to the migration operator and use a private Unix socket. Set PGHOST to its
absolute directory and PGDATABASE and PGUSER explicitly. Keep PostgreSQL
logs private. Disable statement, error parameter and failing statement logging
during import. Rows include authentication verifiers and private request data.
The operator owns both new schemas. Never run the service as that role.

## State

Stop all writers, including administrative commands and scheduler restarts.
Retain the complete data directory, including the audit file and WAL.
Use a consistent SQLite backup at migration 22, with mode 0600. Check the
matching audit file with the old broker's audit verify command.

Run `uv run scripts/migrate_postgres.py SNAPSHOT` in this checkout. It
compares the migration history and schema to the bundled migrations, checks
integrity and foreign keys, copies all application tables, verifies every
row and restores identity counters. It rolls back by default. With
`--commit` it creates the `warden` schema. A second import refuses an
existing schema. After a lost connection inspect the destination before
doing anything else. Never assume the transaction failed.

## Credential catalog

Keep vault edits paused. With the broker's existing read-only Connect
configuration, `warden-server stage-catalog` discovers tagged items,
checks the reconstructed policies against fresh credentials and repeats
discovery to detect changes. The default rolls back. With `--commit`
it creates the separate `warden_catalog` schema.

Both modes read back and compare every catalog row and print a revision
digest. Keep the approved digest independently of PostgreSQL. Use
`warden-server stage-catalog --verify DIGEST` to check the stored policy
and read the bound fields directly. This works without legacy metadata.
Replacing a credential value in place preserves its binding. A new item,
field ID or type requires a new binding.

The entries table stores names, types and policy. Bindings identify slots
by item and field ID. Certificate targets need no login credential. Nomad
targets bind the JWT signing key and the mutual TLS client identity.
Short-lived ACL tokens never enter the catalog. AWS source items bind
both concealed key components. AWS roles carry policy only, including the
regional service name and whether callers may receive response bodies. Notes and unrelated fields
are excluded. Only structured Warden policy is supported. Resolve duplicate
or missing bindings before staging. Credentials remain in 1Password.

The two transactions are independent. A successful import of one schema
does not imply that the other succeeded. This rehearsal does not authorize
a cutover, activate grants or clean up the original items.
