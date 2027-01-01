# Warden storage and PostgreSQL migration

The broker needs a dedicated PostgreSQL 16 or later database. Broker state
includes authentication verifiers, nonces, grants, requests, approvals, limits,
the audience, the [audit log](#audit-log) and queued events. The credential catalog
is a separate schema. The broker keeps no local files, so a backup of the database
holds its whole state.

Connect holds secret values. Warden looks them up by vault, item and field
ID. It never writes to the vault. Policy, including host pins, destinations,
permissions, visibility and provider-specific restrictions, lives in the
catalog. A file-backed installation keeps its sealed policy and secret files
and uses PostgreSQL for broker state.

## Isolation and provisioning

Create a fresh UTF-8 database with C collation on the managed service.
Use a direct connection to the primary. Transaction pooling breaks session
locks and schema selection. Set `PGHOST`, `PGUSER`, `PGDATABASE` and optionally
`PGPORT` consistently on all commands. Omit `PGSERVICE` and `PGHOSTADDR`.
Keep database ownership with the administrator. Revoke public access and
schema creation. Give the migration login CREATE on this database only
while it creates the two schemas, then revoke it. The default application
schema can remain unused. Keep PostgreSQL off the agent network. Never expose
database credentials in job files, shell arguments or support logs. Disable
statement logging, parameter capture and error statement logging for this
database. Protect its backups like the database itself: a copy holds the
broker's authority and its audit log.

Budget for eight broker connections plus a separate session that holds the
broker lease. Allow one more for `warden-server doctor`, even when all eight
are busy. Leave additional room for `stage-catalog` and other commands.
Catalog staging can hold a state pool (up to eight) and a separate catalog
connection. Count those against the login that stages the catalog, not
necessarily the service role. Include both logins and maintenance sessions
in database and server limits. A pool timeout can mean PostgreSQL refused an
extra session. Check the server log and `pg_stat_activity` before changing limits.

Use the certificate DNS name as `PGHOST` and mount a PEM bundle at the
absolute path in `PGSSLROOTCERT`. TCP connections require verified TLS
even when the environment permits plaintext. SQLx trusts the supplied
certificates alongside its public roots. The offline Python importer trusts
the supplied bundle alone. Use a private service name and restrict network
egress to the service. Where exclusive private roots are required, terminate
the upstream connection in a local proxy enforcing that trust policy and
exposing a private Unix socket. For mutual TLS supply `PGSSLCERT` and
`PGSSLKEY` through private runtime mounts. Use separate identities for
maintenance and service. For local PostgreSQL use an absolute private
socket directory as `PGHOST` and peer authentication with explicit mappings.

Use separate schema owner and service roles. The offline operator owns both
schemas. Never run the broker as a superuser or schema owner. In Nomad, run
one broker allocation, with no volume. The managed service owns database
storage and failover. A failover must [fence the old
primary](deployment.md#after-a-database-failover), or two brokers can act.
An example service task excerpt follows.

```hcl
env {
  PGHOST                  = "postgres.service.example"
  PGSSLROOTCERT           = "/secrets/postgres-ca.pem"
  PGSSLMODE               = "verify-full"
  PGDATABASE              = "db_warden"
  PGUSER                  = "run_warden"
  PGSSLCERT               = "/secrets/client.crt"
  PGSSLKEY                = "/secrets/client.key"
  WARDEN_DEPLOYMENT       = "<printed by init-database or the importer>"
  WARDEN_CATALOG_REVISION = "<approved digest>"
}
```

With the relay on, the task also needs [the relay's host
key](deployment.md#giving-warden-the-relays-host-key), with an owner and a mode that
warden accepts.

Run the operator commands in a separate, stopped maintenance window. For
a new installation create the catalog below, then run
`warden-server init-database` as the schema owner. It creates a unique
`warden_<id>` schema with a new audience, and prints one line,
`WARDEN_DEPLOYMENT=<schema>:<id>`. A migration creates `warden` instead. Use the
schema name before the colon in place of `warden` below, and give the whole value
to the service. Example grants follow.

```sql
GRANT USAGE ON SCHEMA warden TO run_warden;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA warden TO run_warden;
REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER ON warden.audit_entries FROM run_warden;
REVOKE DELETE ON warden.trusted_apps, warden.trusted_app_roles, warden.tailscale_children, warden.approver_devices, warden.launch_passes, warden.launch_asks FROM run_warden;
REVOKE DELETE ON warden.proxy_operations FROM run_warden;
REVOKE UPDATE, DELETE ON warden.proxy_closed FROM run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.proxy_launcher_policy FROM run_warden;
REVOKE DELETE, UPDATE ON warden.proxy_launches FROM run_warden;
GRANT UPDATE (end_before, confirmed_before, is_open) ON warden.proxy_launches TO run_warden;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA warden TO run_warden;
REVOKE USAGE ON SEQUENCE warden.proxy_launcher_policy_revision_seq FROM run_warden;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA warden TO run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.broker_identity FROM run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.request_limits FROM run_warden;
GRANT USAGE ON SCHEMA warden_catalog TO run_warden;
GRANT SELECT ON warden_catalog.entries, warden_catalog.bindings TO run_warden;
```

Where public access is revoked, the role also needs
`GRANT CONNECT ON DATABASE db_warden TO run_warden`. The server's `pg_hba.conf`, with its user
name map if there is one, and the role's client certificate have to let it log in.

The first start of a fresh installation stores the approved catalog. For that start
only, run `GRANT UPDATE (catalog) ON warden.broker_identity TO run_warden`, then revoke
it. A migrated database already has the value. A local-file deployment omits the two
catalog grants and the catalog revision setting.

## Audit log

The audit log is the table `audit_entries`, one hash-chained line per row. Fresh
installations and offline SQLite imports create it. For an existing PostgreSQL
installation, stop the broker and back up the database. As the schema owner, with the
state schema first on the search path, apply
[0008_audit_entries.sql](../crates/broker/postgres/0008_audit_entries.sql) once. In the
same transaction, give the service role SELECT and INSERT only:

```sql
GRANT SELECT, INSERT ON warden.audit_entries TO run_warden;
REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER ON warden.audit_entries FROM run_warden;
```

A grant on all tables in the schema also covers this one. Always follow it with the
`REVOKE`: [`warden-server doctor`](configuration.md#checking-a-setup) fails if the
service role could still change an entry. It also fails if the role may create something in the
state schema, or a trigger on any table of the state or catalog schema: that would run with the
rights of the schema owner, who writes to these tables with `stage-catalog` and the migrations.
So grant the four privileges above, never `ALL`, which includes TRIGGER.
Then [import the old log](upgrading.md#the-audit-log-moves-to-postgresql), which
has the whole upgrade in order. `audit import` and `audit accept` run as the schema owner:
`audit accept` makes a table and empties the log, and `audit import` ends with an `ANALYZE`
of the table, without which [a large log can be slow to
check](upgrading.md#the-audit-log-moves-to-postgresql).
Entries that waited in the database stay there during an import, and the broker writes them
afterwards.

The log has no witness outside this database. The schema owner and the database's
administrators can rewrite it, and a restored older copy brings back an older log.
[Export it](deployment.md#archive-the-audit-log) regularly to somewhere they cannot modify.

### Migration 0009

[0009_audit_cutover.sql](../crates/broker/postgres/0009_audit_cutover.sql) changes the
table `unwritten_audit`, where an entry waits for the log. It removes the columns `claim`
and `claimed_at`: a waiting entry is now moved in one transaction, so no process has to
claim it first. It adds the column `counted`, which tells the entries that are always kept
from those of which only 1000 wait. It also lets `broker_identity` hold an audience before
the first start has stored a catalog. Last, it changes `broker_identity.version` from 1 to 2, the
only value that the table then takes until 0010. Fresh installations and offline SQLite imports apply
it themselves. It needs no new grant.

For an existing installation, apply it once, as the schema owner, with the state schema
first on the search path, while the broker is stopped. Apply it after 0008 and after the
[import of the old log](upgrading.md#the-audit-log-moves-to-postgresql), and before you
start the new broker. Without it, the new broker could not store or move the entries that
wait for the log. So without 0008 or 0009:

- `warden-server serve` stops at once, before it serves anything, and `warden-server doctor`
  fails. Both name the file to apply.
- The commands that give access or change it (`agent add`, `agent add-device`,
  `agent set-key`, `delegate add`, `delegate configure`, `enroll`, and `launcher configure`, also
  with `[]`) refuse with the same message and change nothing. So does `launcher show`.
- `agent revoke` and `delegate revoke` still end access. Their entry waits in the database,
  and the command says that it is not in the audit log and exits with status 1. A broker
  adds it to the log once both migrations are applied. `agent list`, `delegate list`,
  `launcher from-delegate` and `passkey list` work.
- `passkey remove` needs 0008 only, because a removal is committed with its audit entry.
  So do `audit import`, `audit accept`, `audit verify` and `audit export`.

It refuses, and changes nothing, unless the last row of `audit_entries` is the last entry
the database recorded:
`the audit log does not end with the last entry warden recorded`. If you have not imported
the old log yet, run `warden-server audit import FILE`, then apply 0009 again. If you have,
the log was cut or changed since: follow
[what to do then](deployment.md#if-the-audit-log-was-cut-or-replaced), then apply 0009.

After 0009, the database refuses every release up to 0.35.0. Such a release looks for version 1
on each new connection, and without it finds none of warden's tables: its server and its commands
stop with `relation "broker_identity" does not exist` and change nothing. One that still runs
keeps the connections it has, so stop it first. `stage-catalog` without `--replace` or `--extend`
uses only the catalog's own schema, so it is not refused. To go back, restore the backup of
PostgreSQL that you made before the upgrade into a new database, as
[Going back](upgrading.md#going-back-to-0350) says.

### Migration 0010

[0010_one_approval_path.sql](../crates/broker/postgres/0010_one_approval_path.sql) adds the
column `listened` to the table `requests`. It records that a client waited for the request, so
that the broker can cancel the request when it no longer hears one. The column `ended_by` has
[what ended a request](agent-protocol.md#what-ended-a-request) that was not approved. The
migration fills it in for earlier requests from their status, and the table refuses a cause that
does not fit the status. It also makes each
[operation of `warden launch`](proxy-operation.md#a-call-is-a-request) an ordinary request,
whose `body` holds the method, the path without its query, the type of call and the ID of the job
that it registers or plans, and nothing else of what the agent sends:
it drops the table `proxy_rules`, with every saved rule for operations, and empties
`proxy_operations`, whose rows now belong to requests. Each row has the HTTP status that the
provider answered (`http_status`, empty without an answer) and who or what ended the operation
(`ended_by`, at the time in `changed`), and the table refuses a row that contradicts itself. The audit log keeps what
became of the earlier operations. The column `protocol` of `proxy_launches` records which
launch protocol a launcher speaks. The table `automatic_decisions` can then name an operation in
place of a grant (`operation`), for the ordinary rules that approve operations. The table
`automatic_rules` counts [the calls for which a rule was used
today](configuration.md#calls-that-a-rule-approves) (`use_day`, `use_count`) and records when
warden last tried to tell the owner of the limit (`use_limit_noticed_day`). There can be a million
such calls. The index `requests_counted`, with the statistics `requests_of_rules_stats`, leaves
them out, so that they do not slow the check of an agent's request limits, the status of a call or
the search in History for a rare outcome, such as a denied request. The index
`proxy_operations_stopped_or_deployment` finds the operations that did not simply end with an
answer, for History and Access. An ordinary call adds nothing to either index. The
migration also adds the column
`rule_identity` to the view `agent_identities`, which ties an automatic approval rule to an
agent's present key, and makes the trigger that stops an agent's rules notice a changed bearer
key too. Last, it changes `broker_identity.version` from 2 to 3, the only value that the table then
takes: that says that all of it is applied. Fresh installations and
offline SQLite imports apply it themselves. It needs no new grant.

For an existing installation, apply it once, as the schema owner, with the state schema first
on the search path, while the broker is stopped. Apply it after 0009 and before you start the
new broker, as [Upgrading from 0.36.0](upgrading.md#upgrading-from-0360) says, with how long it takes
and when it refuses. All that changes the database is one statement, so it is applied whole or not at
all, and only once. A `statement_timeout` or `lock_timeout` of the role or the database does not cut
it off: it has no limit of its own but 30 seconds for each lock.

After 0010, the database refuses 0.36.0 and earlier: 0.36.0 looks for version 1 or 2 on each new
connection. As after 0009, the `stage-catalog` of an earlier release is not refused without `--replace`
or `--extend` if `WARDEN_DEPLOYMENT` is not set, because it then checks no deployment. It uses only the
catalog's own schema. To go back, follow [Going back to 0.36.0](upgrading.md#going-back-to-0360).

Without 0010:

- `warden-server serve` stops at once, before it serves anything, and `warden-server doctor`
  fails. Both name the file to apply.
- The commands that give access or change it, listed under [Migration 0009](#migration-0009),
  refuse with the same message and change nothing.
- `agent revoke`, `delegate revoke`, `passkey remove`, the lists and the `audit` commands work.

### Migration 0011

[0011_request_sets.sql](../crates/broker/postgres/0011_request_sets.sql) lets the table `requests` say
which requests an agent [made together](agent-protocol.md#post-v1permissionsrequest). It adds the
columns `set_id`, `set_position` (0 to 19) and `set_token_hash`, the hash of the token in the link to
the owner's page for all of them. The three are empty for a request made alone, and the table refuses a
row that has only some of them. The column `counted_by_set`, false unless said otherwise, marks a
request that was asked for with others and that a rule approved or the policy refused at once. It never
waited for the owner, and [the limit on new requests](configuration.md#request-limits) counts it with
the set, not apart. The partial indexes `requests_set` and `requests_set_token` leave out
the requests made alone.

It also lets the table `automatic_decisions` have a row with neither a grant nor an operation, for a
request that only saved a rule: a permission that an agent asked for ahead. The broker takes such a row
of any other request as damaged. The partial index `automatic_decisions_ahead` finds these rows. The
view `request_repository_names` has the repository of such a request, for the search in History.

A row of `automatic_decisions` that is damaged may have lost its grant. The function
`invalidate_agent_rules`, which ends the grants of an agent's rules when the agent gets a new key, now
finds a grant by its request too.

It deletes nothing and needs no new grant. Last, it changes `broker_identity.version` from 3 to 4, the
only value that the table then takes: that says that all of it is applied. Fresh installations and
offline SQLite imports apply it themselves.

For an existing installation, apply it once, as the schema owner, with the state schema first on the
search path, while the broker is stopped, after 0010 and before you start the new broker, as [Upgrading
from 0.37.0](upgrading.md#upgrading-from-0370) says. All that changes the database is one statement, so it
is applied whole or not at all, and only once. As 0010 does, it refuses while a broker runs, waits 5
seconds for one that just lost its connection, and has no other limit but 30 seconds for each lock.

0.37.0 refuses the database after 0011, as it cannot read these requests and their entries in the audit
log. To go back, see [Going back to 0.37.0](upgrading.md#going-back-to-0370). Without 0011, the new
release refuses what it refuses [without 0010](#migration-0010), and names this file.

### Migration 0012

[0012_operation_not_sent.sql](../crates/broker/postgres/0012_operation_not_sent.sql) lets the table
`proxy_operations` say that an approved call was never sent: it adds the column `login_status`, the
HTTP status of warden's refused login, and lets `ended_by` be `login refused`. It deletes nothing and
needs no new grant. Last, it changes `broker_identity.version` from 4 to 5. Fresh installations and
offline SQLite imports apply it themselves.

For an existing installation, apply it once, as the schema owner, with the state schema first on the
search path, while the broker is stopped, after 0011 and before you start the new broker, as
[Upgrading from 0.38.0](upgrading.md#upgrading-from-0380) says. As 0011 does, it is applied whole or
not at all, refuses while a broker runs, and waits 5 seconds for one that just lost its connection.
0.38.0 refuses the database after it. Without it, the new release refuses what it refuses
[without 0010](#migration-0010), and names this file.

### Migration 0013

[0013_federation_kinds.sql](../crates/broker/postgres/0013_federation_kinds.sql) lets the policy
catalog hold two more kinds of entry: `warden:issuer`, [warden's own issuer](1password-items.md#issuer),
and `warden:tailscale`, a [Tailscale target](1password-items.md#tailscale-target). It changes one constraint of
`warden_catalog.entries`, and no row. The catalog's digest stays the same.

It does nothing where there is no catalog, as with a file-backed installation, or where the catalog
has the two kinds already. So it can be applied again, and one that `stage-catalog` of the new
release made has it. It does not depend on the search path, leaves the state version as it is, and needs
no new grant.

For an existing installation, apply it as the owner of the schema `warden_catalog`, after 0012 and before
you start the new broker, as [Upgrading from 0.38.0](upgrading.md#upgrading-from-0380) says. Without it,
the new release refuses what it refuses [without 0010](#migration-0010), and names this file.

### Migration 0014

[0014_approvers.sql](../crates/broker/postgres/0014_approvers.sql) adds two tables for the [apps that the
owner trusts](trusted-apps.md):

- `trusted_apps` has the name and the public key of each. A row stays when the app is removed, with
  `removed_at`, so that its key is never trusted again. Its name is then free for a new key.
- `trusted_app_roles` has a row for each approval: the request, the app, the role, the passkey, and when
  the role ends. An app has at most one row without `removed_at` for each role: a later approval sets it on
  the earlier row, also on one whose end has passed. The role ended at the earlier of the two times.

It deletes nothing. The service role needs `SELECT`, `INSERT` and `UPDATE` on both, and no `DELETE`:

```sql
GRANT SELECT, INSERT, UPDATE ON warden.trusted_apps, warden.trusted_app_roles TO run_warden;
```

Last, it changes `broker_identity.version` from 5, which 0012 sets, to 6, the only value that the table
then takes until 0015: that says that all of it is applied. Fresh installations and offline SQLite imports apply it
themselves.

For an existing installation, apply it once, as the schema owner, with the state schema first on the
search path, while the broker is stopped, after 0013 and before you start the new broker, as [Upgrading
from 0.38.0](upgrading.md#upgrading-from-0380) says. As 0011 does, it is applied whole or not at all,
refuses while a broker runs, waits 5 seconds for one that just lost its connection, and has no other limit
but 30 seconds for each lock.

0.38.0, which refuses the database from 0012 on, cannot read a request to trust an app either, nor the
entry in the audit log for its approval. To go back, see [Going back to
0.38.0](upgrading.md#going-back-to-0380). Without 0014, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0015

[0015_tailscale_children.sql](../crates/broker/postgres/0015_tailscale_children.sql) adds the table
`tailscale_children`, for the identity that warden makes at Tailscale [for each approved
call](proxy-operation.md#how-a-call-to-tailscale-is-sent). A row has the request, the name of the target, when the
broker was about to make the identity, its ID, until when a token of it can work, when to try again a deletion
that Tailscale refused, when it was deleted, and the scope or tag that Tailscale or warden refused, if one was.
It never has a token. A token may still work only if the row has a time until when, and none of deletion.
A row without either has no token that works, as far as the broker knows. It is of a call that is under way, of an
identity that Tailscale may have made without saying so (then it has no ID), or of one that got no token and
could not be deleted yet.

It deletes nothing. The service role needs `SELECT`, `INSERT` and `UPDATE` on it, and no `DELETE`:

```sql
GRANT SELECT, INSERT, UPDATE ON warden.tailscale_children TO run_warden;
```

Last, it changes `broker_identity.version` from 6, which 0014 sets, to 7, the only value that the table
then takes until 0016. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after it and before you start the new broker, as [Upgrading from
0.38.0](upgrading.md#upgrading-from-0380) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0016

[0016_approver_devices.sql](../crates/broker/postgres/0016_approver_devices.sql) adds the table
`approver_devices`, with a row for each [approver device](approver-devices.md) that the owner enrolled: what
its app calls it, its public key, the fingerprint of the receipt key that it learned, the app that carried
its enrolment, the passkey that confirmed it, and when. Nothing in it is secret. A row stays when the
approver device is removed, with `removed_at`, so that its key is never enrolled again.

It deletes nothing. The service role needs `SELECT`, `INSERT` and `UPDATE` on it, and no `DELETE`:

```sql
GRANT SELECT, INSERT, UPDATE ON warden.approver_devices TO run_warden;
```

Last, it changes `broker_identity.version` from 7, which 0015 sets, to 8, the only value that the table
then takes until 0017. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0015 and before you start the new broker, as [Upgrading from
0.38.0](upgrading.md#upgrading-from-0380) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

0.38.0, which refuses the database from 0012 on, cannot read the entries in the audit log for an
approver device either. To go back, see [Going back to 0.38.0](upgrading.md#going-back-to-0380).

### Migration 0017

[0017_approvals_by_device.sql](../crates/broker/postgres/0017_approvals_by_device.sql) adds the column
`approver_device_id` to `automatic_rule_versions` and `proxy_operations`, beside `passkey_id`, which can now
be null. A saved rule and a call each name who approved them: a passkey or an [approver
device](approver-devices.md), never both and never neither, which the database checks. Every row that is
there keeps its passkey. The apps that you trust and the approver devices themselves still name a passkey.

`requests` gets two columns for History, `approver_device_id` for the approver device that approved a request and
`denied_app_id` for the app in which one was denied. At most one of them is set, and neither in the rows that are there.

It deletes nothing, and the service role needs no new privilege.

Last, it changes `broker_identity.version` from 8, which 0016 sets, to 9, the only value that the table
then takes until 0018. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0016 and before you start the new broker, as [Upgrading from
0.38.0](upgrading.md#upgrading-from-0380) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0018

[0018_launcher_enrolment.sql](../crates/broker/postgres/0018_launcher_enrolment.sql) lets the table
`proxy_launcher_policy` hold what a trusted app with the role `launcher` [may ask
for](trusted-apps.md#what-a-launcher-may-ask-for), beside the policies of agents. It adds three columns:

- `launcher_app`: the ID of the app, not its name, which a removed app leaves free for another.
- `permission`: the one permission that the row lets it ask for, as JSON.
- `repository_id`: the ID that GitHub gives the repository, if the permission is one of GitHub.

A row is of an agent or of an app, never of both, which the database checks. That of an agent has `agent`,
`fingerprint`, `target` and `origin`, as before, and none of the new columns. That of an app has none of
those four, which can now be null for it. An app has each permission once per project and repository.

It deletes nothing, and every row that is there stays as it is. The service role needs no new privilege: it
keeps only `SELECT` on this table, which the schema owner writes.

Last, it changes `broker_identity.version` from 9, which 0017 sets, to 10, the only value that the table
then takes until 0019. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0017 and before you start the new broker, as [Upgrading from
0.38.0](upgrading.md#upgrading-from-0380) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0019

[0019_app_launches.sql](../crates/broker/postgres/0019_app_launches.sql) lets the table `proxy_launches` hold the
launches of trusted apps with the role `launcher`, beside those of agents. It adds these columns:

- `launcher_app`: the ID of the app, not its name: a removed app leaves its name free for another.
- `principal`: whose launch it is, `agent:<name>` or `launcher:<app id>`, as `proxy_operations` and `proxy_closed`
  name it. The database makes it from the other columns. With `generation` it is now the primary key, so two
  apps, or an app and an agent, can have the same generation. `agent` and `generation` stay unique together.
- `provider`, `project_label` and `session_label`: what the app says of its session.
- `credential_hash`: the SHA-256 of the credential of the launch. The credential itself is not stored.
- `is_open`: whether an app's launch is not in `proxy_closed` yet, for an index with just those. Whether a launch
  was closed is what `proxy_closed` says.

A row is of an agent or of an app, which the database checks. That of an agent has `agent`, which must exist,
`repository`, `target`, `goal`, `origin` and `revision`, as before, and none of the new columns but `principal`.
That of an app has none of those six, which can now be null for it, and has all of the others.

It deletes nothing, and every launch that is there stays as it is. PostgreSQL writes the table again for the new
columns. Three more indexes keep the broker from reading every launch that an app ever had: by `principal` with the
end of the lease, only of launches that are open, for the sweep, the limits of an app and giving it the role
again, by `principal` with the start, for how many an app registered of late, and by `principal` with the
session, for registering one.

The service role may change only single columns of this table, and now needs `UPDATE` on `is_open` too.
Without it the broker ends no launch of an app, also not one whose lease is over. An app that has registered a
launch then cannot be removed, nor its role `launcher`, the role cannot be given again after it ran out, and
after 512 launches the app can register no more:

```sql
GRANT UPDATE (is_open) ON warden.proxy_launches TO run_warden;
```

The documents of the release 0.39.0 lacked this grant. A database that was made or upgraded with them needs it:
see [If you already run 0.39.0](upgrading.md#if-you-already-run-0390).

Last, it changes `broker_identity.version` from 10, which 0018 sets, to 11, the only value that the table
then takes until 0020. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0018 and before you start the new broker, as [Upgrading from
0.38.0](upgrading.md#upgrading-from-0380) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0020

[0020_launch_calls.sql](../crates/broker/postgres/0020_launch_calls.sql) lets the table `requests` hold a
call that a trusted app with the role `launcher` asks for, beside the requests of agents. Release 0.39.0 has
no route that makes such a request, so every request that is there at the migration is an agent's and stays as it
is. It adds these columns:

- `launcher_app`: the ID of the app, not its name: a removed app leaves its name free for another.
- `agent_ref`: the database makes it. It is `agent` in the row of an agent, where that agent must exist, and
  null in the row of an app. It takes over the reference to `agents` that `agent` had.
- `call_nonce`: names the call for its app.
- `call_description`: the SHA-256 of the whole canonical description of the call: its launch, nonce, repository,
  the call with its query and body, and the digest of its bytes. It tells a repeated nonce from another call.

`agent` stays filled in every row. In that of an app it is `launcher:<app id>`, as `proxy_operations` names
the app. No agent can have such a name, so nothing that looks for the requests of an agent finds one of an
app, whatever the app is called. The database checks that `launcher_app`, `call_nonce` and `call_description`
are either all set or all null, and that `agent` of a row with an app is `launcher:` and its ID. The check
`requests_call_kind` lets a request be of the kind `call` only in the row of an app, and that row be of no other
kind. A `body` that is not valid JSON passes it, so that a damaged request can still be denied or expire. An app uses
a nonce once, which the unique index `requests_call_nonce` keeps, and the index `requests_of_app` finds the
requests of an app. The view `request_repository_names` names the repository of such a call too.

It deletes nothing, and the service role needs no new privilege. **PostgreSQL writes the table `requests` and
its indexes again** for `agent_ref`, and nothing else can read or write the table meanwhile. That takes longer
the more requests are stored, and needs free disk space for a second copy of the table and its indexes. On a
current laptop it took about 1 second with 100,000 requests and 6 seconds with a million, which were 1 GB with
their indexes. A slower disk takes longer. The file lifts `statement_timeout`, so that this is not cut off. As
with the earlier files that do so, that holds for the rest of the database session that applies it, which is
over when `psql` ends.

Last, it changes `broker_identity.version` from 11, which 0019 sets, to 12, the only value that the table
then takes until 0021. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0019 and before you start the new broker, as [Upgrading from
0.38.0](upgrading.md#upgrading-from-0380) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0021

[0021_launch_call_uses.sql](../crates/broker/postgres/0021_launch_call_uses.sql) lets the broker count how
often a trusted app with the role `launcher` uses its approved calls. It adds these columns to
`proxy_operations`:

- `budget`: the limit that the use counts for, `github`, `api`, `ssh` or `commit`.
- `used_at`: when the approval was spent. `changed` moves on when the call is answered or stopped.
- `exit_status`: the exit status of a command. **Its `http_status` is always 200 and means nothing**: no target gave it, and
  the column is there because every answered operation needs one. Read `exit_status` first. Warden shows the other to nobody.

It also lets `ended_by` be `not prepared`, for a spent call that one of warden's checks stopped before it was sent,
and `approver removed`, for an approved call of a launcher whose approver device or passkey was removed before it was
sent. That of a cancelled request can be `nonce used`, for a launcher's call that waited while another call with its
nonce was approved. The database refuses the last two for what an agent asked for.

Every operation that is there keeps its row as it is, with all three null: no earlier use is counted. So do
those of agents and delegates from here on, whose limits are counted elsewhere. The index
`proxy_operations_budget` finds the uses of one app for one limit.

It deletes nothing, writes no table again, and the service role needs no new privilege: it can write to all
columns of this table.

Last, it changes `broker_identity.version` from 12, which 0020 sets, to 13, the only value that the table
then takes until 0022. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0020 and before you start the new broker, as [Upgrading from
0.39.0](upgrading.md#upgrading-from-0390) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0022

[0022_launcher_rules.sql](../crates/broker/postgres/0022_launcher_rules.sql) lets an automatic rule be for the
calls of a trusted app with the role `launcher`. It adds these columns to `automatic_rules`:

- `launcher_app`: the ID of the app, or null for the rule of an agent. `agent` is then `launcher:` and that ID,
  which is the name of no agent, and a constraint keeps the two together. An app that you remove and trust again
  has another ID, so it gets none of the earlier rules.
- `agent_ref`: `agent` for the rule of an agent, else null. The database writes it, and it takes over the
  reference to `agents` that `agent` had.

The index `automatic_rules_app` finds the rules of one app, and the view `current_automatic_rules` has
`launcher_app` as its last column. Every rule that is there stays the rule of its agent, as it is.

It deletes nothing, and the service role needs no new privilege. PostgreSQL writes `automatic_rules` again for
`agent_ref`. That table has one row for each rule, so this takes no noticeable time.

Last, it changes `broker_identity.version` from 13, which 0021 sets, to 14, the only value that the table
then takes until 0023. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0021 and before you start the new broker, as [Upgrading from
0.41.0](upgrading.md#upgrading-from-0410) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migrations 0023 and 0024

0023 changes state version 14 to 15. The revocation queue stores target, account, operation,
token ID and deadlines. The service role needs SELECT, INSERT, UPDATE and DELETE on that table.
0024 allows the Cloudflare tag in the Connect catalog if one exists. Apply both after 0022
as described in [Upgrading](upgrading.md#upgrading-from-0410).

### Migration 0025

[0025_left_calls.sql](../crates/broker/postgres/0025_left_calls.sql) lets the owner still answer the call of a
trusted app after the command behind it stopped waiting. It adds the column `left_at` to `requests`: when that
was, or null. It also adds `pass_kind`: the digest of what such a call does, set when the owner approves it for
one time and was shown all of it, or null. It is what the approval becomes a pass for if the command leaves
before it sends the call. Every request that is there keeps null in both.

The new table `launch_passes` has one row for each approval for one time whose command left before the call was sent.
An approval whose call was sent has none:

- `request_id`: the request that was answered.
- `launcher_app`, `session_id` and `kind`: the app, the session and what the call does, as a digest. Only a call
  that has all three can use the pass.
- `generation`: the launch that asked. The pass ends with it.
- `passkey_id` or `approver_device_id`: what approved it, always one of the two.
- `ends_at`: when it ends by itself.
- `used_by`: the request of the one call that used it, or null.
- `revoked_at`: when it was ended before that, or null. The table refuses a row that has both this and `used_by`.

The index `launch_passes_open` finds the passes that are neither used nor ended.

It deletes nothing. The service role needs these privileges on the new table, and no DELETE:

```sql
GRANT SELECT, INSERT, UPDATE ON warden.launch_passes TO run_warden;
```

Last, it changes `broker_identity.version` from 15, which 0023 sets, to 16, the only value that the table
then takes. Fresh installations and offline SQLite imports apply it themselves. For an existing
installation, apply it as 0014 is, after 0024 and before you start the new broker, as [Upgrading from
0.44.0](upgrading.md#upgrading-from-0440) says. Without it, the new release refuses what it refuses [without
0010](#migration-0010), and names this file.

### Migration 0026

[0026_launch_asks.sql](../crates/broker/postgres/0026_launch_asks.sql) lets the approval screen of a launcher [read what
the launches of the same app ask for](approver-devices.md#the-stream-of-asks). The new table `launch_asks` has one row
for each call of a trusted app that had to wait for the owner, stored with its request:

- `request_id`: the request.
- `launcher_app`: the app whose launch asked. Only an approval screen of this app is told of it.
- `ring_at`: from when the broker rings for it, if the approval screen does not acknowledge it. That is the time of the
  request, or 10 seconds later if [the ring was left to an approval screen
  first](approver-devices.md#who-notifies-the-owner).
- `rung_at`: when the broker rang. It is null until then, and stays null for an ask that was acknowledged or over before.
- `acknowledged_at`: when the approval screen first said that it has the ask, or null.
- `end_acknowledged_at`: when it said that it has the end, or null. It is not told of the request after that.

The index `launch_asks_open` finds the latest rows of an app whose end is not acknowledged.

It deletes nothing. A call that waits when it is applied gets no row, and the start of the new broker cancels it, as every
start does. The service role needs these privileges on the new table, and no DELETE:

```sql
GRANT SELECT, INSERT, UPDATE ON warden.launch_asks TO run_warden;
```

Last, it changes `broker_identity.version` from 16, which 0025 sets, to 17, the only value that the table then takes.
Fresh installations and offline SQLite imports apply it themselves. For an existing installation, apply it in the same
stop as 0025, right after it, as [Upgrading from 0.44.0](upgrading.md#upgrading-from-0440) says. Without it, the new release
refuses what it refuses [without 0010](#migration-0010), and names this file.

### Migration 0027

[0027_dedupe_key_index.sql](../crates/broker/postgres/0027_dedupe_key_index.sql) adds the index
`requests_dedupe_key` on the slot of every request, `requests.dedupe_key`. A [rule for the next releases of a
repository](agent-protocol.md#post-v1requests) looks up the earlier requests of a release by it, whatever their
status, and `one_pending` has only those that wait. It is a hash index: the lookup is by the whole slot, and a slot
with many GitHub permissions can be too long for a B-tree. A request that a rule approves is never in `one_pending`,
so nothing limits its slot today.

It changes no row and needs no new grant. Writes to `requests` wait while the index is built, which happens with the
broker stopped.

Last, it changes `broker_identity.version` from 17, which 0026 sets, to 18, the only value that the table then takes.
Fresh installations and offline SQLite imports apply it themselves. For an existing installation, apply it with the
broker stopped, after 0026, as [Upgrading from 0.45.0](upgrading.md#upgrading-from-0450) says. Without it, the new
release refuses what it refuses [without 0010](#migration-0010), and names this file.

### Migration 0028

[0028_agent_launch_credentials.sql](../crates/broker/postgres/0028_agent_launch_credentials.sql) lets a launch of
`warden launch` have [a credential](agent-protocol.md#launch-routes), as one of a trusted app has. The row of such a
launch in `proxy_launches`, which has 3 or more in `protocol`, holds two values more:

- `credential_hash`: the SHA-256 of the credential, never the credential.
- `key_fingerprint`, a new column: the signing key or device that registered the launch, as `agent_identities` has it.
  The credential is refused once the agent has another key, which also closes the launch.

The constraint `proxy_launches_kind` now requires both for an agent's launch of protocol 3 or later, and refuses either
for an earlier one, so the rows that are there keep null in both. Those of trusted apps stay as they are, and never have
`key_fingerprint`.

It deletes nothing, and the service role needs no new privilege.

Last, it changes `broker_identity.version` from 18, which 0027 sets, to 19, the only value that the table then takes.
Fresh installations and offline SQLite imports apply it themselves. For an existing installation, apply it with the
broker stopped, after 0027, as [Upgrading from 0.45.0](upgrading.md#upgrading-from-0450) says. Without it, the new
release refuses what it refuses [without 0010](#migration-0010), and names this file.

### Migration 0029

[0029_request_limits.sql](../crates/broker/postgres/0029_request_limits.sql) creates one `request_limits`
row per deployment. The schema owner can change the [limits](configuration.md#request-limits).
The broker needs only `SELECT`. Its role must have no write privileges on this table.
An empty table prevents startup. Restore the row from backup or, to choose the defaults explicitly,
run `INSERT INTO request_limits DEFAULT VALUES` as the schema owner in the state schema.

Migration 0029 keeps request history and reservations intact and changes the state version from 19 to 20.
Fresh installations and offline SQLite imports apply it automatically. On an existing installation follow
[Upgrading from 0.46.0](upgrading.md#upgrading-from-0460), including the grant. Without the migration the
new release refuses [changes that give access](#migration-0010) and still allows revocations.

## Proxy operation records

Fresh installations and offline SQLite imports create the operation tables.
For an existing PostgreSQL installation, stop the broker and back up the
database. As the schema owner, use the state schema, which `WARDEN_DEPLOYMENT`
names before its colon, as the first schema on the search path.
Apply [0003_operations.sql](../crates/broker/postgres/0003_operations.sql)
once in a transaction. In that transaction grant the service role SELECT,
INSERT and UPDATE on `proxy_operations` and SELECT and INSERT on
`proxy_closed`. Verify access through the service role before enabling
traffic. Missing tables or privileges prevent operations.

Keep both tables during a rollback, and never clear `proxy_closed`: a closed launch must stay
closed. [Migration 0010](#migration-0010) deletes the rows of `proxy_operations`, with their
operation IDs and nonces. That lets no earlier operation be sent again: the broker sends only
what it holds in memory, which a restart empties. Delete no row of it otherwise. After
restoring an older backup, keep
launches offline, retire old generations and reconcile uncertain writes
against the upstream before authorizing further work.

## Trusted launchers

This section is about the agents that use [`warden launch`](agent-usage.md#standalone-launcher), whose rows
you insert by hand. The rows of a [trusted app](trusted-apps.md#what-a-launcher-may-ask-for), which have
`launcher_app` set, are written by `warden-server launcher configure` only, and let no agent launch.

Existing deployments apply [0004_launches.sql](../crates/broker/postgres/0004_launches.sql)
after the operation tables, in the same private state schema and stopped
maintenance window. Grant the service role SELECT on `proxy_launcher_policy`
and SELECT, INSERT and UPDATE of only the two deadline columns on
`proxy_launches`. Also apply [0005_review_limits.sql](../crates/broker/postgres/0005_review_limits.sql)
then [0006_workflows.sql](../crates/broker/postgres/0006_workflows.sql)
and [0007_proxy_rules.sql](../crates/broker/postgres/0007_proxy_rules.sql)
in that schema before starting the broker. [Migration 0010](#migration-0010) removes the
table of saved rules that 0007 adds. A restored backup may omit a revocation or a spent
approval: the broker revokes every approved operation that was not sent when it starts.
New installations use the grants above.

The offline operator selects an active identity from `agent_identities`
with `revoked_at IS NULL`. For a [trusted device](trusted-devices.md),
verify the Serve capability assignment and use `auth_kind = 'device'`.
The fingerprint is `device:` followed by the enrolled name. Every process
on that machine shares the binding.
For a [signing key](agent-protocol.md#2-enrollment), use `auth_kind = 'ssh-key'`
and check the SHA-256 fingerprint through an independent channel.
Bearer agents are ineligible. Insert a `proxy_launcher_policy`
row containing the enrolled agent name, the view's `key_fingerprint`,
project ID, lowercase repository, target name and canonical HTTPS origin
without a trailing slash. For example, a repository can be `example/service`
and its origin `https://cluster.example:4646`. The origin of a [Tailscale
target](1password-items.md#tailscale-target) is `https://api.tailscale.com`, and that of an [AWS
target](1password-items.md#aws-target) `https://amazonaws.com`. Use the same project ID
and repository in the host launcher's checkout policy. A checkout that launches to several
targets needs a row for each. Use `https://api.cloudflare.com` for a [Cloudflare account](cloudflare.md).

Policies start empty. To change a binding close the old launch, remove
the old policy row and insert a fresh row. Never edit the revision,
restart the identity sequence or update an existing binding in place.
Keep signing sockets outside the sandbox. Keep credentials and sensitive
content out of the goal, which the broker stores with the launch.

## Catalog

For a legacy vault, freeze edits and use the existing read-only Connect
configuration. `warden-server stage-catalog` checks tagged items, validates
policy using fresh credentials, repeats discovery and reads the staged rows
back. It prints only the number of entries and a revision digest, then rolls back.
Duplicate or incomplete bindings refuse the import. Withdrawn items are excluded.
Review any untagged or unrelated items separately. Free-form notes are never
interpreted or copied.

To review the entries, add `--commit`, which stores them without activating them,
then run `warden-server stage-catalog --verify DIGEST --export FILE`. The new
file, mode 0600, has every entry: item ID, name, kind, policy and field IDs, and
no credential. Check it before you start the broker with that digest. Staging
refuses a database that already holds a catalog, so to correct one before the
broker's first start, fix the items and stage into an empty database.

The first import does not need `WARDEN_DEPLOYMENT`, because the deployment is
made after it. `stage-catalog` reads only the Connect settings,
`WARDEN_CATALOG_REVISION`, `WARDEN_ALLOW_PLAIN_HTTP`, `WARDEN_DEPLOYMENT` and the `PG*`
variables, so it runs before the rest of the server is configured. When
`WARDEN_DEPLOYMENT` is set, `--replace`, `--extend` and `--remove` refuse a database that does not hold
that deployment. The other forms can come before the deployment, so they refuse only another
deployment in a schema of the same name. When that schema is not there, they print a note that
they did not check the database, and go on. `init-database` gives each deployment its own schema
name, so this is also what the wrong database looks like: read the note, and check `PGHOST` and
`PGDATABASE` before you add `--commit`. Set `WARDEN_DEPLOYMENT` for every later use.

For new installations pass `--from FILE` to that command. The file is a
complete versioned JSON document. Each entry key is an item ID. Slots map
a credential role to its exact field ID and type. A certificate-only SSH
target or AWS role has no slots and uses a stable alphanumeric record ID.
Nomad binds a JWT signing key and the mutual TLS client identity.
An [issuer](1password-items.md#issuer) binds its signing key as `jwt_key`.
For a filtered read use a dedicated `warden:nomad` entry with `mode` set to
`health`, a unique title and `health_policy` set to one policy name.
Bind its JWT claim `policy:<name>` only to a policy with `list-jobs` on
the intended namespaces. Use a dedicated audience and auth method.
The [agent call](agent-usage.md#nomad-workload-counts) has no raw API mode.
Adding the target does not create an approval rule.
Short-lived ACL tokens never enter the catalog. AWS role policy includes the regions, the regional service name
and whether callers may receive response bodies.
See [legacy fields](1password-items.md) for the policy
names and constraints. The API website becomes `origin`. Only nonsecret
policy belongs in the file. For example,

```json
{
  "version": 1,
  "entries": {
    "item1": {
      "vault": "vault1",
      "name": "inventory",
      "kind": "warden:api-secret",
      "policy": {"origin": "https://api.example.com", "methods": "GET"},
      "slots": {"credential": ["field1", "CONCEALED"]}
    }
  }
}
```

Keep the approved digest independently of PostgreSQL. With the operator
environment, run `warden-server stage-catalog --verify DIGEST --export FILE`.
The destination must be new. In a container, it has to be in a mounted directory that uid 65532
can write, because nothing in the image is writable. Review the private export against the intended
destinations and bindings. The broker requires that digest in
`WARDEN_CATALOG_REVISION`. Rotation in place preserves the binding.
A replacement field or item requires explicit rebinding.

### Adding to a pinned catalog

`--extend` adds entries and leaves everything that you approved in force: grants, saved rules and
pending requests for access keep their scopes and expiration times. A call of `warden launch` that waits for your
approval when you stop the broker is not kept: the next start cancels it, as after any restart, and the launch can ask
again. `--extend` takes these kinds, one or several at once:

- Nomad management targets: `warden:nomad` entries with `mode` set to `management`, each with dedicated
  keys, authentication method and audience. This creates no cluster binding.
- [warden's own issuer](1password-items.md#issuer), if the catalog has none.
- [Tailscale targets](1password-items.md#tailscale-target), if the catalog has an issuer or the same
  document adds it.
- [AWS targets](1password-items.md#aws-target) that no native controller can use, on the same condition: with
  `role_arn`, `regions` and `max_window`, and if you want `whole_role`, `sensitive`, `list` and `description`. One that
  has `service`, `custom`, `policy` or `return_body` is refused.

Everything else needs [`--replace`](#replacing-policy), and so does an issuer for a catalog that has a
Tailscale target already: what was approved for that target and needs a token from warden could not be
carried out, and would start to work. In this version, the same holds for an issuer when the catalog has an
AWS target. 0.45.0 does not have this limit and adds the issuer with `--extend`, as
[the upgrade from it](upgrading.md#upgrading-from-0450) does. A catalog that has one of these targets and no issuer
gets no other target that needs one either. [The threat
model](threat-model.md#adding-to-the-catalog) says why the kinds above are safe to add.

The broker must have started at least once: its first start approves the deployment for its catalog, and
that approval is what `--extend` and [`--replace`](#replacing-policy) move. Before it, both refuse and change
nothing. Start the broker once with the staged `WARDEN_CATALOG_REVISION`, stop it, then run the command again.

Stop the broker and back up the database before you commit. After an upgrade, this is a second backup,
taken after the migrations: keep the one from before them too, in another place.
[`--remove`](#removing-from-a-pinned-catalog) takes API secrets out only, so it does not undo an addition,
and `--replace` cannot take an added entry out again while a grant or a saved rule is in force, or a
request is pending. The way back
is then to [restore this backup into a new database](upgrading.md#restoring-a-backup-into-a-new-database),
with the old `WARDEN_CATALOG_REVISION`. That keeps the migrations. You lose what happened since the
backup, and what you have ended since then is in force again.

Freeze Connect edits. Keep the original
`WARDEN_DEPLOYMENT` and `WARDEN_CATALOG_REVISION`. Add the new entries to a complete export, and leave
all existing entries unchanged. Use the same vault, and for each entry a fresh item, a name that no other
entry has in any case, and field IDs that no other entry uses. For example, inside `entries`:

```json
{
  "issueritem1": {
    "vault": "vault1",
    "name": "issuer",
    "kind": "warden:issuer",
    "policy": {"issuer": "https://issuer.example.org"},
    "slots": {"jwt_key": ["keyfield1", "CONCEALED"]}
  },
  "tailnetitem1": {
    "vault": "vault1",
    "name": "tailnet-01",
    "kind": "warden:tailscale",
    "policy": {"tailnet": "example.ts.net", "parent": "TexampleCNTRL-k1CNTRL"},
    "slots": {}
  }
}
```

Preview with `warden-server stage-catalog --from FILE --extend OLD_DIGEST`. For each new entry it shows the
ID of the 1Password item and everything that the catalog records, with the fingerprints of a `ca_pem` in place of its
text. Check each line, and that the ID is that of the item you mean: warden does not compare the item's title and
its fields that are not secret with the document. **Whoever can change the issuer's key or its
published files can pose as warden to every service that trusts it.**
Review the new digest independently, then repeat with `--commit`.

For the issuer, both runs also show the ID of its key, the `kid` in the [published
files](deployment.md#publish-the-issuers-files). The digest does not cover the key itself, so compare the two IDs as
well as the two digests. If they differ, someone replaced the key in between: find out who, and put the
right key into the item before you start the broker or publish the files. The digest stays the same.
After you [publish the files](deployment.md#publish-the-issuers-files), check that the published
`jwks.json` lists that same ID as `kid`. `warden-server doctor`'s check `issuer.files` compares the
published files with the key that is in the item then, not with the ID that you reviewed.

The command locks the deployment, waits 5 seconds so that a broker that just lost
its connection has ended, checks the old pin, checks
Connect credentials and the versions of the items whose keys must differ, and records the operator,
item IDs and both digests atomically. If it refuses the document, it changes nothing and says
why, with the entry and the field if it is about one.

Check the returned digest against the preview, verify with
`warden-server stage-catalog --verify NEW_DIGEST`, update the external pin
and restart. If the result is uncertain, reconcile the ledger and pin before
restarting. Never restore an old pin over the extended database. To withdraw access, retain the new catalog
and pin, and:

- For a Nomad management target, remove the management binding in Nomad.
- For a tailnet, remove the parent identity at Tailscale.
- For an AWS target, remove the trust policy's statement for it from the role, or delete the role.
- For the issuer, remove the trust in it at each service, which for Tailscale is the parent identity of each
  tailnet, and for AWS the identity provider of each account. Then take the published files down. That alone is
  not enough at once: a service can keep the old files for a while, often a day.

### Removing from a pinned catalog

`--remove` takes [API secrets](1password-items.md) (`warden:api-secret`) out of the catalog. Every other
entry, grant and saved rule stays. For an entry of any other kind, use [`--replace`](#replacing-policy).

```sh
warden-server stage-catalog --remove OLD_DIGEST --item ITEM_ID [--item ITEM_ID ...] [--commit]
```

`ITEM_ID` is the ID of the 1Password item, as an export of the catalog gives it. A refusal for an unknown ID
lists the API secrets with theirs. warden never reads a removed item, so this works also when the item is
archived or deleted already, although the broker does not start then.

Without `--commit` it shows each removed entry with all that the catalog records of it, and what would end
with it, then changes nothing:

- **Ends:** every saved rule that names the secret, also a paused one or one that needs a review, with the
  grants that the rule gave, and every other live grant that names it. The audit log records each.
- **Refuses the removal**, until you have ended it:
  - a request that waits for an answer: deny it, or let it expire.
  - a request of a native controller: it ends within 5 minutes.
  - a call of a [launcher](launchers.md#calling-a-service) that you approved and that was not sent: its approval
    ends within 5 minutes.
  - the limits of a delegate that name the secret: change them with `warden-server delegate configure`, or
    revoke the delegate.
  - a device that may read with the secret without asking. **The only way to end that is
    `warden-server agent revoke DEVICE`**, which ends all that the device has, and its name cannot be used
    again.
  - a row of the [trusted launchers](#trusted-launchers) with the name as its target: remove the row.
  - a [trusted app](trusted-apps.md#what-a-launcher-may-ask-for) that is enrolled to ask for calls with the
    name, as a secret or as an SSH target, also if its role `launcher` has ended: run
    `warden-server launcher configure APP` with a list that does not name it. Once the role has ended,
    only `[]` is accepted. The rows of a removed app do not count.
  - a rule, grant, request, limit or enrolment that cannot be read, because it may name the secret. The
    refusal says what ends each. For a rule or a grant that is `warden-server agent revoke AGENT`, which ends
    all that the agent has, or its button on Access while the broker still runs. A rule of an agent that is
    revoked already gives nothing again, so it does not count if it or its ID cannot be read.
- **Refuses the removal** also if an entry that stays has the same name in any case, if nothing would be
  left in the catalog, or if the catalog cannot be used without the entry, for instance because another
  item is archived too. Give several `--item` to remove several dead secrets at once.

Whether a grant or a request is over goes by the database's clock, as for `--replace`.

Run it as the schema owner, as for every change of the catalog. The service role may only read the catalog.
The schema owner made the tables of both schemas, so it may write to all that a removal changes, and to the
audit log. The database needs every migration, and the broker must have started at least once, as for
`--extend`. In order:

1. Stop the broker and back up the database.
2. Preview, with `WARDEN_CATALOG_REVISION` set to the old digest.
3. Repeat with `--commit`.
4. Check with `warden-server stage-catalog --verify NEW_DIGEST`, set `WARDEN_CATALOG_REVISION` to the new
   digest and start the broker.
5. Only then archive or delete the item in 1Password, if you still want to.

The command changes the catalog, ends the rules and grants and records the change in one transaction. It
writes the audit entries after that: if the log takes none, it says so, prints them and exits with status 1,
and the removal has taken effect. A running server writes them once the log works.

### Replacing policy

To edit policy, compare the export with a complete proposed document.
Stop writers, retire outstanding authority as for migration and use
`warden-server stage-catalog --from FILE --replace OLD_DIGEST`.
Review the resulting digest and repeat with `--commit`. The command checks
the existing pin, refuses a running broker, waits 5 seconds as `--extend` does,
records the operator, changed IDs
and digests, and updates the catalog and deployment binding in one transaction.
Verify, update the external pin and restart. Do not edit tables directly.
On a lost connection, inspect the recorded revision before retrying.

## Migrating a running installation

This moves an installation from SQLite. From an earlier PostgreSQL release, follow
[Upgrading](upgrading.md#the-audit-log-moves-to-postgresql).

1. Rehearse against a separate private database with a consistent SQLite
   backup at migration 22. Preserve the old volume, including WAL files.
   Verify the matching audit log with the old binary. With a mode 0600
   snapshot, run `uv run scripts/migrate_postgres.py SNAPSHOT`. The tool
   checks integrity, foreign keys, migration checksums and schema, copies
   every application table, verifies all rows and restores identity counters.
   By default the whole transaction rolls back.
2. Freeze catalog edits. Retire outstanding grants, pending requests,
   automatic rules, device reads and pending or approved controller work
   through the existing broker. Preserve the resulting audit evidence.
   Stop the broker, all CLI writers and scheduler restarts. Take a final
   consistent snapshot and verify the audit file again.
3. Import and verify the credential catalog first. Then run
   `uv run scripts/migrate_postgres.py SNAPSHOT --commit --audience EXISTING_FILE --revision DIGEST`.
   File-backed installations use `--revision local`. Import refuses an occupied
   schema, a missing audience or outstanding authority. After the commit it prints
   the `WARDEN_DEPLOYMENT` line for the service.
   The two imports are separate transactions. Never start after a partial
   import. If interrupted, reconcile the database and catalog before
   retrying against a clean destination.
4. Apply restricted grants. Set `WARDEN_DEPLOYMENT` and check the independent pin.
   The copied database holds only the last entry's number and hash. As the schema
   owner, run `warden-server audit import FILE` with the old audit log file.
   Entries that wait in `unwritten_audit` are written after it, by the new broker.
   With the relay on, [make its old key a
   secret](deployment.md#giving-warden-the-relays-host-key).
   Run `warden-server audit verify`, `warden-server stage-catalog --verify DIGEST`
   for Connect, and `warden-server doctor` under the runtime identity.
   Audit and catalog verification must pass. While stopped, expect doctor
   to exit nonzero only because the configured API, approval and optional
   relay listeners refuse connections. Stop on any other failure or an
   unexpected listener. Review incomplete checks against the host.
   Start one broker with traffic still closed. Run doctor again inside
   the serving container and require success before opening traffic.
   Verify agent status, refusal, approval and revocation with test access.
5. Roll back to the untouched SQLite copy only before the first normal
   start. After writes, [restore PostgreSQL](deployment.md#restoring-an-older-backup)
   and reconcile outstanding effects. Never revive stale grants. Once the
   rollback window closes, remove only obsolete Warden fields and tags from
   the vault with a separately authorized writer. Preserve unrelated notes,
   credential fields and their IDs. Verify bindings again after cleanup.

Back up the database with a private PostgreSQL dump, and keep `WARDEN_DEPLOYMENT` and the
external revision with it. Rehearse restoration and audit verification before relying on a
backup.
