# Standalone mode: the core

Bead: `warden-t6ea.7`. Status: design, ready for review.

This is the first part of the
[first-time setup design](2026-12-31-first-time-setup-design.md), called "the overall design"
below. It settles the mode itself: how it is asked for, how it starts with nothing, its database,
its setup states, its local control channel and its keys. The later parts build on it. The
[plan](../plans/2026-12-31-standalone-core.md) says how it is built.

## Intent

A less technical person installs warden on their own Mac, links a phone first, and sets up
1Password afterwards. Today's service cannot do that: it refuses to start without an owner, a
notifier, a secret store and an approved catalog. The owner approved a mode of the same service
that starts with nothing and is set up while it runs.

This part makes that mode exist and be safe while it is empty. After it, `warden-server` runs on
a Mac or on Linux, says what is missing, and hands out nothing. No phone can be linked yet: that
is the next part.

## Goals

1. `WARDEN_MODE=standalone` starts the service with no owner, no secret store, no notifier, no
   public URL, no deployment line and no catalog revision.
2. It hands out nothing until an owner and a secret store exist, and says so in words an agent
   can show.
3. One command makes the database, migrates it and sets its grants. No SQL by hand.
4. A front end can always ask the service how it is and what comes next, also while the database
   is down.
5. The Mac's administrator can start over, which leaves an empty warden and the whole audit log.
6. With the mode unset, nothing changes.

## Non-goals

Each belongs to a later part:

- Linking a phone, the check code, the recovery key, the listener for phones, and the
  statements that a phone confirms ("the owner is a phone").
- The 1Password service account, where the approved digest lives, and changing the catalog while
  the service runs ("secrets").
- The Mac app, its installer, the launch daemons, updates and the watcher ("the Mac app").
- The home network and Tailscale ("reaching the service").
- Pairing an agent, and `warden-server setup` as a walk-through ("agents"). The commands here
  are its building blocks.

Also out: moving a deployment of today into this mode or back, the SSH relay in this mode, and
using the new database command for the deployments of today.

## Anti-goals

- A service that can change its own schema or rewrite its audit log.
- A setup state that says something the database does not.
- A control channel that grants anything. A process running as the owner can use it.
- A key that comes back silently after it was lost.
- An "administrator" check that claims more than it can know.

## What exists today

- **Settings.** `Config::from_lookup` (`crates/broker/src/config.rs`) requires
  `WARDEN_PUBLIC_URL`, `WARDEN_OWNER_LOGIN`, `WARDEN_NOTIFY`, `WARDEN_DEPLOYMENT` and a secret
  backend. `wants_local_backend` is the model for a choice by name: unset means the default, and
  one choice's settings under the other are refused.
- **Start.** `main/startup.rs` reads the settings, opens the database (it waits and retries
  while the database is down), takes the lease that makes it the only broker, checks the
  audience and the pinned catalog, opens the audit log, loads the backend, then binds two
  listeners. Nothing listens before all of that has passed.
- **Database.** `store::connection_options` takes an absolute `PGHOST` as a socket directory,
  without TLS. `store::initialize` makes a schema `warden_<id>` with every migration, in one
  transaction. Grants are SQL that a person copies from [postgres.md](../../postgres.md).
  The catalog's schema is made by hand too, and the first start needs a temporary
  `GRANT UPDATE (catalog)`. Later migrations are applied by hand. Each refuses while a
  broker holds the lease. The program knows the versions 1 to 19 and `missing_migration` names
  the first missing file.
- **Identity.** One `IdentitySource` reads `Tailscale-User-Login`. A second header,
  `Tailscale-App-Capabilities`, authenticates [trusted devices](../../trusted-devices.md)
  in `identity::device_of`, **without going through that trait**. On a loopback listener with no
  Tailscale in front, any local process can write both headers.
- **Keys.** `relay::host_key::read_ed25519` reads a private key file with its owner and mode
  checked. `policy/local/files.rs` walks a path without following links. No code writes a key.
- **Doctor.** `doctor::audit_table` already finds every way in which the service's role could
  change the audit log.
- **Checks.** `scripts/check-demo-not-shipped.sh` lists every line that names an identity source.
- **Linux only, in the code this touches:** the check for a single-file mount in
  `policy/local/files.rs`, which is compiled for Linux alone. Nothing else. The peer's user is
  read with Tokio's `peer_cred`, which has code for both systems.

## Approaches

### How the mode is asked for

1. **A setting, `WARDEN_MODE=standalone` (chosen).** Every command reads the environment, so
   `serve`, `doctor` and the others all see the same choice. It follows `WARDEN_SECRET_BACKEND`.
2. **A flag of `serve`.** The other commands would not know, and could treat this database as one
   of today's.
3. **Inferring it from what is missing.** A deployment of today that lost a setting would
   fall into the new mode. The overall design forbids it.

### Setup states: stored or computed

1. **Computed from facts at each question (chosen).** The state is a function of four facts that
   the database already holds. It cannot disagree with them. Removing the last phone takes the
   service back to "no owner" with no code for it.
2. **Stored and advanced.** It needs a writer at each step and a repair when a step half
   happened. A stored "ready" beside a removed phone would be a hole. Its one advantage, a record
   of when each step happened, is what the audit log is for.

### Who creates and migrates the database

1. **A command run as the owner of the schema (chosen).** The service never can. The installer
   and a person at a shell run the same command.
2. **The service, with a second role.** A service that was taken over could then rewrite its audit
   log. The [prototype](../../design/standalone-prototypes/postgres.md) rules it out.
3. **The SQL by hand, as today.** It is the largest part of what this mode is meant to remove.

### Starting over

1. **A new, empty deployment that takes over the audit log (chosen).** The command makes a
   fresh schema, moves the log into it and drops the old one. Everything is forgotten because
   nothing is carried over. A table that a later part adds is forgotten too, with no list to
   keep up to date.
2. **Emptying each table.** One forgotten table leaves access behind. The service's role may not
   delete from several of them, on purpose. Names of agents and keys of phones are never freed
   today, so the same phone could not be linked again.

### The control channel's form

1. **HTTP/1.1 with JSON on a Unix socket (chosen).** The project has the server, the limits, the
   error form and the tests. Swift, `curl` and Rust can all speak it.
2. **Lines of JSON.** Smaller, and it needs its own framing, limits and errors.
3. **The signed agent API.** It authenticates a key. Here the kernel says who calls, and there is
   no key to give the app that a process running as the owner could not use.

### How "the Mac's administrator" is recognised

1. **The process at the other end runs as root (chosen).** The kernel says so, on macOS and
   Linux. The front end gets there through the system's own prompt.
2. **A macOS authorization right that the app passes on.** It needs unsafe calls, which the
   workspace forbids. It has no equal on Linux, and the system caches rights for a while.
3. **A second socket that only root may open.** It proves the same as 1, with two sockets to
   set up and watch.

## Design

### The mode and its settings

`WARDEN_MODE` is unset or blank for today's service, or `standalone`. Any other value refuses to
start. The code calls today's service "hosted".

| Setting | In standalone mode |
|---|---|
| `WARDEN_STATE_DIR` | Required. An absolute path to a directory that exists, belongs to the service's user, and that nobody else can open (`0700`). The service keeps its keys there. |
| `WARDEN_CONTROL_SOCKET` | Required. The absolute path of the control socket, at most 103 bytes, which is what macOS takes. |
| `PGHOST` | Required, and an absolute socket directory. A host name is refused. |
| `PGUSER`, `PGDATABASE`, `PGPORT` | As today. |
| `WARDEN_API_LISTEN` | As today, and only a loopback address. |
| `WARDEN_SECRET_BACKEND` | Unset: no secret store until one is linked. `local`: [files on this host](../../local-backend.md), with its two settings. `1password`, which means Connect, is refused. |
| The limits (`WARDEN_REQUEST_*`, `WARDEN_PROXY_*`, `WARDEN_COMMIT_SIGNING_MAX_PER_DAY`, `WARDEN_LAUNCH_MAX_CALLS_PER_DAY`, `WARDEN_GITHUB_UNUSED_DAYS`), `RUST_LOG` | As today. |

These are not needed, and **refused if set**, because each would mean something the mode does not
do: `WARDEN_DEPLOYMENT`, `WARDEN_PUBLIC_URL`, `WARDEN_OWNER_LOGIN`, `WARDEN_APPROVAL_LISTEN`,
`WARDEN_NOTIFY` and every `WARDEN_NOTIFY_*`, `WARDEN_CATALOG_REVISION` and every `WARDEN_OP_*`,
`WARDEN_RECEIPT_KEY_FILE`, every `WARDEN_RELAY_*`, `WARDEN_GITHUB_RULES_FILE` and
`WARDEN_ALLOW_PLAIN_HTTP`. So is `serve --activation-file`. The error names the variable and
says that `WARDEN_MODE` is `standalone`.

The other way round, `WARDEN_STATE_DIR` or `WARDEN_CONTROL_SOCKET` without the mode refuses to
start: someone believes the mode is on. No deployment of today sets either.

The local backend is allowed because the overall design keeps it for people who run the service
from the command line without 1Password. It is an explicit choice in settings that root owns, and
it gives nothing out without an owner.

**In the code**, `Config` keeps what both modes share and gets
`mode: Mode`, which is `Hosted(Hosted)` or `Standalone(Standalone)`. The public URL, the owner's
login, the approval listener, the notifiers, the backend, the deployment and the receipt key file
move into `Hosted`. Code that needs one must ask for the hosted settings, so the compiler finds
every place that assumed them.

### What runs, and when

The service starts in this order. The first two steps come before the database, so that it can
always answer.

1. Read the settings. A refused setting ends the process, as today.
2. Bind the control socket and the agent API's address. Both answer from here on.
3. Open the database and check it ([below](#what-the-service-checks-at-start)).
4. Take the broker's lease, then check the deployment and the version once more. No migration can
   run while the service holds the lease, and one may have run just before.
5. Open the audit log, then check what the service's role may do. In this order, a role with too
   many rights is on record.
6. Load the keys, or make them on the very first start.
7. Open the local backend, if it is chosen.
8. Serve.

**It stays up when a step fails.** launchd and systemd would otherwise start it again every second,
and a front end would see a dead socket in place of a reason. So the service is in one of three
states, which the control channel reports:

| Service | Meaning | What it does |
|---|---|---|
| `waiting` | The step may succeed later. | Tries again every 5 seconds. |
| `refused` | Waiting cannot help. | Audits it once if the log is open, logs it, and stays until it is restarted. |
| `running` | All steps passed. | Serves, held by the [gate](#the-gate). |

The reasons are fixed codes, each with a sentence for people:

| Code | State | When |
|---|---|---|
| `database_unreachable` | waiting | Nothing answers on the socket, or the login is refused |
| `database_not_prepared` | waiting | The command has not made the database |
| `database_older` | waiting | Its schema is older than the program: an update is under way |
| `another_service` | waiting | Another process holds the lease |
| `audit_unreadable` | waiting | The audit log cannot be read |
| `api_address_taken` | waiting | Another program holds the agent API's address |
| `database_newer` | refused | Its schema is newer than the program |
| `database_refused` | refused | The role has too many or too few rights, or the layout is damaged |
| `keys_refused` | refused | See [Keys](#keys) |
| `secret_store_refused` | refused | The local backend's files are not usable |

A bound control socket that cannot be made safe ends the process, as there is no way to report.
Losing the lease later ends the process at once, as today.

### Which listeners exist

| Listener | Before `running` | `running`, not set up | Set up |
|---|---|---|---|
| Control socket | `/healthz`, `/v1/status` | Everything | Everything |
| Agent API, loopback | Every path: 503 and the reason | `/healthz`, `/v1/info`, and what ends access. The rest: 503 and the reason | As today |
| Approval pages | None | None | None |
| SSH relay | None | None | None |
| Phones | None: the next part adds it | None | None |

The agent API's refusal has today's error form, which `warden` already prints:

```json
{"error": "warden is not set up yet: no phone is linked. Open the Warden app on the computer it runs on, or run `warden-server standalone status` there."}
```

There is one sentence for no owner, one for no secret store, one for each waiting or refused code,
and one for "the setup cannot be read". None names a path, a user or a database.

**The agent API stays on loopback in this part.** Agents on other machines need a listener with
the pinned key, which comes with the next parts. Loopback is plain HTTP. What that gives up is in
[the threat model](#the-threat-model).

### The gate

Before each call of the agent API, one middleware asks whether an owner and a secret store
exist. If either is missing, or if that cannot be read, the answer is 503 with the reason.

- It wraps the whole router. Four routes are let through by name: `GET /healthz`,
  `GET /v1/info`, `POST /v1/requests/{id}/cancel` and `POST /v1/grants/{id}/revoke`. A route that
  is added later is held by default.
- It asks the database each time. Nothing is cached, so removing the last phone holds the next
  call.
- It comes before authentication, so an agent that is not enrolled yet learns why. What it tells
  any local process is that warden is not set up.
- The hosted mode has `Gate::Open`, which does nothing.

A call that passed the gate goes on when a phone is removed meanwhile. An SSH certificate that was
already issued works until its end. Both are as today for a revoked grant.

### The setup states

Four facts, each one question to the database or the settings:

| Fact | True when |
|---|---|
| `owner` | A phone is linked: an approver device that is not removed and learned the present receipt key |
| `secret_store` | A backend is configured. In this part: `local` is chosen |
| `agent` | An agent is enrolled and not revoked |
| `granted` | Any grant was ever approved. Nothing deletes one |

The state is the first of these that applies:

| State | When | Next step | Needs |
|---|---|---|---|
| `no_owner` | `owner` is false | `link_phone` | `administrator` |
| `owner_linked` | `secret_store` is false | `link_secret_store` | `phone` |
| `secret_store_linked` | `agent` is false | `add_agent` | `phone` |
| `first_agent` | `granted` is false | `first_request` | `phone` |
| `ready` | All four are true | none | |

The report lists each fact beside the state, so a front end sees that an agent is still there after
the last phone was removed. If any fact cannot be read, the whole setup is unknown and the gate is
shut.

**Nothing audits a change of state.** What changes a fact has its own entry already: a phone
enrolled or removed, an agent added or revoked, a request approved. A second entry could
contradict it.

### The database

#### What must be there first

On a Mac the installer provides it. A person on Linux provides the same:

- PostgreSQL 16 or later on this host, with a Unix socket. Never TCP.
- One database, UTF-8 with C collation, that holds nothing else.
- **An owner role**, which owns the database, and an operating-system user for it. Not the
  service's user.
- **A service role** that may log in and is nothing more, mapped to the service's own user.
- Peer authentication for both, with `pg_ident.conf`.

The command does not make roles or the database. They come with the mapping in
`pg_ident.conf`, which no SQL can write, so whoever writes that makes them.

#### The command that prepares it

`warden-server standalone prepare-database --service-role <role>` runs as the owner role, with
the `PG*` variables and no other setting. The installer runs it at each install and update.
It can be run again at any time. **All of it is one transaction**, so the database is on the old
version or the new one.

1. Take a lock, so that two runs come one after the other.
2. Check the server: version 16 or later, UTF-8, C collation, `fsync` on.
3. Check the service role: it exists, may log in, and is not a superuser, not the owner, not a
   member of the owner, and may not make roles, make databases or replicate. If the role is
   missing, print the `CREATE ROLE` statement.
4. If the database is empty, make the three schemas: `warden_standalone`, `warden_catalog` and
   the deployment's `warden_<id>`.
   If it holds a schema of warden's and no `warden_standalone`, refuse: it belongs to a
   deployment of today.
5. Otherwise apply the migrations that it lacks, in order. This refuses while a service holds the
   lease, as each migration does today. If its schema is newer than the program, refuse.
6. Take every right from the service role, then grant the documented ones. This replaces the
   grants by hand. The tables that an earlier `audit accept` kept get no grant: they are part of
   the log. Take the default rights of `PUBLIC` on the database and on the schema `public`.
7. Print what was done: made, brought from one version to another, or nothing to do.

**The grants are one file**, `crates/broker/postgres/standalone/grants.sql`. A test compares its
first part with the block in [postgres.md](../../postgres.md), so the two cannot drift.

**No `GRANT UPDATE (catalog)`.** This mode never pins a catalog from the service, and
`broker_identity.catalog` stays empty. The secrets part decides where the approved digest lives.

**Deployments of today keep their steps.** The command refuses their databases. Offering it to
them is a bead of its own.

#### `warden_standalone`

A small schema of its own, as `warden_catalog` is. A migration in the shared series would make every
deployment of today stop and apply a file it has no use for.

```sql
-- The version of this schema, and how many files of the catalog's series are applied. Those
-- files leave the state version as it is, so nothing else says it.
CREATE TABLE warden_standalone.layout (version INTEGER NOT NULL, catalog INTEGER NOT NULL);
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
```

The service may read all three and add a row to `service_keys`. It may change and delete nothing.
`service_keys` holds fingerprints, never a key.

#### What the service checks at start

The first four come before the lease, on one connection that is closed again. The fifth comes once
the audit log is open.

1. `PGHOST` is a directory that not everybody can write to. In `/tmp`, for one, another user could
   put a socket of their own. It belongs to the database's user, so its owner is not checked.
   A directory that everybody can write to refuses with `database_refused`. One that is not there
   waits with `database_unreachable`.
2. `warden_standalone` exists, and its `layout` is one that the program knows.
3. Exactly one deployment is in use, and its schema holds that ID. This replaces
   `WARDEN_DEPLOYMENT`.
4. The schema's version is the program's, and so is the number of catalog files. Older waits, newer
   refuses.
5. The service's role has no way to change the audit log, and has the rights that the log needs, by
   the queries that doctor uses today. Doctor only reports this for the deployments of today. Here
   it stops the start, as nobody reads doctor on a Mac. The rights on the other tables are not
   checked one by one: `prepare-database` sets them all, and a missing one makes the call that needs
   it fail.

**The service never starts PostgreSQL**, on any system. It waits.

#### An update

The order is: stop the service, `prepare-database` with the new program, start the new service.

- A new service that starts first waits with `database_older` and goes on by itself.
- An old service that still runs makes the command refuse, and nothing changed.
- If the command fails, nothing changed, and the old program still runs on the database.
- **If the migration succeeded and the new program then does not run, the old one refuses with
  `database_newer`.** Going back then needs the database as it was. So whoever updates makes a
  dump before `prepare-database`. The Mac app's part owns that dump and its restore.

### Keys

At its very first start the service makes two keys:

| File | Key | Used by |
|---|---|---|
| `receipt.key` | Ed25519, in OpenSSH form, as [today's receipt key](../../configuration.md#the-receipt-key) | Signs what warden tells a phone |
| `listener.key` | ECDSA P-256, PKCS#8 | The TLS listener for phones, in the next part. P-256 because Apple's TLS takes it |

They live in `<state dir>/<deployment id>/`, a directory `0700` with files `0600`, all of the
service's user. The secrets part puts the 1Password token in the same directory.

**Made whole or not at all.** The service writes both files into `.new-<deployment id>`, syncs
them, renames the directory, and syncs its parent. Then it stores both fingerprints in
`service_keys` and adds the entry `service_keys_made`, in one transaction. It uses neither
key before that. A leftover `.new-*` directory was never used and is removed.

At each start:

| The directory | The row in `service_keys` | What follows |
|---|---|---|
| Missing | Missing | The first start: make the keys |
| There | Missing | The first start was cut short: check the files, add the row |
| There, and the fingerprints match | There | Go on |
| Missing, or a file missing, unreadable, open to others or another key | There | **Refuse** with `keys_refused`, and audit `start_refused` |

A directory named after a deployment that this database does not know also refuses: the database
was replaced by another. A directory of a deployment that was started over is deleted, see below.

The service never makes a new key in place of a lost one. Each phone pinned the old ones, and a new
key would look to it like an attack. The way out is to restore the directory from a backup, or
to start over.

### Starting over

`warden-server standalone start-over --service-role <role>` runs as the owner role, with the
service stopped. Without `--confirm <deployment id>` it changes nothing and prints what would be
forgotten (how many phones, agents, rules and live grants) and the ID to confirm with.

With it, in one transaction:

1. Refuse if a service holds the lease, if the schema is not the program's version, or if the
   audit log does not verify. For the last, it names `audit accept`, which exists for that.
2. Make a new deployment: a new ID, a new audience, an empty schema, an empty catalog.
3. Move the audit log into it: the entries, the last entry recorded, the entries that wait, and
   the tables that an earlier `audit accept` kept.
4. Add the entry `started_over` with the old ID and the counts.
5. Drop the old schema and the old catalog, mark the old deployment, and set the grants.

**The files follow at the next start.** The command runs as the database's user, which cannot open
the service's directory. The service finds a directory whose deployment is marked as started over,
deletes it with the keys and the token in it, adds the entry `former_secrets_removed`, and only then
makes new keys. Until that start the old token is still on the disk. The command says so, and that
the service must be started now.

It also says what it cannot undo: a certificate or a token already handed out works until its end,
and the 1Password token must be revoked on 1Password's website.

**Who may do it.** Whoever may become the owner role's user, which means the Mac's administrator.
PostgreSQL checks that, not the service. The service has no part in it, so a process running as
the owner cannot ask for it on the control channel.

### The control channel

#### Who may connect

The socket's file mode decides, and the kernel enforces it.

- The directory belongs to the service's user, has the control group, and mode `0750`. The
  service refuses one that its group can write to, or that others can open at all.
- The service makes the socket there. It gets the directory's group: always on macOS, and on Linux
  with the set-group-ID bit (`2750`). The service sets `0660` and checks the group and the mode.
  If they are not as they should be, it ends.
- On a Mac the control group holds the installing user and the group `admin`. On Linux whoever
  sets it up decides who is in it.

**The service does not check the group again.** The prototype did, with a macOS call that needs
unsafe code. It would repeat what the kernel checked a moment before. The service checks its own
socket's mode instead, at each start and in doctor.

**launchd does not make the socket**, unlike in the prototype. Taking it over needs unsafe code
too, and a socket that exists while the service is down makes a caller wait in place of telling it.

The service reads the caller's user ID from the kernel for each connection. A caller is the
`administrator` if that ID is 0, and otherwise a `user`. If the ID cannot be read, the connection
is closed.

A socket that is left over is removed only if nothing answers on it. If something does, another
service runs, and this one ends.

#### Requests in this part

HTTP/1.1 with JSON. Every answer has `Cache-Control: no-store`. Errors are `{"error": "…"}`.

| Request | Answer |
|---|---|
| `GET /healthz` | `ok`, from the process alone. It touches neither the database nor a lock |
| `GET /v1/status` | The state of the service and of the setup |
| `GET /v1/agents` | Name, creation time, revocation time, key fingerprint |
| `GET /v1/phones` | ID, label, key fingerprint, linking time, removal time |
| `GET /v1/access` | The live grants: ID, agent, what for, goal, end |

The three lists answer 503 with the reason until the service runs. No answer holds a key, a token,
a password or an approval link.

```json
{
  "mode": "standalone",
  "version": "0.47.0",
  "instance": "5f0c9a4e7d1b4c1f8a55d0c1b2e3f4a5",
  "started_at": 1798700000,
  "service": {"state": "running"},
  "audit_log_takes_entries": true,
  "setup": {
    "state": "no_owner",
    "owner": false, "secret_store": false, "agent": false, "granted": false,
    "next": {"step": "link_phone", "needs": "administrator"}
  },
  "you": "user"
}
```

`service` is `{"state": "waiting", "reason": "database_unreachable", "says": "…"}` while it waits,
and `refused` in the same form. `setup` is `null` while it cannot be read. `instance` is new at each
start, so a caller can tell a restart. A reader ignores fields it does not know.

`warden-server standalone status [--json]` asks for it and prints it. It needs only
`WARDEN_CONTROL_SOCKET`. It exits 0 when the service runs, and 1 otherwise.

The rules, the history and the waiting requests are left to the phone's part. It makes the text
that a phone shows for them, and the Mac should show the same text.

#### Limits

- 16 connections for users, and 4 more that only an administrator gets. So a process running as
  the owner that holds all 16 cannot keep the watcher from its answer, which would make it restart a
  healthy service.
- 5 seconds to send the headers. 16 KiB for a body.

#### Beginning a change: the rules for later parts

No operation begins anything in this part. Each later part adds its own as
`POST /v1/begin/<operation>`. The first one adds the code for these rules, because code with no
caller would be dead code. The rules are fixed here:

1. **It grants nothing.** It stores a statement that waits. Only a linked phone's signature
   makes it take effect.
2. **Two kinds of caller.** An operation is for any caller, or for the administrator. Linking the
   first phone is for the administrator, and only while no phone is linked.
3. **What completes an operation of the administrator needs the administrator too**, such as
   typing the check code.
4. **Few at a time.** At most 3 wait, one of each operation, and at most 10 begin in 10 minutes.
   Beyond that the answer is 429 and says when to try again. The administrator's are counted apart,
   so a user's process cannot block the first phone.
5. **A new one never replaces one that waits.** Otherwise a process could swap what the owner is
   reading. The caller may cancel it, or it ends after 10 minutes.
6. **The service labels where it came from.** The phone shows "from the computer that runs
   warden". The label comes from the socket, never from the caller. Neither does a caller's text
   appear outside a field marked as such.
7. **Audited before it is shown.** The entry has the operation, its ID and the caller's user ID.
   If the log takes no entry, nothing begins. Refusals are counted through `audit_throttle`, so
   they cannot fill the log.
8. **Only while the service runs**, and only with an owner, except for linking the first phone.

### What the administrator check is worth

The service can say truthfully that the caller is root. It cannot say that a person answered a
prompt. The difference, stated in the threat model:

- A process running as the owner is not root. It cannot begin linking a first phone and cannot
  start over.
- It becomes root if the owner's password is known to it, if `sudo` works without a password, or
  if it can use a recent `sudo`. The system decides that, not warden.
- It can show a false prompt and ask the owner to type the password. Warden cannot prevent it.
- Whoever is root can read the service's files anyway. The check gives nothing away that root
  does not have.

The front end reaches root through the system's own prompt, and runs a program that root owns.
Which way a Mac app does that is for its part. The service adds no helper of its own.

### Identity and the owner

`IdentitySource` says who calls from the headers. In this mode it is `NoNetworkOwner`, which
answers "nobody", always:

- **No header makes an owner.** `Tailscale-User-Login` means nothing here. A bearer agent key, which
  works only with the owner's login, does not work either. Agents sign.
- **No header makes a device.** The trait gains `device()`, and `identity::device_of` moves behind
  it. Without that, any local process could be an enrolled trusted device.
- The approval pages, passkeys and trusted devices are not served. `AppState.passkeys` becomes
  optional, and only the hosted mode has one.

**What the phone's part adds.** A phone is not found by a header, so it does not implement
`IdentitySource`. It brings its own listener, with its own router and its own check of each call.
It uses, without changing them:

| From this part | For |
|---|---|
| `Keys` (the receipt key, the listener key) | Its TLS listener and its statements |
| The fact `owner`, read from `approver_devices` | It adds rows there. The state and the gate follow |
| `Caller` and the rules for beginning a change | Its operations on the control channel |
| The `Notifier` that is wired | It replaces `NoNotifier` with the push channel |

A row of `approver_devices` needs a trusted app and a passkey today. That part changes the table by
a migration of the shared series.

**Placeholders in the wiring.** `NoSecretStore` is a `SecretBackend` whose every answer is
`Unavailable`. `NoNotifier` answers every ring with an error, because nobody was told. Links inside
notifications start with `warden://standalone/` and are read by nobody in this part.

`scripts/check-demo-not-shipped.sh` lists the new source, its wiring and its import by exact line,
as it does today's.

### Commands in this mode

A command run on the host by an administrator still must not give access: a phone does.

- **Refused**, naming the mode: `init-database`, `stage-catalog`, `enroll`, `agent add`,
  `agent add-device`, `agent set-key`, `delegate add`, `delegate configure`, `launcher configure`,
  `audit import`. So is `issuer files`, which reads Connect.
- **Work**, finding the deployment in the database: every `list`, `show`, `remove` and `revoke`,
  `audit verify`, `audit export`, `audit accept`, `doctor`, `healthcheck`.
- `seal-policy`, `relay-key` and `receipt-key` need no setting and stay as they are.

This is a matter of consistency, not a boundary. Whoever is root can write to the database.

**Doctor** reports, in this mode: the settings, the state directory and the keys, the control
socket's mode and whether it answers, the database and its role, the audit log, the agent API's
address, and the setup with each fact. A step that is not done is `could not check` with what to
do. It is not a failure: a new warden is not broken.

### What is audited

| Entry | When | Holds |
|---|---|---|
| `service_keys_made` | The first start | Both fingerprints |
| `start_refused` | A start ends in `refused` with the log open | The code |
| `started_over` | `start-over` | The old ID, and the counts |
| `former_secrets_removed` | The start after it | The old ID |

A refusal by the gate is not audited, as a refused login is not today. Anybody on the host can
cause one. The service logs one line each time the reason changes.

### A service that starts suspended

An unprivileged local user can make a system job start suspended
([prototype](../../design/standalone-prototypes/service-install.md)). A suspended service cannot
help itself. What this part owes to the watcher:

- `GET /healthz` on the control socket answers from the process alone, within a second.
- **No connection, or no answer within 2 seconds, means it is not alive.** The socket file may be
  there from the last run. The file proves nothing.
- The places kept for the administrator mean that a flood does not look like a suspended service.
- `instance` tells the watcher that a restart really happened.

`waiting` is alive. The watcher must not restart a service that waits for its database.

### What the installer has to do

For the Mac app's part, and for the guide of a person on Linux:

1. Make the service's user, the database's user and the control group.
2. Make the state directory (`0700`, the service's), the control directory (`0750`, the
   service's, with the control group) and the database's socket directory (`0750`, the database's
   user, with the service's group).
3. Make the cluster, its two roles, its database and the mapping. Run PostgreSQL.
4. Run `prepare-database` as the database's user, at each install and update, after a dump.
5. Start the service with the five settings: `WARDEN_MODE`, `WARDEN_STATE_DIR`,
   `WARDEN_CONTROL_SOCKET`, `PGHOST`, and `PGUSER` with `PGDATABASE`.
6. To start over: stop the service, run `start-over`, start the service.

### What does not change

- **The deployments of today.** With `WARDEN_MODE` unset, the same settings are required, the same
  listeners exist and the same answers come. No migration is added to the shared series. The
  tests of today are not edited, but for the path to a moved field. A test starts the hosted
  service with today's settings and compares the errors for each missing one.
- **The demo**, the Docker image, the Linux packages and the release workflow. No
  `warden-server` for macOS is released by this part.

## The threat model

`docs/threat-model.md` gains "Standalone mode", with this outline:

1. **What is on one machine:** the service, its database, its keys, the agents and the owner's
   session. Three users keep them apart, and root is above all of them.
2. **A service with no owner** hands out nothing, by the gate. Linking the first phone needs root.
   Until a phone is linked, whoever is root owns warden. That is true afterwards too.
3. **The control channel** grants nothing. A process running as the owner reads the lists of
   agents, phones and live access, goals included. It can use up the places of users, and so hide
   the status from the app, but not from the watcher.
4. **What "administrator" means**, as [above](#what-the-administrator-check-is-worth).
5. **The database on the same host.** The service's role cannot change the schema or the log. The
   database's user can, and root can. The log has no witness elsewhere: [export
   it](../../deployment.md#archive-the-audit-log).
6. **The agent API on loopback** is plain HTTP. While the service is down, another local process can
   take its address and answer in its place. It learns the goals that agents send. It cannot sign
   for an agent, and it can give a false answer. The pinned listener of a later part ends this.
7. **Starting over** needs root, keeps the log, and leaves the old token on the disk until the next
   start.
8. **Keeping it running** is not promised against a local user, who can make it start suspended.
9. **Backups of the computer** hold the keys, and later the token. Whoever can read a backup has
   them. The Mac app's part decides whether to leave the directory out of Time Machine.

Other documents that change with the code: `docs/configuration.md` (the mode, its settings, the
commands, doctor), `docs/postgres.md` (the command, and that the hand-run steps are for the
hosted service), `docs/deployment.md` (a pointer), a new `docs/standalone.md` (the guide for the
command line, the control channel), `docs/interfaces.md` (the control socket),
`docs/assurance-case.md` (trust boundaries, input validation), `docs/security-assessment.md` with
its date, and `CHANGELOG.md`.

## Decisions

The owner's, from the overall design of 2026-12-31, which bind this part:

- Less technical users run the service on their own Mac, as a daemon with a small app. Technical
  users install the same daemon anywhere and use the command line.
- The phone is linked first, by QR code, before 1Password.
- The Mac's administrator can start over, which empties warden, as the last resort.
- Linking the first phone needs the Mac's administrator.

The overall design's author's, open to override, which bind this part:

- One service with a standalone mode, not a wrapper and not a second broker.
- PostgreSQL, under its own user, with today's role separation. The installer creates and migrates
  it, and a launch daemon runs it.
- The app has no authority: every change that matters is confirmed on a phone.
- The approval web pages, passkeys and trusted devices are not part of this mode.

Mine, open to override:

- `WARDEN_MODE=standalone`, and settings that contradict it are refused.
- The setup state is computed from facts, never stored.
- The service stays up and gives a reason, where today it would exit.
- One command prepares the database and sets the grants. Its schema for this mode is apart, so no
  deployment of today gets a migration.
- Starting over makes a new deployment and moves the audit log, and a database command does it, not
  the service.
- The state directory is per deployment. Lost keys refuse the start.
- HTTP with JSON on a socket that the service makes. File modes decide who connects.
- The administrator is root, by the kernel's word.
- The local-files backend is allowed in this mode. Connect and the relay are not.
- The agent API is on loopback only, until the listener with the pinned key exists.
- No code for beginning a change until the first operation exists. Its rules are fixed here.

## Left to the builder

- The exact sentences, within the rule that none names a path, a user or a database.
- How `policy/local/files.rs` is shared with the state directory's code.
- The split of files, within the plan's limits on their size.
