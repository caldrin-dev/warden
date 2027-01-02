# Standalone mode: the core

Bead: `warden-t6ea.7`. Status: design, revised after two rounds of a security review and a builder's
review.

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
a Mac or on Linux and says what is missing. It has no way to hand out anything, as no agent can
reach it. No phone can be linked yet: that is the next part.

## Goals

1. `WARDEN_MODE=standalone` starts the service with no owner, no secret store, no notifier, no
   public URL, no deployment line and no catalog revision.
2. It hands out nothing. In this part nothing listens but the local control socket.
3. One command makes the database, migrates it and sets its grants. No SQL by hand.
4. A front end can always ask the service how it is and what comes next, also while the database
   is down.
5. The Mac's administrator can start over, which leaves an empty warden and the whole audit log.
6. With the mode unset, nothing changes, but for
   [three names that are now refused](#what-does-not-change).

## Non-goals

Each belongs to a later part:

- Linking a phone, the check code, the recovery key, the listener for phones and agents, and the
  statements that a phone confirms ("the owner is a phone").
- The 1Password service account, where the approved digest lives, and changing the catalog while
  the service runs ("secrets"). The local-files backend in this mode comes with the first listener
  that agents can use.
- The Mac app, its installer, its root helper, the launch daemons, updates and the watcher ("the
  Mac app").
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
- A credential on a connection whose other end nobody checked.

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
- **Phones.** `approver_devices` keeps a row for each phone that was ever linked. Removing one sets
  `removed_at`. The service's role has no `DELETE` on it, by the documented grants.
- **Doctor.** `doctor::audit_table` already finds every way in which the service's role could
  change the audit log.
- **Test-only code.** The `testkit` feature holds it. `scripts/check-demo-not-shipped.sh` proves
  that no released binary has that feature.

## Approaches

### How the mode is asked for

1. **A setting, `WARDEN_MODE=standalone` (chosen).** Every command reads the environment, so
   `serve`, `doctor` and the others all see the same choice. It follows `WARDEN_SECRET_BACKEND`.
2. **A flag of `serve`.** The other commands would not know, and could treat this database as one
   of today's.
3. **Inferring it from what is missing.** A deployment of today that lost a setting would
   fall into the new mode. The overall design forbids it.

### Setup states: stored or computed

1. **Computed from facts at each question (chosen).** The state is a function of facts that
   the database already holds. It cannot disagree with them. "A phone was linked once" is such a
   fact too: the row of a removed phone stays.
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

### The agent API before a listener with a pinned key exists

1. **It does not listen (chosen).** No agent, phone or grant can exist in this part, so there is
   nothing to answer. A local process that takes the port in warden's place gains nothing, and
   holding a port cannot keep the service from starting.
2. **It listens on loopback and refuses everything with a reason.** An agent gets a better message.
   In exchange, any local process can answer in the service's place, forge Tailscale's headers, or
   hold the port. All of that needs code and tests for a door that stays shut.
3. **It listens and serves once warden is set up.** Another local user could read what is handed
   out: see [what the first listener must bring](#what-the-first-listener-must-bring).

### How "the Mac's administrator" is recognised

1. **A signed statement from a root helper that has just asked the system (chosen, where there is a
   helper).** It covers the socket and a command that runs while the service is stopped, and it can
   be tested on any system.
2. **The process at the other end runs as root.** With a recent `sudo`, or one that asks for no
   password, a program passes with no prompt at all. It remains for a host without a helper.
3. **The service checks the code signature of the program that calls.** It needs calls that the
   workspace forbids as unsafe, says nothing for a command that no socket carries, and gives no
   more against root than 1.
4. **The app passes on an authorization right, and the service evaluates it.** The same unsafe
   calls, in the service. In 1 the helper makes them, in the Mac app's part.

## Design

### The mode and its settings

`WARDEN_MODE` is unset or blank for today's service, or `standalone`. Any other value refuses to
start. This document calls today's service "hosted".

| Setting | In standalone mode |
|---|---|
| `WARDEN_STATE_DIR` | Required. An absolute path to a directory that exists, belongs to the service's user, and that nobody else can open (`0700`). The service keeps its keys there. |
| `WARDEN_CONTROL_SOCKET` | Required. The absolute path of the control socket, at most 103 bytes, which is what macOS takes. |
| `WARDEN_DATABASE_UID` | Required. The number of the system user that runs PostgreSQL. The service trusts a socket directory of that user only. |
| `PGHOST` | Required, and an absolute socket directory. A host name is refused. |
| `PGUSER`, `PGDATABASE`, `PGPORT`, `RUST_LOG` | As today. |

**Every other setting of the server is refused if it is set**, because none has an effect in this
part. That includes `WARDEN_DEPLOYMENT`, `WARDEN_PUBLIC_URL`, `WARDEN_OWNER_LOGIN`,
`WARDEN_API_LISTEN`, `WARDEN_SECRET_BACKEND`, the notifiers, 1Password Connect, the relay and the
limits. So is `serve --activation-file`. The error names the variable and says that `WARDEN_MODE`
is `standalone`. A later part takes a setting off this list when it gives it a meaning. The
variables of the `warden` command line are not the server's, and stay allowed. A name that nobody
knows stays a warning, as today.

The other way round, `WARDEN_STATE_DIR`, `WARDEN_CONTROL_SOCKET` or `WARDEN_DATABASE_UID` without
the mode refuses to start: someone believes the mode is on.

**The two modes share no settings type.** `config::mode` reads the choice. `Config` stays the hosted
service's and refuses the mode as its first step, so no hosted code can run in it by mistake.
`Standalone` is a small type of its own.

**The database says which mode it is for, too.** The mark is the schema `warden_standalone`, which any
role can see in PostgreSQL's catalog. Both sides look for it:

- Without the mode, `serve` and every command that opens the database refuse one that has the mark, and
  name `WARDEN_MODE`. That includes `init-database` and `stage-catalog`. Otherwise
  `WARDEN_DEPLOYMENT` alone would bring back `enroll` and `agent add` on this database, and the hosted
  service would trust Tailscale's header on it.
- In the mode, a database with anything of warden's and without the mark is refused.

No database of today has that schema, so nothing changes for one. Whoever can write SQL as the
database's user can still do what these commands refuse.

### Not in a release until it is complete

The parts of this design merge one after another, and a release can come between any two. Until the
last one, **no released binary has the mode**: `WARDEN_MODE=standalone` and every
`warden-server standalone` command are refused with "this version does not have the standalone mode
yet". Only a build with the `testkit` feature has them, and a check of today proves that no release
is one. The last task of the plan removes the refusal, once the commands, doctor, the guide and the
threat model are there.

### What runs, and when

1. Read the settings. A refused setting ends the process, as today.
2. Bind the control socket. It answers from here on.
3. Check the database's directory and the database
   ([below](#what-the-service-checks-at-start)).
4. Take the broker's lease, then check the deployment and the version once more. No migration can
   run while the service holds the lease, and one may have run just before.
5. Open the audit log, then check what the service's role may do.
6. Check that the database is not older than [the service last saw it](#a-database-that-was-restored),
   then load the keys, or make them on the very first start.
7. Report `running`.

**It stays up when a step fails.** launchd and systemd would otherwise start it again every second,
and a front end would see a dead socket in place of a reason. So the service is in one of three
states, which the control channel reports:

| Service | Meaning | What it does |
|---|---|---|
| `waiting` | The step may succeed later. | Tries again from step 3 every 5 seconds. |
| `refused` | Waiting cannot help. | Audits it once if the log takes entries, logs it, and stays until it is restarted. |
| `running` | All steps passed. | Holds the lease and answers. |

**Only `running` means ready.** That something answers on the socket, or that a step is under way,
does not. The reasons are fixed codes, each with a sentence for people:

| Code | State | When |
|---|---|---|
| `database_unreachable` | waiting | Nothing answers on the socket, or the login is refused |
| `database_not_prepared` | waiting | The command has not made the database |
| `database_lost` | waiting | The same, but this service has keys: it had a database before |
| `database_older` | waiting | Its schema is older than the program: an update is under way |
| `another_service` | waiting | Another process holds the lease |
| `audit_unreadable` | waiting | The audit log cannot be read |
| `state_unwritable` | waiting | Reading or writing in the state directory failed, as when the disk is full. A missing permission is `keys_refused`, as waiting does not give it |
| `database_newer` | refused | Its schema is newer than the program |
| `database_refused` | refused | Its directory is not safe, the role has too many or too few rights, or the layout is damaged |
| `audit_refused` | refused | The audit log does not verify, so it takes no entry |
| `keys_refused` | refused | See [Keys](#keys) |
| `database_restored` | refused | It lacks something that this service saw in it: see [below](#a-database-that-was-restored) |

The service logs one line each time the reason or its cause changes. No sentence names a path, a user or a
database.

A control socket that is in use or cannot be made safe ends the process with the reason on
standard error, as there is no way to report. Losing the lease later ends the process at once, as
today. A running service also ends when it finds that its database
[was restored](#a-database-that-was-restored) under it.

### What listens

**The control socket, and nothing else.** No agent API, approval page, relay or phone listener, and
no TCP or UDP socket. An agent that tries gets "connection refused" from the system.

So in this part no local process can collect a credential by standing in for the service: the service
never sends one. Whoever takes the port of today's agent API can still hear what an agent
configured for it says, as with any port that nobody holds. An agent signs its requests, and no
service accepts them there.

Headers mean nothing on the control socket. The kernel says who calls.

### What the first listener must bring

The next part adds the first listener. These rules bind it. They are here because the reviews of this
part found them.

1. **No credential over plain loopback.** In this mode every network or loopback listener is TLS with
   `listener.key`, and there is no plain HTTP one. The caller checks the pinned key on each
   connection. Loopback is not enough, also while the service is up. A client that is given
   `localhost` can reach another process on `::1` while the service holds `127.0.0.1`. A process that
   held the port before the service started can keep a connection that it accepted, relay it, and read
   the answers. A test sends plain HTTP to the port and gets no HTTP answer.
2. **A gate in front of the whole router.** Each call is held with 503 and the reason unless an owner
   and a secret store exist, read from the database each time. An unreadable answer holds it too. A
   route added later is held by default. Let through by name: `GET /healthz`, `GET /v1/info`, and what
   only ends something: `POST /v1/requests/{id}/cancel`, `/v1/grants/{id}/revoke`,
   `/v1/launch/{close,cancel,abandon}` and `/v1/launch/rules/{id}/{pause,remove}`.
3. **No header says who calls.** The mode gets an `IdentitySource` that always answers "nobody", and
   `identity::device_of` moves behind that trait. A test sends the owner's login with a bearer key, and
   the capability header, to the real binary with an owner and a secret store present. Both are refused.
4. **An address that is taken does not stop the service.** It is reported in a field of its own and
   tried again, and is never counted as ready. A test holds the port and finds the service `running`.
5. **The hosted settings are set apart in `Config`** when the first code needs what both modes share.

### The setup states

Facts, each one question to the database:

| Fact | True when |
|---|---|
| `had_owner` | `approver_devices` has any row, removed ones included |
| `owner` | A phone is linked: a row that is not removed and learned the present receipt key |
| `secret_store` | A backend is configured. Nothing can link one in this part, so it is false |
| `agent` | An agent is enrolled and not revoked |
| `granted` | Any grant was ever approved. Nothing deletes one |

The state is the first of these that applies:

| State | When | Next step | Needs |
|---|---|---|---|
| `no_owner` | `had_owner` is false | `link_phone` | `administrator` |
| `owner_lost` | `owner` is false | `recover_or_start_over` | `recovery_key_or_administrator` |
| `owner_linked` | `secret_store` is false | `link_secret_store` | `phone` |
| `secret_store_linked` | `agent` is false | `add_agent` | `phone` |
| `first_agent` | `granted` is false | `first_request` | `phone` |
| `ready` | All are true | none | |

**A first phone can be linked in `no_owner` only.** Whoever links it owns everything warden holds, so
it must be a warden that never had an owner. Removing the last phone, or losing the receipt key it
learned, gives `owner_lost`. From there the only ways on are the recovery key, or starting over, which
empties warden first.

**`had_owner` cannot be reset by removing phones.** It is the rows themselves. The service's role
cannot delete one, and no command does. Starting over gives an empty table, in a new deployment. So
does a database restored from before the first phone, which the service refuses before it reads any
fact: see [below](#a-database-that-was-restored). The next part must keep that true: it adds a row only
when a link is complete, and never deletes one.

If any fact cannot be read, the whole setup is unknown.

**Nothing audits a change of state.** What changes a fact has its own entry already: a phone
enrolled or removed, an agent added or revoked, a request approved. A second entry could
contradict it.

### The database

#### What must be there first

On a Mac the installer provides it. A person on Linux provides the same:

- PostgreSQL 16 or later on this host, with a Unix socket. Never TCP.
- A directory for that socket which belongs to PostgreSQL's user, and which nobody else can write to.
- One database, UTF-8 with C collation, that holds nothing else.
- **An owner role**, which owns the database, and an operating-system user for it. Not the
  service's user.
- **A service role** that may log in and is nothing more, mapped to the service's own user.
- Peer authentication for both, with `pg_ident.conf`.

The command does not make roles or the database. They come with the mapping in
`pg_ident.conf`, which no SQL can write, so whoever writes that makes them.

#### The command that prepares it

`warden-server standalone prepare-database --service-role <role> --administrator <root or key>` runs
as the owner role, with the `PG*` variables and no other setting. The installer runs it at each
install and update. It can be run again at any time. A new database, and the grants alone, are one
transaction. **An update is two**: the first takes the service role's rights, the second migrates and
gives them back. So the database is on the old version or the new one, and in between the role is
[kept out](#what-an-update-keeps-out).

1. Take a lock, so that two runs come one after the other.
2. Check the server: version 16 or later, UTF-8, C collation, `fsync` on. Check the socket's
   directory as the service does, for the user that runs the command.
3. Check the service role: it exists, may log in, and is not a superuser, not the owner, **not a member
   of any role**, and may not make roles, make databases or replicate. If the role is
   missing, print the `CREATE ROLE` statement.
4. Look at what is there, after refusing if another role owns anything in warden's schemas:
   - Nothing of warden's, and no table of anybody's: make the three schemas, `warden_standalone`,
     `warden_catalog` and the deployment's `warden_<id>`.
   - `warden_standalone` with exactly one deployment in use, whose schema is there: apply the
     migrations that it lacks, in order, once the service's role is
     [kept out](#what-an-update-keeps-out). This refuses while a service holds the lease, as each
     migration does today. If its schema is newer than the program, refuse.
   - Anything else: refuse, and change nothing. That is a deployment of today, somebody's tables, or a
     damaged layout.
5. Take every right on the three schemas from the service role and from `PUBLIC`, with their tables,
   sequences and functions, then grant the documented ones to the role. This replaces the grants by
   hand. The tables that an earlier `audit accept` kept get no grant: they are part of the log.
6. Take the rights of `PUBLIC` and of the service role on the database and on the schema `public`, and
   give the role `CONNECT` on the database, which it would otherwise lose with them. Then look at what
   is left. If `PUBLIC` still has a right on any of these, another role than the one that runs the
   command granted the service role one, another role may pass on a right that it has, or the service
   role owns one, refuse and change nothing: a `REVOKE` leaves what another role granted, the object's
   owner too. What the service role itself gave to others is taken back, even if it has lost its own
   right since. Last, ask the server what the role can do
   [on the audit log](#what-the-command-says-about-the-audit-log), and refuse if it can change it.
7. **The last look decides.** Wait up to 10 seconds until no transaction that began before can still
   commit a change, then look at the role and at its rights once more. Every path ends in this: an
   update before it commits, the other two right after they commit the grants, as the service may run
   beside them. If it fails there, the error says that the grants are set, but that the role may be able
   to do more.
8. Print what was done: made, brought from one version to another, or nothing to do.

##### What the command says about the audit log

It reports success only if the service's role cannot `UPDATE`, `DELETE`, `TRUNCATE` or add a trigger on
the audit log or on the tables that an earlier `audit accept` kept, whatever gave it the right. It
also refuses, and names, any relation in any schema that leads to them and that the role may write to:
a view, a materialized view or a rule that uses them, at any depth, a parent table, or a table that a
foreign key of theirs follows with `CASCADE`, `SET NULL` or `SET DEFAULT`. A write there
reaches the log with the rights of somebody else. A view of the log in one of warden's own schemas is
always refused, as the grants cover every table there.

The same look covers `warden_standalone.layout`, which stores
[who may start over](#the-administrator): there the role may not `INSERT` either.

**Why nothing older can undo that.** Nobody sees a right that an open transaction gives. So, right
before the last look, the command waits for every transaction that was open then in this database, of any
role that is no superuser, the owner's other sessions too, and for every prepared transaction of such a
role, whenever it was prepared: that one is in no session and can be committed at any time. What begins
later has only the rights that are committed, and by then no role but the owner may pass one on in
warden's schemas. If a transaction does not end, the command fails and names it. Every user sees the
lists of sessions, locks and prepared transactions on PostgreSQL 16, 17 and 18, and if that was taken
away the command fails.

**It waits twice**, within the same 10 seconds. `COMMIT PREPARED` takes the transaction off the list
before it tells the other sessions which rights changed. A look in between would answer from what the
command's session remembers, and the role that commits can make that moment longer. But the session that
commits is in a transaction of its own until all of that is done. So the command lists the open
transactions again once nothing is prepared, and waits for those too.

**What it does not say:**

- **The owner and the superusers are trusted.** The owner is the person or installer that runs the
  command, and whoever can act as it needs no way around the command. Either can give the service's
  role any right after the command has ended, and so can a role that has the owner's rights. So the
  command looks for no transaction or object of a superuser's, and does not wait for a superuser's
  session that commits a prepared transaction. If such a right lets the role write to the stored choice
  of the administrator, the role can store `root`, and the next `start-over` then needs no word.
- Another role than the service's that the owner or a superuser gave a right to write to the stored
  choice can store `root` too, and the command does not look for such a right. The service's role cannot
  reach it, unless that role lends it.
- A function can hold any statement, and the server does not list what it touches. The command does not
  see a function of the owner's, or of another role that may write there, that changes the log or the
  stored choice, if the service's role can have it run with the rights of its owner: one that is
  `SECURITY DEFINER`, or the function of a trigger that a cascading foreign key reaches, as the cascade
  runs as the owner of the table.
- Another role that the owner let change the log can do that, and can lend it: with a view of its own
  made later, by passing on a right that it may pass on, on a view of the log outside warden's schemas,
  or by making the service's role a member, if it may. The command looks at what the service's role can
  do at that time. Roles and their members belong to the whole server, so a membership can also come
  from a transaction in another database, which the command does not wait for.

##### What an update keeps out

An update writes to warden's tables as the owner of the database. Code of another role would run with
that owner's rights if a statement found it by name, or if it were attached to a table that the
statement touches: a trigger, a policy, a check, a foreign key from a table elsewhere. The service's
role gets no right to make any of these, but a right given by hand once is enough. So, in the first
transaction, which changes nothing if it refuses:

1. Refuse while the service holds the lease, and, after up to 10 seconds, while another role that is no
   superuser has a session on the database, starting ones included, while the owner has an older
   transaction open in another session, or while either has a prepared transaction.
2. Take every right of the service's role and of `PUBLIC`, `CONNECT` included, and what the role gave to
   others.
3. Refuse if another role holds `CREATE`, `TRIGGER` or `REFERENCES` on warden's schemas, or a right there
   that it may pass on, or if the service's role could still connect.
4. Refuse if another role that is no superuser owns anything in the database, in any schema. All code
   but a trigger has an owner, and the server lists the owners of every kind of object in one place.
   Large objects and default rights do not count: they hold no code, and any role can make them. One
   owner is not in that list: a role that PostgreSQL itself comes with, such as `pg_read_all_data`.
   Only a role that a superuser made a member of it can give it an object, and the service's role may be
   a member of none.
5. Refuse if a table of warden's has a trigger that is not one of those that warden's files make,
   compared whole. A trigger has no owner, and its condition can hold any expression.
6. Refuse if the role could still change the audit log, or the stored choice of the administrator, in a
   way that is not in warden's schemas. Commit.

The second transaction begins with all that other roles could have changed until the first was
committed: 1, 3, 4 and 5, in one function that both run. It takes no right, but refuses one that it
finds, as another role could use it until this transaction is committed. From there on no role can add
anything, so what it finds is all there is. It takes the lease, migrates, sets the grants, takes the
last look, and only then commits, `CONNECT` included.

A refusal says to remove what another role made, never to keep it under another owner: warden would then
run its code. Where it took the place of something of warden's own, such as a table of the log, the
error says to restore a backup.

The owner of the database needs no more than being that: it owns the schemas, and any role may read the
lists of sessions, locks and owners. This was checked on PostgreSQL 16, 17 and 18.

**A role can delay an update, or stop it.** Any role that may connect, the service's too, can keep a
session or a transaction open, and the command does not go on beside it. That is accepted: the
alternative is to run its code. After 10 seconds the owner sees the role and the process number, and
that nothing was changed, or, if the session came while the rights were being taken, that the service's
role is kept out until an update succeeds. The owner of the database may not end another role's session.
That role can, by ending its program, and so can a superuser, with `pg_terminate_backend`, or with
`ROLLBACK PREPARED` for a prepared transaction.

`--administrator` says who may start over and link a first phone: see
[The administrator](#the-administrator). It is required the first time and stored. Later it may be
left out, and another value than the stored one is refused.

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
CREATE TABLE warden_standalone.layout (
    version INTEGER NOT NULL,
    catalog INTEGER NOT NULL,
    -- 'root', or the public key of the root helper: 65 bytes of a P-256 point, in base64.
    administrator TEXT NOT NULL
        CHECK (administrator = 'root' OR administrator ~ '^[A-Za-z0-9+/]{87}=$')
);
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

1. **Nobody but the database's user can have put the socket there.** Each directory on the path
   `PGHOST`, from `/` down, belongs to root or to the user `WARDEN_DATABASE_UID`. None is writable by
   group or others, except a sticky one above the last, as `/tmp` is. The last one belongs to
   `WARDEN_DATABASE_UID` itself, and nobody else can write to it, sticky or not. No part is a symbolic
   link. Otherwise: `database_refused`. A path that is not there waits with `database_unreachable`.
2. `warden_standalone` exists, and its `layout` is one that the program knows.
3. Exactly one deployment is in use, and its schema holds that ID. This replaces
   `WARDEN_DEPLOYMENT`.
4. The schema's version is the program's, and so is the number of catalog files. Older waits, newer
   refuses.
5. The service's role has no way to change the audit log, is a member of no role, and has the rights
   that the log needs, by the queries that doctor uses today, which also look at `warden_standalone`
   from now on, and by the query of `prepare-database`, which sees every relation that
   [leads to the log](#what-the-command-says-about-the-audit-log) and the tables that an earlier
   `audit accept` kept. It waits for no transaction, so it says what holds at that moment. Doctor
   only reports this for the deployments of today. Here it stops the start, as nobody reads doctor on a
   Mac. The rights on the other tables are not checked one by one: `prepare-database` sets them all, and a
   missing one makes the call that needs it fail.

**Why the first check needs a setting.** A program of the owner's own user could serve a database of
its own, with a row that says its key is the owner's phone. The service would believe it. The
directories alone do not say who should run the database: a home directory also belongs to one user and
lies below directories of root's. So root says it, in the service's settings.

**The service never starts PostgreSQL**, on any system. It waits.

#### An update

The order is: stop the service, `prepare-database` with the new program, start the new service.

- A new service that starts first waits with `database_older`, then with `database_unreachable` while
  its role is kept out, and goes on by itself.
- An old service that still runs makes the command refuse, and nothing changed.
- If the command refuses before the update begins, nothing changed, and the old program still runs on
  the database.
- **If the update fails once it has begun, the schema and the data are as they were, but the service's
  role stays out.** Running the command again recovers. So does `prepare-database` of the old program,
  to go back to it: it gives the role its rights again. The error says both.
- **If the migration succeeded and the new program then does not run, the old one refuses with
  `database_newer`.** Going back then needs the database as it was. So whoever updates makes a
  dump before `prepare-database`.

**A dump also brings back what was ended since.** A phone removed, an agent revoked or a rule deleted
after the dump would work again, and the restored log would still verify. Two things stand against it: a
rule for whoever restores, here, and a check by the service, in the next section. The Mac app's updater
must follow the rule, and the guide states it:

1. When the dump is made, with the service stopped, note the number and the hash of the log's last
   entry, as `audit verify` prints them. Make it only if no entry waits.
2. Before restoring, stop the service and run `audit export`, then `audit verify`, with the new program,
   which has just migrated this database: the old one refuses its schema. **Restore only if all of this
   holds:**
   - both commands exit 0, and name the same last number and hash;
   - the exported entry with the noted number has the noted hash. If the noted number is 0, there is no
     such entry to compare;
   - every exported entry with a higher number has the `event.type` `start_refused`;
   - no entry waits. `audit verify` reports waiting entries as a warning on standard error and still
     exits 0, so an updater must read that warning.
3. If one of these does not hold or cannot be read, do not go back. Go forward with a fixed release.

   Entries of the type `start_refused` do not count, because a new program that refuses to start writes
   one, and that is the failure that the dump is for. Such an entry records only that refusal: it ends no
   access, so losing it brings none back. No other type is let through. A change that ends access takes
   effect even when the log refuses its entry, which then waits: the log alone does not show it.
4. Any other restore is one from a backup. Whoever does it is told that what was ended since may work
   again, and goes through the lists of phones, agents and rules.

#### A database that was restored

The service keeps a fact about the database outside of it: the file `mark`, beside its keys. It says how
far the audit log had come when the service last looked:

- the hash of the log's first entry, which says which log it is;
- the number and the hash of its last entry that is not a `start_refused`, by the reason that the
  [rule for going back](#an-update) gives. Otherwise the service would refuse a dump that the rule allows;
- the highest number of an entry that waits in `unwritten_audit`, or 0;
- the hash of the first entry of each log that it saw in use before this one.

**At each start, before a key is loaded or a row added, the database must still hold all of it**: the
same first entry, an entry with that number and that hash, and a sequence of `unwritten_audit` that has
reached that number. A database restored from before then lacks one of them. So a revocation whose entry
was still waiting counts too. The start ends in `refused` with `database_restored`, and is audited as
`start_refused`. No key is made, no row is added, and the setup is unknown, not `no_owner`.

- **An entry that waited** must also still wait, or the log must have gone on since (or have been
  accepted anew), as an entry leaves that table only into the log. The sequence alone is not enough: after
  a crash, PostgreSQL can have it up to 32 numbers ahead, and so does a copy of the database's files that
  was made without stopping it.
- **A log that `audit accept` started anew** has another first entry. It passes if that entry is
  `audit_log_accepted` and names a last entry that is not before the mark's (with the same hash, if it is
  the same number). Two in a row without a start between them are refused, so in this mode
  `audit accept` says to start the service before accepting again.
- **A log that was given up is never taken again**, whatever its first entry names. The numbers of two logs
  cannot be compared: a log that was accepted after entry 1000 would otherwise pass for any later one with
  fewer entries. So when the mark moves to another log, it keeps the first entry of the one before. None
  is ever dropped. The file has room for more than 900, and a mark that would be larger is not written, so
  the service does not start with that log.
- **The mark moves forward only.** The service moves it at the end of each start that passed the check, and
  looks again every 5 seconds while it runs. Each time it first checks that the database still holds the
  stored mark, in the same transaction that reads the new position. If it does not, nothing is written.
  One caller at a time does this, from reading the file to renaming the new one. It writes a new file,
  syncs it, renames it over the old one and syncs the directory.
- **A database restored under a running service ends that service.** A dump can be restored in place
  without ending the session that holds the lease. The next look finds that the mark is not in the
  database. The service logs it, adds `start_refused` with `database_restored` if the log takes entries,
  waiting at most a second for that, and ends the process with 1. The next start is `refused` with
  `database_restored`. A mark that is lost or damaged while the service runs ends it in the same way, with
  `keys_refused`. So does a log with another first entry that does not verify, with `audit_refused` and
  without an entry, as nothing says which log it is. If the database, the log or the disk only fails, the
  service logs that and looks again.
- **The same look finds whether the log takes entries**, for the status. This service can go without an
  entry for long, so it tries one each time, in a transaction that is always rolled back.
- **The first mark is made together with the keys**, so a missing, unreadable or damaged one is
  `keys_refused`, as a lost key is.
- **The ways out** are the right database, the state directory and the database from the same backup, or
  starting over. A backup copies the state directory first and the database after it, so that the
  database always holds the mark.

**What stays unsolved:**

- What was ended after the last mark: in the seconds before the service looks again, for as long as the
  mark cannot be written, as on a full disk, or by a command while the service was stopped or refused to
  start. The rule above covers these, and nothing else does.
- **A restore of the state directory together with the database**, as from a snapshot of the whole
  computer. Both agree, and warden has no witness elsewhere. The Mac app's part owes an answer: its
  updater follows the rule, it never restores a backup by itself, and it settles what a restored Mac tells
  the owner.
- **A restored database whose log is damaged, and which `audit accept` then starts anew.** The new first
  entry names a number and a hash, and not the log that they are from. If the database is from before an
  earlier `audit accept`, that number can be above the mark's, and the database passes.
- **A restored database that lacks only an entry that waited** passes if something adds another entry to
  it before the service looks at it, as a command can: nothing tells the two entries apart.
- Whoever can write to the database as its owner can forge its log, or damage a restored one and have it
  accepted anew with a number above the mark's. The mark is against a restore, not against them.

### Keys

At its very first start the service makes two keys:

| File | Key | Used by |
|---|---|---|
| `receipt.key` | Ed25519, in OpenSSH form, as [today's receipt key](../../configuration.md#the-receipt-key) | Signs what warden tells a phone |
| `listener.key` | ECDSA P-256, PKCS#8 | The TLS listener for phones, in the next part. P-256 because Apple's TLS takes it |

They live in `<state dir>/<deployment id>/`, a directory `0700` with files `0600`, all of the
service's user. The file [`mark`](#a-database-that-was-restored) is beside them. The secrets part puts
the 1Password token in the same directory.

**Made whole or not at all.** The service writes the three files into `.new-<deployment id>`, syncs
them, renames the directory, and syncs its parent. Then it stores both fingerprints in
`service_keys` and adds the entry `service_keys_made`, in one transaction. It uses neither
key before that. A leftover `.new-*` directory was never used and is removed.

At each start, once the mark was checked where there is a directory:

| The directory | The row in `service_keys` | What follows |
|---|---|---|
| Missing | Missing | The first start: make the keys |
| There | Missing | The first start was cut short: check the files, add the row |
| There, and the fingerprints match | There | Go on |
| Missing, or a file missing, unreadable, open to others or another key | There | **Refuse** with `keys_refused`, and audit `start_refused` |

A directory named after a deployment that this database does not know also refuses: the database
was replaced by another, or restored from before a start-over, or another warden uses the same state
directory. The log names the ID. Nothing in the state directory is deleted then, as the database may be
the wrong one. A directory of a deployment that was started over is deleted, see below.

The service never makes a new key in place of a lost one. Each phone pinned the old ones, and a new
key would look to it like an attack. The way out is to restore the directory from a backup, or
to start over.

**`keys_refused` also covers what is no loss:** a state directory that is missing or not the service's
alone, a key with a wrong mode, and something that the service has to delete and does not. Starting over
does not help there. So the sentence of the reason is true of every cause and sends the owner to the
service's log. That names the cause, and proposes to start over only where the keys or their database are
lost.

### Starting over

`warden-server standalone start-over --service-role <role>` runs as the owner role, with the
service stopped. Without `--confirm <deployment id>` it changes nothing and prints what would be
forgotten (how many phones, agents, rules and live grants) and the ID to confirm with.

With it, and with the [administrator's word](#the-administrator), it starts over. It deletes and writes
as the owner of the database, so it has the [protection of an update](#what-an-update-keeps-out), in two
transactions. **The first** changes nothing but rights. It does step 1, and takes every right of the
service's role, `CONNECT` included. Until it is committed, a role can still use a right that it takes, so
it finds no name in the state schema: it names each table with its schema. **The second** looks for
other roles again, checks the lease, the version and that the same administrator is stored, and does
steps 2 to 5. It takes the [last look](#what-the-command-says-about-the-audit-log) at what the role can
do to the log, and only its commit lets the role in.

1. Refuse if a service holds the lease, if the schema is not the program's version, if another role uses
   the database, left code in it or can add any, or if the audit log does not verify. For the last, it
   names `audit accept`, which exists for that. A refusal here changes nothing: the role keeps its rights.
2. Make a new deployment: a new ID, a new audience, an empty schema, an empty catalog.
3. Move the audit log into it: the entries, the last entry recorded, the entries that wait, and
   the tables that an earlier `audit accept` kept.
4. Add the entry `started_over` with the old ID and the counts.
5. Drop the old schema and the old catalog, mark the old deployment, and set the grants. Whatever is built
   on their tables goes with them, in any schema, such as a materialized view with its data; the audit log
   and its archives do not, as their tables are moved first, and a view over those alone stays.

The drop takes with it what else in the database depends on what is dropped, such as a view, or a
materialized view with its data, of the owner's in another schema over the old requests. A view over
the audit log alone stays, as the log moves. The command says so before it is confirmed.

**A failure in the second transaction** leaves the old deployment in use, with its data, its log and its
keys, and the service's role kept out: a service that is started waits with `database_unreachable`. Two
commands let the role in again, and the error names both. `start-over`, run again with the same ID, starts
over. It needs a new word once the old one is too old. `prepare-database` gives the role its rights on the
old deployment, and nothing is started over. If the answer to the last commit is lost, it is not known
which deployment is in use, and `start-over` without `--confirm` shows it.

**The files follow at the next start.** The command runs as the database's user, which cannot open
the service's directory. The service finds a directory whose deployment is marked as started over,
adds the entry `former_secrets_removing`, deletes the directory with the keys and the token in it, and
only then makes new keys. A deletion that is cut short is done again at the next start, with another
entry. One that fails is tried again every 5 seconds, without another entry from the same process. What
the service does not delete, such as a directory in there, is refused before the entry. Until that
start the old token is still on the disk. The command says so, and that the service must be started
now. **A front end calls it done only once the service reports `running`**, which it cannot before the
old files are gone.

It also says what it cannot undo: a certificate or a token already handed out works until its end,
and the 1Password token must be revoked on 1Password's website.

**When the database itself is lost**, `prepare-database` makes an empty one with a new deployment, and
the service refuses, as it finds the keys of a deployment that this database does not know.
`start-over --also-forget <that ID>` adds that deployment to the ones started over, so that the next
start deletes its directory. The ID is in the service's log and in doctor's report. The old audit log
is gone with the database, unless it was exported.

### The administrator

Two operations need no phone, and need the administrator instead: **starting over**, built here, and
**linking the first phone**, in the next part. A third, **beginning a recovery**, needs the administrator
as well as the recovery key, by the owner's decision of 2027-01-01: one more condition on a recovery, not a
new power of the administrator. It is in the next part too. The overall design promises that the system
asks for a password or Touch ID. That must be a fresh prompt each time. A program that is root only because the
owner used `sudo` a minute ago must not pass.

Which of two ways holds is stored in the database when it is first prepared, and never comes from the
environment of the caller.

#### With a helper: the Mac app

The Mac app's part installs a small helper that root owns and launchd starts. What it must do:

- It has **four rights of warden's own** in the system's authorization database, one for each operation:
  class `user`, group `admin`, `authenticate-user` on, `timeout` 0, `shared` off, `allow-root` off. So
  no earlier login, no `sudo` and no other program's prompt counts, and being root does not count
  either. The right has a fixed text of its own, which names the operation.
- For each statement it reads the right back, its text included, refuses if it is not exactly that,
  evaluates it with an authorization that holds no right beforehand, and destroys the credential
  afterwards.
- **For `confirm_first_phone` alone it adds a line to the prompt**: the check code that the owner typed.
  The code goes with that one evaluation (`kAuthorizationEnvironmentPrompt`, which the system's headers
  call additional text of one invocation), and never into the right, so the check above stays as it is.
  The helper takes a code only in the form of a check code, and adds no other text. That a prompt shows
  such a line was not tried: see [below](#what-the-check-is-worth).
- Only then it signs a statement with its key. The key is made at the install, in a file that only root
  can read or in the Mac's secure chip. `prepare-database --administrator <public key>` stores the
  public half.
- It uses the statement itself: it runs `start-over`, or talks to the control socket. It never returns a
  statement to the app, which runs as the owner.

**What the service and the command check** is this part's:

```text
warden-administrator-v1
<operation: start_over, begin_first_phone, confirm_first_phone or begin_recovery>
<deployment id>
<what it is about>
<unix time>
```

Each line ends with a line feed. The signature is ECDSA P-256 over the SHA-256 of that text, as `r`
and `s` in base64, the form that approver devices use. The checker builds the text itself and takes
only the time and the signature from the caller. It refuses a time that is more than 2 minutes old or
more than 30 seconds ahead. The operation names the stage too, and the checker takes it from what is
being done, never from the caller. So no statement passes for another operation or another stage. "What
it is about" makes each good for one use:

- `start_over`: the ID given to `--also-forget`, or the deployment's own ID without one. The deployment
  is gone afterwards, so the statement cannot serve twice.
- `begin_first_phone`: a one-time ID. The helper asks the service for it first, on the control socket, as
  root. It is random, kept in memory, valid for 2 minutes, and grants nothing. Beginning uses it up, and
  it is then the pairing's ID.
- `confirm_first_phone`: that ID, a space, and the SHA-256 in hex of the public key of the phone whose
  check code the owner confirmed. So another phone's key does not pass. The pairing ends with it, done or
  refused.
- `begin_recovery`: a one-time ID, as for `begin_first_phone`. Beginning uses it up, and it is then the ID
  of the new phone's link. It lets a link begin. The recovery key must still sign that link.

For the three about a phone the caller must also be root, and the statement goes over the control socket,
never as an argument of a command, which other users can read. This part builds `start_over` alone, and
tests that a statement with any of the other three names is refused for it. The next part tests that a
begin statement is refused as a confirm, that a confirm for another key is refused, and that each is
refused the second time.

A caller that is root and brings no statement is refused, with a sentence that names the app.

#### Without a helper: `root`

On Linux, and for a person who runs the service by hand, there is no such helper. They prepare the
database with `--administrator root`. Then starting over is a command that only the owner role's user
can run, and only root can become that user. Linking the first phone will need a caller that is root.

**This is weaker, and says so.** No prompt is promised: whatever can use `sudo` without asking passes.
It is acceptable on a host that is dedicated to warden, where no agent runs and nobody else has a
login. That is what the guide asks for. The command, the guide and doctor each say it. Warden does not
forbid it elsewhere: it says what it gives up.

#### What the check is worth

- A process running as the owner, also one that can use a recent `sudo`, cannot start over or link a
  first phone through anything warden offers. It would have to make the owner answer a prompt that
  names the operation.
- It can show a false prompt and ask the owner to type the password. Warden cannot prevent it.
- **It does not hold against root that sets out to attack warden.** Root can read the helper's key,
  change the right, edit the database or replace the programs. No check in the service can hold against
  that. The check closes the short way: one careless or cached approval no longer hands over warden
  through its own commands.

That macOS asks each time with such a right, and offers Touch ID for it, is documented behaviour that
was not tried here. Nor was it tried that a launch daemon can show the prompt at all: it may have no
session for it, and then the app passes an authorization to the helper. Nor was it tried that the prompt
shows the added line with the code, with a password and with Touch ID, when a launch daemon asks. The Mac
app's part must prove all three on a real Mac before it relies on them.

**The stored choice is not changed by a command.** `prepare-database` refuses another value, or a root
shell could switch to `root` first. An installer that lost the helper's key must install anew. It
exports the audit log first. Both commands read the choice before the rights of the service's role are
taken, again once that is committed, where the role is kept out, and in the last look. If it changed in
between, they refuse, and name no command that would go on with what is stored then.

**No other refusal advises a run that accepts whoever is stored by then.** The next `prepare-database`
names the administrator that this run read first, with `--administrator`. Where the run ended before it
read one, or is refused for what another role can do or left there, which may have changed the choice
before, the error says so and asks for the one that the owner chose. `start-over` has no such option: its
word counts only with the key that signed it, and a run without a word only where `root` is stored. So
where it read `root` and that is in doubt, or read nothing, it names `prepare-database` with
`--administrator` as the step before.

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

The service reads the caller's user ID from the kernel for each connection: `root` if it is 0, and
otherwise a `user`. If the ID cannot be read, the connection is closed. Being `root` is not being the
[administrator](#the-administrator).

A socket that is left over is removed only if nothing answers on it. If something does, another
service runs, and this one ends and says so.

#### Requests in this part

HTTP/1.1 with JSON. Every answer has `Cache-Control: no-store`. Errors are `{"error": "…"}`.

| Request | Answer |
|---|---|
| `GET /healthz` | `ok`, from the process alone. It touches neither the database nor a lock, and says nothing of readiness |
| `GET /v1/status` | The state of the service and of the setup |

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
    "had_owner": false, "owner": false, "secret_store": false, "agent": false, "granted": false,
    "next": {"step": "link_phone", "needs": "administrator"}
  },
  "you": "user"
}
```

`service` is `{"state": "waiting", "reason": "database_unreachable", "says": "…"}` while it waits,
and `refused` in the same form. `setup` is `null` while it cannot be read. `instance` is new at each
start, so a caller can tell a restart. A reader ignores fields it does not know. No answer holds a
key, a token, a password or an approval link.

`warden-server standalone status [--json]` asks for it and prints it. It needs only
`WARDEN_CONTROL_SOCKET`. It exits 0 when the service is `running` and its log takes entries, and 1
otherwise.

**The lists come with what they list.** The overall design lets a caller read the agents, the phones
and the live access. None can exist in this part, so the part that brings each one adds its list. The
rules, the history and the waiting requests come with the phone's part, which makes the text that a
phone shows for them.

#### Limits

- 16 connections for users, and 4 more that only root gets, so that a user's process that holds all 16
  does not shut out the helper. It can still fill the kernel's queue in front of them for a while.
- 5 seconds to send the headers. No request of this part reads a body. The first that does takes at
  most 16 KiB.

#### Beginning a change: the rules for later parts

No operation begins anything in this part. Each later part adds its own as
`POST /v1/begin/<operation>`. The first one adds the code for these rules, because code with no
caller would be dead code. The rules are fixed here:

1. **It grants nothing.** It stores a statement that waits. Only a linked phone's signature
   makes it take effect. There are two exceptions, both by rule 2: linking the first phone, and beginning a
   recovery (`begin_recovery`), which needs the recovery key's signature in place of a linked phone's.
2. **Linking the first phone is for the administrator**, by a statement `begin_first_phone` of the helper
   or as root, whichever this warden was prepared for. It exists only in the state `no_owner`, which is
   read again in the transaction that adds the phone. Beginning a recovery is for the administrator in the
   same way, by `begin_recovery`, and takes effect only with the recovery key's signature.
3. **What completes that link needs the administrator too**: the check code comes with a statement
   `confirm_first_phone`. The link is reported complete, to the phone and on the socket, only once the
   [mark](#a-database-that-was-restored) with its entry is on the disk. The same holds for every later
   answer that says that access was ended.
4. **Few at a time.** At most 3 wait, one of each operation, and at most 10 begin in 10 minutes.
   Beyond that the answer is 429 and says when to try again. The administrator's are counted apart,
   so a user's process cannot block the first phone.
5. **A new one never replaces one that waits.** Otherwise a process could swap what the owner is
   reading. The caller or a linked phone may cancel it, or it ends after 10 minutes. The Mac and the
   phone show the same short word for it, so that the owner confirms the one they began.
6. **The service labels where it came from.** The phone shows "from the computer that runs
   warden". The label comes from the socket, never from the caller. Neither does a caller's text
   appear outside a field marked as such.
7. **Audited before it is shown.** The entry has the operation, its ID and the caller's user ID.
   If the log takes no entry, nothing begins. Refusals are counted through `audit_throttle`, so
   they cannot fill the log.
8. **Only while the service runs**, and only with an owner, except for linking the first phone and for
   `begin_recovery`, which also begins in the state `owner_lost`.

### Commands in this mode

A command run on the host still must not give access: a phone does.

- **Refused**, naming the mode: `init-database`, `stage-catalog`, `enroll`, `agent add`,
  `agent add-device`, `agent set-key`, `delegate add`, `delegate configure`, `launcher configure`,
  `launcher from-delegate`, `audit import`. So are `issuer files`, which reads Connect, and
  `healthcheck`, which asks the agent API: it names `standalone status`.
- **Work**, finding the deployment in the database: every `list`, `show`, `remove` and `revoke`,
  `audit verify`, `audit export`, `audit accept`, `doctor`. Those that read or end access work on an
  older schema too, as today. **On a newer one they are refused, as today**: the program does not know
  its tables. The error says that the database is newer, and to use the newer program, which the update
  brought. `look_for_a_command()` tells which it is. As `look()` does, it reads the version by the schema's
  full name, on a connection of its own, and does not go through `store::connect`, which shows no table of
  a version that it does not know.
- `seal-policy`, `relay-key` and `receipt-key` need no setting and stay as they are.

**Who runs a command that works decides what is checked first**, before any table is found by name:

- **The owner of the database**, which `audit accept` needs. Code of another role would run with the
  owner's rights. These commands run beside the service, to end access at once, so they do not keep its
  role out. They refuse if another role that is no superuser owns anything in the database, may add code
  to warden's schemas, or may pass on a right there, or if a table of warden's has a trigger that warden
  does not make. Before that they wait up to 10 seconds for the transactions that were open. Then what
  they find is all there is, and the sessions that stay can add nothing.
- **A superuser, or a member of the owner, that is not the owner itself** is refused. The checks take who
  runs them for the owner of everything, so they would name the real owner's objects as another role's,
  and a table that `audit accept` makes would belong to the wrong role.
- **The service's role** is not checked, as nothing runs with more than its own rights. So it can still
  end access when the owner's command refuses.

`audit accept` and doctor also check that no role that may connect can change the log, directly or through
a role that it can become with `SET ROLE` or by a membership that it can give itself. `audit accept` does
so before it changes anything and once more after it accepted a log, as it makes a table of the log.
Superusers, and roles that can become the owner, are trusted and left out. The service's role never is:
it may be a member of no role, PostgreSQL's own included, as `prepare-database` requires of it.

Refusing is a matter of consistency, not a boundary. Whoever is root can write to the database.
`approver-device remove` says, when it removed the last phone, that only the recovery key or starting
over links another.

**Doctor** reports, in this mode: the settings, the state directory, the keys and the mark, the control
socket's mode and whether it answers, the database, its directory and its role, the audit log, who the
administrator is and what that gives up, and the setup with each fact. It fails if the service and the
database run as the same user, and if the service's role is kept out of the database. A step that is
not done is `could not check` with what to do. It is not a failure: a new warden is not broken.

### What is audited

| Entry | When | Holds |
|---|---|---|
| `service_keys_made` | The first start | Both fingerprints |
| `start_refused` | A start ends in `refused`, or a running service ends because its database was restored or its mark was lost, and the log takes entries | The code |
| `started_over` | `start-over` | The old ID, the counts, an ID also forgotten, and whether a helper vouched |
| `former_secrets_removing` | The start after it, before the deletion | The old ID |

### A service that starts suspended

An unprivileged local user can make a system job start suspended
([prototype](../../design/standalone-prototypes/service-install.md)). A suspended service cannot
help itself. The rules for the watcher, which is the Mac app's part:

- **It acts on the process's own state only.** It resumes a process that the system lists as stopped,
  and starts one that is absent.
- **No answer on the socket is a hint, never a reason to restart.** A process of the owner can fill the
  kernel's queue, and then everybody is refused, root included. Restarting then would give an attacker
  what they lack: a start to suspend. The watcher tells the app, and looks at the process again.
- `GET /healthz` answers from the process alone. `instance` tells that a restart really happened.
- `waiting` and `refused` are alive.

### What the installer has to do

For the Mac app's part, and for the guide of a person on Linux:

1. Make the service's user, the database's user and the control group.
2. Make the state directory (`0700`, the service's), the control directory (`0750`, the
   service's, with the control group) and the database's socket directory (`0750`, the database's
   user, with the service's group). Every directory above them belongs to root, and nobody else can
   write to it.
3. Make the cluster, its two roles, its database and the mapping. Run PostgreSQL.
4. On a Mac: install the helper, its four rights and its key.
5. Run `prepare-database` as the database's user, at each install and update, after a dump. Follow the
   [rule for restoring it](#an-update).
6. Start the service with `WARDEN_MODE`, `WARDEN_STATE_DIR`, `WARDEN_CONTROL_SOCKET`,
   `WARDEN_DATABASE_UID`, `PGHOST`, `PGUSER` and `PGDATABASE`.
7. To start over: ask the administrator, stop the service, run `start-over`, start the service, and
   wait for `running`.

### What does not change

- **The deployments of today.** With `WARDEN_MODE` unset, the same settings are required, the same
  listeners exist and the same answers come. No migration is added to the shared series. The
  tests of today are not edited. One exception, which the changelog names: a stray `WARDEN_MODE`,
  `WARDEN_STATE_DIR`, `WARDEN_CONTROL_SOCKET` or `WARDEN_DATABASE_UID` was a warning, and now stops the
  start. A hosted command also asks whether the database has the schema `warden_standalone`, which none of
  today has.
- **The demo**, the identity source, the agent API, the Docker image, the Linux packages and the
  release workflow. `warden-server` for macOS is built and tested by bead `warden-t6ea.5` and
  released by the Mac app's part, `warden-t6ea.14`.

## The threat model

`docs/threat-model.md` gains "Standalone mode", with this outline:

1. **What is on one machine:** the service, its database, its keys, the agents and the owner's
   session. Three users keep them apart, and root is above all of them.
2. **Nothing listens but the control socket** in this version, so nothing is handed out to anyone. A
   local process can take a port that an agent was configured for and hear its signed requests. No
   warden accepts them, and no credential comes back through it.
3. **The control channel** grants nothing. A process running as the owner reads the state of the setup,
   which includes that no phone is linked yet. It can use up the places of users and so hide the status
   from the app.
4. **A first phone** can be linked only to a warden that never had an owner. After the last phone is
   gone, only the recovery key or starting over helps.
5. **What "administrator" means**, with a helper and without, and that neither holds against root, as
   [above](#what-the-check-is-worth).
6. **The database on the same host.** The service trusts a socket directory only of the user that root
   named. The service's role cannot change the schema or the log. The database's user can, and root
   can. The log has no witness elsewhere: [export it](../../deployment.md#archive-the-audit-log).
7. **Going back to an older database** would revive what was ended since. The service refuses one that is
   older than its mark. It cannot see what was ended after the mark, nor a restore of the state directory
   and the database together: [what stays unsolved](#a-database-that-was-restored).
8. **Starting over** needs the administrator, keeps the log, and leaves the old token on the disk until
   the next start.
9. **Keeping it running** is not promised against a local user, who can make it start suspended.
10. **Backups of the computer** hold the keys, and later the token. Whoever can read a backup has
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

Made after the security review, open to override:

- "The administrator" is a fresh system prompt each time, vouched for by a root helper. Without a
  helper it is root, on a host dedicated to warden. The other option was root everywhere.
- Once the last phone is gone, only the recovery key or starting over links another. The other option
  was that the administrator links a new phone to the warden as it is.
- Nothing is handed out on this computer until the listener with the pinned key exists. The other
  option was plain loopback, with the risk stated.
- A database older than the service last saw is refused. The other option was a rule for whoever
  restores, and nothing that checks it.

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
- The agent API does not listen at all in this part, rather than listen and refuse.
- The local-files backend comes back with the first listener for agents. Connect and the relay do not.
- No release has the mode until all of this part is merged.
- No code for beginning a change until the first operation exists. Its rules are fixed here.

## Left to the builder

- The exact sentences, within the rule that none names a path, a user or a database.
- How `policy/local/files.rs` is shared with the state directory's code.
- The split of files, within the plan's limits on their size.
