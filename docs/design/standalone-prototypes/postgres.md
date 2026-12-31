# Prototype: PostgreSQL carried in the Mac app

The question: can the app carry PostgreSQL, and what do its size, its start time and a major
version change cost?

**It can.** A build from the official source, cut down to what warden uses, takes 15.4 MB on
disk and 5.2 MB compressed. It links only system libraries, runs from any directory and starts
in 0.13 s. The pass marks were 60 MB and 3 s.

Run on 2026-12-31 on macOS 27.3, Apple silicon, as an ordinary user, with PostgreSQL 18.7 and
17.12. **A user of its own, launchd, a reboot and Developer ID signatures were not tested
here.** The [service install](service-install.md) prototype tested the first three with a
stand-in database.

## Where the programs come from

| Source | Licence | Runs from any directory | Libraries outside the system | Signature | Obtaining it |
|---|---|---|---|---|---|
| **Built from source (chosen)** | PostgreSQL's: use and redistribution with the notice | Yes, after rewriting one library path | None but its own libpq | None: we sign it | Pinned version and checksum. Two builds on one machine were identical byte for byte |
| Postgres.app 2.9.7 (18) | PostgreSQL's for the app. The bundled libraries have their own | Yes (`@loader_path`) | ICU, OpenSSL, libxml2, lz4, zstd, carried beside it | Developer ID, hardened runtime. Can be signed again | 123 MB disk image, 405 MB installed for one major version |
| EDB's binary archive (18.0) | No licence file at the top of the archive. Redistribution terms not established | Yes (`@loader_path`) | ICU, OpenSSL, libxml2, lz4, zstd, krb5, zlib | Developer ID, hardened runtime. Can be signed again | 356 MB archive, about 1 GB unpacked, mostly pgAdmin |
| zonky embedded-postgres-binaries 18.7.0 | Apache-2.0 for the packaging | Yes (`@rpath`) | As EDB, plus libedit, iconv, uuid | EDB's, universal | Maven Central, pinned. Repackaged by a third party |
| Homebrew bottle 18.7 | PostgreSQL's | No: absolute Homebrew paths | ICU, OpenSSL, krb5, lz4, zstd, gettext | Ad hoc | Moves with Homebrew. Not usable |

A source build has no third party's programs to trust, nothing to carry beside it, the
smallest size and clear terms. Its cost: the release compiles it, about 40 s per major version
on 36 cores and longer on a CI runner, and warden follows PostgreSQL's security releases itself.

The build is `configure --without-icu --without-readline` for arm64 with a deployment target of
14.0. `PATH` holds system directories only, so that no package manager's library is picked up. It
uses the system's bison, flex and perl. ICU is not needed: warden uses UTF-8 with C collation.

## What is carried

| Part | Contents | Size |
|---|---|---|
| Needed to run | `postgres`, `initdb`, `pg_ctl`, `libpq.5.dylib`, `plpgsql.dylib`, `dict_snowball.dylib`, catalog SQL, `postgres.bki`, samples, time zones, stop-word lists | 14 MB, 4.4 MB with gzip |
| Added for upgrades and maintenance | `psql`, `pg_dump`, `pg_dumpall`, `pg_restore`, `pg_upgrade`, `pg_resetwal`, `pg_controldata`, `vacuumdb` | 15.4 MB in all, 5.2 MB with gzip, 3.4 MB with xz |
| Two major versions, during an upgrade release | The same, twice | About 31 MB, 10 MB with gzip |

`postgres` alone is 8.6 MB and the time zones 2.4 MB. The only extension warden's migrations need
is `plpgsql`. The character-set conversion libraries are left out: server and clients use UTF-8.
The PostgreSQL copyright notice must be added to the app.

## The cluster

- It listens on a Unix socket only (`listen_addresses = ''`). No TCP listener was found.
- UTF-8, C collation and character type, data checksums on.
- Peer authentication, with a map from the macOS user to a schema owner role and a service role.
- `init-database`, the two catalog migrations and the grants of the
  [database guide](../../postgres.md) were applied. The service role was refused a delete on the
  audit log.
- 335 broker tests (audit, deployment and store) passed against it, and the demo started.
- It runs with an empty environment and from a path with spaces and accents. A data directory
  made by one copy starts with a copy in another place.

| Measure | Time |
|---|---|
| `initdb`, first run | 0.6 s |
| First start | 0.13 s |
| Later start to accepting connections (3 runs) | 0.12 to 0.13 s |
| Clean stop, fast mode | 0.12 to 0.2 s |
| Start after `kill -9`, 78 MB of log to replay | 0.33 s |

These are with a warm file cache. A start after a reboot, and Gatekeeper's first check of the
programs, were not measured.

Idle, it uses 16 MB of memory in 6 processes, with `shared_buffers=16MB`, `max_connections=20`,
`io_method=sync`, one autovacuum worker, `wal_level=minimal` and no parallel workers. The default
`io_method` adds 3 processes. A new data directory takes about 65 MB, mostly write-ahead log.

## Changing the major version

A new major version cannot read the old one's files, so both ways below need the old server. A
release that changes the major version carries both, or at least the old `postgres`, `pg_ctl`,
libraries and share files. People skip releases, so each old major version is carried for as long
as someone may still be on it.

Tested from 17.12 to 18.7, with 500,000 filler rows and a dump of 1.5 MB. From 16 to 17 was not
tested.

| Way | Time | Notes |
|---|---|---|
| `pg_upgrade --copy` | 3.1 s, plus 0.6 s for `initdb` | Needs both `bin` directories, `vacuumdb` in the new one, the same checksum setting and superuser name, and the old `pg_hba.conf` and `pg_ident.conf` copied to the new cluster |
| `pg_upgrade --clone` | 2.5 s, plus 0.5 s for `initdb` | The same. Uses APFS clones |
| Dump and restore | About 2 s in all | The new `pg_dump` reads the old server while it runs. Roles and database grants survived |

**Dump and restore is the better way.** It is simpler, the database is small, and the old
directory stays untouched to go back to. The order: stop the broker, start the old server, dump,
`initdb` a new directory, restore, check the audit chain and the schema version, switch, and keep
the old directory until the next successful start. Neither way carries the configuration files
over, so they have to be written again. Checking a real audit chain after a restore was not
tested.

## Crashes, double starts and stopping

- After `kill -9` of the main process its children exit at once and the lock file stays. The next
  start recovers, and no committed row was lost.
- Of two starts at once, one succeeds. The other fails with `lock file "postmaster.pid" already
  exists`, as does a start while the cluster runs.
- **A stale lock file can block the start.** If the process number in `postmaster.pid` now belongs
  to another live process of the same user, PostgreSQL refuses to start with that same message.
  This can happen after a reboot. Whatever starts PostgreSQL has to take an exclusive lock of its
  own, then check by its program's path whether the process named in the file is a `postgres`. Only
  if it is not may it remove the file, and never without looking.
- **launchd stops a daemon with SIGTERM, which PostgreSQL takes as "wait for every client to
  leave".** Close the broker's connections first and stop with SIGINT, the fast mode, within
  launchd's time limit.

## What running it involves

- **A user of its own changes who does what.** `initdb` and `pg_ctl` must run as that user, so the
  service cannot run them. `postgres` and `initdb` refuse to run as root. The data directory must
  belong to that user with mode 0700 or 0750: 0755 is refused. The socket needs
  `unix_socket_group` and mode 0770, in a directory of mode 0750.
- **Migrations must not run in the service.** If one process can act as both the schema owner and
  the service role, the audit log is protected from the broker's ordinary SQL, and not from a
  broker that was taken over. Migrations belong in a short step of their own, under another user.
- **New code is needed.** `init-database` creates a fresh schema. The catalog's files, the later
  migrations and the grants are applied by hand today. Standalone mode has to apply all of them, in
  order and repeatably.
- **All programs and libraries need the same Developer ID team.** With ad hoc signatures and the
  hardened runtime, loading `libpq` is refused.
- **The socket's path is limited to 103 bytes.** Keep its directory short.
- **PostgreSQL's minor releases, several a year, become app updates.** The version and the source's
  checksum are pinned in the repository.

## Not tested

- Developer ID signatures and notarization.
- launchd, a second macOS user, and a reboot, with the real PostgreSQL.
- macOS older than 27.3. Intel or universal builds.
- The broker serving requests as the service role under these grants, `warden-server doctor`, and
  the full test suite.
