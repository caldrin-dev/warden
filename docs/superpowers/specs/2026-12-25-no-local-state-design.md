# Run the broker with no local state

Bead: `warden-etl7`. Status: approved by the maintainer on 2026-12-25,
without an outside witness.

## Intent

PostgreSQL holds the broker's state, and the scheduler supplies its secrets. The
broker still needs a private writable volume for four files, which mostly date from
SQLite. Two stores must be backed up, restored and reconciled together, and a large
part of the audit code exists only to detect that they disagree. The goal is one
store and no writable volume.
(owner's decision)

## Goals

- `warden-server serve` starts with a read-only root filesystem and no data volume.
- Giving access and its audit entry commit together or not at all.
- Ending access never depends on the audit chain, as today.
- An existing chain moves over whole and still verifies from entry 1.

## Non-goals

- Running two brokers at once. One broker per deployment stays the rule.
- Pruning or archiving old entries. Track separately.
- Raising an alarm when a database administrator rewrites the whole chain. (owner's decision)
- Moving 1Password Connect's own files, or changing where PostgreSQL runs.
- The files of the local secret backend, which are its input and not broker state.

Anti-goal: a compatibility mode that keeps the file log as an option.

## Approaches

1. **Everything in PostgreSQL.** Chosen. A full rewrite of the chain shows only
   against old database backups or an export. (owner's decision)
2. The same with a fingerprint of the chain kept in a scheduler variable, a locked
   bucket or on another machine. Rejected: more to run than the alarm is worth here. It
   can be added later without changing the log. (owner's decision)
3. Move only the marker and audience. The volume and the reconciliation stay. Rejected.

## Design

### Deployment marker

- `WARDEN_DEPLOYMENT` replaces `WARDEN_DB_PATH`. Its value is the marker's content,
  `<schema>:<id>`, and is not secret. The same parsing and the per-connection identity
  check in `store.rs` stay.
- `warden-server init-database` prints the value instead of writing a file.
- The marker's file lock goes. The PostgreSQL session lock in `BrokerLease` remains.
  PostgreSQL can release it up to 4 s before the old process notices (1 s between
  pings, 3 s ping timeout). A broker that takes the lock therefore waits 5 s, checks that it
  still holds it, and only then opens listeners or sends anything. **[call]**
- After a failover, the lock proves nothing about a broker still connected to the old
  primary. The documented fencing of the old primary stays required.

### Audience

- `broker_identity.audience` is the only copy, and `init-database` generates it. The
  first start still pins the catalog, so `check_binding` tests for a missing catalog
  instead of a missing audience, and the table's constraint that both are set together goes.
- Its value never changes in a migration: signed agents pin it.

### Relay host key

- `WARDEN_RELAY_HOST_KEY_FILE` replaces `WARDEN_RELAY_HOST_KEY_PATH`: a read-only secret
  file, required when the relay is on. It has the same ownership and mode checks as other
  secret files, with a reader that accepts the key's several lines. There is no
  variable holding the key itself. Symbolic links to it are followed, because Kubernetes
  mounts secrets as links, and the file that was opened is checked: a regular file, owned by
  warden's user or root, not writable by its group and not accessible to others.
- The broker never generates it. `warden-server relay-key` prints a new one for the
  operator to store. An existing key is carried over unchanged. **[call]**

### Audit log

A table, one row per entry:

```sql
CREATE TABLE audit_entries (
    seq  BIGINT PRIMARY KEY CHECK (seq > 0),
    hash TEXT NOT NULL CHECK (hash ~ '^[a-f0-9]{64}$'),
    line TEXT NOT NULL
);
```

- `line` is today's canonical JSON line without its newline. The hash rule, event
  format and 16 MiB limit do not change, so old entries verify byte for byte.
- The service role has SELECT and INSERT only. The documented grant on all tables is
  followed by an explicit REVOKE of UPDATE, DELETE and TRUNCATE. Doctor fails if the
  role has any of them or owns the table.
- `audit_head` stays, updated in the same transaction. It catches rows lost by accident
  or a partial restore. It is no defence against a database administrator.
- An append runs under the write lock that `requests::begin` takes: read the last row,
  compare it with `audit_head`, compute the hash, insert. There is one lock, so no new lock
  order. `begin` gains a 5 s `lock_timeout`, which the threat model promises and
  the code lacks.
- Changes that give access append in their own transaction, so "did not take effect"
  entries go. This restructures flows that write the entry separately today:
  bearer agent creation, delegate policy, approval and use, and request approval.
- Actions outside the database keep their order: a proxied call, relay session,
  release step or signature commits its start entry, then acts, then records its
  end. A certificate leaves the broker only after its approval commits.
- **Ending access** first tries to append in its transaction, inside a savepoint. If the
  chain cannot take the entry (broken chain, unusable clock, oversized entry), the
  change still commits, with its entry in `unwritten_audit`. Only a database that cannot commit
  stops a revocation, as today. **[call]**
- `unwritten_audit` therefore stays, as the exception and not the normal path. The trigger that
  ends an agent's rules when its key changes also keeps writing there. The broker moves
  a waiting entry to the chain in one transaction, so claims, their 5-minute hold and
  duplicates go. A late entry is followed by the same `error` note as today, so the event format does not
  change.
- An entry about something that already happened, which cannot be stored because the
  database is down, waits in memory (1000 entries) and is in the server log. Past
  the limit a counted summary replaces entries. A crash loses the queue. **[call]**
- The broker sets `synchronous_commit = on` for its sessions, unless the server's setting is
  stricter, and refuses to start if `fsync` is off. An entry is then on the
  primary's disk before the action it allows.
- Startup, doctor and `audit verify` stream the whole chain. A running broker repeats that
  daily without the write lock. On a broken chain, at start or later, the broker serves only what
  ends access, plus the owner's pages, and notifies the owner. Entries wait in
  `unwritten_audit`, so nothing new is added to a tampered history. Today such a
  broker does not start. **[call]**
- Recovery is offline and needs the schema owner: `warden-server audit accept --last-entry N`
  copies the damaged rows to an archive table, empties `audit_entries` (which keeps its
  grants), and starts a new chain whose first entry,
  `audit_log_accepted`, names the old last entry. Restoring a whole old database, which could revive
  revoked grants, is not required.
- `warden-server audit export` writes the chain as JSON lines, and `audit verify --from FILE`
  checks such a file offline.

### Settings that go away

`WARDEN_DB_PATH`, `WARDEN_AUDIT_PATH`, `WARDEN_AUDIENCE_PATH` and
`WARDEN_RELAY_HOST_KEY_PATH`. The broker refuses to start while one is set and names its
replacement. Ignoring them could hide a half-finished migration. **[call]**

## Migration

Offline, with the broker stopped:

1. Back up PostgreSQL and the volume, and run the old `audit verify`.
2. As schema owner, apply the migration that creates `audit_entries` and its grants.
3. `warden-server audit import FILE`, as schema owner, in one transaction. It refuses a non-empty table, a chain that does not
   verify, or one that lacks the entry in `audit_head`. It leaves entries waiting in
   `unwritten_audit`, which the broker writes after the imported chain. It prints the count and last hash, compared with step 1.
4. As schema owner, apply the migration that removes the claim columns from
   `unwritten_audit` and the constraint on `broker_identity`. It refuses to run unless
   `audit_entries` ends with the stored head.
5. Set `WARDEN_DEPLOYMENT` from the marker, confirm the audience file equals
   `broker_identity.audience`, and supply the relay key if used.
6. Start with traffic closed, run doctor, then open.

Rollback before the first start restores the old configuration and the backup. After
it, restore the PostgreSQL backup and the volume together. Keep the old volume
read-only until the rollback window closes.

## Risks

- **An audit entry now needs the database.** Nothing can be granted without it
  today either. What is lost is the durable record of refusals and session ends
  during an outage, if the broker also crashes.
- **A database restore rolls the audit log back too.** State and history stay
  consistent, but nothing reports the missing entries. A failover to an
  asynchronous replica can lose the last commits in the same way, including the start
  entry of a call that was made. This is accepted; today a lost host loses the file too.
- **Revocations share one lock with every audit append.** Appends are short, and the
  5 s limit makes a stuck writer an error instead of a hang. The rehearsal measures
  revocation latency with proxied calls at their limits.
- **Growth moves to the shared database.** The per-source bounds stay. Doctor reports
  the table's size.
- **The threat model changes.** A database administrator could previously not touch the audit
  file. Now one can rewrite the chain, and only a backup or export shows it. `docs/threat-model.md`, `docs/assurance-case.md` and
  `docs/security-assessment.md` must state the new boundary in the same release.

## Delivery

In this order, as split in the plan
(`docs/superpowers/plans/2026-12-25-no-local-state.md`). A release is possible only after
the last one.

1. Audit table, transactional appends, import, export and verification.
2. Deployment, audience and relay key settings; lease wait; removal of file handling.
3. Doctor, demo, container, systemd and documentation; a serving test with a read-only
   filesystem and no volume; an upgrade rehearsal from the previous release.

Then release, rehearse on a restored copy, and upgrade the running broker.

## Builder check

An independent review against the code found the trigger, the revocation fallback, the
recovery path, commit durability, the multi-line relay key and the missing lock
timeout. The sections above answer each.

## Left to the builder

Module split, exact error texts, the queue's internals and test layout, within
`AGENTS.md`. The existing failure tests for the file are replaced by tests of the
same promise against PostgreSQL, not deleted without a counterpart.
