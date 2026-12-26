# Broker without local state: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `warden-server serve` runs with PostgreSQL and read-only secret files, and no writable volume.

**Architecture:** The hash-chained audit log becomes the table `audit_entries`, appended under the write lock that state changes already take. First the storage changes behind the existing `append` API, then changes and entries join one transaction, then the remaining files become settings.

**Tech stack:** Rust, sqlx, PostgreSQL 16+, nextest through `scripts/postgres-test.sh`.

**Spec:** `docs/superpowers/specs/2026-12-25-no-local-state-design.md`. Read it with this plan; it wins where they differ.

## Global constraints

- `AGENTS.md` holds: fail closed, no secrets in errors or logs, no dead code, no `TODO`, no `unwrap`/`expect`/`panic!` outside tests, files under about 800 lines, changelog line and docs in the same pull request.
- Canonical line format, hash rule, `GENESIS` and `MAX_LINE_BYTES` (16 MiB) do not change.
- One lock: `pg_advisory_xact_lock(hashtextextended(current_schema(), 0))`, taken by `requests::begin`, with `lock_timeout` 5 s.
- Ending access commits even when the chain takes no entry.
- Never edit a released SQL file in `crates/broker/postgres`; add `0008` and `0009`.
- A test of a file promise is replaced by a test of the same promise in PostgreSQL. A pull request lists each removed test with its counterpart, or why the failure cannot exist any more.
- Nothing merges to `main` before 0.34.0 is released.

## Review focus

- A revocation while the chain is broken commits, and its entry waits (task 2).
- Two processes append at once, the broker and `agent revoke`: one unbroken chain (task 1).
- The service role lacks INSERT on `audit_entries`: access is refused, revocation works, doctor names the grant (tasks 2 and 4).
- An import is interrupted or run twice: nothing partial, and the second run is refused (task 1).
- A start with one old variable still set is refused, naming its replacement (task 3).

## Task 1: Audit chain in PostgreSQL (`warden-etl7.1`)

**Files:** create `crates/broker/postgres/0008_audit_entries.sql`, `crates/broker/src/audit/file.rs` (read-only verification of a JSONL chain), `crates/broker/src/audit/import.rs`; rewrite `audit.rs`, `audit/{open,check,accept,known,error}.rs`; delete `audit/tail.rs`; modify `store.rs`, `server_cli.rs`, `main.rs`, `doctor/audit_log.rs`, `testkit/audit.rs`, `testkit/broker*`, `crates/demo/src/lib.rs`, `requests/transition.rs` (`begin`).

**Produces:**

```rust
impl AuditLog {
    /// Verifies the chain. A chain that does not verify still opens, but refuses every append.
    pub async fn open(pool: &PgPool) -> Result<Self, AuditError>;
    pub async fn append(&self, event: AuditEvent) -> Result<(), AuditError>;
    /// Appends in the caller's transaction, which must come from `requests::begin`.
    pub(crate) async fn append_in(&self, tx: &mut Transaction<'static, Postgres>, event: &AuditEvent) -> Result<(), AuditError>;
    /// Verifies the whole chain again, without the write lock.
    pub(crate) async fn check(&self) -> Result<(), AuditError>;
    pub async fn accept(pool: &PgPool, last_entry: u64) -> Result<(), AuditError>;
}
pub async fn verify(pool: &PgPool) -> Result<KnownEntry, AuditError>;
pub fn verify_file(path: &Path) -> Result<KnownEntry, AuditError>;
pub async fn import(pool: &PgPool, path: &Path) -> Result<KnownEntry, AuditError>;
pub async fn export(pool: &PgPool, out: &mut (impl AsyncWrite + Unpin)) -> Result<KnownEntry, AuditError>;
```

- [ ] Write `0008`: the spec's `audit_entries`, with no grants in the file. `initialize` runs it after `0007`.
- [ ] Failing tests in `tests/it/audit.rs`: entries read back byte for byte; an edited line, edited hash, deleted middle row, deleted last row and swapped rows are each refused by `verify`; an entry over the limit is refused with nothing written; two `AuditLog`s on two pools appending 100 entries each leave one chain of 200.
- [ ] Implement. `append` is `begin`, `append_in`, commit, on its own task so that dropping the caller does not lose the outcome. `append_in` compares the last row with `audit_head`, inserts, and moves `audit_head`. An unusable clock is still `AuditError::Clock`.
- [ ] Verification streams rows in `seq` order in one repeatable-read snapshot and holds one line at a time. Compare the end with `audit_head` in the same snapshot.
- [ ] Sessions set `synchronous_commit` to `on` unless it is `remote_apply`; opening refuses `fsync = off`. Test the first by reading the setting on a pooled connection whose role default is `off`.
- [ ] Failing tests, then `import`: a file written by the previous format imports with the same last number and hash; a non-empty table, a broken file, an unterminated last line and a file without the stored head are refused and leave the table empty; a waiting `unwritten_audit` row is left and written after the imported chain.
- [ ] `export` then `verify_file` round-trips to identical bytes.
- [ ] `accept`: refuses a number other than `audit_head`'s, copies the rows to `audit_entries_archive_<unix time>`, empties the table and writes `audit_log_accepted` as entry 1 with the old number and hash, in one transaction. Without `--last-entry` the command only reports, as today. If the chain verifies there is nothing to accept.
- [ ] Commands: `audit verify [--from FILE]`, `audit import FILE`, `audit export`, `audit accept [--last-entry N]`. Remove `WARDEN_AUDIT_PATH` from the configuration.
- [ ] A running broker calls `check` at start and every 24 h. Between them, each 15 s sweep compares only the last row with `audit_head`. The owner notices for `refused` and `unavailable` keep their limits. The server starts on a refused chain, and tells the owner.
- [ ] Run `bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked`, then the same for `warden-cli` and `warden-demo` (check the names in their `Cargo.toml`), and `scripts/gate.sh lint`.

## Task 2: Changes and entries in one transaction (`warden-etl7.7`)

**Files:** modify `requests/{transition,revocation,decide,insert,pending,automatic,device_read,release_outcome}.rs`, `requests/automatic/issue.rs`, `agents.rs`, `approval/passkeys.rs`, `delegate/{mod,limit,requests}.rs`, `operation.rs`, `audit_throttle.rs`; create `crates/broker/postgres/0009_audit_cutover.sql`, `requests/late_entries.rs`.

**Consumes:** `AuditLog::append_in`.

**Produces:**

```rust
/// Appends `events` in `tx` and commits. For a change that gives access.
pub(crate) async fn commit_recorded(audit: &AuditLog, tx: Transaction<'static, Postgres>, events: Vec<AuditEvent>) -> Result<(), RequestError>;
/// The same for a change that ends access: an entry the chain refuses goes to `unwritten_audit`.
pub(crate) async fn commit_ending(audit: &AuditLog, tx: Transaction<'static, Postgres>, events: Vec<AuditEvent>, now: i64) -> Result<AuditOutcome, RequestError>;
/// For something that already happened: appends, or queues in memory while the database is down.
pub(crate) async fn append_late(&self, event: AuditEvent);
```

- [ ] Failing tests: for each change that gives access (request, approval, agent added, key changed, passkey enrolled and removed, enrollment code, rule saved, delegate approval), a refused append leaves the state unchanged, and a refused commit leaves no entry.
- [ ] Failing tests: revoke, deny, cancel, expire and agent revoke each commit with a broken chain, with a missing INSERT grant and with an unusable clock; the entry is in `unwritten_audit` and the grants page warns.
- [ ] Implement `commit_recorded`, and remove `record`, `note_if_not_applied` and their call sites. Keep the start entry of proxied calls, relay sessions, release steps and signatures as a commit of its own before the action.
- [ ] Implement `commit_ending` with a savepoint around each append.
- [ ] Moving a waiting entry: lock, append, add the late note after 60 s, delete the row, in one transaction. Remove claims. An entry that can never be written stays and does not hold up those after it.
- [ ] `append_late`: 1000 entries, then one counted summary; the server log gets each entry when it is queued. Stored in order once the database answers, each with the late note.
- [ ] `0009`: drop `claim` and `claimed_at` from `unwritten_audit`; raise an exception unless the last `audit_entries` row equals `audit_head` (both absent is a fresh install). Test the refusal.
- [ ] Rewrite the threat model's "What the audit log can miss" for the new behaviour, in this pull request.
- [ ] Run the checks of task 1.

## Task 3: No marker, audience or relay key file (`warden-etl7.3`)

**Files:** modify `store.rs`, `config.rs`, `config/{sources,warnings}.rs`, `main.rs`, `main/startup.rs`, `server_cli.rs`, `doctor/*`, `relay/host_key.rs`, `testkit/*`, `crates/demo/src/lib.rs`, `scripts/migrate_postgres.py`; `0009` also drops the constraint tying `audience` to `catalog`; delete `audience.rs` file handling and the parts of `private_files.rs` left unused (the local backend still uses some).

**Produces:** `store::Deployment { schema, id }`, parsed from `WARDEN_DEPLOYMENT`; `store::open_existing(&Deployment)`, `store::open_read_only(&Deployment)`, `store::initialize() -> Result<(PgPool, Deployment)>`; `store::audience(&PgPool) -> Result<Audience>`; `host_key::load(&Path)`, `host_key::generate()`.

- [ ] Failing tests: malformed, wrong-schema and mismatched deployments are refused; each of the four old variables stops the start and doctor with an error naming its replacement; a relay without a key file is refused; an existing multi-line OpenSSH key loads with the same fingerprint; a group-writable or linked key file is refused.
- [ ] `init-database` prints `WARDEN_DEPLOYMENT=<schema>:<id>` and stores a random audience. `check_binding` pins the catalog on first start when `catalog` is null.
- [ ] `relay-key` prints a new key to standard output and its fingerprint to standard error.
- [ ] `BrokerLease::claim`: after the lock is held wait 5 s, ping the lock's session, then go on. Test with `tokio::time` paused, and that a second broker is refused.
- [ ] Remove the data directory checks. Keep the local backend's own.
- [ ] Run the checks of task 1, and `scripts/test_migrate_postgres.py` as `docs/building.md` says.

## Task 4: Proof, doctor and documentation (`warden-etl7.4`)

**Files:** `doctor/*`, `Dockerfile`, `docs/{deployment,deployment-systemd,postgres,configuration,upgrading,design,threat-model,assurance-case,security-assessment,agent-usage}.md`, `README.md`, `site/index.html`, `CHANGELOG.md`, `scripts/`.

- [ ] Doctor fails when the service role owns `audit_entries`, lacks SELECT or INSERT, or has UPDATE, DELETE or TRUNCATE. It reports the table's size. Test each.
- [ ] A serving test runs the image with a read-only root, no volume and no `/data`, then makes a request, approves, revokes, restarts and verifies the chain.
- [ ] An upgrade test starts from a 0.34.0 database, audit file, marker and audience, follows the documented steps and compares the last number and hash.
- [ ] Measure revocation latency with proxied calls at their limits, and put the figure in the pull request.
- [ ] Documentation: one backup (PostgreSQL and the secrets), the migration of the spec with exact SQL and grants, rollback, recovery from a refused chain, and the changed trust in database administrators.
- [ ] Run `scripts/gate.sh`.

## Then (`warden-etl7.5`)

Check that Object Lock is live on the database backup bucket. Release, rehearse the migration on a restored copy, and upgrade the running broker. Move the remaining secret files to scheduler secrets, and remove the volume.
