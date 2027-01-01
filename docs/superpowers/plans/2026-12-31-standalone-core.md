# Standalone core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `WARDEN_MODE=standalone` runs `warden-server` with no owner, no secret store and no notifier: it says what is missing on a local control socket, listens nowhere else, and has one command that prepares its database and one that starts over.

**Architecture:** Hosted code is not touched but to refuse the mode. A new library module `standalone` holds the control socket, the start sequence, the keys and the setup facts. Two commands run as the schema owner. The audit log and the lease are today's.

**Tech Stack:** Rust (workspace toolchain), `axum` and `hyper` on a Tokio Unix listener, `sqlx` on PostgreSQL 16+, `rustix`, `ssh-key`, `p256`, `aws-lc-rs`, `reqwest` (its `unix_socket`), `cargo nextest`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-31-standalone-core-design.md`. Read it first, whole. Where this plan and the spec differ, the spec wins: stop and say so.

## Global Constraints

From the plan of the whole, which bind here:

- Existing deployments do not change: unset mode means today's behaviour, and nothing falls through to standalone mode.
- Fail closed. When state is unreadable or ambiguous, refuse and audit.
- No secret in a log, an error, a file in clear or a subagent's report. The 1Password token and the recovery key are never displayed.
- One storage engine (PostgreSQL), one broker. No embedded store, no second product.
- Public repository: generic names only in code, tests, docs and commits. No AI attribution.
- Every merged change passes `scripts/gate.sh`, is signed and signed off, and updates `CHANGELOG.md` and the docs it touches, the threat model included.

"A file in clear" means a copy outside the service's own directory. The two key files that the spec describes are the exception it makes: mode `0600`, in a directory `0700`.

For this plan:

- **No release has the mode before Task 11.** Every way into it goes through `standalone::check_offered()` (Task 2), which refuses unless the build has the `testkit` feature. Tests have that feature and see the mode. Tasks 2 to 10 therefore add no line to `CHANGELOG.md` and no user documentation. Task 11 does, and removes the refusal. The one change that hosted users can meet earlier, in Task 6, has its line there.
- Until Task 11, `0001_layout.sql`, the new audit entries and the control channel's JSON may still change: no release has them.
- `unsafe_code` is forbidden. No macOS call that needs it.
- Clippy pedantic is denied, with and without the `testkit` feature (`clippy` and `clippy-shipped`). No `unwrap`, `expect` or `panic!` outside tests. `unreachable_pub` is denied. No `TODO`.
- **Add an item in the task that first uses it.** An unused `pub(crate)` item fails the build. Do not make it `pub` to silence that: leave it to its task.
- The binary crate (`main.rs`, `main/*`) and `tests/it` see only `pub` items of public modules. `standalone` and `store` are public modules. Of the modules in `standalone`, these are `pub mod`, as the binary or `tests/it` uses them: `administrator` (Task 5), `start` (6), `keys` (8), `setup`, `mark` and `client` (9). The others are private.
- Never edit a released file in `crates/broker/postgres`. This plan adds none to the shared series: the state version stays `STATE_VERSION`.
- The code must build and its tests pass on macOS and Linux. Bead `warden-t6ea.5` adds a macOS job to CI. Until it has merged, run `scripts/gate.sh` on a Mac for each pull request, and say so in it.
- Tests never depend on timing: wait on a condition, within `warden_broker::test_wait::within_hang`.
- `CREATE DATABASE … TEMPLATE` needs a source without connections: a test that copies a database closes every pool and stops every service on it first.
- Test SQL that sets another version first drops the check `broker_identity_version_check`.
- Every test that touches `warden_standalone` or `warden_catalog` uses a database of its own (`tests/it/common/own_database.rs`), and roles with random names: roles are shared by the whole cluster.
- `files::open_directory` refuses a symbolic link anywhere on the path. On macOS the temporary directory is behind one, so every test canonicalizes its `TempDir` first.
- Keep files under about 800 lines. `config.rs` (756), `config/tests.rs` (843), `audit/event.rs` (787), `doctor/mod.rs` (764) and `store.rs` (690) are near or over it: new code and new tests go in the new files below. In `audit/event.rs` a new variant is one line with a one-line doc, and its body's docs are on the struct in `audit/event/standalone.rs`.
- Run one test with `bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E 'test(<name>)'`. Run `scripts/gate.sh` once before each push.
- A test block whose body is comments lists the assertions that the test must make. Write each as code before implementing.
- Commit with `git commit -s` under the configured identity, signed.

## Review Focus

- **An agent takes ownership without the owner**: as root by a recent `sudo`, with a statement made for something else, or by a first phone after the last one is gone or the database was restored. Pinned in Task 5, `root_alone_cannot_start_over` and `a_word_for_something_else_is_refused`, and Task 9, `after_the_last_phone_no_first_phone_can_be_linked` and `a_restored_database_is_refused`.
- **A local process forges Tailscale's headers, or a credential leaves over loopback.** Pinned in Task 6, `forged_headers_change_nothing` and `nothing_listens_but_the_control_socket`, with the real binary.
- **A database that another user serves is believed.** Pinned in Task 6, `a_socket_directory_of_another_user_is_refused` and `a_parent_that_others_can_write_is_refused`.
- **Starting over leaves something behind, loses the log, or is impossible when the database is lost.** Pinned in Task 4, `starting_over_forgets_everything_but_the_log`, and Task 8, `the_secrets_of_a_former_deployment_are_deleted` and `a_lost_database_is_started_over`.
- **The two modes mix**: a hosted deployment or an incomplete release gets the mode, or a hosted command works on this mode's database. Pinned in Task 6, `each_missing_hosted_setting_is_refused_as_before`, and Task 2, `a_release_does_not_have_the_mode_yet` and `hosted_commands_refuse_a_standalone_database`.

## Builder decisions

| Left open by the spec | Decision | Reason |
|---|---|---|
| Where the library code lives | `crates/broker/src/standalone/`, public | The binary wires it, tests reach it |
| Where the start sequence lives | In the library, `standalone/start.rs`. The binary only calls it | The binary cannot see `pub(crate)` items such as `store::open_serving` |
| Settings | A type of its own, `config::Standalone`, not a variant in `Config` | No hosted code changes, and none can run in the mode |
| Fingerprint of the listener key | Lower-case hex SHA-256 of the DER `SubjectPublicKeyInfo` | It is what a phone computes from the certificate |
| Fingerprint of the receipt key | Today's `SHA256:…` | It is what `approver_devices.receipt_key` holds |
| Sharing `policy/local/files.rs` | Make the module and the functions used `pub(crate)`; do not move the file | Smallest change to audited code |
| Seams for tests | A parameter of a private function, or a `Limit` that `testkit::settle_sooner` lowers | No environment variable that a release would read |

## File Structure

**New**

| File | Task | Responsibility |
|---|---|---|
| `crates/broker/src/store/migrations.rs` | 1 | The list of migrations, and applying them |
| `crates/broker/src/standalone.rs` | 2 | The module, and `check_offered` until Task 11 |
| `crates/broker/src/store/standalone.rs` | 2 | What is in the database (`Found`), `RoleName` |
| `crates/broker/src/store/standalone/prepare.rs` | 2 | `prepare-database` |
| `crates/broker/postgres/standalone/0001_layout.sql`, `grants.sql` | 2 | The schema `warden_standalone`, the grants |
| `crates/broker/src/main/standalone.rs` | 2 | The subcommands |
| `crates/broker/src/store/standalone/start_over.rs` | 4 | `start-over` |
| `crates/broker/src/audit/moved.rs`, `audit/event/standalone.rs` | 4 | Moving the log, the bodies of the new entries |
| `crates/broker/src/standalone/administrator.rs` | 5 | The administrator's statement |
| `crates/broker/src/config/standalone.rs`, `config/tests/standalone.rs` | 6 | `Mode`, `Standalone`, what each mode refuses |
| `crates/broker/src/standalone/state.rs` | 6 | `ServiceState`, `Reason` and its sentences |
| `crates/broker/src/standalone/socket.rs`, `control.rs`, `start.rs` | 6 | The control socket, its router, the start sequence |
| `crates/broker/src/store/standalone/directory.rs` | 6 | Whether the socket's directory can be trusted |
| `crates/broker/src/standalone/keys.rs` | 8 | Making, loading and forgetting keys |
| `crates/broker/src/standalone/setup.rs`, `client.rs` | 9 | Facts and state, `standalone status` |
| `crates/broker/src/audit/position.rs`, `standalone/mark.rs` | 9 | How far the log has come, and the file that remembers it |
| `crates/broker/src/doctor/standalone.rs` | 10 | Doctor's report in this mode |
| `crates/broker/tests/it/standalone.rs`, `standalone/{prepare,hosted,update,start_over,administrator,serve,lease,keys,status,restore,commands,doctor,walk}.rs` | 2 on | Tests, in the files that each task names |
| `docs/standalone.md` | 11 | The guide for the command line, and the control channel |

**Not touched:** `Config`'s fields, `identity.rs`, `api.rs`, `approval/*`, `AppState`, the demo, `scripts/check-demo-not-shipped.sh`. A task that seems to need one has left the plan: stop and say so.

## Pull requests and order

Each task is one pull request with its own bead under `warden-t6ea.8`.

| Task | Needs | `main` after it |
|---|---|---|
| 1. The state schema in one function | none | No change of behaviour |
| 2. `prepare-database`: a new database | 1 | A command that releases refuse |
| 3. `prepare-database`: an update | 2 | The same |
| 4. `start-over` | 3 | The same |
| 5. The administrator's word | 4 | The same |
| 6. The mode and its control socket | 5 | A mode that releases refuse. Hosted: three names refused |
| 7. The lease and the audit log | 6 | The same |
| 8. Keys | 7 | The same |
| 9. Setup states, a restored database, and `standalone status` | 8 | The same |
| 10. The other commands, and doctor | 9 | The same |
| 11. The guide, a whole walk, and the mode in releases | 10 | The mode works and is documented |

**In parallel:** nothing. Each task starts from a `main` that has the one before it. Tasks 4 and 5 share no design with 6 and 7, but both pairs change `prepare.rs`, and Task 5 changes the arguments of `prepare`, which the tests of 6 and 7 call. Side by side, the second to merge would break `main`.

---

### Task 1: The state schema in one function

**Files:** Create `crates/broker/src/store/migrations.rs`. Modify `store.rs`. Test: in `store/migrations.rs`.

**Interfaces, produced:**

```rust
/// The state version of this program.
pub(crate) const STATE_VERSION: i64; // the last version that `connect()` lists
/// What a new schema gets after its baseline, in order. Moved from `store.rs` unchanged.
const MIGRATIONS: [&str; 25];

/// Make the state schema of `deployment` in the transaction on `conn`, with every migration
/// and a new audience: what `initialize` does today between `begin` and `commit`. The files name
/// no schema, so this first runs `SET LOCAL search_path = <schema>, pg_catalog, pg_temp`, once
/// the schema exists, and leaves it set.
pub(crate) async fn make_state(conn: &mut PgConnection, deployment: &Deployment) -> Result<()>;
```

`initialize()` calls `make_state`. `connect()` keeps its literal list of versions but for the last, and `make_state` binds `STATE_VERSION` in the row it adds, in place of the literal there.

- [ ] **Step 1: Write the test, before moving anything**

```rust
#[tokio::test]
async fn a_new_database_is_of_this_programs_version() {
    // store::fixture::initialize, then SELECT version FROM broker_identity: STATE_VERSION, and
    // store::missing_migration is None.
}
```

- [ ] **Step 2: Move the code**, then run `-E 'test(/missing_migrations/) | test(/^store::/) | test(/service_role/)'`. Expected: PASS, unedited.
- [ ] **Step 3: Commit** `Make the state schema in one function (<bead>)`.

---

### Task 2: `standalone prepare-database`, for a new database

**Files:** Create `standalone.rs`, `crates/broker/postgres/standalone/{0001_layout,grants}.sql`, `store/standalone.rs`, `store/standalone/prepare.rs`, `main/standalone.rs`, `tests/it/standalone.rs`, `tests/it/standalone/{prepare,hosted}.rs`. Modify `lib.rs` (`pub mod standalone`), `store.rs` (`pub mod standalone`, `connection_options`, `existing`, `initialize`), `store/deployment.rs`, `policy/onepassword/catalog.rs` (`catalog_pool`), `store/fixture.rs`, `main.rs` (the subcommand, `#[command(hide = true)]`), `tests/it/main.rs` (`#[cfg(test)] mod standalone;`), `tests/it/common/own_database.rs`.

`0001_layout.sql` is the SQL of the spec's section "`warden_standalone`", **without the column `administrator`**, which Task 5 adds, and with `CREATE SCHEMA warden_standalone; REVOKE ALL ON SCHEMA warden_standalone FROM PUBLIC;` before it. The code adds the row of `layout`: version 1, and the number of catalog files. `grants.sql` is the block of `docs/postgres.md` that starts with `GRANT USAGE ON SCHEMA warden TO run_warden;`, word for word, then a line `-- standalone`, then:

```sql
GRANT USAGE ON SCHEMA warden_standalone TO run_warden;
GRANT SELECT ON ALL TABLES IN SCHEMA warden_standalone TO run_warden;
GRANT INSERT ON warden_standalone.service_keys TO run_warden;
```

The names are replaced as `testkit::database::grant` does.

**Interfaces, produced:**

```rust
// standalone.rs
/// Refuses where this build does not offer the mode yet: in every release, until it is complete.
pub fn check_offered() -> Result<(), NotOffered> { offered(cfg!(feature = "testkit")) }
fn offered(is_for_tests: bool) -> Result<(), NotOffered>;
/// "this version does not have the standalone mode yet"
#[derive(Debug, thiserror::Error)] pub struct NotOffered;

// store/standalone.rs
/// A role's name that needs no quoting: ^[a-z_][a-z0-9_]{0,62}$
#[derive(Debug, Clone)] pub struct RoleName(String);   // FromStr, Display

/// What is in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Nothing of warden's and no table of anybody's.
    NotPrepared,
    /// Not a database of this mode, or a damaged one. The text is for the log.
    Refused(&'static str),
    Current(Deployment),
}
/// One read-only connection of its own, closed again. It names every table with its schema, and never
/// goes through `store::connect`, which shows no table of a version that it does not know.
pub async fn look() -> Result<Found>;
/// Whether the database that `conn` is on was prepared for this mode: whether the schema
/// `warden_standalone` exists. The one question that both modes ask. Any role may.
pub(crate) async fn is_standalone(conn: &mut PgConnection) -> Result<bool, sqlx::Error>;

// store/deployment.rs: `Deployment` gains a private field, whether `look` found it. `parse` and
// `random` make a hosted one, and `Display` does not show the difference. `==` does see it, so `prepare`
// and `start_over` make a new one with `standalone` on a random `Id`, never with `random`.
pub(super) fn standalone(id: Id) -> Self;
pub(crate) const fn is_standalone(&self) -> bool;
// `WrongDatabase` gains
/// "… is a database of warden's standalone mode: set WARDEN_MODE=standalone, or correct PGHOST and
/// PGDATABASE". `is_missing` and `may_open_later` are false for it, so nothing waits or goes on.
Standalone(Deployment),

// store/standalone/prepare.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prepared { Made, UpToDate }
pub async fn prepare(role: &RoleName) -> Result<Prepared>;
/// Takes every right from `role` and those of PUBLIC on the database, then grants the
/// documented ones.
async fn set_grants(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()>;

// store/fixture.rs, behind the testkit feature
/// From now on this process connects with `options`: another database, or another role.
/// `connection_options` returns them. nextest gives each test a process of its own.
pub fn connect_with(options: PgConnectOptions);
```

The command prints the deployment's ID with its result, from `look()`. `prepare` decides on the same query, inside its transaction. A version of `broker_identity` or `layout` that is not this program's is `Refused` until Task 3.

**The hosted side refuses this database**, in three places. `store::existing` gives `WrongDatabase::Standalone` for a hosted `Deployment` where `is_standalone`: every `open_*` function goes through it, so every hosted command, doctor, the standby and `serve` do. `store::initialize` asks inside its transaction, before it makes a schema. `catalog_pool` asks too, for `stage-catalog` without `WARDEN_DEPLOYMENT`. A database without the schema `warden_standalone` gets the answers of today.

`OwnDatabase` gains `options(&self, role: Option<&str>) -> PgConnectOptions` and `service_role(&self) -> RoleName`, which makes a login role with a random name.

`set_grants`, in this order: for each of the three schemas, `REVOKE ALL ON ALL TABLES IN SCHEMA`, `ALL SEQUENCES`, `ALL FUNCTIONS` and `ON SCHEMA … FROM <role>`; `grants.sql`; `REVOKE ALL ON <each audit_entries_archive_*> FROM <role>`, as "ALL TABLES" gave them; `REVOKE ALL ON DATABASE <db> FROM PUBLIC`; `REVOKE ALL ON SCHEMA public FROM PUBLIC`; `GRANT CONNECT ON DATABASE <db> TO <role>`. The database's name comes from `quote_ident(current_database())`.

Command: `warden-server standalone prepare-database --service-role <role>`. Every `standalone` subcommand calls `check_offered()` first. This one refuses a `PGHOST` that is not an absolute path. On stdout it writes one line: `made` or `up to date`, with a sentence. The server's checks (version, encoding, collation, `fsync`, the role) are one query each before anything changes, and each refusal says what to do.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn a_release_does_not_have_the_mode_yet() {
    // offered(false) is Err, offered(true) is Ok. (In standalone.rs: `offered` is private.)
}
#[test] fn a_role_name_that_needs_quoting_is_refused() {
    // Refused: "", "Warden", "a b", "a;b", "a\"b", "1a", 64 letters. Taken: "warden_service", "_warden".
}
#[test] fn the_grants_are_those_of_the_document() {
    // grants.sql up to "-- standalone" == the ```sql block of docs/postgres.md that starts with
    // "GRANT USAGE ON SCHEMA warden TO run_warden;".
}
#[tokio::test] async fn an_empty_database_is_prepared_and_a_second_run_changes_nothing() {
    // Exit 0 and "made"; look() as the service role is Current(d).
    // Again: "up to date", and the same d.
}
#[tokio::test] async fn the_service_role_can_do_its_work_and_no_more() {
    // As the role: store::open_existing(d), AuditLog::open, append an entry: Ok.
    // DELETE and UPDATE on audit_entries, DELETE on approver_devices, UPDATE of broker_identity,
    // CREATE TABLE in the state schema and in public, UPDATE and DELETE on
    // warden_standalone.deployments, DELETE on service_keys: each "permission denied".
}
#[tokio::test] async fn nobody_else_can_connect() {
    // A login role with no grant cannot connect to the database. The service role can.
}
#[tokio::test] async fn a_right_given_by_hand_is_taken_back() {
    // GRANT DELETE ON audit_entries TO role; prepare again; the role is refused again.
    // With a table audit_entries_archive_1 there: after prepare the role can neither read nor
    // change it.
}
#[tokio::test] async fn a_role_that_is_too_powerful_or_missing_is_refused() {
    // SUPERUSER, CREATEROLE, a member of the owner, a member of pg_write_server_files, the owner
    // itself, NOLOGIN, no such role. Each: exit 1, names the reason, and no schema was made. The
    // missing one prints CREATE ROLE.
}
#[tokio::test] async fn a_database_that_is_not_this_modes_is_refused() {
    // After init-database; with somebody's table in public; warden_standalone with no deployment in
    // use, or with one whose schema is gone. Each: exit 1, and every table and grant is unchanged.
}
// In hosted.rs, with the real binary and no WARDEN_MODE:
#[tokio::test] async fn hosted_commands_refuse_a_standalone_database() {
    // As the owner of a prepared database, with a full hosted environment (nothing answers at its Connect
    // address, as no command gets that far) and WARDEN_DEPLOYMENT of what look() gives: serve, init-database, stage-catalog, enroll, agent add, list and revoke, delegate add,
    // app list, launcher show, approver-device list, passkey list, audit verify, import and accept. Each:
    // exit 1, stderr names WARDEN_MODE, and every table is unchanged. doctor: exit 1, `database` is FAIL.
    // catalog_pool() alone, in catalog.rs with fixture::connect_with: Err.
}
#[tokio::test] async fn a_hosted_database_works_as_before() {
    // After init-database, on a database of its own: agent add, agent list, audit verify: exit 0.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** One transaction, first statement `SELECT pg_advisory_xact_lock(hashtextextended('warden_standalone', 0))`. A new database: the catalog's files (0002, 0013, 0024), `make_state`, `0001_layout.sql` with its row, the row in `deployments`, the grants.
- [ ] **Step 4: Run them**, and `test(/^store::/) | test(/catalog/)`, unedited. Then once `cargo run --release -p warden-broker -- standalone prepare-database --service-role x`: it must say that this version does not have the mode. The pull request says that this was done.
- [ ] **Step 5: Commit** `Prepare a new database for the standalone mode with one command (<bead>)`.

---

### Task 3: `standalone prepare-database`, for an update

**Files:** Create `tests/it/standalone/update.rs`. Modify `store/migrations.rs`, `store/standalone.rs`, `store/standalone/prepare.rs`, `store/fixture.rs`, `main/standalone.rs`.

**Interfaces, produced:**

```rust
// store/migrations.rs
/// One file of `crates/broker/postgres`, after the baseline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Migration {
    /// "0028_agent_launch_credentials.sql", for the error when it fails.
    pub(crate) name: &'static str,
    pub(crate) sql: &'static str,
    /// The state version it makes. `None` for 0013, which changes the policy catalog alone.
    pub(crate) makes: Option<i64>,
}
/// What `make_state` applies, in its order. 0024 stays out: it always alters the catalog, which
/// the owner of a hosted state schema may not own.
pub(crate) const MIGRATIONS: [Migration; 25];
/// The catalog's own series: 0002, 0013, 0024. `layout.catalog` counts those applied.
pub(crate) const CATALOG: [&str; 3];

// store/standalone.rs: `Found` gains
Older(Deployment),
/// Nothing opens it with this program, so there is no deployment to give.
Newer,

// store/standalone/prepare.rs: `Prepared` gains
Migrated { from: i64, to: i64 },
/// `prepare` with the list of migrations and the version it leads to.
pub(crate) async fn prepare_with(role: &RoleName, migrations: &[Migration], to: i64) -> Result<Prepared>;

// store/fixture.rs, behind the testkit feature
/// `prepare` by a later program: `sql` is its one migration more, to STATE_VERSION + 1.
pub async fn prepare_with_next(role: &RoleName, sql: &'static str) -> Result<Prepared>;
```

Migrations 0003 to 0008 make version 1: they run on a new database before it has a row, so `makes` is `Some(1)`. `Older` carries the deployment, so that a command that ends access still finds it before an update (Task 10): `store::connect` takes every version up to this program's. It takes no newer one, so `look()` is what tells a newer schema, by its own query of `broker_identity.version` and `layout`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn every_file_is_in_the_list_once_and_in_order() {       // in store/migrations.rs
    // The files in crates/broker/postgres that match ^\d{4}_.*\.sql$, without 0001_state.sql, are
    // those of MIGRATIONS and CATALOG together. Only 0013 is in both. MIGRATIONS is sorted.
    // The Some(_) versions never go down, and the last is STATE_VERSION.
}
#[tokio::test] async fn a_failed_migration_changes_nothing() {
    // prepare_with_next(adds a table, sets version STATE_VERSION + 1, then RAISEs) -> Err that
    // names the file. The version is still STATE_VERSION, the table is not there, look() is Current.
    // With a good one: Migrated { from: STATE_VERSION, to: STATE_VERSION + 1 }. tests/it cannot
    // name the constant: it reads the version of the newly prepared database.
}
#[tokio::test] async fn a_running_service_stops_a_migration_and_not_the_grants() {
    // Hold BrokerLease: prepare() -> UpToDate. prepare_with_next(a good one) -> Err that says to stop it.
}
#[tokio::test] async fn look_tells_older_newer_and_damaged_apart() {
    // broker_identity.version STATE_VERSION - 1 / STATE_VERSION + 1: Older(d) / Newer.
    // layout.version LAYOUT_VERSION + 1 or layout.catalog CATALOG.len() + 1: Newer.
    // layout.catalog CATALOG.len() - 1: Older(d). A schema that is gone: Refused.
    // prepare() on a newer one: exit 1, nothing changed.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone::update/) | test(/store::migrations/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** On an existing database: set `search_path` to the state schema first, as the files ask. If anything is missing, the catalog's files included, take the lease with `store::claim_stopped`. Apply each of `MIGRATIONS` whose `makes` is above the database's version, then `CATALOG` from the stored count on, and store the new count. The grants are set in every case.
- [ ] **Step 4: Run, then commit** `Migrate the standalone database with the same command (<bead>)`.

---

### Task 4: `standalone start-over`

**Files:** Create `store/standalone/start_over.rs`, `audit/moved.rs`, `audit/event/standalone.rs`, `tests/it/standalone/start_over.rs`. Modify `audit.rs` (`mod moved;`), `audit/event.rs` (one line), `store/standalone/prepare.rs` (`set_grants` becomes `pub(super)`), `main/standalone.rs`.

**Interfaces, produced:**

```rust
/// What a deployment holds that starting over forgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forgotten { pub phones: u64, pub agents: u64, pub rules: u64, pub grants: u64 }

pub async fn what_is_forgotten() -> Result<(Deployment, Forgotten)>;
pub async fn start_over(confirmed: &Id, role: &RoleName) -> Result<(Deployment, Forgotten)>;

// AuditEvent gains:
StartedOver(StartedOver)      // { deployment: Id, forgotten: Forgotten }, deployment is the old one

// audit/moved.rs, which can reach the parts of the log that are private to `audit`
/// Check the whole log of `from`, move it into the empty state schema of `to`, and add
/// `event` there, all in the transaction on `conn`. `pool` makes the `AuditLog` that appends, as
/// `audit/accept.rs` does with `AuditLog::unverified`. The entry goes through `conn` alone.
pub(crate) async fn move_log(pool: &PgPool, conn: &mut PgConnection, from: &Deployment, to: &Deployment, event: &AuditEvent) -> Result<(), AuditError>;
```

Counted: approver devices not removed, agents not revoked, automatic rules not deleted, grants that are live now.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn starting_over_forgets_everything_but_the_log() {
    // Prepare. Insert a trusted app, a phone, an agent, a rule, a grant and a catalog entry.
    // Append 3 entries, and leave one in unwritten_audit. Keep `audit export`.
    // start_over(id): a new ID and a new audience.
    // EVERY table of the new state schema and of warden_catalog is empty, by listing them from
    // pg_class, except broker_identity, broker_run_time, audit_entries, audit_head, unwritten_audit.
    // The old schema is gone. deployments has two rows, one in use.
    // The export of the new deployment begins with the old export, byte for byte, then has
    // started_over with the old ID and phones 1, agents 1, rules 1, grants 1. The entry that waited
    // still waits. audit::verify passes. look() as the service role is Current(new).
}
#[tokio::test] async fn the_same_phone_and_agent_name_can_come_again() {
    // After it, inserting the same public key and the same agent name succeeds.
}
#[tokio::test] async fn without_the_right_id_nothing_changes() {
    // No --confirm: exit 1, prints the counts and the ID. Another ID: exit 1. The schema is the same.
}
#[tokio::test] async fn it_refuses_while_a_service_runs_or_when_the_log_is_broken() {
    // Lease held -> refused. An entry deleted -> refused, names `audit accept`. Nothing changed.
}
#[tokio::test] async fn a_start_over_that_is_cut_short_changed_nothing() {
    // An event trigger of the test ON sql_drop raises when pg_event_trigger_dropped_objects() has the old
    // state schema, the last large step, and not when it has the catalog's: Err, look() is Current(old),
    // and every table is as before.
}
#[tokio::test] async fn the_archives_of_a_broken_log_are_kept() {
    // After `audit accept` made audit_entries_archive_<n>, that table is in the new schema, and the
    // service role can neither read nor change it.
}
#[tokio::test] async fn the_service_role_cannot_start_over() { /* permission denied, unchanged */ }
#[tokio::test] async fn a_function_of_the_roles_is_never_run_by_start_over() {
    // Each on a database of its own, planted as the tests of standalone::update do: a function that
    // the service role owns, with the name and arguments of one that start-over calls without a
    // schema (hashtextextended(text, integer)). In the state schema: start_over and
    // what_is_forgotten are refused, nothing changed, the function did not run. In public:
    // start_over succeeds, and the function did not run.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone::start_over/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** This command runs as the owner of the database, so no code of another role may run. Reuse these, as merged by task 3:
  - in `store/standalone.rs`: `search_no_schema_of_users(conn)`, which is `SET LOCAL search_path = pg_catalog, pg_temp`. It is private, and `start_over`, a module under `standalone`, reaches it as it is.
  - in `store/standalone/prepare.rs`: `check_others_code(conn, schemas: &[&str])`, `schemas(state: &str) -> [&str; 3]` and `set_grants(conn, &Deployment, &RoleName)`. All three are private there: make them `pub(super)`. The refusal of `check_others_code` speaks of an update: word it so that it is true of `start-over` too.
  - in `store/migrations.rs`, both `pub(crate)`: `use_schema(conn, &Deployment)` and `make_state(conn, &Deployment, &MIGRATIONS, STATE_VERSION)`.

  In this order inside one transaction: `search_no_schema_of_users`, before any statement that names something without a schema; the lock of `prepare`; `check_others_code` on `schemas(old.schema())`, before anything is deleted or changed; `use_schema(old)`; `store::claim_stopped`, which takes the lock of the schema that is first on the path; `requests::lock_writes`; count; drop the catalog's schema and apply all of `CATALOG`; `make_state`; `use_schema(old)` again, as `make_state` leaves the new schema on the path; `move_log`; `search_no_schema_of_users` again; mark the old deployment, add the new one, `DROP SCHEMA <old> CASCADE`, `set_grants`. A pool on the old deployment puts its schema first on every connection: open the one for `move_log` only after `check_others_code` has passed. `what_is_forgotten` also calls `search_no_schema_of_users` first and `check_others_code` before it uses the state schema. `move_log`, with the search path on the old schema, reads the whole chain (`check::read_chain`), drops the new, empty `audit_entries`, moves the old one and each `audit_entries_archive_*` with `ALTER TABLE … SET SCHEMA`, copies `audit_head`, copies `unwritten_audit` without its ids in their order, then sets the search path to the new schema and appends the entry (`append_in`).
- [ ] **Step 4: Output.** On success it says, on stderr: start the service now, as the old keys stay on the disk until then, and it is done once the service runs; certificates and tokens already handed out work until they end; revoke the 1Password token on 1Password's website if there was one.
- [ ] **Step 5: Run, then commit** `Start a standalone warden over, keeping its audit log (<bead>)`.

---

### Task 5: The administrator's word

**Files:** Create `standalone/administrator.rs`, `tests/it/standalone/administrator.rs`. Modify `0001_layout.sql` (the column `administrator`, as in the spec), `store/standalone/{prepare,start_over}.rs`, `main/standalone.rs`, `audit/event/standalone.rs`, and the callers of `prepare` in the tests, which pass `Administrator::Root`.

This task pins the spec's section "The administrator". The helper is the Mac app's part: a key pair made in the test stands in for it.

**Interfaces, produced:**

```rust
/// Who may start over and link a first phone, as stored when the database was prepared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Administrator {
    /// Whoever is root, or the user of the owner role.
    Root,
    /// The root helper that signs with this key, once the system asked for a password.
    Helper(HelperKey),
}
// FromStr and Display: "root", or the 65 bytes of the point in base64, as `DeviceKey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperKey(CheckedDeviceKey);

/// What the helper signed, as the caller brings it.
#[derive(Debug, Clone)]
pub struct Word { pub signed_at: i64, pub signature: String }

/// An operation with what it is about, which it writes by itself: no text of a caller gets into the
/// signed lines, and no operation can be checked with what another is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// About the deployment that is given up: this one, or the one of `--also-forget` (Task 8).
    StartOver(Id),
}
// The phone's part adds BeginFirstPhone, ConfirmFirstPhone and BeginRecovery. `check` and `text` stay.

impl Administrator {
    /// Whether `word` allows `operation` on `deployment` at `now`. For `Root`: no word may be there,
    /// and the system decided who can call.
    pub(crate) fn check(&self, word: Option<&Word>, operation: &Operation, deployment: &Id, now: i64) -> Result<(), NotAllowed>;
}
/// The text that is signed: the five lines of the spec. A helper builds the same.
pub fn text(operation: &Operation, deployment: &Id, signed_at: i64) -> String;

pub async fn prepare(role: &RoleName, administrator: Option<&Administrator>) -> Result<Prepared>;
pub async fn start_over(confirmed: &Id, role: &RoleName, word: Option<&Word>) -> Result<(Deployment, Forgotten)>;
```

The curve and the signature are `approver::device_key::{CheckedDeviceKey, signature_in}` with `CheckedDeviceKey::verifies`, which hashes with SHA-256. `prepare_with` and the fixture gain the same argument as `prepare`.

`prepare-database --administrator <root|KEY>`: required when the database is made, and optional later. Another value than the stored one is refused, and nothing changes. With `root` it says on stderr what that gives up, in the words of the spec. `start-over` gains `--signed-at <unix time>` and `--signature <base64>`, each requiring the other. `StartedOver` gains `by_helper: bool`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn the_text_is_the_documented_one() {
    // text() byte for byte, with its last line feed, and a fixed signature of a fixed key verifies.
}
#[tokio::test] async fn root_alone_cannot_start_over() {
    // Prepared with the stand-in's key. start-over with the right --confirm, as the schema's owner (all
    // that a root shell has): exit 1, names the Warden app, nothing changed. Setting any WARDEN_*
    // variable does not change that.
}
#[tokio::test] async fn the_helpers_word_starts_over_once() {
    // A word of the stand-in: Ok, started_over has by_helper true. The same word again: refused, as the
    // deployment is another. The key is still stored, and a new word works on the new deployment.
}
#[test] fn a_word_for_something_else_is_refused() {        // in administrator.rs: `check` is pub(crate)
    // Another key; another deployment; StartOver about another ID; a changed time; 121 s old; 31 s
    // ahead; an empty signature; 63 bytes. And the same text, signed by the right key, with its second
    // line begin_first_phone, confirm_first_phone or begin_recovery in place of start_over: the test
    // replaces that line.
    // Each NotAllowed, with a text that has no signature in it.
}
#[tokio::test] async fn the_stored_choice_cannot_be_changed() {
    // Prepared with a key: prepare again with `root`, and with another key: exit 1, unchanged. Without
    // the option, and with the same key: "up to date". A new database without the option: exit 1.
}
#[tokio::test] async fn without_a_helper_a_word_is_refused_and_none_is_needed() {
    // Prepared with root: start-over works as in Task 4 and by_helper is false. With --signature: exit 1.
}
```

- [ ] **Step 2: Run** `-E 'test(/administrator/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** `start_over` reads the stored choice and checks the word before it changes anything, inside its transaction. The time is `SystemClock`'s.
- [ ] **Step 4: Run, then commit** `Ask for the administrator's word before starting over (<bead>)`.

---

### Task 6: The mode and its control socket

**Files:** Create `config/standalone.rs`, `config/tests/standalone.rs`, `standalone/{state,socket,control,start}.rs`, `store/standalone/directory.rs`, `tests/it/standalone/serve.rs`. Modify `config.rs` (`pub use`, the first step of the two `from_…` functions), `config/warnings.rs` (the new names, the list of all settings), `config/tests.rs` (`mod standalone;`), `notify/channels.rs`, `serve.rs`, `main.rs`, `main/startup.rs` (the branch, `ServeLimits`), `policy/local.rs` and `policy/local/files.rs` (`pub(crate)` for the module, `open_directory` and `Refusal`), `store/standalone/prepare.rs`, `testkit.rs` (`settle_sooner`). Docs: `CHANGELOG.md`.

**Interfaces, produced:**

```rust
// config/standalone.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { Hosted, Standalone }
/// Which service `WARDEN_MODE` asks for. Refuses `standalone` where `check_offered` does.
pub fn mode(lookup: &impl Fn(&str) -> Option<String>) -> Result<Mode, ConfigError>;
#[derive(Debug, Clone)]
pub struct Standalone {
    pub control_socket: PathBuf,            // WARDEN_CONTROL_SOCKET
    pub database_uid: u32,                  // WARDEN_DATABASE_UID
    pub warnings: Vec<SettingWarning>,
}
impl Standalone {
    pub fn from_env() -> Result<Self, ConfigError>;
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError>;
}

// serve.rs: what a listener accepts
pub trait Accept: Send {
    type Io: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// Put into each request's extensions.
    type Peer: Clone + Send + Sync + 'static;
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Io, Self::Peer)>> + Send;
    /// Whether this peer may use the reserved connections.
    fn is_reserved(peer: &Self::Peer) -> bool;
}
impl Accept for TcpListener { /* Peer = SocketAddr, never reserved */ }
pub struct ServeLimits { pub max_connections: usize, pub reserved: usize, pub header_read_timeout: Duration }
// API and APPROVAL get reserved: 0. CONTROL: 16, 4, 5 s.
pub async fn serve(name: &'static str, listener: impl Accept, router: Router, limits: ServeLimits, shutdown: impl Future<Output = ()>);

// standalone/socket.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Caller { Root, User }
/// Who is at the other end: the user ID that the kernel gave. The phone's part reads the ID itself,
/// for the audit log, so handlers take this from the request's extensions and never a `Caller`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer { uid: u32 }
impl Peer { pub fn caller(self) -> Caller; }          // 0 is Root
pub struct ControlListener { /* UnixListener, path, identity of the file */ }
impl ControlListener { pub fn bind(path: &Path) -> Result<Self, SocketError>; }
impl Accept for ControlListener { type Peer = Peer; /* … */ }

// standalone/state.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason { DatabaseUnreachable, DatabaseNotPrepared, DatabaseOlder, DatabaseNewer, DatabaseRefused }
impl Reason { pub const fn code(self) -> &'static str; pub const fn says(self) -> &'static str; pub const fn can_pass(self) -> bool; }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState { Waiting(Reason), Refused(Reason), Running }

// standalone/control.rs
/// `/healthz` and `/v1/status`. The start sequence sends the state.
pub(crate) fn router(service: watch::Receiver<ServiceState>) -> Router;

// standalone/start.rs
/// The whole service: bind the socket, go through the steps, answer until `stop`.
pub async fn run(settings: Standalone, stop: impl Future<Output = ()>) -> Result<()>;

// store/standalone/directory.rs
/// Whether only root and `owner` can have put a socket into `path`.
pub(crate) fn check(path: &Path, owner: u32) -> Result<(), Refusal>;
```

**Settings.** `mode` treats blank as unset. `Config::from_lookup` and `CatalogConfig::from_env` begin with it, and refuse `Standalone` with `Invalid { WARDEN_MODE, … }`. With `Hosted` they refuse a set `WARDEN_CONTROL_SOCKET` or `WARDEN_DATABASE_UID`. `Standalone::from_lookup` refuses every setting of the server that is set: `warnings.rs` gives one iterator over `LIMITS`, `OTHER_SETTINGS`, `ONE_PASSWORD_VARIABLES` and the names of every `ChannelKind`, their `_FILE` forms included, which `is_known` then uses too. The new names are in none of them but have a list of their own.

**Commands.** `run` in `main.rs` asks `config::mode` once, before the command. In the mode only `serve`, `standalone …`, `relay-key`, `receipt-key` and `seal-policy` go on. Every other command is refused, naming the mode, until Task 10. The match has no `_` arm. In `startup::serve` the branch comes after `settle_sooner()`, which the start sequence needs in tests.

**`directory::check`** is `files::open_directory(path, owner)`, which takes each directory of root's or `owner`'s that is sticky or not writable by others and follows no link. Then the last one must belong to `owner` and have no bit of `0o022`. `prepare` calls it with its own effective user before it connects.

**`bind`:** the path is absolute and at most 103 bytes. The directory is opened with `files::open_directory`, belongs to this user, has no bit of `0o027`. A file that is there: not a socket → refuse; something answers a connection → refuse; else remove it. After binding, `chmod 0660`, then `lstat`: this user, the directory's group, exactly `0660`. If the group is another, the error says to set the set-group-ID bit. Dropping the listener removes the file only if it is still the same inode. The caller is from Tokio's `UnixStream::peer_cred`. If that fails, close the connection and accept the next at once, without the pause of `accept_failed`.

- [ ] **Step 1: Write the failing tests of the settings** (in `config/tests/standalone.rs`)

```rust
#[test] fn each_missing_hosted_setting_is_refused_as_before() {
    // Write this one first and run it on the old code: it must pass before and after.
    // From the full valid environment of these tests, remove one variable at a time:
    // WARDEN_DEPLOYMENT, WARDEN_PUBLIC_URL, WARDEN_OWNER_LOGIN, WARDEN_OP_CONNECT_URL,
    // WARDEN_OP_CONNECT_TOKEN -> ConfigError::Missing(that name). WARDEN_NOTIFY -> NoChannels.
    // An empty environment -> Missing("WARDEN_PUBLIC_URL"), the first of today.
}
#[test] fn the_mode_needs_its_settings_and_a_socket_directory() {
    // WARDEN_MODE=standalone, WARDEN_CONTROL_SOCKET, WARDEN_DATABASE_UID=70, PGHOST=/run/db -> Ok.
    // Each missing -> Missing(name). PGHOST=db.example, a relative path, a UID of "postgres" -> Invalid.
}
#[test] fn every_other_setting_is_refused_in_the_mode() {
    // Each name of the iterator, one at a time, with a value: Invalid { that name, "… WARDEN_MODE is
    // standalone" }. The error never has the value. Blank: Ok. WARDEN_AGENT and WARDEN_URL: Ok.
}
#[test] fn standalone_settings_without_the_mode_are_refused() {
    // The hosted environment + WARDEN_CONTROL_SOCKET, or + WARDEN_DATABASE_UID: Invalid.
    // WARDEN_MODE of "Standalone", "hosted", "1": Invalid WARDEN_MODE. Blank: hosted.
}
#[test] fn hosted_settings_are_never_read_in_the_mode() {
    // The full hosted environment + WARDEN_MODE=standalone: Config::from_lookup is Invalid WARDEN_MODE.
}
```

- [ ] **Step 2: Write the failing unit tests** (beside the code)

```rust
#[test] fn only_uid_0_is_root() { /* in socket.rs: `caller` of a Peer with uid 0, 1, 501, u32::MAX */ }
#[test] fn every_reason_has_a_code_and_a_sentence_without_a_name() {
    // Codes are among those of the spec's table, unique. No sentence has '/', "WARDEN_" or "PG".
}
#[test] fn each_change_of_reason_is_logged_once() {        // in start.rs, of the private `changed`
    // From None: a reason is a change, the same twice more is none, another is one, the first again is one.
}
#[test] fn a_socket_directory_of_another_user_is_refused() {
    // check(own 0700 directory, own uid): Ok. check(the same, own uid + 1): refused, as neither it nor
    // its parent is root's or that user's.
}
#[test] fn a_parent_that_others_can_write_is_refused() {
    // A parent 0775 or 0777: refused. The last directory 0770, 0777 or 1777: refused. A sticky parent, as
    // /tmp: taken. A symbolic link on the path: refused. No such path: Refusal::Missing.
}
#[tokio::test] async fn the_socket_has_the_directorys_group_and_mode_0660() {
    // Directory 2750 with a second group of this user, if it has one; else its own group.
}
#[tokio::test] async fn an_unsafe_control_directory_is_refused() {
    // 0770, 0755, 0751, a symbolic link on the path, a path of 104 bytes, a relative path.
}
#[tokio::test] async fn a_socket_left_over_is_replaced_and_a_live_one_is_not() {
    // Also: a regular file at the path is refused and still there afterwards.
}
#[tokio::test] async fn users_cannot_take_roots_places() {
    // A fake Accept whose peers say who they are: 16 idle users, a 17th is closed, root is served, a
    // 5th root is closed.
}
```

- [ ] **Step 3: Write the failing tests of the service** (`serve.rs`), with the real binary, a prepared database and the service role

```rust
#[tokio::test] async fn it_starts_with_nothing_and_says_so() {
    // Status: the spec's JSON without audit_log_takes_entries and setup. running, "you" is "user",
    // instance is 32 hex digits and the same twice, Cache-Control: no-store. An unknown path: 404 with
    // {"error": …}. SIGTERM: exit 0, and the socket file is gone.
}
#[tokio::test] async fn nothing_listens_but_the_control_socket() {
    // While it runs, the process has no TCP and no UDP socket: on Linux by /proc/<pid>/net and its
    // descriptors, on macOS by `lsof -a -p <pid> -i`. The default address of the agent API is held
    // meanwhile, by a listener of the test (if the address is in use already, that counts as held), and
    // the service is `running` all the same.
}
#[tokio::test] async fn a_hosted_database_is_refused_in_the_mode() {
    // A database made by init-database: refused database_refused, and every table is unchanged.
}
#[tokio::test] async fn forged_headers_change_nothing() {
    // On the control socket, with a phone's row and an agent in the database: Tailscale-User-Login,
    // Tailscale-App-Capabilities with an enrolled device, "Authorization: Bearer wdn_…" and
    // "WardenDevice build-agent": the status is the same as without, "you" included, and
    // GET /v1/grants and POST /v1/requests are 404.
}
#[tokio::test] async fn it_reports_while_the_database_is_away() {
    // PGHOST names an empty directory: waiting database_unreachable, and /healthz is ok, which is not
    // running. A database that is not prepared: database_not_prepared; prepare it: running, by itself.
}
#[tokio::test] async fn it_waits_for_an_older_schema_and_refuses_a_newer_one() {
    // version STATE_VERSION - 1: waiting database_older; set back to STATE_VERSION: running. Another
    // process, version STATE_VERSION + 1: refused database_newer, still so after it is set back, and
    // the process is alive. STATE_VERSION is what the newly prepared database holds.
}
#[tokio::test] async fn a_database_directory_that_is_not_safe_is_refused() {
    // PGHOST a 0777 directory, and WARDEN_DATABASE_UID of another user: refused database_refused,
    // although a good database answers there.
}
#[tokio::test] async fn a_control_socket_that_is_held_ends_the_start() {
    // Another process answers on the path: exit 1, stderr says that something answers there, and the
    // other's socket is untouched.
}
```

- [ ] **Step 4: Run all three.** Expected: do not compile, or FAIL.
- [ ] **Step 5: Implement.** The steps are a loop: `directory::check` and `look()`, each giving a value, `Waiting(reason)` or `Refused(reason)`. The loop logs a line when `fn changed(last: &mut Option<Reason>, now: Reason) -> bool` says so, which also keeps `now`. The wait between tries is a `Limit` in `start.rs` of 5000 ms. `testkit::settle_sooner` lowers it too, to 50, so it returns `Option<[Lowered; 2]>`: its callers only hold it. The reserved places are a second semaphore: root takes a common place if one is free, and a reserved one otherwise. No handler reads a body, so there is no body limit yet. `serve --activation-file` is refused.
- [ ] **Step 6: Run** the new tests and `test(/^serve::/) | test(/api_load/) | test(/shutdown/)`, which stay unedited but for `reserved: 0`. Then once by hand `WARDEN_MODE=standalone cargo run --release -p warden-broker -- serve`, which must say that this version does not have the mode: every test build has it, so no test sees a missing `check_offered`. The pull request says that this was done. `CHANGELOG.md`, under Changed: `WARDEN_MODE`, `WARDEN_CONTROL_SOCKET` and `WARDEN_DATABASE_UID` were unknown names that gave a warning, and now stop the start.
- [ ] **Step 7: Commit** `Answer on a local control socket in standalone mode (<bead>)`.

If this grows past what one review can hold, split it after Step 1: the settings and the refusals first, with `serve` refusing the mode, then the socket and the start.

---

### Task 7: The lease and the audit log

**Files:** Create `tests/it/standalone/lease.rs`. Modify `standalone/{start,state,control}.rs`, `lease.rs`, `doctor/mod.rs`, `doctor/audit_table.rs`, `main/startup.rs` (`lease_lost` becomes `pub(super)`).

**Interfaces, produced:**

```rust
// lease.rs: the error that `claim` gives when another broker holds the lock, with today's text, so
// that the caller can tell it from a database that failed.
#[derive(Debug, thiserror::Error)]
#[error("another broker owns this deployment")]
pub(crate) struct AnotherBroker;

// doctor/audit_table.rs, re-exported by `doctor`
/// What is wrong with the rights of the role that connects: a way to change the audit log, a role
/// that it is a member of, or a right that the log needs and it lacks. Empty when all is well.
pub(crate) async fn audit_log_rights(db: &Deployment) -> Result<Vec<String>, String>;

// standalone/state.rs: `Reason` gains AnotherService, AuditUnreadable, AuditRefused

// standalone/start.rs
/// `lost` is called when the lease is lost. It must end the process.
pub async fn run(settings: Standalone, lost: fn(), stop: impl Future<Output = ()>) -> Result<()>;
/// Open the pool of `found`, take the lease, and look again: a migration may have run in between.
/// `between` runs just before the lease is taken, for a test. The error is what to report.
async fn claim(found: &Deployment, lost: fn(), between: impl AsyncFnOnce()) -> Result<(PgPool, BrokerLease), ServiceState>;
```

**What a failure in `claim` means.** `AnotherBroker` is `Waiting(AnotherService)`. After any other error of `open_serving` or `BrokerLease::claim`, ask `look()` again and report what it finds, as the step before does. If it finds this deployment `Current`, or fails itself, the state is `Waiting(DatabaseUnreachable)`. This matters because the pool may open a new connection for the lease. If a migration has just run, that connection finds no table, and the error says nothing of a version. When both succeed, `look()` runs once more with the lease held. On every way out but success, the pool is closed and the lease dropped.

The query `POWERS` also looks at the schema `warden_standalone`. A hosted database has none, so nothing changes there. The status gains `audit_log_takes_entries`: false until the log is open, then whether `refuse_if_broken` is `Ok`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn a_migration_just_before_the_lease_is_seen() {      // in start.rs
    // A library test cannot see OwnDatabase: CREATE DATABASE through the shared one, then
    // fixture::connect_with and prepare(). look() is Current; `between` sets version
    // STATE_VERSION + 1 (the version that prepare() left, plus one): claim() is
    // Refused(DatabaseNewer), whichever connection the pool gave. Then wait until another session gets
    // the lock with pg_try_advisory_lock.
    // Again, with `between` renaming the state schema: Refused(DatabaseRefused).
}
#[tokio::test] async fn a_second_service_waits_for_the_first() {
    // Its own control socket, the same database: another_service. Stop the first: running.
}
#[tokio::test] async fn a_role_that_could_change_the_log_is_refused() {
    // Each on a database of its own: GRANT DELETE ON audit_entries; GRANT TRIGGER ON
    // warden_standalone.deployments; membership of pg_write_server_files; PGUSER of the owner; no INSERT
    // on audit_entries. Each: refused database_refused. A prepared one: running.
}
#[tokio::test] async fn a_log_that_does_not_verify_is_not_ready() {
    // Delete an entry: refused audit_refused, audit_log_takes_entries false.
}
#[tokio::test] async fn losing_the_lease_ends_the_service() {
    // pg_terminate_backend of the lock's session: the process ends with 1.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** After `look()`: `claim`, with `store::open_serving` and `BrokerLease::claim`. Then `AuditLog::open` (an error is `AuditUnreadable`), `refuse_if_broken` (`AuditRefused`), `audit_log_rights` (`DatabaseRefused`). A step that waits closes the pool and drops the lease before the next try.
- [ ] **Step 4: Run them, and `test(/doctor/) | test(/^lease::/)`,** unedited. Then commit `Hold the lease and the audit log in standalone mode (<bead>)`.

---

### Task 8: Keys

**Files:** Create `standalone/keys.rs`, `tests/it/standalone/keys.rs`. Modify `config/standalone.rs` and `config/warnings.rs` (`WARDEN_STATE_DIR`), `standalone/{start,state}.rs`, `policy/local/files.rs` (`open_regular` and `read_limited` become `pub(crate)`), `approver.rs` (`ReceiptKey::new` becomes `pub(crate)`), `audit/event.rs`, `audit/event/standalone.rs`, `store/standalone/start_over.rs`, `main/standalone.rs`, and for the new setting and argument `config/tests/standalone.rs` and `tests/it/standalone/{serve,lease,start_over,administrator}.rs`. Docs: the line of Task 6 in `CHANGELOG.md` names `WARDEN_STATE_DIR` too.

**Interfaces, produced:**

```rust
// config::Standalone gains
pub state_dir: PathBuf,                 // WARDEN_STATE_DIR

/// The keys of this service. `Debug` shows the fingerprints alone.
pub struct Keys { /* receipt: ReceiptKey, listener: ListenerKey */ }
impl Keys {
    pub fn receipt_fingerprint(&self) -> &str;
    pub fn listener_fingerprint(&self) -> &str;
}
/// ECDSA P-256. Holds PKCS#8 in memory that is wiped.
pub struct ListenerKey { /* … */ }
impl ListenerKey {
    /// For the TLS listener of the next part.
    pub fn pkcs8(&self) -> &[u8];
}

/// Load the keys of `deployment`, or make them if the service never had any.
pub async fn open(state_dir: &Path, deployment: &Deployment, pool: &PgPool, audit: &AuditLog) -> Result<Keys, KeysError>;
/// Whether `state_dir` holds the keys of any deployment. No database is asked.
pub(crate) fn has_any(state_dir: &Path) -> Result<bool, KeysError>;

pub async fn start_over(confirmed: &Id, role: &RoleName, word: Option<&Word>, also_forget: Option<&Id>) -> Result<(Deployment, Forgotten)>;

// `Reason` gains KeysRefused, DatabaseLost, StateUnwritable (waiting). AuditEvent gains:
ServiceKeysMade(ServiceKeysMade)               // { receipt_key, listener_key }: fingerprints
StartRefused(StartRefused)                     // { reason: String }, a code of `Reason`
FormerSecretsRemoving(FormerSecretsRemoving)   // { deployment: Id }
```

`KeysError` separates `Refused(&'static str)` and `Unknown(Id)` from `Database(…)`, `Audit(…)` and `Files(io::Error)`, which can pass: they are `Waiting(DatabaseUnreachable)`, `Waiting(AuditUnreadable)` and `Waiting(StateUnwritable)`. `Files` is any I/O error in the state directory, as on a full disk, but these are `Refused`: a file or directory that must be there and is missing, may not be read, is a link, or has another owner or mode. Its text never has a path or a file's content. `Unknown` names the ID, for the service's log.

Read both files with `files::open_directory` and `open_regular`, and require this user and exactly `0600`. Do not use `ReceiptKey::load`: it follows links and takes `0640`. `ReceiptKey::new` takes the parsed key.

`--also-forget <ID>` adds a row to `deployments` that is already started over. It is refused for an ID that is there. The word is then for `Operation::StartOver` of that ID, and otherwise of the deployment's own. `StartedOver` gains `also_forgotten: Option<Id>`.

- [ ] **Step 1: Write the failing tests** (each prepares a database of its own)

```rust
#[tokio::test] async fn the_first_start_makes_both_keys_once() {
    // Directory <id> 0700, files 0600, a row, one service_keys_made with both fingerprints.
    // A second open: the same fingerprints, no new entry. pkcs8() parses as P-256, and its
    // SubjectPublicKeyInfo gives listener_fingerprint().
}
#[tokio::test] async fn lost_keys_are_never_made_again() {
    // With the row there, each of: the directory gone; receipt.key gone; listener.key gone; a file
    // 0640; another valid key in its place; an empty file; the directory 0750; a symbolic link.
    // -> Refused, and nothing in the state directory changed.
}
#[tokio::test] async fn a_first_start_that_was_cut_short_is_finished() {
    // .new-<id> with one file: removed, then made. After a whole `open`, delete the row as the schema's
    // owner and open again: the row and an entry are added with the fingerprints of the files there.
}
#[tokio::test] async fn a_log_that_takes_no_entry_stops_the_first_start() {
    // break_audit_log: open -> Err, no row. Once it is repaired: open succeeds, with one entry.
}
#[tokio::test] async fn the_secrets_of_a_former_deployment_are_deleted() {
    // open, put a file "token" into <old>, start_over, open: <old> is gone, former_secrets_removing
    // has the old ID, the new keys differ. Started over twice in a row: both are gone.
    // With a log that takes no entry: <old> is still there, and open is Err.
}
#[tokio::test] async fn a_directory_of_an_unknown_deployment_is_refused() {
    // A directory named by 32 other hex digits -> Unknown(that ID), and it is still there.
    // A file .DS_Store or a directory "notes" is ignored.
}
#[tokio::test] async fn a_lost_database_is_started_over() {
    // The real binary, once: keys of A. Another, empty database: database_lost. Prepare it: keys_refused,
    // and the log names A. start-over --also-forget A with the helper's word about A: the next start is
    // running and A's directory is gone. A word about the deployment itself: refused.
}
#[tokio::test] async fn a_dump_from_before_a_start_over_is_refused() {
    // Keys of A; copy the database (CREATE DATABASE … TEMPLATE); start over to B and open: A's directory
    // is gone. On the copy, where A is in use and B unknown: Unknown(B), and no key is made.
}
#[tokio::test] async fn lost_keys_leave_a_service_that_says_so() {
    // The real binary: delete the key directory: refused keys_refused, one start_refused, no new
    // directory. With a refusal of Task 7 that leaves the log open, the entry is there too.
}
#[test] fn debug_shows_no_key() {}
#[test] fn the_state_directory_is_a_setting_of_the_mode() { /* missing, relative; without the mode: Invalid */ }
```

- [ ] **Step 2: Run** `-E 'test(/standalone::keys/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** The order in `open`: check the state directory (this user, `0700`, `files::open_directory`), delete `.new-*`, then for each directory of a deployment with `started_over_at` append its entry and delete it, refuse an unknown one, then the spec's table of four cases. The row and its entry are one transaction (`requests::begin`, `append_in`). Write files with `create_new` and mode `0600`, `sync_all` each, sync the directory, `rename`, sync the parent. File work runs in `spawn_blocking`. In `start.rs`, `NotPrepared` is `DatabaseLost` if `has_any`. A `Refused` step appends `start_refused` if the log is open and takes entries. The service keeps `Keys` until it ends.
- [ ] **Step 4: Run, then commit** `Make and keep the keys of the standalone service (<bead>)`.

---

### Task 9: Setup states, a restored database, and `standalone status`

**Files:** Create `standalone/{setup,mark,client}.rs`, `audit/position.rs`, `tests/it/standalone/{status,restore}.rs`. Modify `standalone/{control,start,state,keys}.rs`, `audit.rs` (`mod position;`), `main/standalone.rs`.

**Interfaces, produced:**

```rust
// audit/position.rs, which can reach the parts of the log that are private to `audit`
/// How far the log of a database has come. The JSON of the file `mark`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Position {
    /// The hash of entry 1, which says which log it is. That of `KnownEntry::genesis` if there is none.
    pub(crate) log: String,
    /// The last entry that is not a `start_refused`, number 0 if there is none.
    pub(crate) seq: u64,
    pub(crate) hash: String,
    /// The highest `id` in `unwritten_audit`, or 0.
    pub(crate) waiting: i64,
}
impl Position {
    /// In one statement, so that all of it is of one moment.
    pub(crate) async fn read(conn: &mut PgConnection) -> Result<Self, AuditError>;
    /// Whether the database still holds all of it, by the rule of the spec's section "A database that
    /// was restored". It changes nothing.
    pub(crate) async fn is_in(&self, conn: &mut PgConnection) -> Result<bool, AuditError>;
}

// standalone/mark.rs
/// Check that the database still holds the stored mark, then store how far the log has come, if that
/// changed. `Restored` if the database does not hold it, `Refused` if the mark is missing or damaged:
/// then nothing was written. One caller at a time.
pub async fn advance(state_dir: &Path, deployment: &Deployment, pool: &PgPool) -> Result<(), KeysError>;

// `KeysError` gains Restored, `Reason` gains DatabaseRestored (refused).

// standalone/setup.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Facts { pub had_owner: bool, pub owner: bool, pub secret_store: bool, pub agent: bool, pub granted: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupState { NoOwner, OwnerLost, OwnerLinked, SecretStoreLinked, FirstAgent, Ready }
impl Facts {
    pub const fn state(self) -> SetupState;
    /// From `approver_devices`, `agent_identities` and `grants`. No table says whether there is a secret
    /// store, so the caller does. Nothing in this version can link one: the status passes `false`, and
    /// so does doctor (Task 10), each with that reason in a comment.
    pub async fn read(pool: &PgPool, receipt: &str, has_store: bool) -> Result<Self, sqlx::Error>;
}

/// Prints the status. The code to exit with.
pub async fn status(socket: &Path, json: bool) -> Result<u8>;
```

Clippy refuses a struct of more than three `bool`s: `Facts` has `#[expect(clippy::struct_excessive_bools, reason = "…")]`, as its fields are the JSON of the status. The router now gets what the start sequence fills in: the state, the audit log, the pool and the receipt key's fingerprint. `setup` in the status is read at each question, within 2 seconds, and is `null` before `running` and when it cannot be read.

**`Position::read`** reads `audit_entries` and `unwritten_audit`, not `audit_head`, and does not use `known::last`: that one fails on a log that takes no entry, which is when a revocation waits and the mark matters most. `seq` and `hash` are those of the last row whose `line::json #>> '{event,type}'` is not `start_refused`, by the spec's reason. `log` is the hash of entry 1, whatever its type.

**`Position::is_in`:** a mark with `seq` 0 passes on the first three. Otherwise, if entry 1 has the hash `log`, entry `seq` must have `hash`. If entry 1 is another, it must be an `AuditLogAccepted` with `missing_seq` above `seq`, or equal to it with `missing_hash` equal to `hash`. In every case the sequence of `unwritten_audit.id` must have reached `waiting`. The service's role may only use that sequence, so read its `last_value` from the view `pg_sequences`, `NULL` being 0. Do not read the mark's `waiting` from that sequence: a number that was taken and not committed can be given again after a crash.

**In `keys::open`:** the first mark is written into `.new-<id>` with the keys. Where `<id>` is there, its mark is checked first, before a row is added or a key loaded. A mark that is missing, damaged or not `0600` is `Refused`, as a lost key is. At the end `open` calls `advance`.

**`advance`**, in this order:

1. Take the turn: `static TURN: tokio::sync::Mutex<()>` in `mark.rs`, held until the end. The guard moves into the closure of step 5, so that a caller that is dropped does not let a second writer in.
2. Read the file `mark`, with the checks of a key file. Missing, damaged or not `0600`: `Refused`.
3. Begin one transaction, `REPEATABLE READ READ ONLY`. Its first statement is `LOCK TABLE audit_entries, unwritten_audit IN ACCESS SHARE MODE`, so that no restore replaces either between the check and the reading. In it call `is_in` on the stored mark: false is `Restored`, and nothing is written. Then call `Position::read`, and end the transaction.
4. If the position equals the stored mark, return `Ok`.
5. In `spawn_blocking`: write `mark.new` (`create_new`, `0600`, after removing one that is left), sync it, rename it over `mark` and sync the directory. Any error of this step is `Files`, which can pass, a refused permission included: only step 2 can give `Refused`.

**In `start.rs`** the running service calls `advance` after each wait of the same `Limit` as between tries. `Database`, `Audit` and `Files` are logged when they begin, and tried again. `Restored` and `Refused` end the service: log an error, append `StartRefused` with the code `database_restored` or `keys_refused`, waiting for that at most 1 second and only logging a failure of it, then `run` returns an error at once, without waiting for calls under way, and the process ends with 1. Do not call `lost`, whose line names the lease. The next start reports `refused`.

- [ ] **Step 1: Write the failing tests** of a restored database (in `restore.rs`; a copy is `CREATE DATABASE … TEMPLATE`)

```rust
#[tokio::test] async fn a_restored_database_is_refused() {
    // Copy 1 before the first `open`, copy 2 after it. Then a phone's row and an entry, and `advance`. On
    // each copy: open is Restored, no row was added, and the files are the same. On the original: Ok.
    // The real binary on copy 2: refused database_restored, setup null and not no_owner, one start_refused
    // in the log.
}
#[tokio::test] async fn a_restore_that_loses_a_waiting_revocation_is_refused() {
    // open with a phone linked; copy. break_audit_log, then requests::remove_approver_device: the last
    // entry's number and hash are as in the copy. `advance`. On the copy: Restored.
}
#[tokio::test] async fn a_restore_that_loses_nothing_is_taken() {
    // open, copy. On the original append a StartRefused, as a new program that does not start does, and
    // `advance`: Ok, and the file `mark` is byte for byte the same. open on the copy is Ok, with the same
    // fingerprints.
}
#[tokio::test] async fn a_restore_under_a_running_service_does_not_move_the_mark() {
    // The real binary, running. The test appends an entry on a pool of its own (not a StartRefused): wait
    // until the file `mark` has its number and hash, and keep the file's bytes. Then, as the schema's
    // owner and in one transaction, delete that entry and set audit_head to the one before, as a restore
    // in place leaves it. Wait until the process has ended: exit code 1. The file is byte for byte the
    // same, and there is no `mark.new`. `advance` and `open`, called by the test: both Restored, and the
    // file is still the same. Start the binary again and wait for refused database_restored: the last entry
    // is a start_refused with that code. Do not count them: the first process gives its own entry only a
    // second, which a busy machine can exceed.
}
#[tokio::test] async fn a_log_accepted_anew_is_taken() {
    // Delete the last entry, AuditLog::accept: open is Ok. Copy; append an entry; `advance`. On the copy,
    // whose entry 1 is the same: Restored.
}
#[tokio::test] async fn a_lost_mark_is_a_lost_key() {
    // Gone, empty, 0640, not JSON: each Refused, and no mark was made.
}
#[tokio::test] async fn the_mark_follows_a_running_service() {
    // The real binary, running. The test appends an entry on a pool of its own: wait until the file
    // `mark` has its number and hash. Kill the service with SIGKILL and start it again: running.
}
```

- [ ] **Step 2: Write the failing tests of the setup and the status** (`status.rs`, and beside the code)

```rust
#[test] fn the_state_is_the_first_thing_missing() {
    // All combinations but `owner` without `had_owner`, which no database can give, against the
    // spec's table.
}
#[tokio::test] async fn after_the_last_phone_no_first_phone_can_be_linked() {
    // A row in approver_devices with this receipt key: owner_linked. Set its removed_at: owner_lost, next
    // recover_or_start_over. A row with another receipt key alone: owner_lost. As the service role,
    // DELETE on the table: permission denied, and still owner_lost. After start_over: no_owner.
}
#[tokio::test] async fn each_later_state_is_reported() {
    // By SQL: an agent and a grant change their facts. The facts are read again at each question. With
    // a phone's row, Facts::read(…, true) gives in turn secret_store_linked, first_agent and ready.
}
#[tokio::test] async fn health_answers_while_setup_cannot() {
    // Another session holds ACCESS EXCLUSIVE on approver_devices: /healthz answers "ok" at once, and the
    // status has setup null.
}
#[tokio::test] async fn the_status_holds_no_secret() {
    // With rows in every table that Facts reads: no key, label, name or fingerprint in the body.
}
#[test] fn status_exits_by_what_it_found() {
    // The binary against a std UnixListener of the test that sends canned JSON: running -> 0, and the
    // text names the state and the next step. running with audit_log_takes_entries false, waiting,
    // refused -> 1, with the reason's sentence. Nothing on the socket -> 1, "warden does not answer".
    // --json prints the answer as it came. Only WARDEN_CONTROL_SOCKET is set. Control characters in an
    // answer are not printed raw. The rest of the wording is free.
}
```

- [ ] **Step 3: Run.** Expected: does not compile.
- [ ] **Step 4: Implement**, the mark first. The client is `reqwest` with `unix_socket`, no proxy, no redirects, 3 seconds. Text goes through `warden_broker_proto::doctor::sanitize`. `standalone status` does not need `WARDEN_MODE`.
- [ ] **Step 5: Run**, with the tests of Task 8 unedited. Then once by hand `cargo run --release -p warden-broker -- standalone status`, which must say that this version does not have the mode. The pull request says that this was done.
- [ ] **Step 6: Commit** `Report what a standalone warden still needs (<bead>)`.

If this grows past what one review can hold, split it after the tests in `restore.rs`: the mark first, then the setup and the status.

---

### Task 10: The other commands, and doctor

**Files:** Create `doctor/standalone.rs`, `tests/it/standalone/{commands,doctor}.rs`. Modify `main.rs` (`deployment()` and its callers, the match of Task 6), `doctor/{mod,live}.rs`, `standalone/keys.rs`, `standalone/client.rs`. The dispatch on the mode is in `doctor/live.rs`: `mod.rs` has no room.

**Interfaces, produced:**

```rust
/// The deployment for a command: `WARDEN_DEPLOYMENT`, or in standalone mode what `look()` finds.
/// `Current(d)` and `Older(d)` give `d`: `store::open_migrated` still stops what needs this program's
/// version. The others are errors. `Newer`: "the database is newer than this program: use the newer
/// warden-server". `NotPrepared`: names prepare-database. `Refused`: its text.
/// When the role that connects is the owner of the database, it also refuses other owners' code
/// before it gives `d`: see "Commands that the owner of the database runs".
async fn deployment() -> Result<Deployment>;

// standalone/keys.rs
/// What `open` checks, the mark included, without making, adding or deleting anything.
pub(crate) async fn verify(state_dir: &Path, deployment: &Deployment, pool: &PgPool) -> Result<(), KeysError>;
// standalone/client.rs: the body of the answer, which `status` prints and doctor reads
pub(crate) async fn fetch(socket: &Path) -> Result<String>;

// doctor/standalone.rs
/// Doctor's report in standalone mode.
pub(super) async fn report(asked: Asked) -> Report;
/// `report` on these settings, for the user `runner`, who runs it.
async fn report_for(asked: Asked, settings: &Standalone, runner: u32) -> Report;
```

**Commands that the owner of the database runs** (`audit accept` must). `store::open_migrated` puts the state schema first on the search path, so nothing of another role's may be in it. When `current_user` owns the database, run task 3's `check_others_code` on `schemas(d.schema())` (`store/standalone/prepare.rs`), in a transaction that begins with `search_no_schema_of_users` (`store/standalone.rs`), and refuse before any pool is opened or any schema is used. Word its refusal so that it is true of these commands, and give `store` the one `pub` function that the binary and doctor need for it. Doctor does the same before its database checks, and reports the refusal as a FAIL under `database`. Any other role is not checked: the check takes the role that runs it for the owner of everything.

Refused in the mode: the list of the spec's section "Commands in this mode", `launcher from-delegate` and `healthcheck` included. The match over `Command` that decides it has no `_` arm, down to the subcommands, so a new command must choose. In the mode, `audit accept` ends by saying to start the service before accepting again: the mark does not pass two in a row.

Doctor's checks, by name: `config`, `settings`, `standalone.state_dir`, `standalone.keys`, `control.socket`, `control.answer`, `database`, `database.directory`, `audit.log`, `audit.access`, `audit.size`, `administrator`, `setup.owner`, `setup.secret_store`, `setup.agent`, `setup.first_request`. The database checks reuse `audit_log::probe` and `audit_table::probe`. `database.directory` also fails when `WARDEN_DATABASE_UID` is the user that runs doctor. `administrator` passes with a helper, and with `root` passes with the text of what that gives up. `--check-github` and `--send-test-notification` say that this mode has none.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn commands_that_give_access_are_refused_in_the_mode() {
    // Each in the spec's list: exit 1, names WARDEN_MODE, and the database is unchanged.
}
#[tokio::test] async fn commands_that_read_or_end_access_find_the_deployment() {
    // agent list, agent revoke, approver-device list and remove, audit verify and export: exit 0, also
    // with the version set to STATE_VERSION - 1 (one less than the newly prepared database holds).
    // Removing the last phone says what is left to link another.
    // On a database that is not prepared: exit 1, names prepare-database.
}
#[tokio::test] async fn the_owners_commands_never_run_a_function_of_the_roles() {
    // A function that the service role owns, in the state schema: audit verify and agent revoke, run
    // as the database's owner, exit 1, and it did not run. In public: they work, and it did not run.
}
#[tokio::test] async fn a_newer_database_is_named_as_such() {
    // Version STATE_VERSION + 1 (one more than the newly prepared database holds): agent list, agent
    // revoke and audit verify: exit 1, "newer than this program", and nothing changed.
}
#[tokio::test] async fn doctor_reports_a_new_warden_without_a_failure() {
    // In doctor/standalone.rs, as `report_for` is private: PostgreSQL and warden run as one user in the
    // tests, which the real binary rightly fails. A database as in the test of start.rs in Task 7, and
    // the service by start::run until its status says running. report_for with another user's number as
    // `runner`: exit_code(false) is 0, exit_code(true) is 7. The four setup checks are COULD NOT CHECK,
    // each with what to do. Prepared with root: `administrator` names sudo.
    // With the test's own number: `database.directory` is the one FAIL.
}
#[tokio::test] async fn doctor_names_what_is_wrong() {      // the real binary, in tests/it
    // The state directory 0755; a key gone; a directory of an unknown deployment, with its ID; a restored
    // database, under standalone.keys; the socket's directory 0770; the service stopped; a DELETE grant on the log; version STATE_VERSION - 1; the
    // database's directory 0777: each FAIL under its name. Doctor changed nothing.
}
#[tokio::test] async fn doctor_makes_no_key() { /* before the first start: no directory afterwards */ }
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Let doctor and the commands know the standalone mode (<bead>)`.

---

### Task 11: The guide, a whole walk, and the mode in releases

**This task lifts the refusal of Task 2.** Merge it only when Tasks 1 to 10 are on `main`, and the beads `warden-t6ea.8.12` (refuse a second run that names another service role) and `warden-t6ea.8.13` (a hand-made view over the audit log gets DELETE granted) are done.

**Files:** Create `docs/standalone.md`, `tests/it/standalone/walk.rs`. Modify `standalone.rs` (delete `check_offered`, `offered` and `NotOffered`, and their calls and test), `main.rs` (unhide the subcommand), `config/warnings.rs` (`pub fn is_setting(name: &str) -> bool`, for the test below, which `unknown_settings` uses too), `docs/{configuration,postgres,deployment,interfaces,threat-model,assurance-case,security-assessment}.md`, `README.md`, `CHANGELOG.md`.

The guide, for a person on Linux: what the mode is and is not yet (no phone can be linked, and nothing listens for agents), a host dedicated to warden and why `--administrator root` is acceptable only there, the two users and the control group, the three directories with their modes and owners, PostgreSQL with peer authentication and `pg_ident.conf`, `prepare-database`, a systemd unit with the settings, `standalone status`, doctor, that `WARDEN_DATABASE_UID` is never a person's account, an update with the dump before it and **the spec's rule for restoring it**, starting over, a lost database, a database that was restored and what warden does not detect, backups (the state directory first, then the database). Then "The control channel": the JSON of each answer, the error form, the limits, that `/healthz` does not mean ready, and that a reader ignores unknown fields. Examples use generic names and `/var/lib/warden`, `/run/warden`.

The other documents: `configuration.md` has the table of the spec, the refused settings, the commands and doctor's checks. `postgres.md` says at the top that the steps by hand are for the hosted service, and what `prepare-database` does. `threat-model.md` has the section "Standalone mode" with the ten points of the spec, and a line in "Deployment assumptions". `assurance-case.md` and `interfaces.md` have the control socket. `security-assessment.md` has an entry with the date of the merge. `deployment.md` and `README.md` point to the guide. `CHANGELOG.md` has the mode under Added, saying that no phone can be linked yet.

- [ ] **Step 1: Write the test**

```rust
/// The guide's steps in order, with the real binary.
#[tokio::test] async fn from_nothing_to_starting_over() {
    // prepare-database; serve; status says no_owner; a second prepare-database while it runs says up to
    // date; a phone and an agent by SQL; status says owner_linked; remove the phone: owner_lost; stop;
    // start-over without and with --confirm; serve; status says no_owner; the old directory is gone;
    // audit verify passes, and the export has every entry since the start.
}
#[test] fn the_guide_names_real_commands_and_settings() {
    // Every `warden-server …` in docs/standalone.md parses with --help appended, and every WARDEN_*
    // name in it is_setting().
}
```

- [ ] **Step 2: Run.** The walk is expected to PASS if tasks 1 to 10 are right: a failure is a bug in one of them, to fix at its cause. The second test FAILS until the guide exists.
- [ ] **Step 3: Write the documents**, run `scripts/gate.sh`, and try the guide once on a Linux machine or container with a real second user and peer authentication, with a build without the `testkit` feature. The pull request says whether that was done.
- [ ] **Step 4: Check the threat model against the tests.** Each claim of the new section names the test that pins it, in the pull request. A claim without one is reworded or gets its test here.
- [ ] **Step 5: Commit** `Offer and document warden's standalone mode (<bead>)`.

---

## For the parts that follow

- **The phone** adds rows to `approver_devices` and the first operation under `/v1/begin/`, with the code for the spec's eight rules (rules 1 and 8 except `begin_recovery` as well as the first phone), `Operation::BeginFirstPhone`, `Operation::ConfirmFirstPhone` and `Operation::BeginRecovery`, and the one-time ID. Three items here already have the shape that it needs, and it does not change them: `Operation` carries what it is about (Task 5), `Peer` holds the user ID (Task 6), and `Facts::read` is told whether there is a store (Task 9). Its tests: a begin statement is refused as a confirm, a confirm for another phone's key is refused, each is refused the second time, and a copy of the database from before the link is `database_restored`. It reports a link complete only after `mark::advance` returned `Ok`. On any error it reports none, and the loop of `start.rs` ends the service if it must. It brings the first listener, so it follows the spec's section "What the first listener must bring": the gate, the identity source with `device_of` behind it, and their tests with the real binary. It uses `ListenerKey`.
- **Secrets** puts its token in the deployment's directory, and tells `Facts::read` that there is a store.
- **The Mac app** builds the root helper of the spec's section "With a helper", and proves on a Mac that a launch daemon can have the system ask, that it asks each time, and that the prompt of `confirm_first_phone` shows the added line with the check code. It follows "What the installer has to do", the rule for restoring a dump, whose steps no test here covers (Task 9 tests only that the service takes a dump that lacks nothing but `start_refused` entries), and the rules for the watcher. It owes the answer to a restore of the state directory and the database together, which the service cannot see. It releases `warden-server` for macOS.

## Open questions for the owner

None. The brief lists the calls that the owner can override.
