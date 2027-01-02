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
- **Every command that runs as the owner of the database treats it as one that a less trusted role may have touched**, and reuses the protection of Task 3 (`store/standalone/prepare.rs`, `prepare/others.rs`, `prepare/rights.rs`) rather than writing its own.
- **No refusal of an owner-run command advises a next run that accepts whatever administrator is stored by then:** advice comes from `store/standalone/next_run.rs`, and names the administrator that the run read, or asks for the one that the owner chose.
- **Anything that an owner-run command trusts from the database (as the stored administrator)** is read before the role is kept out or granted anything, compared again once the role is kept out and at the deciding look, and protected by that look like the audit log. A value that changed between two readings is refused as a change made during the run.
- Since Task 5: `prepare(&role, Some(&Administrator::Root))` (a new database needs `Some`), `prepare_with(role, administrator, migrations, to)`, `fixture::prepare_with_next(&role, administrator, sql)`, `start_over(id, &role, word)`, and in `tests/it` the constant `ROOT`, `starts_over(db, &role, &deployment, word)`, `prepare_args(role)` and `run_prepare(db, role)`, which pass `--administrator root`.
- `CREATE DATABASE … TEMPLATE` needs a source without connections: a test that copies a database closes every pool and stops every service on it first.
- Test SQL that sets another version first drops the check `broker_identity_version_check`.
- Every test that touches `warden_standalone` or `warden_catalog` uses a database of its own (`tests/it/common/own_database.rs`), and roles with random names: roles are shared by the whole cluster.
- `files::open_directory` refuses a symbolic link anywhere on the path. On macOS the temporary directory is behind one, so every test canonicalizes its `TempDir` first.
- Keep files under about 800 lines. `config.rs` (756), `config/tests.rs` (843), `doctor/mod.rs` (764) and `store.rs` (690) are near or over it, and so are `audit/event.rs` and `tests/it/standalone/keys.rs`: new code and new tests go in new files. For the audit events that means `audit/event.rs` and its submodules under `audit/event/`, and for the tests of starting over the start-over test modules under `tests/it/standalone/`. Files near 800 lines are split, so find the right module by searching for the item or the test, not by the file name in this plan.
- Run one test with `bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E 'test(<name>)'`. Run `scripts/gate.sh` once before each push.
- A test block whose body is comments lists the assertions that the test must make. Write each as code before implementing.
- Commit with `git commit -s` under the configured identity, signed.
- Since Task 6: before a command connects to the database of this mode, it checks the directory of the database's socket with `store::standalone::directory::check`. The commands of Tasks 2 to 5 do it through `connect_as_the_owner` (`store/standalone/prepare.rs`), and the service does it at the start of each try, in `check_database` (`standalone/start.rs`), before its first look. The later looks and connections of that try do not repeat it.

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
| `crates/broker/src/store/standalone/prepare/others.rs` | 3 | What other roles own, may add and have open in the database |
| `crates/broker/src/store/standalone/prepare/rights.rs` | 3 | The rights of the service's role: taken, given, and the last look |
| `crates/broker/postgres/standalone/0001_layout.sql`, `grants.sql` | 2 | The schema `warden_standalone`, the grants |
| `crates/broker/src/main/standalone.rs` | 2 | The subcommands |
| `crates/broker/src/store/standalone/start_over.rs` | 4 | `start-over` |
| `crates/broker/src/audit/moved.rs`, `audit/event/standalone.rs` | 4 | Moving the log, the bodies of the new entries |
| `crates/broker/src/standalone/administrator.rs` | 5 | The administrator's statement |
| `crates/broker/src/store/standalone/next_run.rs` | 5 | What a refusal says to run next |
| `crates/broker/src/config/standalone.rs`, `config/tests/standalone.rs` | 6 | `Mode`, `Standalone`, what each mode refuses |
| `crates/broker/src/standalone/state.rs` | 6 | `ServiceState`, `Reason` and its sentences |
| `crates/broker/src/standalone/socket.rs`, `control.rs`, `start.rs` | 6 | The control socket, its router, the start sequence |
| `crates/broker/src/store/standalone/directory.rs` | 6 | Whether the socket's directory can be trusted |
| `crates/broker/src/standalone/keys.rs` | 8 | Making, loading and forgetting keys |
| `crates/broker/src/standalone/setup.rs`, `client.rs` | 9 | Facts and state, `standalone status` |
| `crates/broker/src/audit/position.rs`, `standalone/mark.rs` | 9 | How far the log has come, and the file that remembers it |
| `crates/broker/src/doctor/standalone.rs` | 10 | Doctor's report in this mode |
| `crates/broker/tests/it/standalone.rs`, `standalone/{prepare,hosted,update,others,last_look,unconfirmed,start_over,administrator,next_run,serve,lease,keys,status,restore,commands,doctor,walk}.rs` | 2 on | Tests, in the files that each task names |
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

`set_grants`, in this order: for each of the three schemas, `REVOKE ALL ON ALL TABLES IN SCHEMA`, `ALL SEQUENCES`, `ALL FUNCTIONS` and `ON SCHEMA … FROM <role>`; `grants.sql`; `REVOKE ALL ON <each audit_entries_archive_*> FROM <role>`, as "ALL TABLES" gave them; `REVOKE ALL ON DATABASE <db> FROM PUBLIC`; `REVOKE ALL ON SCHEMA public FROM PUBLIC`; `GRANT CONNECT ON DATABASE <db> TO <role>`. The database's name comes from `quote_ident(current_database())`. Task 3 moves this to `prepare/rights.rs`, and takes the rights of `PUBLIC` and those that the role passed on too.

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

**Files:** Create `store/standalone/prepare/{others,rights}.rs`, `tests/it/standalone/{update,others,last_look}.rs`. Modify `store.rs`, `store/migrations.rs`, `store/standalone.rs`, `store/standalone/prepare.rs`, `store/fixture.rs`, `main/standalone.rs`, `scripts/postgres-test.sh` (prepared transactions). The design's database sections say what this became in review.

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
pub(crate) const MIGRATIONS: [Migration; 26];
/// The catalog's own series: 0002, 0013, 0024. `layout.catalog` counts those applied.
pub(crate) const CATALOG: [&str; 3];
/// Put the state schema first on the search path, until the transaction ends.
pub(crate) async fn use_schema(conn: &mut PgConnection, deployment: &Deployment) -> Result<(), sqlx::Error>;
/// As in Task 1, now with the list and the version it leads to. Leaves the new schema on the path.
pub(crate) async fn make_state(conn: &mut PgConnection, deployment: &Deployment, migrations: &[Migration], version: i64) -> Result<()>;

// store/standalone.rs: `Found` gains
Older(Deployment),
/// Nothing opens it with this program, so there is no deployment to give.
Newer,
// and, private:
/// `SET LOCAL search_path = pg_catalog, pg_temp`.
async fn search_no_schema_of_users(conn: &mut PgConnection) -> Result<(), sqlx::Error>;
/// `look`, on `conn`, for a program whose state version is `current`.
async fn found(conn: &mut PgConnection, current: i64) -> Result<Found, sqlx::Error>;

// store/standalone/prepare.rs: `Prepared` gains
Migrated { from: i64, to: i64 },
/// `prepare` with the list of migrations and the version it leads to.
pub(crate) async fn prepare_with(role: &RoleName, migrations: &[Migration], to: i64) -> Result<Prepared>;
// The rest of prepare.rs is private:
async fn be_the_only_run(conn: &mut PgConnection) -> Result<()>;   // the session's lock, over all its transactions
async fn begin(conn: &mut PgConnection) -> Result<Transaction<'_, Postgres>>;   // with search_no_schema_of_users
async fn check_server(conn: &mut PgConnection) -> Result<()>;      // and that the owner itself runs this
enum Look { First, Second }
/// What the first transaction of an update does: the lease is free, `check_others`, `rights::check_audit_log`.
async fn keep_out(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()>;
/// Both transactions begin with it: no session and no older transaction of others, no right to add
/// code, no CONNECT, no code of others. `First` takes the rights, `Second` refuses one that it finds.
async fn check_others(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName, look: Look) -> Result<()>;
fn schemas(state: &str) -> [&str; 3];
fn unchanged(error: &anyhow::Error) -> anyhow::Error;              // "nothing was changed: …"

// store/standalone/prepare/others.rs, a private module, all `pub(super)`
async fn check_warden_is_the_owners(conn: &mut PgConnection) -> Result<()>;   // before any table of warden's is read
async fn wait_for_sessions(conn: &mut PgConnection) -> Result<()>;
async fn wait_until_nothing_older_can_commit(conn: &mut PgConnection) -> Result<()>;
async fn check_rights_to_add(conn: &mut PgConnection, schemas: &[&str; 3]) -> Result<()>;
async fn check_code(conn: &mut PgConnection, schemas: &[&str; 3]) -> Result<()>;   // in any schema; and triggers, against TRIGGERS

// store/standalone/prepare/rights.rs, a private module, all `pub(super)`
async fn check_role(conn: &mut PgConnection, role: &RoleName) -> Result<()>;
async fn take_rights(conn: &mut PgConnection, schemas: &[&str; 3], role: &RoleName) -> Result<()>;
async fn set_grants(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()>;   // from Task 2
/// The look that decides: `wait_until_nothing_older_can_commit`, `check_role`, `check_rights`.
async fn check_settled(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()>;
async fn check_rights(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()>;
/// What the role can do on the log, through any relation in any schema that leads to it.
async fn check_audit_log(conn: &mut PgConnection, schema: &str, role: &RoleName) -> Result<()>;

// store/fixture.rs, behind the testkit feature
/// `prepare` by a later program: `sql` is its one migration more, to STATE_VERSION + 1.
pub async fn prepare_with_next(role: &RoleName, sql: &'static str) -> Result<Prepared>;
/// Until it is dropped, the command refuses at once where it would wait for sessions and transactions.
pub fn wait_for_no_session() -> Lowered;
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
    // The role is kept out. prepare() lets it in again, and then all is as before.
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
// others.rs: no code of another role runs as the owner. last_look.rs: no success while the service's
// role can change the audit log. One test for each way in.
```

- [ ] **Step 2: Run** `-E 'test(/standalone::(update|others|last_look)/) | test(/store::migrations/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** On every path, `check_warden_is_the_owners` comes before `found`, and `check_settled` decides whether the command succeeded. An update, which is needed if anything is missing, the catalog's files included, is two transactions on one connection. The first is `keep_out`: once it is committed, the service's role has no right and cannot connect. The second begins with `check_others` again, migrates, sets the grants, calls `check_settled` and commits, which lets the role in again. A failure in the second leaves the schema and the data as they were and the role kept out. This command, run again, recovers, and so does that of the earlier program. To migrate: set `search_path` to the state schema, as the files ask. Take the lease with `store::claim_stopped`. Apply each of `MIGRATIONS` whose `makes` is above the database's version, then `CATALOG` from the stored count on, and store the new count. The grants are set in every case.
- [ ] **Step 4: Run, then commit** `Migrate the standalone database with the same command (<bead>)`.

---

### Task 4: `standalone start-over`

**Files:** Create `store/standalone/start_over.rs`, `audit/moved.rs`, `audit/event/standalone.rs`, `tests/it/standalone/start_over.rs`. Modify `audit.rs` (`mod moved;` and `pub(crate) use self::moved::{check_log, move_log};`), `audit/{check,known,accept,import}.rs` (the schema's prefix, in Step 3), `audit/event.rs` (one line), `store.rs` (`pub(crate) use migrations::use_schema`), `store/standalone.rs` (`pub mod start_over;`), `tests/it/standalone.rs` (`#[cfg(test)] mod start_over;`), `store/fixture.rs`, `store/standalone/prepare.rs` and `prepare/{others,rights}.rs` (visibility and the wording of errors, in Step 3), `main/standalone.rs`.

**Two transactions, as an update.** This command deletes and writes as the owner of the database, so it has the protection of Task 3. The first transaction changes nothing but rights: it refuses what it can refuse, takes every right of the service's role, `CONNECT` included, and is committed. The second looks for other roles again, starts over, and lets the role in. Unlike an update it ends with a new deployment, so:

- **A failure in the second transaction** leaves the old deployment in use, with its data, its log and its keys, and the role kept out. Nothing is forgotten, and a service that is started waits with `database_unreachable`.
- **Two commands let the role in again.** `start-over`, run again with the same ID, starts over and gives the role its rights on the new deployment. `prepare-database` gives it back those on the old one, and nothing is started over. The error names both.
- **What can be refused is refused in the first transaction**, which is then rolled back, so the role keeps its rights: another ID, a service that runs, an older schema, a log that does not verify.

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
pub(crate) async fn move_log(pool: &PgPool, conn: &mut PgConnection, from: &Deployment, to: &Deployment, event: &AuditEvent) -> Result<Appended, AuditError>;
/// Check the whole log of `deployment` and change nothing. It names `audit_entries` and `audit_head`
/// with their schema, so the search path need not have it. The caller holds the write lock of that
/// schema, as nothing may change the log between its two statements. The log does not verify if
/// `AuditError::is_refusal()`. Any other error says nothing of what the log holds.
pub(crate) async fn check_log(conn: &mut PgConnection, deployment: &Deployment) -> Result<(), AuditError>;

// store/fixture.rs, behind the testkit feature
/// Until it is dropped, a command in this process does not wait for a stopped service to settle:
/// `lease::SETTLE_MS` is lowered to 0, as in `prepare_with_next`.
pub fn wait_for_no_service() -> Lowered;
```

Counted: approver devices not removed, agents not revoked, automatic rules not deleted, grants that are live now.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn starting_over_forgets_everything_but_the_log() {
    // Prepare. Insert a trusted app, a phone, an agent, a rule, a grant and a catalog entry.
    // Append 3 entries, and leave one in unwritten_audit. Keep `audit export`.
    // start_over(id): a new ID and a new audience.
    // EVERY table of the new state schema and of warden_catalog is empty, by listing them from
    // pg_class, except broker_identity, broker_run_time, audit_entries, audit_head, unwritten_audit,
    // request_limits. request_limits has one row, the defaults, also where the old one was changed.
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
    // Lease held -> refused. An entry deleted -> refused, names `audit accept`. Version STATE_VERSION - 1
    // -> refused, names prepare-database. Nothing changed: `snapshot` is the same, so the service's role
    // has its rights and can connect.
}
#[tokio::test] async fn a_start_over_that_is_cut_short_leaves_the_role_out_and_a_rerun_recovers() {
    // An event trigger of the test ON sql_drop raises when pg_event_trigger_dropped_objects() has the old
    // state schema, the last large step, and not when it has the catalog's. Err, which says that the role
    // is kept out and names both commands. look() is Current(old), and the role cannot connect.
    // prepare(): UpToDate, and `snapshot` is that from before the start-over. Cut short once more, then
    // without the trigger start_over(old) again: Ok, and the role can connect.
}
#[tokio::test] async fn the_archives_of_a_broken_log_are_kept() {
    // After `audit accept` made audit_entries_archive_<n>, that table is in the new schema, and the
    // service role can neither read nor change it.
}
#[tokio::test] async fn the_service_role_cannot_start_over() { /* refused: not the owner. Unchanged */ }
#[tokio::test] async fn start_over_never_runs_code_of_the_role() {
    // Each on a database of its own, with `plant` and `trap`, and `snapshot` the same after each refusal:
    // - hashtextextended(name, integer), which the lease would call, in the state schema: start_over and
    //   what_is_forgotten are refused. In public: start_over is refused, as Task 3 takes an object of
    //   another role's in no schema, and what_is_forgotten is Ok. Never "the planted function ran".
    // - a trigger of the owner's on a table of the old schema that runs the role's function; a table of
    //   the role's in a schema of its own, with a foreign key to <old>.requests: start_over is refused.
    // - a session of the role's, and a transaction that it prepared: refused, with wait_for_no_session.
}
#[tokio::test] async fn code_that_comes_before_the_role_is_kept_out_stops_start_over() {
    // As comes_before_the_rights_are_gone(false) in others.rs: the role commits its function once the
    // first transaction is committed. Err that names the function and says that the role is kept out;
    // look() is Current(old). Drop the function: start_over is Ok.
}
#[tokio::test] async fn code_that_comes_during_the_first_transaction_is_never_run() {
    // The role has CREATE on the state schema, given by hand. A session of the test (database.options(None))
    // holds the write lock with SELECT pg_advisory_lock(hashtextextended('<old schema>', 0)), in no
    // transaction, so that no wait for older ones sees it. Beside start_over(old): command_waits_for_a_lock,
    // and the first transaction has then taken the rights and not committed. The role logs in, makes
    // hashtextextended(name, integer) and an operator = (bigint, integer), both with `trap`, in the state
    // schema, commits and disconnects. Then the lock is released.
    // Err from the second transaction: names the function and says that the role is kept out, never
    // "the planted function ran". look() is Current(old).
}
#[tokio::test] async fn no_start_over_succeeds_while_the_role_can_change_the_log() {
    // A view reports.log of the owner's over audit_entries, DELETE on it granted to the role: refused,
    // names the view, "nothing was changed", `snapshot` the same. Drop it: Ok, and as the role UPDATE and
    // DELETE on the new audit_entries are refused.
    // Then one that only the last look can see: the view again, without a right, and an event trigger of the
    // test ON sql_drop that runs GRANT UPDATE ON reports.log TO the role, inside the second transaction. Err
    // that names the view and says that the role is kept out, look() is Current(old). Without the trigger: Ok.
}
```

The helpers are in `tests/it/standalone/`, as merged by task 3, and a module here reaches them as they are: `snapshot` in `standalone.rs`; `prepared`, `plant` and `trap` in `update.rs`; `log_in`, `run`, `until`, `command_waits_for_a_lock`, `the_role_is_kept_out` and `prepared_by_a_plain_owner` in `others.rs`. `fixture::wait_for_no_session` makes a refusal immediate. Each test that calls `start_over` in its own process holds `fixture::wait_for_no_service()`, as `claim_stopped` otherwise waits for a service to settle.

As built, `start_over_never_runs_code_of_the_role` is four tests (a function, a trigger, a referring table, a session or prepared transaction). Added: `it_says_what_is_left_to_do`, `start_over_never_runs_a_policy_of_the_roles`, which uses `others::with_a_policy_of_the_roles` (`pub(super)`), and `a_last_step_that_is_not_confirmed_is_not_called_a_failure`, where the database refuses the last commit (a deferred trigger), so no lost answer is tested.

- [ ] **Step 2: Run** `-E 'test(/standalone::start_over/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** This command runs as the owner of the database, so no code of another role may run. Reuse these, as merged by task 3, and write no check of your own:
  - in `store/standalone.rs`, private, which `start_over`, a module under `standalone`, reaches as they are: `search_no_schema_of_users(conn)`, which is `SET LOCAL search_path = pg_catalog, pg_temp`, and `found(conn, STATE_VERSION)`.
  - in `store/standalone/prepare.rs`, private: make these `pub(super)`. `be_the_only_run(conn)`, `begin(conn)`, `check_server(conn)`, `unchanged(&error)`, `keep_out(conn, &Deployment, &RoleName)`, `check_others(conn, &Deployment, &RoleName, Look)`, the enum `Look`, and the lines `mod others;` and `mod rights;`.
  - in `prepare/others.rs`, `check_warden_is_the_owners(conn)`, and in `prepare/rights.rs`, `check_role(conn, &RoleName)`, `set_grants(conn, &Deployment, &RoleName)` and `check_settled(conn, &Deployment, &RoleName)`. They are `pub(super)`, which ends at `prepare`: make them `pub(in crate::store::standalone)`. The others stay as they are: `check_others` and `check_settled` call them, `others::wait_until_nothing_older_can_commit` included.
  - in `store/migrations.rs`, both `pub(crate)`: `use_schema(conn, &Deployment)` and `make_state(conn, &Deployment, &MIGRATIONS, STATE_VERSION)`.

  Four errors speak of an update: those of `keep_out`, of `check_others` on `CONNECT`, of `check_rights_to_add` and of `check_code`. Word them so that they are true of `start-over` too. They go on saying to remove what another role made, never to keep it under another owner.

  One connection, which `be_the_only_run` holds the lock on for both transactions.

  **The first transaction**, each error before the commit through `unchanged`. An error of the commit itself says instead that the database did not confirm it, as its answer can be lost, that nothing was deleted, that the role may be kept out, and names both commands. The steps: `begin`, which also sets the safe search path; `check_server`; `check_role`; `check_warden_is_the_owners`, before any table of warden's is read; `found`, which must be `Current` with the confirmed ID (`Older` names `prepare-database`); `keep_out`; the write lock, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))` with `old.schema()` bound, as `keep_out` takes the lease; `audit::check_log(old)`; commit. From here on the role has no right and cannot connect.

  **The first transaction never puts the state schema on the search path**, so it calls neither `use_schema` nor `requests::lock_writes`, which reads `current_schema()`, and opens no pool. Until it is committed, a role can still use a right that it takes. With `CREATE` given by hand, the service's role could add a function or an operator to the state schema that fits a call better than PostgreSQL's own, and this transaction would run it as the owner.

  **What `check_log` says.** If `AuditError::is_refusal()`, the log does not verify: the error says so, with the reason, and names `audit accept`. For every other error (the database failed, `Late`, `LockTimeout`) it says that the log could not be checked, with the reason, and does not name `audit accept`. `check_log` is `check::read_chain` into `tokio::io::sink()` with `STATEMENT_WAIT`. `read_chain` and `known::recorded` get the schema's prefix as an argument: `"<schema>."` from `check_log`, and `""` from today's callers in `check.rs`, `accept.rs` and `import.rs`.

  **The second**, each error with what the role's state is and the two commands that end it: `begin`; `check_others` with `Look::Second`, before anything is deleted or changed; `found` is still `Current(old)`; `use_schema(old)`; `store::claim_stopped`, which takes the lock of the schema that is first on the path; `requests::lock_writes`; count; `search_no_schema_of_users` again; drop the catalog's schema and apply all of `CATALOG`; `make_state`; `use_schema(old)` again, as `make_state` leaves the new schema on the path; `move_log`; `search_no_schema_of_users` again; mark the old deployment, add the new one, `DROP SCHEMA <old> CASCADE`; `found` must be `Current(new)`; `set_grants` for the new one; `check_settled` for the new one; commit. `check_settled` comes last, with nothing between it and the commit: it calls `wait_until_nothing_older_can_commit`, then looks at what the role can do on the log in the new schema, whatever gave it the right. Only the commit lets the role in; after it, call `Appended::log` on what `move_log` returned. If the commit itself fails, its answer may be lost, so the error says instead that it is not known whether warden was started over, and that `start-over` without `--confirm` shows the deployment in use. Here the state schema may be on the path: the rights are committed as taken, and `check_others` has found no code and no right to add any.

  `DROP SCHEMA <old> CASCADE`, and that of the catalog, also drop what the owner built on their tables in other schemas, such as a view or a materialized view with its data. A view over the audit log alone stays, as that table is moved first.

  A pool on the old deployment puts its schema first on every connection: open the one for `move_log` only after the second `check_others`, and close it before `check_settled`. `what_is_forgotten` changes nothing and keeps nobody out, so it may run beside other roles: `begin`, `check_server`, `check_warden_is_the_owners`, `found`, count, roll back. It never puts the state schema on the path, as a role with a right given by hand could add a function there meanwhile: it names each table with its schema, as `look` does. `move_log`, with the search path on the old schema, begins with `check_log(from)`, drops the new, empty `audit_entries`, moves the old one and each `audit_entries_archive_*` with `ALTER TABLE … SET SCHEMA`, copies `audit_head`, copies `unwritten_audit` without its ids in their order, then sets the search path to the new schema and appends the entry (`append_in`).
- [ ] **Step 4: Output.** On success it says, on stderr: start the service now, as the old keys stay on the disk until then, and it is done once the service runs; certificates and tokens already handed out work until they end; revoke the 1Password token on 1Password's website if there was one.
- [ ] **Step 5: Run, then commit** `Start a standalone warden over, keeping its audit log (<bead>)`.

---

### Task 5: The administrator's word

**Files:** Create `standalone/administrator.rs`, `store/standalone/next_run.rs`, `tests/it/standalone/{administrator,next_run}.rs`. Modify `0001_layout.sql` (the column `administrator`, as in the spec), `store/standalone.rs` (reading the choice, `check_same_administrator`, `AdministratorChanged`), `store/standalone/{prepare,start_over}.rs`, `store/standalone/prepare/rights.rs`, `store/fixture.rs`, `main/standalone.rs`, `audit/event/standalone.rs`, `tests/it/standalone/last_look.rs`, and the callers of `prepare` in the tests, which pass `Administrator::Root`. Modify `tests/it/standalone/start_over.rs`: every `start_over` call gains `None`; `starting_over_forgets_everything_but_the_log` expects `"by_helper": false` in the `started_over` JSON; make `fill`, `starts_over`, `is_kept_out`, `when_dropped` and `nothing_when_dropped` `pub(super)`. `is_kept_out` expects `start-over --service-role <role> --confirm <id>` in the error, so new options in the `ways_back` text of `start_over` go after that.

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
#[tokio::test] async fn the_stored_choice_is_read_without_running_code_of_the_role() {
    // Set up with others::with_a_policy_of_the_roles() (pub(super)): warden_standalone.layout belongs to the
    // service's role and has a policy that calls its function. It is prepared with root, so first set the
    // column `administrator` to the stand-in's key with database.change, which the policy does not bind.
    // prepare with the same key, and start_over with a good word, are each refused, name the table, and the
    // function did not run.
}
#[tokio::test] async fn a_good_word_does_not_pass_the_last_look() {
    // A view reports.log of the owner's over audit_entries, without a right, and
    // start_over::when_dropped(&database, deployment.schema(), "GRANT UPDATE ON reports.log TO <role>"):
    // start_over with a good word is Err, names the view, and the role is kept out. prepare(&role, None)
    // lets it in again. Then, after start_over::nothing_when_dropped, a new word starts over.
}
```

"Nothing changed" in these tests is `snapshot` (`tests/it/standalone.rs`), which has the rights too: a refused word or choice never leaves the service's role kept out.

- [ ] **Step 2: Run** `-E 'test(/administrator/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** Both commands run as the owner of the database, each in the order that Tasks 3 and 4 gave it, as merged. The new statements go here:
  - Each reads the stored choice from `warden_standalone.layout`, named with its schema, on the safe search path that `begin` set.
  - `start_over` reads the stored choice and checks the word, once, in its first transaction, after `found` and before `keep_out`, so that a refusal changes nothing. In the second, right after `check_others` with `Look::Second`, it only compares the stored choice with the one that the word was good by (`check_same_administrator`): until the first was committed, another role with a right given by hand could have changed it, and the waits must not make a good word too old. The time is `SystemClock`'s.
  - `prepare_with` compares the option with the stored choice right after `found`, which comes after `others::check_warden_is_the_owners`, and before `keep_out` or the grants. `make` stores it. An update compares the stored choice again in its second transaction, and `rights::check_settled`, which every path runs, compares it after its wait.
  - The stored choice is protected like the audit log: `rights::check_what_is_kept` (the log's query, shared as the macro `changeable!`) refuses a role that can write `warden_standalone.layout`, through any relation.
  - Nothing comes between `rights::check_settled` and the commit.

  After a start-over that failed halfway, running it again needs a new word once the old one is too old. `prepare-database` needs none. The error says so. What to run next is added in one place, `next_run.rs` (`of_prepare`, `of_start_over`, `ways_back`): the single checks say only what is wrong. An `AdministratorChanged` or `NotAllowed` error, and a text that already says what to do (`SaysAll`), get no advice. After a refusal for what another role can do (`InDoubt`), or before the choice was read, the advice asks for `--administrator` and the administrator that the owner chose.

  Tests beyond the list below are in `administrator.rs`, `next_run.rs`, `last_look.rs` (the ways to the stored choice), and in unit tests inside the source `next_run.rs`.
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
    // CONNECT taken from the role and from PUBLIC, as an update or a start-over that failed leaves it:
    // waiting database_unreachable; prepare-database again: running, by itself.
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

**Files:** Create `tests/it/standalone/lease.rs`. Modify `standalone/{start,state,control}.rs`, `standalone/start/tests.rs`, `config/standalone.rs`, `config/tests/standalone.rs`, `store/standalone/prepare.rs` (`check_own_way_to_log`), `store/standalone/prepare/rights.rs` (the wording of `check_what_is_kept`), `store/standalone/next_run.rs`, `lease.rs`, `doctor/mod.rs`, `doctor/audit_table.rs`, `main/startup.rs` (`serve_standalone` passes `lease_lost`, which is in the same file).

**What Task 6 left in the code.** `run(settings, stop)` moves its `steps` future into `tokio::select!`. `start(database_uid, &state)` returns `()`, after `Running` or a reason that cannot pass, and `steps` then pends. `check_database(uid)` and `found(look)` give `Result<(), Kept>` and drop the `Deployment`, where `Kept { by: Reason, why: String }`. `router` takes the `watch::Receiver<ServiceState>` alone. `ControlListener::bind` already holds a lock on `<socket name>.lock`, so two services never replace each other's socket: this task adds no lock file.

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

// store/standalone/prepare.rs
/// That the role that connects cannot change the audit log of `deployment` or its archives, nor the
/// stored administrator, through any relation in any schema. It waits for nothing and changes nothing. An error that holds an
/// `sqlx::Error` (`downcast_ref`) is a database that failed. Any other is a refusal.
pub(crate) async fn check_own_way_to_log(deployment: &Deployment) -> Result<()>;

// standalone/state.rs: `Reason` gains AnotherService, AuditUnreadable, AuditRefused

// standalone/start.rs
/// `lost` is called when the lease is lost. It must end the process.
pub async fn run(settings: Standalone, lost: fn(), stop: impl Future<Output = ()>) -> Result<()>;
/// Open the pool of `found`, take the lease, and look again: a migration may have run in between.
/// `between` runs just before the lease is taken, for a test. The error is what to report.
async fn claim(found: &Deployment, lost: fn(), between: impl AsyncFnOnce()) -> Result<(PgPool, BrokerLease), Kept>;
```

**The loop.** `found` and `check_database` give `Result<Deployment, Kept>`. The new steps are part of the loop of `start`, and each gives a `Kept`: the state comes from `ServiceState::kept_by`, as now. `start` returns what the service holds once it runs (the lease, the pool and the audit log), or nothing after a reason that cannot pass, and the `steps` block keeps that across its `pending`. In `run`, pin `steps` outside the `select!`, as `server` is, and select `&mut steps`, so that it is dropped after the drain: a lease that is dropped before it is free while the socket still says `running`.

**Time limits.** Each new step that waits on the database needs one, as `found` has `LOOK_TAKES`: `open_serving`, and `BrokerLease::claim`, whose limit covers the wait of `lease::settle_wait()` (5 s) as well. Put no such limit on `AuditLog::open`, which verifies the whole log, however large: the serving pool limits its statements.

**What is logged.** `Kept::why` is for the log. A database error goes through `without_names`, as now. What `audit_log_rights` and `check_own_way_to_log` find names relations and roles of the database: log it, as the sentence of `database_refused` says that the log says why, and say so in the comment on `Kept`.

**What a failure in `claim` means.** `AnotherBroker` is `AnotherService`, which can pass. After any other error of `open_serving` or `BrokerLease::claim`, ask `look()` again and report what it finds, as the step before does. If it finds this deployment `Current`, or fails itself, the reason is `DatabaseUnreachable`. This matters because the pool may open a new connection for the lease. If a migration has just run, that connection finds no table, and the error says nothing of a version. When both succeed, `look()` runs once more with the lease held. On every way out but success, the pool is closed and the lease dropped.

The query `POWERS` also looks at the schema `warden_standalone`. A hosted database has none, so nothing changes there. The status gains `audit_log_takes_entries`: false until the log is open, then whether `refuse_if_broken` is `Ok`. The log is opened after the router is built, and again after a try that failed, so the start sequence sends it to `router` on a second `watch` channel.

**`Reason`.** With `AnotherService` the `#[expect(clippy::enum_variant_names)]` is no longer fulfilled: remove it. `AnotherService` and `AuditUnreadable` can pass, `AuditRefused` cannot. Extend `ALL` and the table in the tests of `state.rs`. Also change the sentence of `DatabaseUnreachable`: `run` reports it before anything was tried, so it must not say that the database cannot be reached. Say "Warden has not reached its database, or may not log in to it. It keeps trying." The codes and states stay those of the spec.

**A setting that never connects.** `store::connection_options` refuses `PGHOSTADDR`, `PGSERVICE` and a comma in `PGHOST`, which the service reports as `database_unreachable` for ever. `Standalone::from_lookup` refuses them too, so that the start stops and names the variable: `PGHOSTADDR` and `PGSERVICE` when set at all, blank included, as the connection does.

**The role's way to the log.** `POWERS` names only `audit_entries`, so it sees neither a view, a rule, a parent table or a foreign key that leads there, nor a right to change a table that `audit accept` kept. `check_own_way_to_log` does, with the query of Task 3: a connection of its own, `begin`, `rights::check_what_is_kept` for `session_user` in the schema of `deployment`, roll back, close. It covers the stored choice too, which the spec's fifth start check does not name: keep that, as it fails closed. It makes the `RoleName` from the server's answer directly, `RoleName(name)`, as the name is only bound and displayed: `FromStr` refuses a name that needs quoting. Any role may run the query. `audit_log_rights` stays: it sees a membership, an ownership and a missing right. The error about the audit log says "as this command grants rights on all that is there": word both errors of `check_what_is_kept` so that they are true of a start too. Neither says what to run next: `check_own_way_to_log` adds that to a refusal, not to a database that failed, through a function in `next_run.rs`, which says to run `prepare-database` with `--administrator` and the administrator that the owner chose.

It costs one connection and one query of the catalogs at each start, and no wait. That was not measured. It is a look at that moment, not a promise about later. `check_log_is_kept` (Task 10) is not for the start: it waits for older transactions, so a `pg_dump` would hold up the service.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn a_migration_just_before_the_lease_is_seen() {      // in standalone/start/tests.rs
    // A library test cannot see OwnDatabase: CREATE DATABASE through the shared one, then
    // fixture::connect_with and prepare(&role, Some(&Administrator::Root)). look() is Current; `between` sets version
    // STATE_VERSION + 1 (the version that prepare() left, plus one): claim() is
    // Err with the reason DatabaseNewer, whichever connection the pool gave. Then wait until another session
    // gets the lock with pg_try_advisory_lock.
    // Again, with `between` renaming the state schema: DatabaseRefused.
}
// In config/tests/standalone.rs: PGHOSTADDR, PGSERVICE (blank too) and a PGHOST of "/run/a,/run/b" are each
// Invalid under their name.
#[tokio::test] async fn a_second_service_waits_for_the_first() {
    // Its own control socket, the same database: another_service. Stop the first: running.
}
#[tokio::test] async fn a_role_that_could_change_the_log_is_refused() {
    // Each on a database of its own: GRANT DELETE ON audit_entries; GRANT TRIGGER ON
    // warden_standalone.deployments; membership of pg_write_server_files; PGUSER of the owner; no INSERT
    // on audit_entries; a view reports.log of the owner's over audit_entries, UPDATE on it granted to the
    // role; a table audit_entries_archive_1 of the owner's in the state schema, DELETE on it granted to the
    // role; a view of the owner's over warden_standalone.layout, UPDATE on it granted to the role. Each:
    // refused database_refused. A prepared one: running.
}
#[tokio::test] async fn a_log_that_does_not_verify_is_not_ready() {
    // Delete an entry: refused audit_refused, audit_log_takes_entries false.
}
#[tokio::test] async fn losing_the_lease_ends_the_service() {
    // pg_terminate_backend of the lock's session: the process ends with 1.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** After `look()`: `claim`, with `store::open_serving` and `BrokerLease::claim`. Then `AuditLog::open` (an error is `AuditUnreadable`), `refuse_if_broken` (`AuditRefused`), `audit_log_rights` and `prepare::check_own_way_to_log`. What either finds is `DatabaseRefused`, so the service never reports `running`. A database that failed while they looked is `DatabaseUnreachable`. A step that waits closes the pool and drops the lease before the next try.
- [ ] **Step 4: Run them, and `test(/doctor/) | test(/^lease::/)`,** unedited. Then commit `Hold the lease and the audit log in standalone mode (<bead>)`.

---

### Task 8: Keys

**Files:** Create `standalone/keys.rs`, `tests/it/standalone/keys.rs`. Modify `config/standalone.rs` and `config/warnings.rs` (`WARDEN_STATE_DIR`), `standalone/{start,state}.rs`, `policy/local/files.rs` (`open_regular` and `read_limited` become `pub(crate)`), `approver.rs` (`ReceiptKey::new` becomes `pub(crate)`), `audit/event.rs`, `audit/event/standalone.rs`, `store/standalone/{start_over,next_run}.rs`, `store/fixture.rs`, `main/standalone.rs`, and for the new setting and argument `config/tests/standalone.rs`, `standalone/start/tests.rs` and `tests/it/standalone/{serve,lease,hosted,start_over,administrator,next_run}.rs`. Docs: the line of Task 6 in `CHANGELOG.md` names `WARDEN_STATE_DIR` too. If a release was cut since Task 6, add a new line and leave the released one.

**The new setting.** `WARDEN_STATE_DIR` joins `STANDALONE_SETTINGS` in `config/warnings.rs` (an array of 4 then, through which `refuse_unless_text` covers it) and the list in `refuse_unless_hosted` (`config/standalone.rs`). It is also new in the base environment of `standalone()` in `config/tests/standalone.rs`, in the `Standalone { … }` literal of `standalone/start/tests.rs`, in `command()` of `tests/it/standalone/serve.rs`, and in the two tests of `tests/it/standalone/hosted.rs` that go through each name.

**What Task 7 left in the code** (`standalone/start.rs`). `run(settings, lost, stop)` pins `steps`, which holds what `start(database_uid, lost, &state, &audit) -> Option<Held>` gives, where `type Held = (AuditLog, PgPool, BrokerLease)`. Each try is `go_through_steps(database_uid, lost, audit)`: `check_database`, `claim`, then `open_log`, which sends the log on the `audit` channel once it is open, and checks that it verifies and what the role can do. When `open_log` fails, one error arm of `go_through_steps` clears the channel, closes the pool and drops the lease. So log, pool and lease are gone before `start` sees a `Kept`, and `audit_log_takes_entries` is false after every failed try, also after a `database_refused` that came once the log was open. `changed` compares reason and cause, so a `why` must be the same text for as long as its cause is the same.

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

`KeysError` separates `Refused(&'static str)` and `Unknown(Id)` from `Database(…)`, `Audit(…)` and `Files(io::Error)`, which can pass: they are `Waiting(DatabaseUnreachable)`, `Waiting(AuditUnreadable)` and `Waiting(StateUnwritable)`. `Files` is any I/O error in the state directory, as on a full disk, but these are `Refused`: a file or directory that must be there and is missing, may not be read, is a link, or has another owner or mode. Its text never has a path or a file's content. `Unknown` names the ID, for the service's log: the comment on `Kept`, which allows names for one case only, gets this second one. The `why` of `Database`, and of an `Audit` that holds an `AuditError::Database`, goes through `database_error`, as in `open_log`: the `Display` of either names what the server named.

**`Reason`.** Extend `ALL` and the table in the tests of `state.rs`. Also change the sentence of `AuditUnreadable`: `AuditError::NoFsync` is reported under it, and then the log is not what cannot be read. Say "Warden cannot read its audit log, or its database runs with fsync off. The service's log says which. It keeps trying."

Read both files with `files::open_directory` and `open_regular`, and require this user and exactly `0600`. Do not use `ReceiptKey::load`: it follows links and takes `0640`. `ReceiptKey::new` takes the parsed key.

`--also-forget <ID>` adds a row to `deployments` that is already started over. It is refused for an ID that is there. This runs as the owner of the database, inside the two transactions of Task 4, as merged: the ID is looked up in the first, after `found` and before `keep_out`, so that a refusal changes nothing, and the row is added in the second, with the other rows of `deployments`, before `rights::set_grants` and `rights::check_settled`. Both statements name `warden_standalone.deployments` with its schema, on the safe search path. A start-over that fails halfway adds no row. `start_over_with` and `fixture::start_over_by` gain the argument too. The word is checked at one place, in `shut_out`: `administrator.check(word, &Operation::StartOver(about), old.id(), clock.now())`, where `about` is `also_forget`, or `old.id()` without one. The second transaction only compares the stored administrator. `StartedOver` gains `also_forgotten: Option<Id>`.

Every command that is printed must repeat `--also-forget <ID>` when it was given: `ways_back` in `next_run.rs`, after `--confirm <id>` in each `start-over` it names, and `say_what_is_forgotten` in `main/standalone.rs`. So `--also-forget` is accepted without `--confirm`. An `AdministratorChanged` error still gets no command.

For the tests: `StandIn`, `prepared_with_a_helper` and `stored` in `tests/it/standalone/administrator.rs` are `pub(super)` already. Make `StandIn::word`, which signs only about the deployment itself, `pub(super)` with the `about` ID as an argument, and `refused` there too if needed. `tests/it/standalone/start_over.rs` has 790 lines: new tests go in `keys.rs`, and if the new argument takes it past 800, split it.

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
#[tokio::test] async fn also_forget_is_protected_as_start_over_is() {
    // start_over(…, Some(A)) as the library, each on a database of its own, with the helpers of
    // standalone::{update,others}, and start_over::{when_dropped, nothing_when_dropped} (pub(super) since
    // Task 5):
    // - an ID that is in `deployments`: refused, and `snapshot` is the same, the role's rights included.
    // - deployments belongs to the service's role, with a policy that calls its function (set up as
    //   others::with_a_policy_of_the_roles() does for `layout`): refused, and the function did not run.
    // - the role gets UPDATE on a view of the log in the second transaction: Err, the role is kept out, and
    //   `deployments` has no row for A. Without the trigger, again: Ok, with the row.
}
#[tokio::test] async fn a_dump_from_before_a_start_over_is_refused() {
    // Keys of A; copy the database (CREATE DATABASE … TEMPLATE); start over to B and open: A's directory
    // is gone. On the copy, where A is in use and B unknown: Unknown(B), and no key is made.
}
#[tokio::test] async fn lost_keys_leave_a_service_that_says_so() {
    // The real binary: delete the key directory: refused keys_refused, one start_refused, no new
    // directory. A refusal of Task 7 that comes once the log is open (DELETE granted to the role on
    // audit_entries) has its entry too. With INSERT on audit_entries taken from the role there can be
    // none: still refused database_refused.
}
#[test] fn debug_shows_no_key() {}
#[test] fn the_state_directory_is_a_setting_of_the_mode() { /* missing, relative; without the mode: Invalid */ }
```

- [ ] **Step 2: Run** `-E 'test(/standalone::keys/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** The order in `open`: check the state directory (this user, `0700`, `files::open_directory`), delete `.new-*`, then for each directory of a deployment with `started_over_at` append its entry and delete it, refuse an unknown one, then the spec's table of four cases. The row and its entry are one transaction (`requests::begin`, `append_in`). Write files with `create_new` and mode `0600`, `sync_all` each, sync the directory, `rename`, sync the parent. File work runs in `spawn_blocking`.

In `start.rs`, `start` and `go_through_steps` also take the state directory. `keys::open` comes after `open_log` has succeeded, so after `check_own_way_to_log`, and its error goes through the same error arm as that of `open_log`. `Held` gains `Keys`, which the service keeps until it ends.

`DatabaseNotPrepared` becomes `DatabaseLost` if `has_any`, and what `has_any` itself fails with is mapped as any `KeysError`. Do this once, in `go_through_steps`, on the `Kept` that comes out of `check_database` or `claim`: a database can be found not prepared by either, as `claim` looks again, and `found` and `check_database` keep their signatures.

**`start_refused`** is appended in that error arm, before the channel is cleared, the pool closed and the lease dropped: afterwards there is no log to append to. Append only where `!kept.by.can_pass()` and the log is open (the channel holds it), within `LOOK_TAKES`, and only log a failure to append. A log that is refused (`audit_refused`) and a role without `INSERT` give no entry, just the service's log. Neither does a refusal of `check_database` or of `claim`, which come before the log is open.
- [ ] **Step 4: Run, then commit** `Make and keep the keys of the standalone service (<bead>)`.

---

### Task 9: Setup states, a restored database, and `standalone status`

**Files:** Create `standalone/{setup,mark,client}.rs`, `audit/position.rs`, `tests/it/standalone/{status,restore}.rs`. Modify `standalone.rs` (`pub mod` for the three new modules), `standalone/{control,start,state,keys}.rs`, `standalone/keys/{files,tests}.rs`, `standalone/start/tests.rs`, `store/standalone/next_run.rs`, `audit.rs` (`mod position;`), `main.rs` (the code to exit with), `main/standalone.rs`, `tests/it/standalone.rs` and `tests/it/standalone/{keys,state_directory}.rs`.

**What Task 8 left in the code.**

- The state directory is reached only through `standalone/keys/files.rs`: `StateDirectory`, `Item`, `write` and `not_changed`. That module is private to `keys`, so `mark.rs`, a sibling of `keys`, cannot see it. Give `keys` what the mark needs, to read and write `<id>/mark`, visible in `standalone` and no further.
- `keys::open(state_dir, deployment, pool, audit, announced)` has a fifth argument, the former deployments whose deletion this process has put in the log. `start` owns it for all its tries.
- The order in `open`: open the state directory, list it, read which deployments were started over, refuse an unknown one (`KeysError::Unknown`), remove `.new-*`, then for each former one check it, append its entry and delete it. Then the stored fingerprints, `make` and `sync` where there are none, `load`, compare, `record`.
- `KeysError` has `Refused` (can be corrected), `Lost` (only a backup brings it back), `Unknown`, `Database`, `Audit` and `Files`. `From<KeysError> for Kept` (`start.rs`) matches each, and takes its advice from `next_run.rs`: `of_keys_to_correct`, `of_lost_keys`, `of_unknown_keys`.
- An `AuditError` that `is_refusal()` is reported as `audit_refused`, also when an append inside `open` finds it.
- `start` holds `Held`, the tuple `(AuditLog, PgPool, BrokerLease, Keys)`. `record_refusal` waits `LOOK_TAKES`.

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
/// changed. `Restored` if the database does not hold it, `Lost` if the mark is missing or damaged,
/// `Refused` if it or its directory is not as a key must be: then nothing was written. One caller at
/// a time.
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

Clippy refuses a struct of more than three `bool`s: `Facts` has `#[expect(clippy::struct_excessive_bools, reason = "…")]`, as its fields are the JSON of the status. `look()` does not read `warden_standalone.layout.administrator`, so a database without that column, or with a damaged value, is found `Current`. The start and `status` need not refuse it (only development databases can be so until Task 11); doctor does (Task 10).

The router now gets what the start sequence fills in: the state, as now, and what is open. Make the `audit` channel of Task 7 one channel that carries the audit log, whether it took entries when last checked, and for `setup` the pool and the receipt key's fingerprint. The error arm of `go_through_steps` clears all of it together, after it has appended `start_refused` (Task 8). `setup` in the status is read at each question, within 2 seconds, and is `null` before `running` and when it cannot be read.

**The status follows the log while the service runs.** As merged, `audit_log_takes_entries` is `refuse_if_broken` of the open log, which only `AuditLog::check` changes, and nothing here calls that again once the service is `running`. So a log that breaks or cannot be written under a running service would still give true, and `standalone status` would exit 0, which the spec rules out. The loop below therefore calls `AuditLog::check_end` (`audit/check.rs`) after each wait, within `LOOK_TAKES`, before `advance`, and publishes the result on the channel: false for an error or a check that did not end in time, true again once it passes. It logs when the result changes. `check_end` looks at the end of the log, not at the whole chain.

**`standalone status` needs only `WARDEN_CONTROL_SOCKET`.** In `main/standalone.rs`, `run` asks for an absolute `PGHOST` before every subcommand: move that into the two commands of the owner. `check_offered` stays for all three. `status` does not read `Standalone`, which demands every setting: it takes the variable and `socket::check_path`. `run` returns `Result<()>` today, and `main.rs` must get the code to exit with. The client reads the JSON of the answer, not the types of `control.rs`, which only serialize.

**`Position::read`** reads `audit_entries` and `unwritten_audit`, not `audit_head`, and does not use `known::last`: that one fails on a log that takes no entry, which is when a revocation waits and the mark matters most. `seq` and `hash` are those of the last row whose `line::json #>> '{event,type}'` is not `start_refused`, by the spec's reason. `log` is the hash of entry 1, whatever its type.

**`Position::is_in`:** a mark with `seq` 0 passes on the first three. Otherwise, if entry 1 has the hash `log`, entry `seq` must have `hash`. If entry 1 is another, it must be an `AuditLogAccepted` with `missing_seq` above `seq`, or equal to it with `missing_hash` equal to `hash`. In every case the sequence of `unwritten_audit.id` must have reached `waiting`. The service's role may only use that sequence, so read its `last_value` from the view `pg_sequences`, `NULL` being 0. Do not read the mark's `waiting` from that sequence: a number that was taken and not committed can be given again after a crash.

**In `keys::open`:** the first mark is written into `.new-<id>` with the keys, so `StateDirectory::make` takes it, and `open` reads the position for it before it makes them. Where `<id>` is there, its mark is checked after the refusal of an unknown deployment and **before anything is removed**, `.new-*` and former deployments included, so that nothing is deleted on the word of a database that fails the mark, and so before a row is added or a key loaded. The check is steps 2 and 3 of `advance` without `Position::read`: it writes nothing. A mark that is missing or damaged is `Lost`, as a lost key is, and gets the advice of `of_lost_keys`. One that is not `0600`, not the service's user's or has a second name is `Refused`, as a key file is. Both are `keys_refused`. At the end `open` calls `advance`.

**`KeysError::Restored`** gets its arm in `From<KeysError> for Kept`: `DatabaseRestored`, with a text from a new function in `next_run.rs`. It names the ways out of the spec: bring back the right database, or the state directory and the database from the same backup, or start over, with the words of `to_start_over(None)`.

**`advance`**, in this order:

1. Take the turn: `static TURN: tokio::sync::Mutex<()>` in `mark.rs`, held until the end. The guard moves into the closure of step 5, so that a caller that is dropped does not let a second writer in.
2. Open the state directory and read the file `mark`, with the checks of a key file. Missing or damaged: `Lost`. The state directory, `<id>` or the file not as they must be: `Refused`. A running service ends on this too when somebody changes the mode or the owner of its directory, or of one above it: a start would refuse it.
3. Begin one transaction, `REPEATABLE READ READ ONLY`. Its first statement is `LOCK TABLE audit_entries, unwritten_audit IN ACCESS SHARE MODE`, so that no restore replaces either between the check and the reading. In it call `is_in` on the stored mark: false is `Restored`, and nothing is written. Then call `Position::read`, and end the transaction.
4. If the position equals the stored mark, return `Ok`.
5. In `spawn_blocking`: write `mark.new` (`create_new`, `0600`, after removing one that is left), sync it, rename it over `mark` and sync the directory. Any error of this step is `Files`, which can pass, a refused permission included: only step 2 can give `Refused` or `Lost`. The `write` of `keys/files.rs` and `not_changed` turn a refused permission into `Refused`, which would end a running service for one write: do not use that mapping here. Keep it for `make` and `remove`. This is an exception to the spec's `state_unwritable` row ("A missing permission is `keys_refused`"), settled here. Task 11 writes it into the design.

**In `start.rs`** the running service calls `advance` after each wait of the same `Limit` as between tries. This loop takes the place of `std::future::pending` in the `steps` block of `run`, where `start` returned something: `Held` becomes a struct, which also has the `Deployment`, and the loop uses its log, pool and deployment. Keep `steps` pinned outside the `select!`, so that the lease is still dropped after the server. The `start_refused` below is appended with the log of `Held`. `Database`, `Audit` and `Files` are logged when they begin, and tried again. `Restored`, `Refused` and `Lost` end the service: log an error, append `StartRefused` with the code `database_restored` or `keys_refused`, waiting for that at most 1 second (`record_refusal` waits `LOOK_TAKES`, so give it the limit) and only logging a failure of it, then `run` returns an error at once, without waiting for calls under way, and the process ends with 1. Do not call `lost`, whose line names the lease. The next start reports `refused`. Until this task, `run` fails only where the socket cannot be bound, and the `steps` arm of its `select!` never ends: that arm now gives an error, which `run` returns without the drain.

**Three things that the reviews of Task 8 left to this task**, each in code that it changes:

1. **A key that others could read.** `of_keys_to_correct` says that warden does not need to be started over, also for a key file or a key directory that was open to others (`RECEIPT`, `LISTENER` and `KEYS` in `keys/files.rs`). A key that another user may have copied is still in use once the mode is corrected. Where another user could have read it (bits for group or others, or another owner), the log says instead: correct the modes; if another user may have read a key, treat it as copied; only starting over makes new keys, and it forgets every phone and agent; whether to do it is the owner's choice. The way to start over comes from `to_start_over(None)`. The other causes keep today's sentence.
2. **A state directory that does not exist.** The log says to make it, or bring it back, and that no start-over is needed. Where its content is lost, the next start then says that the keys are lost. For this cause the line says nothing either way about starting over.
3. **The entry of a deletion, after a restore under a waiting service.** `announced` is per process, not per log: while a deletion keeps failing, a dump from before its entry can be restored under the service, and the directory then goes with no `former_secrets_removing` in the log in use. The mark does not see it, as the new deployment has no directory yet. Keep with each ID the `Position` of the log right after its entry, and skip the entry only while `is_in` still holds for it. `Position` is `pub(crate)` and `keys::open` is `pub`, so the list becomes a `pub` type of its own with `Default`, which `tests/it` can make.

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
    // Gone, empty, not JSON: each Lost. 0640: Refused. No mark was made.
}
#[tokio::test] async fn a_restored_database_deletes_nothing() {
    // Start over, copy, then `open` the new deployment. Put a `.new-<id>` and the directory of the
    // former one in the state directory. On the copy: Restored, and both are still there.
}
#[tokio::test] async fn a_key_that_others_could_read_may_have_been_copied() {
    // In state_directory.rs. receipt.key 0644, then the key directory 0750: the log's line says that a
    // key may have been copied and how to start over, and not that it does not need to be. A missing
    // state directory: the line says neither.
}
#[tokio::test] async fn a_deletion_has_its_entry_in_the_log_in_use() {
    // Beside the code, as `forget` is private: a deletion that fails, its entry removed as a restore
    // would, then again: one entry. A third time: still one.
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
#[tokio::test] async fn the_status_follows_a_log_that_breaks_while_running() {
    // In status.rs, the real binary, running. testkit's break_audit_log (audit_head moves on, which the
    // mark does not read): wait until the status has audit_log_takes_entries false, the service still
    // running, and `standalone status` exits 1. repair_audit_log: wait until true, and exit 0.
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
- [ ] **Step 5: Run**, the tests of Task 8 among them. Edit them only where this task changes what they pin: `the_first_start_makes_both_keys_once` lists the files, which now include `<id>/mark`; `a_first_start_that_was_cut_short_is_finished` compares all of the state directory across an `open` that adds an entry, which now moves the mark; in `state_directory.rs`, `is_to_be_corrected` no longer fits the missing state directory or `receipt.key` at `0640`; `keys/tests.rs` calls `make` and `forget`, whose arguments change. Any other test of Task 8 that fails is a finding, not an edit. Then once by hand `cargo run --release -p warden-broker -- standalone status`, which must say that this version does not have the mode. The pull request says that this was done.
- [ ] **Step 6: Commit** `Report what a standalone warden still needs (<bead>)`.

If this grows past what one review can hold, split it after the tests in `restore.rs`: the mark first, then the setup and the status.

---

### Task 10: The other commands, and doctor

**Files:** Create `doctor/standalone.rs`, `tests/it/standalone/{commands,doctor}.rs`. Modify `main.rs` (`deployment()` and its callers, `main/catalog.rs` among them, and `check_is_of_mode`, the match of Task 6), `doctor/{mod,live}.rs`, `standalone/keys.rs`, `standalone/client.rs`, `standalone/socket.rs`, `store/standalone.rs` (`administrator` becomes `pub(crate)`), `store/standalone/prepare.rs` (the two functions below, the text of `check_choice`), `standalone/keys/files.rs`, `prepare/{others,rights}.rs` (the wording of errors), `store/standalone/next_run.rs`, `server_cli.rs` (`accept_audit` says whether it accepted a log, and its advice), `audit/error.rs` and `doctor/audit_log.rs` (the advice of `KnownEntryMissing`), `standalone/{start,state}.rs`. The dispatch on the mode is in `doctor/live.rs`: `mod.rs` has no room.

**Interfaces, produced:**

```rust
/// The deployment for a command: `WARDEN_DEPLOYMENT`, or in standalone mode what
/// `look_for_a_command` finds. `run` in `main.rs` has the mode, and passes it down.
/// `Current(d)` and `Older(d)` give `d`: `store::open_migrated` still stops what needs this program's
/// version. The others are errors. `Newer`: "the database is newer than this program: use the newer
/// warden-server". `NotPrepared`: names prepare-database. `Refused`: its text.
async fn deployment(mode: Mode) -> Result<Deployment>;

// store/standalone/prepare.rs
/// `look`, for a command that goes on to use what it finds. Where the owner of the database runs it,
/// it is an error if code of another role could run as the owner, or could be added. Before it
/// connects, the directory of the database's socket passes `directory::check` for `database_uid`.
pub async fn look_for_a_command(database_uid: u32) -> Result<Found>;
/// That no role but the owner can change the audit log of `deployment`, once nothing older can still
/// give one the right. Gives how many roles that are the service's may connect: none while an update
/// or a start-over that failed keeps the service's role out.
pub async fn check_log_is_kept(deployment: &Deployment) -> Result<usize>;

// standalone/keys.rs
/// What `open` checks, the mark included, without making, adding or deleting anything.
pub(crate) async fn verify(state_dir: &Path, deployment: &Deployment, pool: &PgPool) -> Result<(), KeysError>;
// standalone/client.rs: the body of the answer, which `status` prints and doctor reads
pub(crate) async fn fetch(socket: &Path) -> Result<String>;

// standalone/socket.rs: whether `bind` would take the directory of `path`, and what is there. It takes
// no lock and changes nothing. `bind` and this share their rules.
pub(crate) fn inspect(path: &Path) -> Result<(), SocketError>;

// doctor/standalone.rs
/// Doctor's report in standalone mode.
pub(super) async fn report(asked: Asked) -> Report;
/// `report` on these settings, for the user `runner`, who runs it.
async fn report_for(asked: Asked, settings: &Standalone, runner: u32) -> Report;
```

**Commands that the owner of the database runs** (`audit accept` must). Every pool puts the state schema first on the search path, and these commands write to warden's tables, so code of another role's would run as the owner. They are run beside the service, to end access at once, so they do not keep its role out as `prepare-database` and `start-over` do. They need not: where no other role has a right to add code, and nothing that began earlier is open, what the check finds is all there is, and sessions that stay can add nothing. Both functions are in `prepare.rs`, so they reach these, as merged by task 3, without a change of visibility.

**The socket's directory.** A command that reads or ends access runs the check that the service runs, or somebody else's server could answer `agent revoke` or `approver-device remove`, which would report access as ended that was not. The expected owner is `WARDEN_DATABASE_UID`, not the user who runs the command, as the service's role may run these. The commands take that one variable, and `PGHOST`, and not all of `Standalone`: without it they refuse and name it.

`look_for_a_command`, after `directory::check`, in one transaction that is rolled back, before any pool is opened:

1. `begin`, which sets the safe search path (`search_no_schema_of_users`).
2. Who runs it? The owner of the database: go on. A superuser or a member of the owner that is not the owner itself: refuse, as `check_server` does, and say to run it as the owner or as the service's role. Warden could not say the truth then: the checks take `current_user` for the owner of everything, so they would name the real owner's objects as another role's. And the table that `audit accept` makes would belong to who ran it, and `prepare-database`, which the owner runs, could not manage it. Any other role: only `found`, as the checks take whoever runs them for the owner of everything.
3. `others::check_warden_is_the_owners`, then `found(conn, STATE_VERSION)`. For `Current(d)` and `Older(d)`, in the order of `check_others`: `others::wait_until_nothing_older_can_commit`, `others::check_rights_to_add` and `others::check_code`, on `schemas(d.schema())`.

It takes no right and changes nothing. An idle session of the service does not stop it. A transaction that is open for longer than 10 seconds does, a reading one too, such as the service's check of the whole log or the owner's `pg_dump`. So each refusal of step 3 ends by saying that the service's role can run the command meanwhile, for which none of this is checked, except `audit accept`, which needs the owner.

`check_code` also refuses a function of the service's role in `public`. That is not because a name could find it: `public` is on no search path of warden's. An object of another role's anywhere can be attached to a table of warden's: a table with a foreign key to one, whose triggers run as the owner up to PostgreSQL 17, or a function that a check, a policy or an index of warden's calls. The query cannot tell those from a function that nothing calls, so it refuses all of them.

`check_log_is_kept` is the look at what a role can do: `begin`, `others::wait_until_nothing_older_can_commit`, then `rights::check_what_is_kept`, which covers the stored administrator too, for each of these roles and for each role that it can become:

- **Which roles:** those of `pg_roles` with `rolcanlogin` and `has_database_privilege(oid, current_database(), 'CONNECT')`, but for the owner (`pg_database.datdba`). One that is a superuser, or that can become the owner or a superuser, is trusted and left out, unless it is the service's.
- **The service's role** is one that the rights on `audit_entries` name for `INSERT` (`aclexplode(relacl)`, the grantee is not the owner), as `grants.sql` gives it. It is never left out, whatever it can become. For it, `rights::check_role` must pass too, after `check_what_is_kept` so that the error names both roles where there are two: a member of `pg_write_server_files` or `pg_execute_server_program` has no right on a table, but can change the log's files. A backup role that only reads is not one. The function returns the number of these among the roles above.
- **What a role can become** is every role for which `pg_has_role(role, other, 'SET, SET WITH ADMIN OPTION')`, and so on from each of those, in a recursive query with `UNION`. `has_table_privilege` follows only memberships that are inherited: a role that is a member `WITH INHERIT FALSE, SET TRUE` has the right only after `SET ROLE`, and one that is a member `WITH ADMIN OPTION` can give itself the rest. Tried on PostgreSQL 16 and 18.

`RoleName(name)` is made directly, as in Task 7. Where it is the role it became that can change the log, the error names both.

`audit accept` makes a table of the log, so in the mode it calls this twice: before, where a refusal changes nothing, and after, if a log was accepted. `accept_audit` also succeeds where there is nothing to accept, so it returns which it was. If the second fails, it exits 1 and says that the new log is there, but that the role may be able to change it, and to run `prepare-database`. Where the count is 0, `audit accept` also says that the service's role is kept out, and to run `prepare-database`. Doctor calls it for `audit.access`, next to `audit_table::probe`, which sees no view that leads to the log: an error is a FAIL, the one about the stored administrator too, whose text names `warden_standalone.layout`.

Where `audit accept`, or a refusal of `check_log_is_kept` that it or doctor shows, says to run `prepare-database`, the words come from `next_run.rs` and ask for `--administrator` and the administrator that the owner chose. Neither `of_service` nor `of_faults` will do: both end with "before you start warden again", which is not what follows doctor or `audit accept`. Give these their own words there. The module is `pub(crate)`, so doctor reaches it and the binary does not: re-export what the binary needs from `store::standalone`.

**The way out of a cut log.** The text of `AuditError::KnownEntryMissing` (`audit/error.rs`) says to import the log with `warden-server audit import`, which this mode refuses, or else to run `warden-server audit accept`, which finds this database only with `WARDEN_MODE=standalone`. `accept_audit` (`server_cli.rs`) names `audit import` too, in words of its own. In the mode, nothing that is shown names `audit import`, and `audit accept` is named with the mode: the log of the service (`open_log`, which gets the text as the string inside `AuditError::Refused`, not as the variant), doctor's `audit.log` (`audit_log::probe` gives that string too), `audit verify`, `audit export` and `audit accept`. The hosted texts stay as they are, byte for byte.

**The lease's sentence.** `audit accept` holds the lock of the service's place while it runs, so the service then reports `another_service`. Change that sentence to be true of it: "Another warden service, or a command, uses the database. This one starts by itself once that has ended."

`administrator` reads with `store::standalone::administrator(conn)`, only after `look_for_a_command` succeeded, which has run `others::check_warden_is_the_owners` where the owner asks. The value's `Display` is the stored text. Its errors (no column: "an earlier build …"; damaged: "does not say who its administrator is …") are a FAIL under `administrator`.

The text of `check_choice` names `warden-server audit export` without the mode, and without it that command does not find a standalone database: name `WARDEN_MODE=standalone` there, and pin it in `commands.rs`.

Doctor finds the deployment with `look_for_a_command` too, before its database checks, and reports a refusal as a FAIL under `database`. It then opens no pool, and `audit.log`, `audit.access`, `audit.size`, `administrator`, `standalone.keys` and the `setup.*` checks are COULD NOT CHECK. It is also a FAIL under `database`, naming `prepare-database`, where the service's role is kept out: as that role, where the connection is refused for lack of `CONNECT`, and as the owner, where `check_log_is_kept` gives 0.

The errors of `check_rights_to_add` and `check_code` must be true of these commands and of doctor too: read them for that, and reword what is not. Both errors of `check_what_is_kept` were reworded in Task 7 and are true of them.

Refused in the mode: the list of the spec's section "Commands in this mode", `launcher from-delegate` and `healthcheck` included. The match over `Command` that decides it has no `_` arm, down to the subcommands, so a new command must choose. In the mode, `audit accept` ends by saying to start the service before accepting again: the mark does not pass two in a row.

Doctor's checks, by name: `config`, `settings`, `standalone.state_dir`, `standalone.keys`, `control.socket`, `control.answer`, `database`, `database.directory`, `audit.log`, `audit.access`, `audit.size`, `administrator`, `setup.owner`, `setup.secret_store`, `setup.agent`, `setup.first_request`. The database checks reuse `audit_log::probe` and `audit_table::probe`. `database.directory` also fails when `WARDEN_DATABASE_UID` is the user that runs doctor. `administrator` passes with a helper, and with `root` passes with the text of what that gives up. `--check-github` and `--send-test-notification` say that this mode has none.

**`verify` writes nothing.** It does not call `keys::open`'s steps that change the directory: `remove_unfinished` deletes, `check_former` and `remove_former` change a directory's mode with `fchmod`, `make` and `sync` write. It uses `StateDirectory::open`, `deployments` and `load`, the deployments that were started over, the stored fingerprints, and the check of the mark without `advance`'s writing. A directory of an unknown deployment is `Unknown(id)`, and doctor shows the ID. No directory and no row is a warden that has not started yet, which is no failure.

**Doctor run by another user.** `StateDirectory::open` compares with the user who runs it (`geteuid`), as does `socket`. Run by root or by the database's user, a good state directory would read as not safe. Where the state directory does not belong to `runner`, `standalone.state_dir` and `standalone.keys` are COULD NOT CHECK, and say to run doctor as the service's user, and that the directory has the wrong owner if this is that user. The same holds for `control.socket` and the directory of the socket. Ask for the owner with `std::fs::metadata` before opening anything, as another user is not let into a directory `0700`.

`control.socket` uses `socket::inspect`: `open_control_directory` and `let_the_group_in` are private, and the latter changes the mode. The directory also holds `control.sock.lock` (the socket's name and `.lock`), which the service holds while it runs and never deletes. Doctor must not take that lock, not even for a moment, or a service that starts at that moment ends with `SocketError::Taken`. It looks at the file's type, owner and mode only (regular, the service's user, no bit for group or others), and does not report it as stray. None there is no failure before the first start.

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
#[tokio::test] async fn the_commands_refuse_a_socket_directory_that_others_can_write() {
    // agent revoke and approver-device remove with PGHOST a 0777 directory, and with WARDEN_DATABASE_UID
    // of another user: exit 1, and the database is unchanged. Without WARDEN_DATABASE_UID: exit 1, names it.
}
#[tokio::test] async fn the_owners_commands_never_run_code_of_the_role() {
    // With `prepared`, `plant`, `trap` (standalone::update), `log_in`, `run` (standalone::others) and
    // `snapshot` (standalone), as merged by task 3. Each on a database of its own, then audit verify and agent
    // revoke as the database's owner: exit 1, names it, "the planted function ran" is not said, `snapshot` is
    // the same.
    // - hashtextextended(name, integer) of the role's in the state schema; a function of the role's in public.
    // - warden_standalone.layout given to the role, with a policy that calls its function.
    // - nothing planted, but CREATE on the state schema held by the role.
    // With each, doctor as the owner: FAIL under database, the checks that need a pool are COULD NOT CHECK,
    // and "the planted function ran" is not said.
    // As a superuser that does not own the database (others::prepared_by_a_plain_owner): exit 1. As the
    // service's role, with the function in public: exit 0.
}
#[tokio::test] async fn a_running_service_does_not_stop_the_owners_commands() {
    // An idle session of the role: agent revoke as the owner, exit 0. With a transaction of the role's open
    // that made a function in the state schema, and fixture::wait_for_no_session: look_for_a_command() is Err
    // and names the session. Once it is committed: Err that names the function.
}
#[tokio::test] async fn an_accepted_log_that_the_role_can_change_is_not_called_done() {
    // A broken log. A view of the owner's over audit_entries, DELETE on it granted to the role: audit accept
    // is exit 1, names the view, and `snapshot` is the same. Drop it. A role that cannot log in, with DELETE on
    // audit_entries: with the service's role a member of it WITH INHERIT FALSE, SET TRUE, and again only WITH
    // ADMIN OPTION (INHERIT FALSE, SET FALSE), audit accept is exit 1, names both roles, and the log is the
    // same. A log with its last entry removed: what audit verify, audit accept, doctor and the service's log
    // say names no `audit import`, and names `audit accept` with WARDEN_MODE=standalone. The same with the
    // service's role a member of the owner. With it a member of pg_write_server_files,
    // and again of pg_execute_server_program: exit 1, and the log is the same. Drop the memberships.
    // ALTER DEFAULT PRIVILEGES IN SCHEMA <state> GRANT DELETE ON TABLES TO the role, which the kept table
    // gets: exit 1, says that the new log is there and names audit_entries_archive_<n> and prepare-database. prepare(): UpToDate, and
    // check_log_is_kept is Ok(1), also with another role that may connect and read audit_entries.
}
#[tokio::test] async fn a_newer_database_is_named_as_such() {
    // Version STATE_VERSION + 1 (one more than the newly prepared database holds): agent list, agent
    // revoke and audit verify: exit 1, "newer than this program", and nothing changed.
}
#[tokio::test] async fn doctor_reports_a_new_warden_without_a_failure() {
    // In doctor/standalone.rs, as `report_for` is private: PostgreSQL and warden run as one user in the
    // tests, which the real binary rightly fails. A database as `prepared()` of standalone/start/tests.rs
    // makes one (private to that module: move it where both reach it), SETTLE_MS lowered, and the service
    // by start::run(settings, lost, stop) until its status says running. report_for with another user's number as
    // `runner`: exit_code(false) is 0, exit_code(true) is 7. The four setup checks are COULD NOT CHECK,
    // each with what to do. Prepared with root: `administrator` names sudo.
    // With the test's own number: `database.directory` is the one FAIL.
}
#[tokio::test] async fn doctor_names_what_is_wrong() {      // the real binary, in tests/it
    // The state directory 0755; a key gone; a directory of an unknown deployment, with its ID; a restored
    // database, under standalone.keys; the socket's directory 0770, and control.sock.lock 0640, each under
    // control.socket; the service stopped; a DELETE grant on the log, and one on a
    // view of it in another schema, under audit.access; CONNECT taken from the role, under database, which names
    // prepare-database; version STATE_VERSION - 1; the database's directory 0777: each FAIL under its name. Doctor changed nothing.
}
#[tokio::test] async fn doctor_makes_no_key() { /* before the first start: no directory afterwards */ }
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Let doctor and the commands know the standalone mode (<bead>)`.

---

### Task 11: The guide, a whole walk, and the mode in releases

**This task lifts the refusal of Task 2.** Merge it only when Tasks 1 to 10 are on `main`, and the bead `warden-t6ea.8.12` (refuse a second run that names another service role) is done.

**Files:** Create `docs/standalone.md`, `tests/it/standalone/walk.rs`. Modify `docs/superpowers/specs/2026-12-31-standalone-core-design.md` (see "The design" below), `standalone.rs` (delete `check_offered`, `offered` and `NotOffered`, and their calls and test), `config.rs` (`ConfigError::NotOffered` and its import), `config/standalone.rs` (`mode_if` becomes part of `mode`), `config/tests/standalone.rs` (delete `a_release_refuses_to_be_asked_for_the_mode`), `main/standalone.rs` (the call of `check_offered`), `main.rs` (unhide the subcommand), `config/warnings.rs` (`pub fn is_setting(name: &str) -> bool`, for the test below, which `unknown_settings` uses too), `docs/{configuration,postgres,deployment,interfaces,threat-model,assurance-case,security-assessment}.md`, `README.md`, `CHANGELOG.md`.

The guide, for a person on Linux: what the mode is and is not yet (no phone can be linked, and nothing listens for agents), a host dedicated to warden and why `--administrator root` is acceptable only there, the two users and the control group, the three directories with their modes and owners, PostgreSQL with peer authentication and `pg_ident.conf`, `prepare-database` (the first run needs `--administrator root`; later runs may omit it, and after a failed run pass it; `start-over` then takes no word; what `root` gives up; a database that an earlier build made must be made again), a systemd unit with the settings, `standalone status`, doctor, that `WARDEN_DATABASE_UID` is never a person's account, an update with the dump before it and **the spec's rule for restoring it**, that an update and a start-over keep the service's role out, refuse after 10 seconds while another role has a session, and after a failure leave the role out until a rerun or `prepare-database` succeeds, that the commands of the database's owner refuse a superuser, and that `agent revoke` can be run as the service's role when they refuse, starting over, that it also drops whatever of the owner's in other schemas depends on the old tables or the catalog, such as a view or a materialized view with its data (a view over the audit log alone stays), a lost database, a database that was restored and what warden does not detect, backups (the state directory first, then the database). It also says this of the service's start. `PGHOST` names one socket directory, and `PGHOSTADDR` and `PGSERVICE` must not be set, not even blank. While a long audit log is verified, the status still says `database_unreachable`, or the reason of the try before. A database that stops answering during the start can end the process with 1, so the systemd unit restarts it (`Restart=on-failure`). A service's role that may not read the audit log shows as `audit_unreadable`, waiting: run `prepare-database`, and the service starts by itself. `audit_unreadable` is also what a database with `fsync` off gives. Then "The control channel": the JSON of each answer, the error form, the limits, that `/healthz` does not mean ready, and that a reader ignores unknown fields. Examples use generic names and `/var/lib/warden`, `/run/warden`.

The guide, and its notes for an installer, also say this. The control directory holds `control.sock.lock` besides the socket: never `chmod -R` that directory, as any bit for group or others on the lock file stops the start, give the lock file to the new user after a change of the service's user, and do not delete it while the service runs. After a directory of the database's socket was refused, correct it and restart the service: `database_refused` is not tried again, and that includes an error that would have passed, as one at boot. `prepare-database` runs as the system user that owns the socket directory, which nobody else may write to. Look in the walk of Step 3 at what the distribution makes: a review recalled Debian's `/var/run/postgresql` as group-writable (mode 2775), which is not checked and would be refused. If it is so, the guide says which directory to use instead.

And this of the state directory. There is one for each warden: two that share it make keys beside each other, and refuse at their next start. It must exist, `0700`, before the first start: a missing one is refused and not waited for, also before the database is prepared. After `keys_refused`, restart the service, also once the files are put back. Starting over does not help against a directory that is not safe, or against what is left of a former deployment and has a link, a directory or a name that is not text: put nothing of your own into `<id>`, as a directory there stops the first start after a start-over. The dump for going back is made only once the service has reported `running` since the last start-over, or since the first install.

**The design.** This task writes into it:

- In step 1 of the rule for going back to a dump: "Make the dump only once the service has reported `running` since the last start-over, or since the first install. Otherwise its next start adds `former_secrets_removing` or `service_keys_made`, and there is no way back to this dump: go forward." The rule stays strict: `start_refused` is still the only type that it lets through.
- Under "Keys", where it says that starting over does not help: a key that another user could have read may have been copied, and only starting over makes new ones. The log says so, and the owner chooses.
- In the `state_unwritable` row of the states: while the mark is written, a refused permission is tried again too.
- If it does not follow from "done again, with another entry": a deletion gets a new entry when the log in use no longer holds the one that this process added.

The other documents: `configuration.md` has the table of the spec, the refused settings, the commands and doctor's checks. `postgres.md` says at the top that the steps by hand are for the hosted service, and what `prepare-database` does. `threat-model.md` has the section "Standalone mode" with the ten points of the spec and the limits of its section "What the command says about the audit log", these limits of the administrator (a right on the stored choice that was given by hand, to the service's role or another, lets it be set to `root`, which then needs no word, and after a refusal for a changed choice the stored value stays, so restore the database; a function of the owner's can change it; `--signature` is visible in the list of processes; a new, empty database takes any first choice, so `start-over --also-forget` there needs no word of the old helper), and a line in "Deployment assumptions". It also says what the lock file beside the socket is for, and that on macOS the ACLs of warden's directories are not looked at, only their owner and mode. `assurance-case.md` and `interfaces.md` have the control socket. `security-assessment.md` has an entry with the date of the merge. `deployment.md` and `README.md` point to the guide. `CHANGELOG.md` has the mode under Added, saying that no phone can be linked yet. If the line of Task 6 under Changed is not released yet, its "a mode that no release has yet" is reworded.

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
- [ ] **Step 3: Write the documents**, run `scripts/gate.sh`, and try the guide once on a Linux machine or container with a real second user and peer authentication, with a build without the `testkit` feature. There, `standalone status` run as root says that the caller is root, which no test does. Try two more things there that no test reaches. Recovery from `state_unwritable`: with the state directory on a small file system, fill it before a start, see the service wait, free the space, and see it reach `running`. A state directory of another user: `keys_refused`, and doctor as another user says COULD NOT CHECK. The pull request says whether that was done.
- [ ] **Step 4: Check the threat model against the tests.** Each claim of the new section names the test that pins it, in the pull request. A claim without one is reworded or gets its test here.
- [ ] **Step 5: Commit** `Offer and document warden's standalone mode (<bead>)`.

---

## For the parts that follow

- **The phone** adds rows to `approver_devices` and the first operation under `/v1/begin/`, with the code for the spec's eight rules (rules 1 and 8 except `begin_recovery` as well as the first phone), `Operation::BeginFirstPhone`, `Operation::ConfirmFirstPhone` and `Operation::BeginRecovery`, and the one-time ID. Three items here already have the shape that it needs, and it does not change them: `Operation` carries what it is about (Task 5), `Peer` holds the user ID (Task 6), and `Facts::read` is told whether there is a store (Task 9). Its tests: a begin statement is refused as a confirm, a confirm for another phone's key is refused, each is refused the second time, and a copy of the database from before the link is `database_restored`. It reports a link complete only after `mark::advance` returned `Ok`. On any error it reports none, and the loop of `start.rs` ends the service if it must. It brings the first listener, so it follows the spec's section "What the first listener must bring": the gate, the identity source with `device_of` behind it, and their tests with the real binary. It uses `ListenerKey`.
- **Secrets** puts its token in the deployment's directory, and tells `Facts::read` that there is a store.
- **The Mac app** builds the root helper of the spec's section "With a helper", and proves on a Mac that a launch daemon can have the system ask, that it asks each time, and that the prompt of `confirm_first_phone` shows the added line with the check code. It follows "What the installer has to do", the rule for restoring a dump, whose steps no test here covers (Task 9 tests only that the service takes a dump that lacks nothing but `start_refused` entries), and the rules for the watcher. It owes the answer to a restore of the state directory and the database together, which the service cannot see. It releases `warden-server` for macOS.

## Open questions for the owner

None. The brief lists the calls that the owner can override.
