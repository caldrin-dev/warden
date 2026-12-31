# Standalone core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `WARDEN_MODE=standalone` runs `warden-server` with no owner, no secret store and no notifier: it says what is missing on a local control socket, hands out nothing, and has one command that prepares its database and one that starts over.

**Architecture:** `Config` separates what only today's service ("hosted") needs. A new library module `standalone` holds the control socket, the setup facts, the keys and the start sequence. Two commands run as the schema owner. The routers, requests, audit log and lease are today's.

**Tech Stack:** Rust (workspace toolchain), `axum` and `hyper` on a Tokio Unix listener, `sqlx` on PostgreSQL 16+, `rustix`, `ssh-key`, `aws-lc-rs`, `reqwest` (its `unix_socket`), `cargo nextest`. No new dependency.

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

- `unsafe_code` is forbidden. No macOS call that needs it.
- Clippy pedantic is denied. No `unwrap`, `expect` or `panic!` outside tests. `unreachable_pub` is denied. No `TODO`.
- **An item that no code uses yet fails the build if it is `pub(crate)`.** What a later task calls is `pub` in the public module `standalone`, and has tests from the start.
- Never edit a released file in `crates/broker/postgres`. This plan adds none to the shared series: the state version stays 19.
- The code must build and its tests pass on macOS and Linux.
- Tests never depend on timing: wait on a condition with `testkit::wait::within_hang`.
- Every test that touches `warden_standalone` or `warden_catalog` uses a database of its own (`tests/it/common/own_database.rs`), and roles with random names: roles are shared by the whole cluster.
- Keep files under about 800 lines. `config.rs` (756), `audit/event.rs` (787), `doctor/mod.rs` (764), `testkit/broker.rs` (735) and `store.rs` (690) are near it, so new code goes in the new files below.
- Run one test with `bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E 'test(<name>)'`. Run `scripts/gate.sh` once before each push.
- A test block whose body is comments lists the assertions that the test must make. Write each as code before implementing.
- Commit with `git commit -s` under the configured identity, signed.

## Review Focus

- **A setting of today is lost or misspelled.** The service must refuse as today and never start in standalone mode. Pinned in Task 1, `each_missing_hosted_setting_is_refused_as_before`, and Task 8, `standalone_settings_without_the_mode_are_refused`.
- **A local process writes Tailscale's headers to the loopback API.** It must be neither the owner nor a device. Pinned in Task 7, `no_header_makes_an_owner_or_a_device`.
- **The keys are gone, and the database says they existed.** The service must refuse and make none. Pinned in Task 6, `lost_keys_are_never_made_again`.
- **Starting over leaves something behind, or loses the log.** Pinned in Task 4, `starting_over_forgets_everything_but_the_log`, and Task 6, `the_secrets_of_a_former_deployment_are_deleted`.
- **An update is under way.** The new program waits on an old schema, the old program refuses a new one, and a failed migration changes nothing. Pinned in Task 3, `a_failed_migration_changes_nothing`, and Task 8, `it_waits_for_an_older_schema_and_refuses_a_newer_one`.

## Builder decisions

| Left open by the spec | Decision | Reason |
|---|---|---|
| Name of today's service in code | `Mode::Hosted` | "Normal" or "default" would age badly |
| Where the library code lives | `crates/broker/src/standalone/`, public | The binary wires it, tests reach it |
| Fingerprint of the listener key | Lower-case hex SHA-256 of the DER `SubjectPublicKeyInfo` | It is what a phone computes from the certificate |
| Fingerprint of the receipt key | Today's `SHA256:…` | It is what `approver_devices.receipt_key` holds |
| Router before the service runs | One front router that looks up the inner one in a `watch` channel | The address is bound once, so no other process can take it in between |
| Sharing `policy/local/files.rs` | Make the module and the functions used `pub(crate)`; do not move the file | Smallest change to audited code |
| Hidden until it works | The `standalone` subcommand has `#[command(hide = true)]` until Task 8 | `main` stays releasable |

## File Structure

**New**

| File | Responsibility |
|---|---|
| `crates/broker/src/config/hosted.rs` | `Hosted`, and reading it |
| `crates/broker/src/config/standalone.rs` | `Mode` by name, `Standalone`, what each mode refuses |
| `crates/broker/src/store/migrations.rs` | The list of migrations with the version each makes, and applying them |
| `crates/broker/src/store/standalone.rs` | What the service finds in the database (`look`) |
| `crates/broker/src/store/standalone/prepare.rs` | `prepare-database` |
| `crates/broker/src/store/standalone/start_over.rs` | `start-over` |
| `crates/broker/postgres/standalone/0001_layout.sql`, `grants.sql` | The schema `warden_standalone`, the grants |
| `crates/broker/src/standalone.rs` | The module: `ServiceState`, `Reason` and its sentences |
| `crates/broker/src/standalone/socket.rs` | Binding the control socket, `Caller` |
| `crates/broker/src/standalone/control.rs` | The control router and the status |
| `crates/broker/src/standalone/lists.rs` | The three lists |
| `crates/broker/src/standalone/setup.rs` | Facts, state, next step |
| `crates/broker/src/standalone/gate.rs` | `Gate` and its middleware |
| `crates/broker/src/standalone/keys.rs` | Making, loading and forgetting keys |
| `crates/broker/src/standalone/placeholders.rs` | `NoSecretStore`, `NoNotifier` |
| `crates/broker/src/standalone/client.rs` | `standalone status` |
| `crates/broker/src/audit/event/standalone.rs` | The bodies of the new entries |
| `crates/broker/src/audit/moved.rs` | Moving the log to a new deployment |
| `crates/broker/src/doctor/standalone.rs` | Doctor's report in this mode |
| `crates/broker/src/main/standalone.rs` | The start sequence and the subcommand |
| `crates/broker/tests/it/standalone.rs`, `standalone/{prepare,start_over,control,keys,gate,serve,commands,doctor,walk}.rs` | Tests |
| `docs/standalone.md` | The guide for the command line, and the control channel |

**Modified:** `config.rs`, `config/warnings.rs`, `store.rs`, `serve.rs`, `lib.rs`, `identity.rs`, `api.rs`, `approval/{mod,devices,sets,automatic,decision,pending,renew}.rs`, `audit/event.rs`, `doctor/{mod,live}.rs`, `server_cli.rs`, `main.rs`, `main/{startup,standby,catalog}.rs`, `policy/local.rs`, `policy/local/files.rs`, `testkit/broker.rs`, `testkit/broker/approval.rs`, `crates/demo/src/{lib,parts}.rs`, `scripts/check-demo-not-shipped.sh`, `.github/workflows/ci.yml` (only if a new test module is too slow for the macOS job), and the docs each task names.

## Pull requests and order

Each task is one pull request with its own bead under `warden-t6ea.8`.

| Task | Needs | `main` after it |
|---|---|---|
| 1. Hosted settings apart | none | No change of behaviour |
| 2. Migrations as a list with versions | none | No change of behaviour |
| 3. `prepare-database` | 2 | A hidden command |
| 4. `start-over` | 3 | A hidden command |
| 5. The control socket | none | Library code with tests |
| 6. Keys | 4 | Library code with tests |
| 7. Nobody by header, and the gate | 1, 5 | No change of behaviour |
| 8. The mode | 6, 7 | The mode works and is documented |
| 9. Lists and `standalone status` | 8 | |
| 10. The other commands, and doctor | 8 | |
| 11. The guide and a whole walk | 9, 10 | |

**In parallel:** two lines that meet in Task 8. One is 2, 3, 4, 6. The other is 1 and 5 side by side, then 7. After 8, tasks 9 and 10 run side by side, then 11.

---

### Task 1: The hosted settings are apart

**Files:** Create `crates/broker/src/config/hosted.rs`. Modify `config.rs`, and every reader of a moved field: `identity.rs:157`, `approval/mod.rs:231`, `doctor/{mod,live,receipt_key}.rs`, `server_cli.rs:300-330`, `main/{startup,standby}.rs`, `testkit/broker.rs`, `crates/demo/src/lib.rs`. Test: `config/tests.rs`.

**Interfaces, produced:**

```rust
/// Which service this is.
#[derive(Debug, Clone)]
pub enum Mode { Hosted(Hosted) }          // Task 8 adds Standalone

/// What only the hosted service has. The fields and their docs move here unchanged.
#[derive(Debug, Clone)]
pub struct Hosted {
    pub deployment: Deployment,
    pub approval_listen: SocketAddr,
    pub public_url: Url,
    pub owner_login: String,
    pub backend: BackendSettings,
    pub notify: ChannelList,
    pub receipt_key_file: Option<PathBuf>,
}

pub struct Config { pub mode: Mode, /* api_listen, relay, every limit, warnings: as today */ }
impl Config {
    /// The hosted service's settings, or `None` in another mode.
    pub const fn hosted(&self) -> Option<&Hosted>;
}
```

Functions that serve the hosted service alone take `&Hosted` beside `&Config`: `doctor::examine(config, hosted, env, asked)`, `server_cli::open_database_or_tell(&Deployment, …)`. `Owner` and `require_same_origin_json` ask `config.hosted()`, and refuse when it is `None`. `plain_http_urls` reads the hosted settings. The demo sets its public URL through `Mode::Hosted`.

- [ ] **Step 1: Write the test, before moving anything**

```rust
/// The names and the texts are what a deployment of today sees.
#[test]
fn each_missing_hosted_setting_is_refused_as_before() {
    // From the full valid environment of these tests, remove one variable at a time:
    // WARDEN_DEPLOYMENT, WARDEN_PUBLIC_URL, WARDEN_OWNER_LOGIN, WARDEN_OP_CONNECT_URL,
    // WARDEN_OP_CONNECT_TOKEN -> ConfigError::Missing(that name).
    // WARDEN_NOTIFY -> ConfigError::NoChannels.
    // An empty environment -> Missing("WARDEN_PUBLIC_URL"), the first of today.
}
```

- [ ] **Step 2: Run it on the old code.** `-E 'test(each_missing_hosted_setting)'`. Expected: PASS. It pins today's answers, so it must pass before and after.
- [ ] **Step 3: Move the fields.** Keep the order in which `from_lookup` reads settings, as it decides which error comes first. No other test changes, but for the path to a field.
- [ ] **Step 4: Run** `cargo nextest run -p warden-broker -p warden-demo` through `scripts/postgres-test.sh`. Expected: PASS.
- [ ] **Step 5: Commit** `Put the settings of the hosted service apart (<bead>)`. The pull request says that behaviour does not change.

---

### Task 2: Migrations as a list with versions

**Files:** Create `crates/broker/src/store/migrations.rs`. Modify `store.rs`. Test: in `store/migrations.rs`.

**Interfaces, produced:**

```rust
/// One file of `crates/broker/postgres`, after the baseline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Migration {
    pub(crate) name: &'static str,        // "0028_agent_launch_credentials.sql"
    pub(crate) sql: &'static str,
    /// The state version it makes. `None` for 0013, which changes the policy catalog alone.
    pub(crate) makes: Option<i64>,
}
/// The state version of this program.
pub(crate) const STATE_VERSION: i64 = 19;
/// What `initialize` applies today, in its order. 0024 stays out: it always alters the catalog,
/// which the owner of a hosted state schema may not own.
pub(crate) const MIGRATIONS: [Migration; 25];
/// The catalog's own series: 0002, 0013, 0024. Task 3 applies it, and counts what it applied.
pub const CATALOG: [&str; 3];

/// Make the state schema of `deployment` in the transaction on `conn`, with every migration
/// and a new audience. What `initialize` does today between `begin` and `commit`.
pub(crate) async fn make_state(conn: &mut PgConnection, deployment: &Deployment) -> Result<()>;
```

`connect()` binds `1..=STATE_VERSION` in place of the literal list. `initialize()` calls `make_state`. Migrations 0003 to 0008 make version 1: they run on a new database before it has a row, so `makes` is `Some(1)`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn every_file_is_in_the_list_once_and_in_order() {
    // The files in crates/broker/postgres that match ^\d{4}_.*\.sql$, without 0001_state.sql, are
    // those of MIGRATIONS and CATALOG together. Only 0013 is in both. MIGRATIONS is sorted.
    // The Some(_) versions never go down, and the last is STATE_VERSION.
}
#[tokio::test]
async fn a_new_database_is_of_this_programs_version() {
    // store::fixture::initialize, then SELECT version FROM broker_identity == STATE_VERSION.
}
```

- [ ] **Step 2: Run.** Expected: does not compile, `Migration` not found.
- [ ] **Step 3: Implement.** Then run all of `-E 'test(/missing_migrations/) | test(/^store::/) | test(/service_role/)'`. Expected: PASS, unedited.
- [ ] **Step 4: Commit** `Keep the migrations in a list with their versions (<bead>)`.

---

### Task 3: `standalone prepare-database`

**Files:** Create `crates/broker/postgres/standalone/{0001_layout,grants}.sql`, `store/standalone.rs`, `store/standalone/prepare.rs`, `main/standalone.rs`, `tests/it/standalone.rs`, `tests/it/standalone/prepare.rs`. Modify `store.rs` (the module), `main.rs` (the subcommand, hidden).

`0001_layout.sql` is the SQL of the spec's section "`warden_standalone`", with `CREATE SCHEMA warden_standalone; REVOKE ALL ON SCHEMA warden_standalone FROM PUBLIC;` before it. The code adds the row of `layout`: version 1, and the length of `CATALOG`. `grants.sql` is the block of `docs/postgres.md` that starts with `GRANT USAGE ON SCHEMA warden TO run_warden;`, word for word, then a line `-- standalone`, then:

```sql
GRANT USAGE ON SCHEMA warden_standalone TO run_warden;
GRANT SELECT ON ALL TABLES IN SCHEMA warden_standalone TO run_warden;
GRANT INSERT ON warden_standalone.service_keys TO run_warden;
```

The names are replaced as `testkit::database::grant` does.

**Interfaces, produced:**

```rust
// store/standalone.rs
pub const LAYOUT_VERSION: i32 = 1;

/// A role's name that needs no quoting: ^[a-z_][a-z0-9_]{0,62}$
pub struct RoleName(String);              // FromStr, Display, clap value parser

/// What the service finds. An `Err` is a database that does not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    NotPrepared,
    Older,
    Newer,
    /// The layout is damaged, or no deployment or several are in use. For the log.
    Refused(&'static str),
    Current(Deployment),
}
pub async fn look() -> Result<Found>;     // one read-only connection, closed again

// store/standalone/prepare.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prepared { Made, Migrated { from: i64, to: i64 }, UpToDate }
pub async fn prepare(role: &RoleName) -> Result<Prepared>;
/// `prepare` with the list of migrations and the version it leads to.
async fn prepare_with(role: &RoleName, migrations: &[Migration], to: i64) -> Result<Prepared>;
/// Takes every right from `role`, then grants the documented ones, and takes those on every
/// `audit_entries_archive_*` again: "ALL TABLES" gave them. Task 4 uses it.
pub(crate) async fn set_grants(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()>;
```

Two helpers for the tests of this task and the next ones. A test cannot set `PGDATABASE` in its own process (`set_var` is unsafe), and an integration test cannot see `prepare_with`:

```rust
// store/fixture.rs, behind the testkit feature
/// From now on this process connects with `options`: another database, or another role.
/// `connection_options` returns them. nextest gives each test a process of its own.
pub fn connect_with(options: PgConnectOptions);
/// `prepare` by a later program: `sql` is its one migration more, to STATE_VERSION + 1.
pub async fn prepare_with_next(role: &RoleName, sql: &'static str) -> Result<Prepared>;
```

`OwnDatabase` gains `options(&self, role: Option<&str>) -> PgConnectOptions` and `service_role(&self) -> RoleName`, which makes a login role with a random name.

Command: `warden-server standalone prepare-database --service-role <role>`. It uses `store::connection_options`, and refuses a `PGHOST` that is not an absolute path. It logs nothing to stdout but its one line: `made`, `migrated from 19 to 20` or `up to date`, with a sentence. The server's checks (version, encoding, collation, `fsync`, the role) are one query each before anything changes, and each refusal says what to do.

- [ ] **Step 1: Write the failing tests**

```rust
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
    // As the role: open the pool of d, AuditLog::open, append an entry: Ok.
    // DELETE and UPDATE on audit_entries, UPDATE of broker_identity, CREATE TABLE in the state
    // schema and in public, UPDATE of warden_standalone.deployments: each "permission denied".
    // doctor::audit_table::probe reports no power and nothing missing.
}
#[tokio::test] async fn a_right_given_by_hand_is_taken_back() {
    // GRANT DELETE ON audit_entries TO role; prepare again; the role is refused again.
    // With a table audit_entries_archive_1 there: after prepare the role can neither read nor
    // change it.
}
#[tokio::test] async fn a_role_that_is_too_powerful_or_missing_is_refused() {
    // SUPERUSER, CREATEROLE, a member of the owner, the owner itself, NOLOGIN, no such role.
    // Each: exit 1, names the reason, and no schema was made. The missing one prints CREATE ROLE.
}
#[tokio::test] async fn the_database_of_a_hosted_deployment_is_refused() {
    // After init-database: exit 1, and its tables and grants are unchanged.
}
#[tokio::test] async fn a_failed_migration_changes_nothing() {
    // prepare_with_next(adds a table, sets version 20, then RAISEs) -> Err.
    // The version is still 19, the table is not there, look() is Current.
    // With a good one: Migrated { from: 19, to: 20 }.
}
#[tokio::test] async fn a_running_service_stops_a_migration_and_not_the_grants() {
    // Hold BrokerLease: prepare() -> UpToDate. prepare_with_next(a good one) -> Err that says to stop it.
}
#[tokio::test] async fn look_tells_older_newer_and_damaged_apart() {
    // No schema: NotPrepared. broker_identity.version 18 / 20 (drop its check first): Older / Newer.
    // layout.version 2 or layout.catalog 4: Newer. layout.catalog 2: Older.
    // No row in deployments, or a schema that is gone: Refused.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone::prepare/) | test(/store::standalone/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** One transaction, first statement `SELECT pg_advisory_xact_lock(hashtextextended('warden_standalone', 0))`. A new database: all of `CATALOG`, `make_state`, `0001_layout.sql` with its row, the row in `deployments`, the grants. An existing one: set `search_path` to the state schema first, as the files ask, apply each of `MIGRATIONS` whose `makes` is above the database's version, then `CATALOG` from the stored count on, and store the new count. A change of the catalog alone also needs the service stopped: take the lease with `store::claim_stopped` before either.
- [ ] **Step 4: Run them.** Expected: PASS, on macOS too.
- [ ] **Step 5: Commit** `Prepare the database of the standalone mode with one command (<bead>)`. No `CHANGELOG.md` line: the command is hidden until Task 8.

---

### Task 4: `standalone start-over`

**Files:** Create `store/standalone/start_over.rs`, `audit/moved.rs`, `audit/event/standalone.rs`, `tests/it/standalone/start_over.rs`. Modify `audit/event.rs` (one line per variant), `main/standalone.rs`.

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
/// `event` there, all in the transaction on `conn`.
pub(crate) async fn move_log(conn: &mut PgConnection, from: &Deployment, to: &Deployment, event: &AuditEvent) -> Result<(), AuditError>;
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
    // `audit export` begins with the old export, byte for byte, then has started_over with the old
    // ID and phones 1, agents 1, rules 1, grants 1. The entry that waited still waits.
    // audit verify passes. look() as the service role is Current(new).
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
#[tokio::test] async fn the_archives_of_a_broken_log_are_kept() {
    // After `audit accept` made audit_entries_archive_<n>, that table is in the new schema.
}
#[tokio::test] async fn the_service_role_cannot_start_over() { /* permission denied, unchanged */ }
```

- [ ] **Step 2: Run** `-E 'test(/standalone::start_over/)'`. Expected: does not compile.
- [ ] **Step 3: Implement**, in this order inside one transaction: the lock of `prepare`, `store::claim_stopped` on the old schema, count, drop the catalog's schema and apply all of `CATALOG`, `make_state`, `move_log`, mark the old deployment, add the new one, `DROP SCHEMA <old> CASCADE`, `set_grants`. `move_log`, with the search path on the old schema, reads the whole chain (`check::read_chain`), drops the new, empty `audit_entries`, moves the old one and each `audit_entries_archive_*` with `ALTER TABLE … SET SCHEMA`, copies `audit_head`, copies `unwritten_audit` without its ids in their order, then sets the search path to the new schema and appends the entry (`append_in`).
- [ ] **Step 4: Output.** On success it says, on stderr: start the service now, as the old keys stay on the disk until then; certificates and tokens already handed out work until they end; revoke the 1Password token on 1Password's website if there was one.
- [ ] **Step 5: Run, then commit** `Start a standalone warden over, keeping its audit log (<bead>)`.

---

### Task 5: The control socket

**Files:** Create `standalone.rs`, `standalone/{socket,control,setup}.rs`, `tests/it/standalone/control.rs`. Modify `serve.rs`, `lib.rs` (`pub mod standalone`), `policy/local.rs` and `policy/local/files.rs` (`pub(crate)` for the module, `open_directory` and `Refusal`).

**Interfaces, produced:**

```rust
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
pub enum Caller { Administrator, User }
impl Caller { pub const fn of(uid: u32) -> Self; }   // 0 is Administrator
#[derive(Debug, Clone, Copy)]
pub struct Peer { pub uid: u32, pub caller: Caller }
pub struct ControlListener { /* UnixListener, path, identity of the file */ }
impl ControlListener { pub fn bind(path: &Path) -> Result<Self, SocketError>; }
impl Accept for ControlListener { type Peer = Peer; /* … */ }

// standalone.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason { DatabaseUnreachable, DatabaseNotPrepared, DatabaseOlder, AnotherService, AuditUnreadable,
    ApiAddressTaken, DatabaseNewer, DatabaseRefused, KeysRefused, SecretStoreRefused }
impl Reason { pub const fn code(self) -> &'static str; pub const fn says(self) -> &'static str; pub const fn can_pass(self) -> bool; }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState { Waiting(Reason), Refused(Reason), Running }

// standalone/setup.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Facts { pub owner: bool, pub secret_store: bool, pub agent: bool, pub granted: bool }
pub enum SetupState { NoOwner, OwnerLinked, SecretStoreLinked, FirstAgent, Ready }
impl Facts {
    pub const fn state(self) -> SetupState;
    pub const fn hands_out(self) -> bool;                 // owner && secret_store
    pub async fn read(pool: &PgPool, receipt: &str, secret_store: bool) -> Result<Self, sqlx::Error>;
}

// standalone/control.rs
#[async_trait] pub trait Reported: Send + Sync + 'static {
    fn service(&self) -> ServiceState;
    fn log_takes_entries(&self) -> bool;
    /// `None` when it cannot be read.
    async fn setup(&self) -> Option<Facts>;
}
pub fn router(reported: Arc<dyn Reported>) -> Router;   // /healthz and /v1/status
```

`bind`: the path is absolute and at most 103 bytes. The directory is opened with `policy::local::files::open_directory`, belongs to this user, has no bit of `0o027`. A file that is there: not a socket → refuse; something answers a connection → refuse; else remove it. After binding, `chmod 0660`, then `lstat`: this user, the directory's group, exactly `0660`. If the group is another, the error says to set the set-group-ID bit. Dropping the listener removes the file only if it is still the same inode.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn only_root_is_the_administrator() { /* of(0), of(1), of(501), of(u32::MAX) */ }
#[test] fn the_state_is_the_first_thing_missing() {
    // All 16 combinations. hands_out only with owner and secret_store, whatever the others say.
}
#[test] fn every_reason_has_a_code_and_a_sentence_without_a_name() {
    // Codes are those of the spec's table, unique. No sentence has '/', "WARDEN_" or "PG".
}
#[tokio::test] async fn the_socket_has_the_directorys_group_and_mode_0660() {
    // Directory 2750 with a second group of this user, if it has one; else its own group.
}
#[tokio::test] async fn an_unsafe_directory_is_refused() {
    // 0770, 0755, 0751, a symbolic link on the path, a path of 104 bytes, a relative path.
}
#[tokio::test] async fn a_socket_left_over_is_replaced_and_a_live_one_is_not() {
    // Also: a regular file at the path is refused and still there afterwards.
}
#[tokio::test] async fn status_reports_each_state() {
    // The spec's JSON for running with no owner; waiting and refused with reason and says;
    // setup null when Reported::setup is None; "you" is "user" for a uid other than 0.
    // Cache-Control: no-store. An unknown path: 404 with {"error": …}. instance is 32 hex digits
    // and the same in two answers.
}
#[tokio::test] async fn health_answers_while_setup_never_does() {
    // Reported::setup waits for ever: /healthz answers "ok".
}
#[tokio::test] async fn users_cannot_take_the_administrators_places() {
    // A fake Accept whose peers say who they are: 16 idle users, a 17th is closed, an
    // administrator is served, a 5th administrator is closed.
}
```

- [ ] **Step 2: Run** `-E 'test(/standalone/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** The reserved places are a second semaphore: an administrator takes a common place if one is free, and a reserved one otherwise.
- [ ] **Step 4: Run them, and all of `test(/^serve::/) | test(/api_load/) | test(/shutdown/)`,** which stay unedited but for `reserved: 0`. Expected: PASS.
- [ ] **Step 5: Commit** `Answer on a local control socket (<bead>)`.

---

### Task 6: Keys

**Files:** Create `standalone/keys.rs`, `tests/it/standalone/keys.rs`. Modify `policy/local.rs` and `policy/local/files.rs` (visibility), `approver.rs` (a constructor of `ApproverState` from a loaded key), `audit/event.rs`, `audit/event/standalone.rs`.

**Interfaces, produced:**

```rust
/// The keys of this service. `Debug` shows the fingerprints alone.
pub struct Keys { /* receipt: ReceiptKey, listener: ListenerKey */ }
impl Keys {
    pub fn receipt_fingerprint(&self) -> &str;
    pub fn listener_fingerprint(&self) -> &str;
    /// For `AppState.approver`. Takes the receipt key.
    pub fn into_approver(self) -> (ApproverState, ListenerKey);
}
/// ECDSA P-256. Holds PKCS#8 in memory that is wiped.
pub struct ListenerKey { /* … */ }

/// Load the keys of `deployment`, or make them if the service never had any.
pub async fn open(state_dir: &Path, deployment: &Deployment, pool: &PgPool, audit: &AuditLog) -> Result<Keys, KeysError>;

// AuditEvent gains:
ServiceKeysMade(ServiceKeysMade)             // { receipt_key, listener_key }: fingerprints
StartRefused(StartRefused)                   // { reason: String }, a code of `Reason`
FormerSecretsRemoved(FormerSecretsRemoved)   // { deployment: Id }
```

`KeysError` separates `Refused(&'static str)` from `Database(…)` and `Audit(…)`, which can pass. Its text never has a path or a file's content.

- [ ] **Step 1: Write the failing tests** (each prepares a database of its own)

```rust
#[tokio::test] async fn the_first_start_makes_both_keys_once() {
    // Directory <id> 0700, files 0600, a row, one service_keys_made with both fingerprints.
    // A second open: the same fingerprints, no new entry. The listener key parses as P-256.
}
#[tokio::test] async fn lost_keys_are_never_made_again() {
    // With the row there, each of: the directory gone; receipt.key gone; listener.key gone; a file
    // 0640; another valid key in its place; an empty file; the directory 0750; a symbolic link.
    // -> Refused, and nothing in the state directory changed.
}
#[tokio::test] async fn a_first_start_that_was_cut_short_is_finished() {
    // .new-<id> with one file: removed, then made. <id> with both files and no row: the row and the
    // entry are added with those files' fingerprints.
}
#[tokio::test] async fn a_log_that_takes_no_entry_stops_the_first_start() {
    // break_audit_log: open -> Err, no row. Once it is repaired: open succeeds, with one entry.
}
#[tokio::test] async fn the_secrets_of_a_former_deployment_are_deleted() {
    // open, put a file "token" into <old>, start_over, open: <old> is gone, former_secrets_removed
    // has the old ID, the new keys differ. Started over twice in a row: both are gone.
}
#[tokio::test] async fn a_directory_of_an_unknown_deployment_is_refused() {
    // A directory named by 32 other hex digits -> Refused, and it is still there.
    // A file .DS_Store or a directory "notes" is ignored.
}
#[test] fn debug_shows_no_key() {}
```

- [ ] **Step 2: Run** `-E 'test(/standalone::keys/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** The order: check the state directory (this user, `0700`), delete `.new-*`, delete the directories of deployments with `started_over_at` and add their entries, refuse an unknown one, then the spec's table of four cases. The row and its entry are one transaction (`requests::begin`, `append_in`). Write files with `create_new` and mode `0600`, `sync_all` each, sync the directory, `rename`, sync the parent. File work runs in `spawn_blocking`.
- [ ] **Step 4: Run, then commit** `Make and keep the keys of the standalone service (<bead>)`.

---

### Task 7: Nobody by header, and the gate

**Files:** Create `standalone/gate.rs`, `tests/it/standalone/gate.rs`. Modify `identity.rs`, `lib.rs`, `api.rs`, `approval/*.rs` (15 uses of `state.passkeys`), `testkit/broker.rs`, `testkit/broker/approval.rs`, `main/startup.rs`, `crates/demo/src/{lib,parts}.rs`, `scripts/check-demo-not-shipped.sh`.

**Interfaces, produced:**

```rust
// identity.rs
pub trait IdentitySource: Send + Sync + 'static {
    fn caller(&self, headers: &HeaderMap) -> Option<String>;
    /// The trusted device that the request comes from, if the source can tell.
    fn device(&self, headers: &HeaderMap) -> Option<AgentName>;
}
/// Nobody: in standalone mode no header says who calls.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNetworkOwner;

// lib.rs, AppState
pub passkeys: Option<Arc<Passkeys>>,      // only the hosted service has one
pub gate: Gate,

// standalone/gate.rs
#[derive(Clone)]
pub enum Gate { Open, Standalone(Arc<dyn Reported>) }
pub(crate) async fn hold(State(gate): State<Gate>, req: Request, next: Next) -> Response;
/// The sentence for a caller of the agent API.
pub fn why(service: ServiceState, setup: Option<Facts>) -> Option<&'static str>;
```

The tests that read `broker.state().passkeys` (about 12, in `tests/it`) use a new testkit accessor, `Broker::passkeys(&self) -> &Arc<Passkeys>`: one codemod, and nothing else in them changes.

`TailscaleServeIdentity::device` is today's `device_of`, which is then private to it. Its callers, `identity.rs` and `api/launch/agent.rs`, ask `state.identity.device(headers)`. The demo's source answers `None`. `api::router` adds `hold` outside the authentication and inside `refuse_funnel` and `no_store`. `hold` lets through, by method and `MatchedPath`: `GET /healthz`, `GET /v1/info`, `POST /v1/requests/{id}/cancel`, `POST /v1/grants/{id}/revoke`. A request with no matched path is held. The approval router answers 500 without a passkey service, which cannot happen: only the hosted service builds that router.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn no_header_makes_an_owner_or_a_device() {
    // A broker with NoNetworkOwner, an enrolled device "build-agent" and a bearer agent.
    // The owner's login + a valid bearer key: 403. "WardenDevice build-agent" with the capability
    // header: 401. An agent's signature: accepted.
    // The same three with TailscaleServeIdentity: as today.
}
#[tokio::test] async fn a_warden_that_is_not_set_up_hands_out_nothing() {
    // Gate::Standalone with owner/secret_store false/false, true/false, false/true, unreadable:
    // EVERY route of the API but the four answers 503 with why()'s sentence, signed or not.
    // List the routes in the test, from api.rs, api/launch.rs and delegate/api.rs.
    // With both: POST /v1/requests by a signed agent -> 201.
}
#[tokio::test] async fn ending_access_works_while_it_is_held() {
    // A grant and a pending request from before; owner false: revoke 200, cancel 200, use of it 503.
}
#[tokio::test] async fn removing_the_last_phone_holds_the_next_call() {
    // Facts::read on a real row of approver_devices; set removed_at; the next call is 503.
    // A phone with another receipt key does not count.
}
#[test] fn there_is_a_sentence_for_each_case() { /* None only for Running with hands_out() */ }
```

- [ ] **Step 2: Run** `-E 'test(/standalone::gate/)'`. Expected: does not compile.
- [ ] **Step 3: Implement.** In `check-demo-not-shipped.sh`, add `NoNetworkOwner` to the pattern of names and its lines (`impl IdentitySource for NoNetworkOwner {`, `pub struct NoNetworkOwner;`) to the expected list, sorted by `LC_ALL=C`.
- [ ] **Step 4: Run** `scripts/gate.sh demo`, and `-E 'test(/^identity::/) | test(/trusted_apps/) | test(/^launcher/)'`. Expected: PASS, unedited.
- [ ] **Step 5: Commit** `Hold the agent API until warden is set up (<bead>)`. The pull request says that the hosted service has `Gate::Open`.

---

### Task 8: The mode

**Files:** Create `config/standalone.rs`, `standalone/placeholders.rs`, `tests/it/standalone/serve.rs`. Modify `config.rs`, `config/warnings.rs` (three known names), `main.rs`, `main/{startup,standalone}.rs`, `scripts/check-demo-not-shipped.sh`. Docs: `configuration.md`, `postgres.md`, `threat-model.md`, `assurance-case.md`, `security-assessment.md`, `CHANGELOG.md`.

**Interfaces, produced:**

```rust
pub enum Mode { Hosted(Hosted), Standalone(Standalone) }
#[derive(Debug, Clone)]
pub struct Standalone {
    pub state_dir: PathBuf,                 // WARDEN_STATE_DIR
    pub control_socket: PathBuf,            // WARDEN_CONTROL_SOCKET
    pub local: Option<LocalSettings>,       // WARDEN_SECRET_BACKEND=local
}
impl Config { pub const fn standalone(&self) -> Option<&Standalone>; }

/// A secret backend that holds nothing: every answer is `PolicyError::Unavailable`.
pub struct NoSecretStore;
/// Tells nobody, and says so: `ring` is always `Err(NotifyError::NobodyToTell)`.
pub struct NoNotifier;                      // NotifyError gains NobodyToTell

/// What the control channel reports, fed by the start sequence.
pub struct Progress { /* watch::Sender<ServiceState>, OnceLock of pool, audit, receipt, … */ }
impl Reported for Progress { /* … */ }

// main/standalone.rs
pub(super) async fn serve(config: Arc<Config>, termination: Termination) -> Result<()>;
```

- [ ] **Step 1: Write the failing tests of the settings** (in `config/tests.rs`)

```rust
#[test] fn the_mode_needs_two_settings_and_a_socket_directory() {
    // WARDEN_MODE=standalone, WARDEN_STATE_DIR, WARDEN_CONTROL_SOCKET, PGHOST=/run/db -> Ok.
    // Each missing -> Missing(name). PGHOST=db.example -> Invalid PGHOST. A relative path -> Invalid.
}
#[test] fn every_setting_that_contradicts_the_mode_is_refused() {
    // Each name of the spec's list, one at a time, with a value: Invalid { that name, "… WARDEN_MODE
    // is standalone" }. WARDEN_SECRET_BACKEND=1password too. The error never has the value.
    // Each of them blank: Ok, as Compose passes an unset variable.
}
#[test] fn standalone_settings_without_the_mode_are_refused() {
    // The hosted environment + WARDEN_STATE_DIR, or + WARDEN_CONTROL_SOCKET: Invalid.
    // WARDEN_MODE of "Standalone", "hosted", "1": Invalid WARDEN_MODE. Blank: hosted.
    // An empty environment is still Missing("WARDEN_PUBLIC_URL").
}
#[test] fn the_api_listens_on_loopback_only() { /* 0.0.0.0, 192.0.2.1, [::]: refused. [::1]: taken */ }
```

- [ ] **Step 2: Write the failing tests of the service**, with the real binary, a prepared database and the service role

```rust
#[tokio::test] async fn it_starts_with_nothing_and_says_what_is_missing() {
    // Status: running, no_owner, next link_phone. /v1/info 200. POST /v1/requests 503, "no phone is
    // linked". The server's log names no approval UI and no relay.
    // The log has service_keys_made. SIGTERM: exit 0, and the socket file is gone.
}
#[tokio::test] async fn it_reports_while_the_database_is_away() {
    // PGHOST names an empty directory: waiting database_unreachable, /healthz ok, API 503.
    // A database that is not prepared: database_not_prepared; prepare it: running, by itself.
}
#[tokio::test] async fn it_waits_for_an_older_schema_and_refuses_a_newer_one() {
    // version 18: waiting database_older; set back to 19: running. version 20: refused
    // database_newer, still so after it is set back, and the process is alive.
}
#[tokio::test] async fn a_role_that_could_change_the_log_is_refused() {
    // GRANT DELETE ON audit_entries: refused database_refused, start_refused in the log, once.
    // PGUSER of the owner: the same. No INSERT on `audit_entries`: refused too, and
    // no entry can say so, only the server's log.
}
#[tokio::test] async fn a_migration_just_before_the_lease_is_seen() {
    // Between look() and the lease (a test hook), set version 20: refused, and no request is served.
}
#[tokio::test] async fn lost_keys_leave_a_service_that_says_so() {
    // Delete the key directory: refused keys_refused, start_refused, no new directory.
}
#[tokio::test] async fn a_second_service_waits_for_the_first() {
    // Its own socket and API address, the same database: another_service. Stop the first: running.
}
#[tokio::test] async fn an_address_that_is_taken_is_waited_for() { /* api_address_taken, then running */ }
#[tokio::test] async fn a_directory_that_others_can_write_is_no_place_for_the_database() {
    // PGHOST a 0777 or 1777 directory: refused database_refused. A 2775 one, as Debian's: taken.
}
#[tokio::test] async fn with_local_files_an_owner_is_all_that_is_missing() {
    // WARDEN_SECRET_BACKEND=local: secret_store true, state no_owner. A phone's row and a signed
    // agent by SQL: POST /v1/requests 201, state first_agent. A broken policy file: refused
    // secret_store_refused.
}
```

- [ ] **Step 3: Run both.** Expected: FAIL, the mode is not known.
- [ ] **Step 4: Implement the start sequence** as the spec's section "What runs, and when": a loop over the steps, each giving a value, `Waiting(reason)` or `Refused(reason)`. Call `look()` again once the lease is held. The check of the role is `doctor::audit_table::probe`, made `pub(crate)`: any power refuses, and so does any missing right it reports, which are those on the audit log's tables and on `proxy_launches`. It runs before the first entry is written, and the entry follows if the log takes it. Wait 5 seconds between tries, through a `Limit` that tests lower. Take what is shared with `build_app` out of `startup.rs` into functions that both call: making `Requests` with its limits, and making `AppState`. The relay is never built. Links are `warden://standalone/`. The API's front router answers from `Progress` until the inner router is there: 503 with `why()`, `/healthz` included. `serve --activation-file` is refused.
- [ ] **Step 5: Unhide** the `standalone` subcommand. Update `check-demo-not-shipped.sh` with the wiring and import lines.
- [ ] **Step 6: Docs.** `configuration.md`: "Standalone mode" with the table of the spec, the refused settings, the two commands. `postgres.md`: a paragraph at the top that the steps by hand are for the hosted service, and what `prepare-database` does. `threat-model.md`: the section "Standalone mode" with the nine points of the spec, and a line in "Deployment assumptions". `assurance-case.md`: the control socket under trust boundaries and input validation. `security-assessment.md`: an entry with the date of the merge. `CHANGELOG.md`: one line, saying that no phone can be linked yet.
- [ ] **Step 7: Run** the new tests and `scripts/gate.sh`. Expected: PASS. Every hosted test is unedited.
- [ ] **Step 8: Commit** `Run warden with nothing configured, in standalone mode (<bead>)`.

---

### Task 9: Lists, and `standalone status`

**Files:** Create `standalone/lists.rs`, `standalone/client.rs`. Modify `standalone/control.rs`, `main/standalone.rs`. Test: `tests/it/standalone/control.rs`. Docs: `interfaces.md`, `configuration.md`, a new `docs/standalone.md` with the section "The control channel".

**Interfaces, produced:**

```rust
#[derive(Serialize)] pub struct AgentLine { name: String, created_at: i64, revoked_at: Option<i64>, key: Option<String> }
#[derive(Serialize)] pub struct PhoneLine { id: String, label: String, key_sha256: String, linked_at: i64, removed_at: Option<i64> }
/// A grant that cannot be read is listed with `readable: false` and what is known.
#[derive(Serialize)] pub struct AccessLine { id: Option<String>, agent: Option<String>, subject: Option<String>, goal: Option<String>, ends_at: Option<i64>, readable: bool }
// GET /v1/agents {"agents": […]}, /v1/phones {"phones": […]}, /v1/access {"access": […]}

/// Prints the status. The code to exit with: 0 when the service runs, else 1.
pub async fn status(socket: &Path, json: bool) -> Result<u8>;
```

`Reported` gains `fn serving(&self) -> Option<AppState>`, which is `None` until the service runs. The sources are `agents::list`, `approver::list` and `Requests::active_grants`. `subject` is the text of the notification's title for that request.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn the_lists_show_what_the_database_holds() {
    // Two agents, one revoked; a phone; a live grant and one with a damaged body (readable false).
}
#[tokio::test] async fn the_lists_wait_for_the_service() { /* waiting: 503 with the reason's sentence */ }
#[tokio::test] async fn no_answer_holds_a_secret() {
    // Fill every table. The bodies of all five routes hold no key_hash, no approval token, no
    // credential_hash, no enrollment code hash, no private key text.
}
#[test] fn status_exits_by_what_it_found() {
    // The binary: running -> 0, and the text names the next step. waiting, refused -> 1.
    // Nothing on the socket -> 1, "warden does not answer". --json prints the answer as it came.
    // Only WARDEN_CONTROL_SOCKET is set. Control characters in an answer are not printed raw.
}
```

- [ ] **Step 2: Run.** Expected: 404 for the lists, unknown subcommand.
- [ ] **Step 3: Implement.** The client is `reqwest` with `unix_socket`, no proxy, no redirects, 3 seconds. Text goes through `doctor::sanitize`.
- [ ] **Step 4: Docs**, with the JSON of each answer, the error form, the limits, and that a reader ignores unknown fields.
- [ ] **Step 5: Run, then commit** `List agents, phones and access on the control socket (<bead>)`.

---

### Task 10: The other commands, and doctor

**Files:** Create `doctor/standalone.rs`, `tests/it/standalone/{commands,doctor}.rs`. Modify `main.rs` (`deployment()` and its callers), `server_cli.rs`, `doctor/{mod,live}.rs`. Docs: `configuration.md`.

**Interfaces, produced:**

```rust
/// The deployment for a command: `WARDEN_DEPLOYMENT`, or in standalone mode the one in use.
async fn deployment() -> Result<Deployment>;
/// Refuses, in standalone mode, a command that gives access.
fn refuse_in_standalone(command: &'static str) -> Result<()>;
/// Doctor's report in standalone mode.
pub(super) async fn report(config: &Config, standalone: &Standalone, asked: Asked) -> Report;
```

Refused: the list of the spec's section "Commands in this mode". The match over `Command` that decides it has no `_` arm, so a new command must choose.

Doctor's checks, by name: `config`, `settings`, `standalone.state_dir`, `standalone.keys`, `control.socket`, `control.answer`, `database`, `audit.log`, `audit.access`, `audit.size`, `listener.api`, `setup.owner`, `setup.secret_store`, `setup.agent`, `setup.first_request`. The database checks reuse `audit_log::probe` and `audit_table::probe`. With `local`, today's local backend checks follow. `--check-github` and `--send-test-notification` say that this mode has none.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn commands_that_give_access_are_refused_in_the_mode() {
    // Each of the eleven in the spec's list: exit 1, names WARDEN_MODE, and the database is unchanged.
}
#[tokio::test] async fn commands_that_read_or_end_access_find_the_deployment() {
    // agent list, agent revoke, approver-device list and remove, audit verify and export.
    // On a database that is not prepared: exit 1, names prepare-database.
}
#[tokio::test] async fn doctor_reports_a_new_warden_without_a_failure() {
    // Exit 0. The four setup checks: COULD NOT CHECK for what is not done, each with what to do.
    // --strict: exit 7.
}
#[tokio::test] async fn doctor_names_what_is_wrong() {
    // The state directory 0755; a key gone; the socket's directory 0770; the service stopped; a
    // DELETE grant on the log; version 18: each FAIL under its name. Doctor changed nothing.
}
#[tokio::test] async fn doctor_makes_no_key() { /* before the first start: no directory afterwards */ }
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Let doctor and the commands know the standalone mode (<bead>)`.

---

### Task 11: The guide, and a whole walk

**Files:** Modify `docs/standalone.md`, `docs/deployment.md` and `README.md` (a pointer each), `CHANGELOG.md`. Create `tests/it/standalone/walk.rs`.

The guide, for a person on Linux: what the mode is and is not yet (no phone can be linked), the two users and the control group, the three directories with their modes, PostgreSQL with peer authentication and `pg_ident.conf`, `prepare-database`, a systemd unit with the settings, `standalone status`, doctor, an update with the dump before it and the way back, starting over, backups (the database and the state directory together). Examples use generic names and `/var/lib/warden`, `/run/warden`.

- [ ] **Step 1: Write the test**

```rust
/// The guide's steps in order, with the real binary.
#[tokio::test] async fn from_nothing_to_starting_over() {
    // prepare-database; serve; status says no_owner; an update: a second prepare-database while it
    // runs says up to date; a phone, an agent and a request by SQL and the API; stop; start-over
    // without and with --confirm; serve; status says no_owner; the old agent's signature: 401 once
    // a phone and local files are there again; audit verify passes with every entry since the start.
}
#[test] fn the_guide_names_real_commands_and_settings() {
    // Every `warden-server …` in docs/standalone.md parses with --help appended, and every
    // WARDEN_* name in it is one that the server knows.
}
```

- [ ] **Step 2: Run.** The walk is expected to PASS if tasks 1 to 10 are right: a failure is a bug in one of them, to fix at its cause. The second test FAILS until the guide exists.
- [ ] **Step 3: Write the guide**, run `scripts/gate.sh`, and try it once on a Linux machine or container with a real second user and peer authentication. The pull request says whether that was done.
- [ ] **Step 4: Commit** `Document warden's standalone mode (<bead>)`.

---

## For the parts that follow

- **The phone** adds rows to `approver_devices` and the first operation under `/v1/begin/`, with the code for the spec's eight rules. It uses `ListenerKey`, `Caller` and `Peer`, and replaces `NoNotifier`.
- **Secrets** puts its token in the deployment's directory, replaces `NoSecretStore`, and changes what `Facts::read` is told of `secret_store`.
- **The Mac app** follows the spec's section "What the installer has to do", makes the dump before each `prepare-database`, and polls `/healthz` as root.

## Open questions for the owner

None.
