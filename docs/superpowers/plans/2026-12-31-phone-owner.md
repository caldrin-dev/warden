# Phone owner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** In standalone mode a linked phone is the owner: it is linked by QR code, approves, ends access, links and removes other phones, and is replaced with a recovery key, over a listener whose key every client pins.

**Architecture:** A TLS listener with the core's `listener.key` serves today's agent API behind a gate, and a second one serves phones. A phone is a new kind of caller of `warden-request-v1`; its approvals go through today's `approval::checked`. Links and changes wait in memory, recoveries in the database. Hosted code changes only where a type must allow "no app".

**Tech Stack:** Rust (workspace toolchain), `axum`, `rustls` and `tokio-rustls` with `aws-lc-rs`, `rcgen`, `p256`, `sqlx` on PostgreSQL 16+, `reqwest`, `cargo nextest`.

**Spec:** `docs/superpowers/specs/2026-12-31-phone-owner-design.md`. Read it first, whole, then the core's (`2026-12-31-standalone-core-design.md`). Where this plan and the spec differ, the spec wins: stop and say so.

## Global Constraints

- Existing deployments do not change: no setting, route, answer or migration. Today's tests pass unedited, but for a constructor or a field that a task names.
- Fail closed. When state is unreadable or ambiguous, refuse and audit.
- **In standalone mode `AppState::owner_login` is `None`:** nobody is the owner by a header, and a bearer key or a delegate token is 401. Every agent that calls a standalone service, in a test too, signs its calls. Do not change `require_owner_of_bearer`.
- No secret in a log, an error, a file in clear or a report. The secret of a link is a secret: `secrecy` type, no `Debug`.
- Public repository: generic names only in code, tests, docs and commits. No AI attribution.
- Every merged change passes `scripts/gate.sh`, is signed and signed off (`git commit -s`), and says in its pull request what was and was not verified.
- **No release has this part before Task 16.** Every way into it goes through `standalone::check_phones_offered()` (Task 3), which refuses unless the build has the `testkit` feature. It is apart from the core's `check_offered()`, which the core's Task 11 removes. Tasks 2 to 15 add no line to `CHANGELOG.md` and no user documentation, but for Task 5.
- **No release offers a recovery, after Task 16 either.** Registering a recovery key and beginning a recovery go through `standalone::check_recovery_offered()` (Task 13), a third refusal of the same form. No task here removes it: the part that builds the push relay does, once a channel reaches every phone.
- `unsafe_code` is forbidden. Clippy pedantic is denied, with and without `testkit`. No `unwrap`, `expect` or `panic!` outside tests. `unreachable_pub` is denied. No `TODO`.
- **Add an item in the task that first uses it.** An unused `pub(crate)` item fails the build. Do not make it `pub` to silence that.
- The binary and `tests/it` see only `pub` items of public modules. Of the modules added here, `standalone::phones` is `pub mod` (Task 6) for what the command `link-phone` calls. All others are private. `tests/it` reaches the service by its listeners, its control socket and SQL.
- A test of a private function is beside the code. This plan says "beside the code" for those, and names the file in `tests/it/standalone/` for the others.
- Never edit a released file in `crates/broker/postgres`. The state version of the shared series does not change.
- **Every command that runs as the owner of the database treats it as one that a less trusted role may have touched**, and reuses the protection of the core's Task 3 (`store/standalone/prepare.rs`, `prepare/others.rs`, `prepare/rights.rs`) rather than writing its own. Here that is `prepare-database` and `start-over`, in Task 2. `link-phone` opens no database: it asks the control socket. The commands of the core's Task 10 (`approver-device`, `agent revoke`, `audit`) keep its `look_for_a_command`: open no pool before it.
- Code, SQL and tests never write the state version or the version of the layout as a number, but for the two constants themselves: use `STATE_VERSION` and `LAYOUT_VERSION`. `tests/it` cannot name them, so it reads both from the newly prepared database. Test SQL that sets another state version first drops the check `broker_identity_version_check`.
- `CREATE DATABASE … TEMPLATE` needs a source without connections: a test that copies a database closes every pool and stops every service on it first.
- Tests never depend on timing: wait on a condition, within `warden_broker::test_wait::within_hang`. Intervals and lifetimes that a test must shorten are a `Limit` (`limit.rs`), which `testkit::settle_sooner()` lowers, or a function that takes `now`. No test needs root, a phone or a network beyond loopback.
- What a test changes in the real binary is an environment variable `TESTKIT_…`, read under `#[cfg(feature = "testkit")]` beside `TESTKIT_SETTLE_SOONER` in `main/startup.rs`. Such a name is no setting of warden, so the refusal of unknown settings does not meet it, and a release does not read it.
- Every test that touches `warden_standalone` uses a database of its own (`tests/it/common/own_database.rs`, in `testkit` from Task 10 on). Canonicalize each `TempDir`.
- **Errors** have the statuses and codes of the spec's table ["The errors"](../specs/2026-12-31-phone-owner-design.md#the-errors), on the phone listener and the socket, and **JSON** has exactly the fields of the spec. A task that adds a route adds the codes that it uses. If a case has no code there, stop and say so.
- Bodies: `deny_unknown_fields`, 16 KiB. The phone router has a `BodyBudget` of 1 MiB and `BodyShares` of 64 KiB, of its own.
- **Ending access does not depend on the audit log** (`end_access`, as today). Giving access does: `requests::begin_recorded`, then `commit_recorded`. An answer that says that access was ended comes after `mark::advance` (Task 8).
- Keep files under about 800 lines. `config.rs`, `config/tests.rs`, `audit/event.rs`, `signed.rs`, `api.rs`, `doctor/mod.rs` and `store.rs` are near or over it: put new code in the new files below. Task 6 splits `audit/event.rs` and Task 8 `signed.rs`, each before it adds to it. A new variant of `AuditEvent` is one line, its body a struct in `audit/event/phones.rs`.
- Run one test with `bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E 'test(<name>)'`. Run `scripts/gate.sh` before each push.
- A test block whose body is comments lists the assertions that the test must make. Write each as code before implementing.

## Review Focus

- **A program on the same computer links its own phone**: it scans first, swaps the QR code, replays a statement or races the code. Pinned in Task 6, `a_second_device_ends_the_link` and `a_relayed_connection_gives_another_code`, and Task 7, `each_statement_is_good_once_and_for_its_stage`. A false Mac app cannot be tested here: the Mac app's part tries the prompt.
- **A phone, an agent or the Mac is told that access ended, and an old database brings it back.** Pinned in Task 8, `an_ending_is_answered_only_with_the_mark`, Task 11, `a_removal_reads_done_only_with_the_mark`, and Task 16, `a_database_from_before_is_refused`.
- **A recovery takes effect though no phone could refuse**: the service off or asleep, the port taken or full, no answer, a tunnel's address alone, a wrong clock, phones removed first, no alert, an old database. Pinned in Task 15, `time_the_service_was_off_does_not_count`, `a_taken_phone_port_stops_the_wait`, `a_full_listener_stops_the_wait`, `only_the_services_own_answer_is_evidence`, `a_tunnels_address_does_not_count_by_itself`, `a_phone_refuses_a_recovery_while_the_clock_is_an_hour_off`, `removing_a_phone_ends_a_recovery` and `a_refusal_is_answered_only_with_the_mark`, and Task 13, `a_release_offers_no_recovery`.
- **An agent or a neighbour crowds the owner out**: every connection and open file, from many sources, every place for a change. Pinned in Task 3, `a_full_agent_listener_leaves_open_files`, Task 6, `agents_cannot_shut_out_a_phone`, Task 8, `a_connected_phone_ends_access_while_the_listener_is_full`, and Task 11, `the_sockets_changes_leave_room_for_a_phone`.
- **Hosted warden changes by accident**: a phone's key works there, or an approver device loses its app check. Pinned in Task 2, `a_hosted_device_must_have_an_app`, and Task 9, `an_app_cannot_use_a_phone_and_a_phone_no_other`.

## Builder decisions

| Left open by the spec | Decision | Reason |
|---|---|---|
| How hosted settings are set apart | A type `ApprovalState` for the approval router, with `FromRef` to `AppState` | The compiler then proves that no other code uses them |
| The owner's page links in this mode | `Requests::new` gets `https://warden.invalid/`, in a constant with its reason | A doorbell must carry a URL, and this mode's notifier sends none of it. `.invalid` resolves nowhere |
| How a test is root on the socket | `Peer::caller` gives `Root` for 0. Under `#[cfg(feature = "testkit")]` it also does while a static flag in `socket.rs` is set, by `testkit::callers_are_root()` | No test can be root. A release compiles the 0 alone. A `Limit` cannot go below 0 |
| Where the pinned check lives | Once in the CLI, once in the broker: in `testkit` until Task 15, which moves it to `standalone/pinned.rs` for the service's question to itself | They check each other |
| What a recovery's time counts on | The service asks its own phone listener, as a new connection | It tests the port, the accepting, the places, the open files and the database in one step, and cannot be fooled by a listener that is not the service |
| When a recovery takes effect | The loop of `start.rs` that moves the mark also takes the turn of the recovery | One loop, and it needs the mark anyway |
| How a test fills the phone listener from many sources | `TESTKIT_SOURCE_PER_CONNECTION`: each connection is a source of its own | All of loopback is one source |
| How a test has a phone address that counts | `TESTKIT_LOOPBACK_REACHES`: a loopback address counts as one on a network | No test may need another network |
| How a test has a clock that is wrong | `SoftPhone` has a clock that the test sets off by some seconds | Only the difference between the two clocks matters, so the service needs no switch |
| How a test makes the mark fail for a while | A directory named `mark.new` with a file in it, in `<state directory>/<deployment ID>/`. The core's `advance` cannot replace it and answers `Files`, which is tried again. Removing it repairs it | A change of mode would also hit reading, which is `Refused` and ends the service |

## File Structure

**New**

| File | Task | Responsibility |
|---|---|---|
| `crates/broker/src/approval/state.rs` | 1 | `ApprovalState` |
| `crates/broker/postgres/standalone/0002_phones.sql` | 2 | The tables of this part |
| `crates/broker/src/standalone/tls.rs`, `listeners.rs`, `open_files.rs` | 3 | The TLS listener; binding, trying again, reporting; the limit on open files |
| `crates/broker/src/standalone/gate.rs`, `serving.rs` | 4 | The gate; assembling `AppState` in this mode |
| `crates/cli/src/pin.rs` | 5 | The check of a pinned key |
| `crates/proto/src/phone.rs`, `phone/change.rs`, `phone/recovery.rs` | 6, 11, 13 | The signed texts |
| `crates/broker/src/standalone/places.rs` | 6 | Who has a place on the phone listener |
| `crates/broker/src/standalone/begin.rs` | 6 | The control socket's requests that begin something, and their limits |
| `crates/broker/src/standalone/phones.rs`, `phones/link.rs`, `phones/api.rs` | 6 | The links that wait; the phone router |
| `crates/broker/src/audit/event/phones.rs` | 6 | Bodies of the new entries |
| `crates/broker/src/standalone/phones/store.rs` | 7 | Phones in the database |
| `crates/broker/src/main/link_phone.rs` | 7 | The command `link-phone` |
| `crates/broker/src/signed/{fuzzing,phone}.rs` | 8 | What `signed.rs` has for the fuzz targets, moved; the phone as a caller |
| `crates/broker/src/standalone/phones/{calls,ending}.rs` | 8 | The routes that end access; the wait for the mark |
| `crates/broker/src/standalone/phones/{lists,now,wake}.rs` | 10 | The lists; `now`; the notifier |
| `crates/broker/src/testkit/own_database.rs` | 10 | Moved from `tests/it/common` |
| `crates/broker/src/standalone/changes.rs`, `changes/{kinds,decide}.rs` | 11 | Changes |
| `crates/broker/src/standalone/recovery.rs`, `recovery/{key,store,count,evidence}.rs` | 13, 14, 15, 15 | The recovery key; recoveries in the database; the 24 hours; whether phones can reach the service |
| `crates/broker/src/standalone/pinned.rs` | 15 | The pinned client, moved from `testkit/pinned.rs` |
| `crates/broker/src/testkit/{pinned,soft_phone,helper}.rs` | 3, 6, 6 | A pinned client, a stand-in phone, a stand-in root helper |
| `crates/broker/tests/it/common/running.rs` | 3 | A standalone service for a test |
| `crates/broker/tests/it/standalone/{listeners,agents,link,calls,decisions,lists,changes,later_phones,recovery_key,recovery,phone_walk}.rs` | 3 on | Tests |
| `docs/phone-protocol.md` | 16 | Every message and route, with test vectors |

## Pull requests and order

Each task is one pull request with its own bead under `warden-t6ea.10`. "Core n" is Task n of `2026-12-31-standalone-core.md`, and means that it and all before it are merged. The core builds three items in the shape that this plan needs: `Operation`, which carries what it is about (Core 5), `Peer`, which holds the user ID (Core 6), and `Facts::read`, which is told whether there is a store (Core 9). If one has another shape on `main`, stop and say so.

| Task | Needs | `main` after it |
|---|---|---|
| 1. Hosted state apart | none | No change of behaviour |
| 2. A database that can hold phones | Core 10 | The same |
| 3. The encrypted listener | Core 9 | Settings that releases refuse |
| 4. Agents behind the gate | 1, 3, Core 10 | The same |
| 5. `warden` pins a key | none | A new option of the CLI |
| 6. Linking begins | 2, 4 | The same as 3 |
| 7. The first phone is linked | 6 | The same |
| 8. A phone's calls, and ending access | 7 | The same |
| 9. Approving on a phone | 8 | The same |
| 10. The lists, and news | 9 | The same |
| 11. Changes, and removing a phone | 10 | The same |
| 12. Later phones | 11 | The same |
| 13. The recovery key | 12 | The same, and a refusal of its own that stays |
| 14. A recovery begins and waits | 13 | The same |
| 15. A recovery is decided, or takes effect | 14 | The same |
| 16. Starting over, the documents, and releases | 15, Core 11 | The part works and is documented, without recoveries |

**In parallel:** Tasks 1 and 5 can be built at once, before the core is done. Task 3 can run beside them, and Task 2 beside Task 3. Task 5 adds `rustls` to the root `Cargo.toml`. Task 3 takes `main` with Task 5 in before it adds the dependency to the broker. From Task 4 on each starts from a `main` that has the one before it: they all extend `phones/api.rs`, `begin.rs` or `start.rs`.

**`0002_phones.sql` must be right when Task 2 merges.** Once the core's Task 11 is merged a release can carry the file, and it is then never edited. A later need is a file `0003`.

---

### Task 1: Hosted state apart

**Files:** Create `approval/state.rs`. Modify `lib.rs`, `identity.rs`, `approval/{mod,devices,pending,automatic,decision,sets,renew}.rs`, `main/startup.rs`, `delegate/auth.rs` (the owner's login), `testkit.rs`, `testkit/broker.rs`, `testkit/broker/inspect.rs` (`state()`), `crates/demo/src/{lib,parts}.rs`, and each place that reads `state.config`: `api/proxy_call.rs`, `api/launch/agent.rs` (`device_of`), `api/launch/call/ssh.rs`, `delegate/run.rs`, `launcher/call/destination.rs`, `operation/nomad.rs`, `operation/nomad/streams.rs`, `operation/{aws,cloudflare,tailscale}/send.rs`, `upstream/{api,aws,nomad}.rs`, `upstream/nomad/{login,health}.rs`, `signed/body.rs`. Create `testkit/identity.rs`. Test: `tests/it/` unedited, `identity/app/tests.rs` (one line, `state().app.clone()`), and `identity/tests.rs`, which is new.

**Interfaces, produced:**

```rust
// lib.rs: AppState loses `config` and `passkeys`, and gains
pub limits: Arc<ServingLimits>,
/// The login of the owner, by which `identity::Owner` and a bearer credential are checked. `None` where
/// there is none: then nobody is the owner.
pub owner_login: Option<Arc<str>>,
/// What both modes limit.
#[derive(Debug, Clone)]
pub struct ServingLimits { pub proxy: ProxyLimits, pub relay_sessions: usize, pub body_read_timeout: BodyReadTimeout }
impl From<&Config> for ServingLimits { /* what hosted warden sets */ }

// approval/state.rs, re-exported by `approval`
/// What only the approval pages use. Hosted alone has it.
#[derive(Clone)]
pub struct ApprovalState { pub app: AppState, pub config: Arc<Config>, pub passkeys: Arc<Passkeys> }
impl FromRef<ApprovalState> for AppState { /* clones app */ }
/// So that what reads `state.pool` stays as it is.
impl Deref for ApprovalState { type Target = AppState; /* app */ }

pub fn build_routers(state: ApprovalState) -> (axum::Router, axum::Router);

// identity.rs: the trait gains, without a default
/// The trusted device that the network says `headers` come from.
fn device(&self, headers: &HeaderMap) -> Option<AgentName>;
/// Whether a caller with a bearer credential is the owner. Where there is no owner login, such a
/// credential is nobody's: 401, as for an unknown one, before any lookup. Otherwise 403 for who is not
/// the owner, as before.
pub(crate) fn require_owner_of_bearer(state: &AppState, headers: &HeaderMap) -> Result<(), AuthRejection>;

// testkit/identity.rs
/// A network that names the test owner as every caller, and no request as a device's.
pub struct OwnerWithoutDevices;
```

**Why `owner_login` is in `AppState`.** The agent API asks for the owner too: a bearer key (`AuthedAgent`) and a delegate token (`AuthedDelegate`) count only with the owner's login. So the login cannot be in `ApprovalState` alone. Hosted warden sets it from its configuration, and its answers do not change. With `None`, a bearer key and a delegate token are 401, whether they exist or not, `Owner` is 403, and a signed call needs no owner. Standalone mode has `None` (Task 4).

`ProxyLimits` is `proxy::client`'s, which `Config::proxy` holds. `relay_sessions` is `config.relay.max_sessions`, and `body_read_timeout` the setting of that name, which `signed/body.rs` reads. `TestBroker` holds an `ApprovalState`, and its `state()` returns `&ApprovalState`: the tests that read `state().passkeys`, or pass `state().clone()` to `build_routers`, then compile unedited. `Owner` and `AuthedAgent` are extracted from a state `S` with `AppState: FromRef<S>`. The body of `device_of` moves into `TailscaleServeIdentity::device`, and the free function goes: its callers use `state.identity.device(…)`. The demo's source answers `None`, as no Tailscale is in front of it; run its tests to see that nothing relied on more.

- [ ] **Step 1: Write the failing tests**, in `identity/tests.rs`

```rust
#[tokio::test] async fn the_source_alone_says_which_device_calls() {
    // Clone the state of a TestBroker, replace `app.identity`, call the agent router of build_routers
    // with tower's `oneshot`. With OwnerWithoutDevices: a request with a valid
    // Tailscale-App-Capabilities header of an enrolled device is 401 on GET /v1/grants.
    // With TailscaleServeIdentity the same request is 200.
}
#[tokio::test] async fn without_an_owner_nobody_opens_the_approval_pages() {
    // GET /pending on the approval router of build_routers: 200 for the test owner with the login set.
    // With `app.owner_login` None: 403 for that login and for an empty one.
}
#[tokio::test] async fn without_an_owner_no_bearer_credential_is_taken() {
    // `app.owner_login` None, and the login of the test owner: a valid bearer key on GET /v1/grants and a
    // valid delegate token on GET /v1/delegate/requests are 401, and 200 with the login set. A signed call
    // of a signing agent is 200 under None.
}
```

- [ ] **Step 2: Run** `-E 'test(/^identity::tests::/)'`. Expected: does not compile.
- [ ] **Step 3: Move the code.** Handlers that use the passkeys or the configuration take `State<ApprovalState>`; the others keep `State<AppState>`. `scripts/check-demo-not-shipped.sh` does not change: none of its listed lines does, and it leaves out `testkit`, where the source of the test is.
- [ ] **Step 4: Run** the whole suite with `scripts/gate.sh`. Expected: PASS, with no assertion of a test edited.
- [ ] **Step 5: Commit** `Keep the hosted settings and passkeys out of the shared state (<bead>)`.

---

### Task 2: A database that can hold phones

**Files:** Create `postgres/standalone/0002_phones.sql`. Modify `store/standalone.rs`, `store/standalone/{prepare,start_over}.rs`, `main/standalone.rs`, `postgres/standalone/grants.sql`, `approver/{store,proof,challenge}.rs`, `api/approver.rs`, `api/approver/decision.rs`, `requests/{history,approver_device}.rs`, `testkit/soft_device.rs` (it reads `device.app_id`), the callers of `DeviceInfo::app` and `ApprovedBy::Device`. Test: `tests/it/standalone/{update,others,commands}.rs`, beside `approver/store.rs`.

**Interfaces, produced:**

```rust
const LAYOUT_VERSION: i32 = 2;                   // store/standalone.rs, private as today
/// `from` and `to` are of the shared state, as before. `tables`: a file of the standalone series was applied.
pub enum Prepared { Made, UpToDate, Migrated { from: i64, to: i64, tables: bool } }   // the types of from and to as they are
// store/standalone/prepare.rs
/// Apply each file of the standalone series after `0001` that makes a layout above `from`, in order, to the
/// state schema, which is first on the search path. It does not store the new version. 0 is for all of them.
pub(super) async fn apply_tables(conn: &mut PgConnection, from: i32) -> Result<()>;
pub(crate) struct ApproverDevice { /* … */ pub(crate) app_id: Option<Id> }
pub struct DeviceInfo { /* … */ pub app: Option<AppName> }
pub(crate) enum ApprovedBy { Passkey, Device { label: String, app: Option<AppName> } }
```

The SQL runs with the search path on the deployment's schema, as `make_state` leaves it:

```sql
ALTER TABLE approver_devices ALTER COLUMN app_id DROP NOT NULL, ALTER COLUMN passkey_id DROP NOT NULL,
    ADD CONSTRAINT approver_devices_carrier CHECK ((app_id IS NULL) = (passkey_id IS NULL));
CREATE TABLE phone_keys (
    device_id TEXT PRIMARY KEY REFERENCES approver_devices (id),
    call_key BYTEA NOT NULL UNIQUE CHECK (octet_length(call_key) = 65),
    -- As `ssh-key` writes it, SHA256:…: signed calls are looked up by it.
    call_fingerprint TEXT NOT NULL UNIQUE,
    linked_by TEXT NOT NULL CHECK (linked_by IN ('administrator', 'phone', 'recovery')),
    vouched_by TEXT REFERENCES approver_devices (id),
    CHECK ((linked_by = 'phone') = (vouched_by IS NOT NULL))
);
CREATE TABLE recovery_keys (
    fingerprint TEXT PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    public_key BYTEA NOT NULL CHECK (octet_length(public_key) = 65),
    approved_by TEXT NOT NULL REFERENCES approver_devices (id),
    registered_at BIGINT NOT NULL,
    ended_at BIGINT,
    ended_by TEXT CHECK (ended_by IN ('replaced', 'refused')),
    CHECK ((ended_at IS NULL) = (ended_by IS NULL))
);
CREATE UNIQUE INDEX recovery_keys_in_use ON recovery_keys ((true)) WHERE ended_at IS NULL;
CREATE TABLE recoveries (
    id TEXT PRIMARY KEY,
    recovery_key TEXT NOT NULL REFERENCES recovery_keys (fingerprint),
    label TEXT NOT NULL,
    approval_key BYTEA NOT NULL CHECK (octet_length(approval_key) = 65),
    call_key BYTEA NOT NULL CHECK (octet_length(call_key) = 65),
    began_at BIGINT NOT NULL,
    -- Seconds in which the service ran and phones could reach it. At 86400 it takes effect.
    counted_secs BIGINT NOT NULL DEFAULT 0 CHECK (counted_secs BETWEEN 0 AND 86400),
    -- How many phones were removed when it began. Another number ends it.
    removed_phones BIGINT NOT NULL,
    ended_at BIGINT,
    ended_by TEXT CHECK (ended_by IN ('in effect', 'approved', 'refused', 'withdrawn', 'phone removed', 'key linked')),
    CHECK ((ended_at IS NULL) = (ended_by IS NULL))
);
CREATE UNIQUE INDEX recoveries_waiting ON recoveries ((true)) WHERE ended_at IS NULL;
```

`recoveries.id` is the ID of the link that the new phone used. The file does not set the version of the layout: the commands store `LAYOUT_VERSION`.

**Where the file is applied.** It names its tables without a schema and runs as the owner of the database, so it runs only where the core's Tasks 3 and 4 already let the state schema be first on the search path. No new check is needed, and none is left out:

- **A new database,** in `make`: `apply_tables(conn, 0)` after `make_state` and `0001`. `make` stores `LAYOUT_VERSION` already.
- **An update.** Today `found()` refuses every layout but `LAYOUT_VERSION`, and `bring()` applies the state migrations and the catalog only. Now a layout from 1 to `LAYOUT_VERSION - 1` is `Found::Older`, one of 0 and below stays `Refused`, and one above `LAYOUT_VERSION` stays `Newer`. It must never be `Current`: `set_grants` would then name tables that are not there. So `prepare_with` takes its path of two transactions, `keep_out` and then `update`, as for any update. `bring()` reads the stored version of the layout with the two values that it reads once it holds the lease, calls `apply_tables` with it after `migrate` and before `search_no_schema_of_users`, and stores `LAYOUT_VERSION` in the statement that stores the count of the catalog. Its check at the end, that `found()` gives `Current`, and `check_settled` stay as they are. It returns `tables: true` if the stored version was below `LAYOUT_VERSION`, and the command says "updated: the tables of the database with deployment {id}, which is at version {to}, and its grants are set" when `from` is `to`.
- **Starting over,** in the second transaction of `start_over`: `apply_tables(conn, 0)` right after `make_state`, which leaves the new schema on the path, and before `use_schema(old)`. An older layout never gets there: the first transaction refuses `Older` and names `prepare-database`.

**The grants.** `set_grants` takes every right and then runs `grants.sql`, whose `GRANT … ON ALL TABLES IN SCHEMA warden` gives the service's role `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the new tables too. So these lines take back what it must not have. They go at the end of `grants.sql`, below `-- standalone`, as the part above is compared with `docs/postgres.md`. They name the schema `warden` and the role `run_warden`, which `set_grants` replaces:

```sql
REVOKE DELETE ON warden.phone_keys, warden.recovery_keys, warden.recoveries FROM run_warden;
REVOKE UPDATE ON warden.phone_keys FROM run_warden;
```

**The last look** (`check_settled`) covers the new tables without a change. `check_rights` goes through every relation of the schema. It does not see a right that `grants.sql` itself gives: the test below pins the `REVOKE` lines. `check_audit_log` follows foreign keys that change or remove rows, views and parent tables to the log, and the file has none. Keep it so: no `ON DELETE` or `ON UPDATE` action, no view, no function and no trigger. `check_code` refuses every trigger that is not in `TRIGGERS` of `prepare/others.rs`.

The checks `device.app_id == app.id` become `device.app_id.as_ref() == Some(&app.id)`. `still_enrolled` refuses a device without an app with `RequestError::NoApprovalScreen` until Task 9. `list` uses a `LEFT JOIN`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn an_earlier_layout_gets_the_phones_tables() {     // update.rs
    // Prepare, then make the layout before this one by SQL of the test: drop the three tables and the
    // constraint, set both columns NOT NULL again, set the layout's version to one less than the prepared
    // database holds. A row in approver_devices with an app.
    // The service: status waiting, database_older. Stop it. prepare-database: exit 0, the sentence above,
    // the row is unchanged, the version of the layout is that of before, the tables and their grants are
    // there, and the service's role can connect. Again: "up to date".
}
#[tokio::test] async fn an_earlier_layout_with_code_of_the_role_is_refused() {
    // The layout before this one, as above. With `plant` and `trap` of this file, a function
    // octet_length(bytea) of the role's in the state schema, which the checks of 0002 would find before
    // PostgreSQL's own: `refuses_the_update` with that name.
}
// The core's look_tells_older_newer_and_damaged_apart is edited. It reads the version of the layout and the
// count of the catalog from the prepared database, in place of its numbers: one layout more is Newer, one less
// is Older, 0 is Refused, and each case resets to what it read. The two tests that compare with
// Prepared::Migrated { from, to }, a_failed_migration_changes_nothing in update.rs and the helper `updates` in
// others.rs, gain `tables: false`. No other test of the core changes.
#[tokio::test] async fn the_service_cannot_delete_a_phone_or_a_recovery() {
    // As the service's role: DELETE on approver_devices and the three tables, and UPDATE on phone_keys:
    // permission denied. SELECT and INSERT on the three, and UPDATE on the other two: taken.
    // GRANT DELETE ON phone_keys to the role by hand, prepare-database: denied again.
}
#[tokio::test] async fn starting_over_leaves_no_phone() {
    // A phone, a recovery key and a waiting recovery by SQL; start_over, while the test holds
    // fixture::wait_for_no_service(); the four tables of the new schema are empty, the same public key can be
    // inserted again, and the service's role is denied what the test above says.
}
#[tokio::test] async fn a_phone_without_an_app_is_listed_and_removed() {  // commands.rs
    // A phone by SQL without app and passkey. approver-device list: its label, and "linked phone" where
    // an app's name stands. approver-device remove: exit 0. history of a request that it approved lists it.
}
#[tokio::test] async fn a_hosted_device_must_have_an_app() {              // beside approver/store.rs
    // The hosted fixture: INSERT without app_id fails.
}
#[tokio::test] async fn a_phone_has_neither_app_nor_passkey() {           // update.rs
    // A standalone database: app_id without passkey_id fails, and the reverse. Neither: taken.
}
```

- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Let the standalone database hold phones that no app enrolled (<bead>)`.

---

### Task 3: The encrypted listener

**Files:** Create `standalone/{tls,listeners,open_files}.rs`, `testkit/pinned.rs`, `tests/it/common/running.rs`, `tests/it/standalone/listeners.rs`. Modify `standalone.rs`, `standalone/{start,control,setup}.rs`, `config/standalone.rs`, `config/warnings.rs`, `serve.rs`, `testkit.rs`, root `Cargo.toml`, `crates/broker/Cargo.toml`, `docs/building.md` if it lists dependencies.

**Interfaces, consumed:** `serve::{Accept, ServeLimits, serve}`, `standalone::keys::ListenerKey::pkcs8`, `standalone::start::run`, `config::Standalone`.

**Interfaces, produced:**

```rust
// standalone.rs
pub fn check_phones_offered() -> Result<(), PhonesNotOffered>;   // like check_offered of the core

// config::Standalone gains
pub agent_listen: Vec<SocketAddr>,       // WARDEN_AGENT_LISTEN, at most 8

// standalone/tls.rs
/// TLS 1.3 with the listener's key, ALPN http/1.1, no client certificate.
pub(crate) fn config(key: &ListenerKey) -> Result<Arc<rustls::ServerConfig>, TlsError>;
pub(crate) struct TlsListener { /* TcpListener, acceptor, room, JoinSet of handshakes */ }
impl TlsListener {
    /// `room` has a permit for each connection that all listeners of this kind may hold together.
    pub(crate) fn new(tcp: TcpListener, tls: Arc<rustls::ServerConfig>, room: Arc<Semaphore>) -> Self;
}
/// The TLS stream and its permit of `room`, which dropping it gives back. `pub(crate)`, as `Accept::Io` of a
/// `pub(crate)` type must be; its fields are private to `tls.rs`.
pub(crate) struct Held { /* the stream, the permit */ }
impl Accept for TlsListener { type Io = Held; type Peer = SocketAddr; /* … */ }

// standalone/open_files.rs
/// What the service needs at once: see "Open files" below.
const OPEN_FILES: u64 = 1024;
/// Raise this process's own limit on open files to `OPEN_FILES`, if it is lower.
pub(crate) fn raise() -> Result<(), TooFewFiles>;

// standalone/listeners.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")]
pub(crate) enum For { Agents }                   // Task 6 adds Phones
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")]
pub(crate) enum ListenerState { Listening, Taken }
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Listener { #[serde(rename = "for")] pub whom: For, pub address: SocketAddr, pub state: ListenerState }
/// Bind each of `addresses`, try again those that are taken, and serve `router` until `stop`.
pub(crate) async fn run(whom: For, addresses: Vec<SocketAddr>, tls: Arc<rustls::ServerConfig>, router: Router,
    limits: ServeLimits, seen: watch::Sender<Vec<Listener>>, stop: watch::Receiver<bool>);

// testkit/pinned.rs
/// A client that accepts exactly the server key with this SHA-256.
pub fn pinned_client(key_sha256: [u8; 32]) -> Result<reqwest::Client, String>;
```

`rustls` is in `[workspace.dependencies]` since Task 5 (`std`, `aws_lc_rs`, no default features): add only `rustls.workspace = true` to `crates/broker/Cargo.toml` and widen the comment in the root `Cargo.toml` to name the listener. `rcgen` and `tokio-rustls` stop being optional: drop `optional = true`, and `dep:rcgen` and `dep:tokio-rustls` from the feature `testkit`. `testkit/keyed_server.rs` (Task 5, the server that the CLI's tests pin) stays as it is; `testkit/pinned.rs` is a new file beside it. The pull request says that the three are now linked into the hosted binary too, where nothing calls them. The certificate comes from `rcgen` with `KeyPair::try_from(pkcs8)`, for the name `warden`. The accept loop goes on while handshakes run: `accept` selects between a new TCP connection, if fewer than 64 handshakes run, and the next finished handshake. While 64 run it accepts none, so the rest wait in the system's queue. A failed or slow one (10 s, a constant that no test lowers) is dropped and logged at debug. In this task the router has `GET /healthz` and `GET /v1/info` only, with `audience`. `ServeLimits::API` for agents.

**256 connections over all addresses.** `serve` counts for one listener, and up to 8 addresses would give 2048. So `listeners::run` makes one `Arc<Semaphore>` of `limits.max_connections` and gives it to each `TlsListener`. A TCP connection takes a permit when it is accepted, before its handshake, and is closed at once if there is none.

**Open files.** A Mac gives a process 256 open files as its soft limit. `raise` is the first thing that `start::run` does, before it binds the control socket: `rustix::process::{getrlimit, setrlimit}` on `Resource::Nofile` (the feature `process` is on already). A soft limit of 1024 or more stays. A lower one becomes 1024. If the hard limit is lower, or the system refuses, `run` returns the error, which names the limit and what is needed, and the process ends with 1. Beside it, a `const` assertion that the caps fit: `2 * API_CONNECTIONS + 64 + 20 + 256 <= OPEN_FILES`, for agents and as many calls to upstreams, phones, the control socket, and everything else. `64` becomes the constant of Task 6 there.

**When they listen.** `start.rs` starts `listeners::run` once the state is `Running`, after the keys and the first `mark::advance`, and sends `stop` when the service ends or is refused. Until then, and afterwards, `listeners` in the status is empty. An address that cannot be bound, for any reason, is `taken` and tried again after 5 seconds, a `Limit` that `settle_sooner` lowers to 50 ms. If a listener fails later it is bound again in the same way.

`WARDEN_AGENT_LISTEN` calls `check_phones_offered` when set. It refuses an unspecified address, a duplicate, port 0 unless `testkit`, and more than 8. The status gains `listeners`.

`running.rs`: `Running::start(settings: &[(&str, &str)]) -> Running` prepares an `OwnDatabase` with `--administrator root`, makes the directories, starts the real binary with `TESTKIT_SETTLE_SOONER` and waits until its status is `running`. It starts it through `sh -c 'ulimit -Sn 256; exec "$0" "$@"'`, so every test, on Linux too, runs the service with the soft limit of a Mac. A test that opens many connections itself raises its own limit first, with `testkit::raise_open_files()`, which calls `open_files::raise`. Task 6 adds `start_with_helper`. Methods: `socket(method, path, body) -> (u16, Value)`, `listener(whom) -> SocketAddr` from the status, `key() -> [u8; 32]` from `service_keys`, `sql() -> &PgPool`, `stop()`, `start_again()`. `stop()` sends SIGTERM and waits until the process has ended.

- [ ] **Step 1: Write the failing tests** (`listeners.rs`, and beside the code for the settings)

```rust
#[tokio::test] async fn a_client_with_the_pinned_key_is_answered() {
    // GET /healthz with pinned_client(key): 200. With another hash: an error before any byte of the
    // request was sent. TLS 1.2 alone: refused. The key is the same after a restart.
}
#[tokio::test] async fn plain_http_gets_no_http_answer() {
    // "GET /healthz HTTP/1.1\r\n\r\n" over TCP: the bytes that come back do not start with "HTTP/".
}
#[tokio::test] async fn a_taken_address_is_reported_and_taken_later() {
    // The test holds the port. The service is `running`, and `listeners` says taken. Dropped: it says
    // listening within the hang limit, and the pinned client is answered.
}
#[tokio::test] async fn a_slow_handshake_holds_nobody_up() {
    // 63 TCP connections that send nothing: the pinned client is answered.
}
#[tokio::test] async fn a_full_agent_listener_leaves_open_files() {
    // Two agent addresses. 256 finished handshakes over both: one more is closed, at either address. The
    // control socket's status answers with `setup` not null, which takes the database, and after an entry of
    // the test the file `mark` moves, which takes an open file.
}
#[test] fn too_few_open_files_stop_the_start() {
    // The binary with a hard limit of 512 (`ulimit -Sn 256; ulimit -Hn 512`): exit 1, stderr names 512 and 1024, and there
    // is no control socket.
}
#[test] fn the_addresses_are_checked() {
    // "0.0.0.0:7443", "[::]:7443", "nonsense", the same twice, nine: each refused, naming the setting.
    // "127.0.0.1:7443, [::1]:7443": both.
}
#[tokio::test] async fn nothing_listens_unless_the_service_runs() {
    // The mark file damaged, started again: refused, `listeners` is empty, and the port can be bound.
}
#[test] fn a_release_has_no_listener_yet() { /* like the core's test of check_offered, for this refusal */ }
```

- [ ] **Step 2: Run.** Expected: does not compile.
- [ ] **Step 3: Implement.** Run `scripts/gate.sh deny demo` early, as the dependencies change, and `cargo update --workspace` in `fuzz/`.
- [ ] **Step 4: Run, commit** `Serve over TLS with the listener's own key in standalone mode (<bead>)`.

---

### Task 4: Agents behind the gate

**Files:** Create `standalone/{gate,serving}.rs`, `tests/it/standalone/agents.rs`. Modify `identity.rs`, `standalone/{start,setup,state,control}.rs`, `doctor/standalone.rs`, `config/{standalone,warnings}.rs`, `config/tests/standalone.rs`, `approver.rs`, `requests/create.rs`, `scripts/check-demo-not-shipped.sh`.

**Interfaces, consumed:** Task 1's `AppState` (`limits: Arc<ServingLimits>`, `owner_login: Option<Arc<str>>`), `ServingLimits`, `IdentitySource::{caller, device}`; `api::router(AppState, ApiLoad)`; Task 3's `listeners::run`; `setup::Facts`.

**Only signed agents can call.** The core's design, under "What the first listener must bring", has the rule: "**No header says who calls.** The mode gets an `IdentitySource` that always answers "nobody" […]. A test sends the owner's login with a bearer key, and the capability header, to the real binary with an owner and a secret store present. Both are refused." A bearer key and a delegate token count only with the owner's login, which nobody can have here, so each is refused by itself too. An agent signs its calls. What holds this is `owner_login: None`, which `assemble` in `standalone/serving.rs` sets, and nothing else sets it in this mode. Do not give it a value, and do not change `require_owner_of_bearer`, to let a bearer key in. The answer is 401 `{"error":"unauthorized"}`, given before any lookup, so it is the same for a key that exists and one that does not. The credential of a launch that a signed agent registered works as today.

**Interfaces, produced:**

```rust
// identity.rs
/// For a listener on which no header says who calls.
pub(crate) struct Nobody;                        // both methods answer None

// config::Standalone gains
pub secrets: Option<LocalSettings>,              // WARDEN_SECRET_BACKEND=local and its two settings

// approver.rs
impl ApproverState { pub(crate) fn with_receipt(receipt: ReceiptKey) -> Self; }

// standalone/serving.rs
/// Everything that answers calls, once the service runs.
#[derive(Clone)]
pub(crate) struct Serving { pub(crate) app: AppState, pub(crate) has_store: bool }   // Task 6 adds `deployment`, Task 7 `state_dir`
pub(crate) async fn assemble(/* pool, deployment, audit, keys, settings, clock */) -> Result<Serving, ServiceState>;

// standalone/gate.rs
/// Hold what `router` answers unless an owner and a secret store exist.
pub(crate) fn behind(router: Router, serving: Serving) -> Router;

// requests.rs
/// Refuse at creation what only the passkey could approve: this mode has none.
pub(crate) const fn without_passkeys(self) -> Self;
```

`assemble` follows `build_app` in `main/startup.rs`: `Requests::new` with the constant URL, no relay, the default limits (`AppState::limits` is `ServingLimits { proxy: ProxyLimits::default(), relay_sessions: RelayLimits::default().max_sessions, body_read_timeout: BodyReadTimeout::default() }`, and the call limits of `Requests` come from the same `proxy`); `AppState::owner_login` is `None` and `identity` is `Nobody`; the throttle of the local backend; `end_unscoped_github`'s call; `Ledger::end_lost_calls`; `report_cut_publishes`; `start_sweeping`. Without `secrets` the backend is a private type whose every call answers that no secret store is linked. `Reason` gains `SecretStoreUnusable`, which can pass. The notifier, until Task 10, is a private one that answers `Ok("no_phone_waiting")`: a ring that fails ends its request (`requests/create.rs`, `notify`), and here nobody listening is no failure. `Keys` gains `pub(crate) fn into_parts(self) -> (ReceiptKey, ListenerKey)`. The gate is a layer around the whole router, matched by method and `MatchedPath`; what it lets through is a list in `gate.rs`, by the core's rule 2. The agent router, `api::router(app, ApiLoad::default())`, takes the place of Task 3's small one, whose two routes it has. `build_routers` is not for this mode: it takes an `ApprovalState`, which hosted alone has.

**`WARDEN_SECRET_BACKEND` calls `check_phones_offered` too**, in this mode only: otherwise a release after the core's Task 11 would take it. `Standalone::from_lookup` reads the three settings before it refuses the hosted ones, blank as unset, and each case is:

| `WARDEN_SECRET_BACKEND` | The other two | Result |
|---|---|---|
| unset | both unset | `secrets: None` |
| `local` | both set to absolute paths | `secrets: Some(…)`, by `local_path` as hosted |
| `local` | one unset | `ConfigError::Missing` of that one |
| `local` | one not an absolute path | `Invalid` of that one, the error of `local_path` |
| any other value, `1password` too | any | `Invalid` of `WARDEN_SECRET_BACKEND`: "only `local` is accepted while WARDEN_MODE is standalone" |
| unset | one set | `Invalid` of that one, with the core's text for a setting of hosted warden |

So each of the three, set alone to a value, is still refused by its own name, and the core's `every_other_setting_is_refused_in_the_mode` passes unedited. The three stay in the lists of `warnings.rs`. The status and doctor pass `Facts::read` whether `secrets` is set, in place of the core's `false`.

`without_passkeys` refuses `Access::Release`, `Access::ReleasePermission` and `Access::TrustedApp` with `RequestError::Rejected` and the text "warden in standalone mode cannot do this yet: a phone cannot show it in full".

- [ ] **Step 1: Write the failing tests** (`agents.rs`)

```rust
#[tokio::test] async fn everything_is_held_until_there_is_an_owner_and_a_store() {
    // A signing agent, its public key added by SQL. It signs with testkit::request_signature, over the
    // audience that GET /v1/info gives. GET /v1/grants, POST /v1/requests, a launch route, a delegate route
    // and a path that does not exist: 503 with a reason without an owner, without a store, and with
    // approver_devices locked. The unknown path shows that a new route is held by default. Each of the
    // core's list is let through: an answer other than 503. With an owner and a store: 200 on a signed
    // GET /v1/grants.
}
#[tokio::test] async fn no_header_says_who_calls() {
    // Owner and store present, the real binary, GET /v1/grants: Tailscale-User-Login of an owner with no
    // credential, a bearer key of an agent by SQL alone and with that login, a trusted device by SQL
    // ("Authorization: WardenDevice <its name>") with its Tailscale-App-Capabilities, alone and with that
    // login: each 401. A signed call of a signing agent: 200.
}
#[tokio::test] async fn a_bearer_credential_is_refused_and_tells_nothing() {
    // Owner and store present, each alone and with Tailscale-User-Login. GET /v1/grants with the bearer key
    // of an agent by SQL, with that of a revoked one and with one of the right form that no agent has.
    // GET /v1/delegate/requests with the token of a delegate by SQL, and with one that no delegate has.
    // Each: 401, and status and body are the same for all: {"error":"unauthorized"}.
    // Again while the test holds ACCESS EXCLUSIVE on `agents` and `delegates`: the same answers, within
    // the hang limit. So nothing was looked up.
}
#[tokio::test] async fn an_agent_uses_a_secret_from_local_files() {
    // A grant by SQL of a signing agent, as tests/it/unusable_clock.rs makes one, its signed call to
    // testkit::HttpsUpstream: 200.
    // The status: secret_store true. The policy file damaged and the service started again: waiting,
    // secret_store_unusable; repaired: running.
}
#[tokio::test] async fn what_no_phone_can_show_is_refused_at_once() {
    // A request for a release, for releases ahead, and to trust an app: 400 with the text, nothing pending.
}
#[test] fn the_secret_backend_is_local_or_none() { /* config/tests/standalone.rs: each row of the table above */ }
#[test] fn a_release_takes_no_secret_backend_yet() { /* beside the settings, as Task 3's test of its refusal */ }
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Add the lines of `Nobody` to `expected_identities` in `check-demo-not-shipped.sh`, correct its comment that Tailscale Serve is the only source of identity, and explain both in the pull request.
- [ ] **Step 4: Run, commit** `Serve agents in standalone mode once there is an owner (<bead>)`.

---

### Task 5: `warden` pins a key

**Files:** Create `crates/cli/src/pin.rs`, `crates/broker/src/testkit/keyed_server.rs`. Modify `crates/cli/src/{config,client,login,cli,doctor,main,github_token,revoke}.rs`, `crates/cli/src/launch/broker.rs`, the callers of `fetch_info` (`client/github.rs`, `request/{app,github}.rs`), the tests of the CLI that call `Client::new`, `crates/cli/Cargo.toml`, root `Cargo.toml`, `crates/broker/src/testkit.rs`, `docs/{agent-usage,agent-protocol,configuration}.md`, `CHANGELOG.md`. `fuzz/Cargo.lock` needed no change. Test: `crates/cli/src/{pin,login}/tests.rs`, `crates/cli/src/launch/broker/tests.rs`, `crates/cli/tests/it/e2e_signed/pin.rs`.

**Interfaces, produced:**

```rust
// config.rs: Config gains
/// SHA-256 of the server's public key. With it, exactly that key is accepted.
#[serde(default, skip_serializing_if = "Option::is_none")] pub server_key: Option<ServerKey>,

// pin.rs
/// 64 lowercase hex characters: the SHA-256 of a DER SubjectPublicKeyInfo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(try_from = "String", into = "String")]
pub(crate) struct ServerKey([u8; 32]);
/// `builder` that accepts only `key`, over TLS 1.3.
pub(crate) fn pinned(builder: reqwest::ClientBuilder, key: &ServerKey) -> Result<reqwest::ClientBuilder>;
/// Refuses a URL that is not `https`.
pub(crate) fn check_url(url: &Url) -> Result<()>;
/// What to add to the message of a reqwest error, which does not say that the server has another key.
pub(crate) fn why(error: &reqwest::Error) -> String;

// client.rs: at a login there is no configuration yet, so the pin is an argument
impl Client { pub(crate) fn new(base: &Url, auth: Auth, key: Option<&ServerKey>) -> Result<Self>; }
pub(crate) async fn fetch_info(server: &Url, key: Option<&ServerKey>) -> Result<InfoResponse>;
```

Dependencies of the CLI: `rustls` (`std`, `aws_lc_rs`), `rustls-webpki`, `rustls-pki-types` and `hex`, all in `Cargo.lock` already. The CLI needs no new dependency for the tests: their TLS server is `KeyedServer` of the broker's testkit. The tests that call `Client::new` pass `None`.

`warden login --server-key <hex>`, in each form of `login`. The verifier takes the end-entity certificate, reads `webpki::EndEntityCert::subject_public_key_info()`, compares its SHA-256, ignores name and dates, and leaves the handshake's signature to `rustls::crypto::verify_tls13_signature`. It offers no TLS 1.2. Every client for the broker is built in `client.rs` or `launch/broker.rs`, and both pass the pin of the configuration to `pinned`. In `launch/broker.rs` a pin together with a `ca` is refused: each says alone whom to trust. A login to a server that has a stored pin uses and keeps it when the option is absent, and takes a given one in its place. A bearer-key login refuses to replace a configuration that it cannot read and that may hold a pin, unless `--server-key` is given. A pin on a plain `http` URL is refused, and a pinned client is `https_only`.

Nothing of this task shows anyone a server's key. The spec gives that to the pairing code of the part for agents.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn only_the_pinned_key_is_accepted() {
    // A tokio-rustls server of the test with an rcgen key. The right pin: answered, though the
    // certificate names another host. Another pin: an error that names the server key, and the server saw
    // no HTTP request. No pin: refused as today, unknown issuer.
}
#[tokio::test] async fn a_server_without_the_private_key_is_refused() {
    // The server sends the pinned certificate and signs with another key: refused.
}
#[tokio::test] async fn a_launch_uses_the_pin_too() { /* the client of launch/broker.rs, right and wrong */ }
#[test] fn the_pin_is_kept_and_checked() {
    // Round trip in the file; 63 characters, uppercase, a pin with http://127.0.0.1: refused.
}
// Also: a server without TLS 1.3 is refused, and a pinned client asks over TLS alone. Beside
// launch/broker.rs, a pin with a ca is refused. Beside login.rs, a second login to the same server keeps
// the pin, another server's is not carried over, and a bearer login does not drop a pin that it cannot
// read. In e2e_signed/pin.rs, a login stores the pin and every later call checks it.
```

- [ ] **Step 2: Run** with `-p warden-broker-cli`. Expected: does not compile.
- [ ] **Step 3: Implement, run, commit** `Let warden accept exactly one server key (<bead>)`. The changelog has a line under Added.

---

### Task 6: Linking begins

**Files:** Create `proto/src/phone.rs`, `standalone/{begin,phones,places}.rs`, `standalone/phones/{link,api}.rs`, `audit/event/phones.rs`, `testkit/{soft_phone,helper}.rs`, `tests/it/standalone/link.rs`. Modify `proto/src/approver.rs`, `standalone.rs` (`pub mod phones`), `standalone/{administrator,socket,control,start,serving,tls,listeners,open_files}.rs`, `config/{standalone,warnings}.rs`, `audit/event.rs`, `approver/{enrolment,proof}.rs`, `requests/approver_device.rs`, `serve.rs`, `testkit.rs`, `main/startup.rs`, `tests/it/common/running.rs`.

**First, a commit of its own: split `audit/event.rs`.** Move the bodies of `ApproverDeviceEnrolled`, `ApproverDeviceRemoved` and `DeviceDecision` into structs of the same names in `audit/event/phones.rs`, as `LaunchPass` has one, and leave one line for each in the enum. They are made in `requests/approver_device.rs` and `approver/proof.rs`. The entries must not change by a byte: write `entries_of_today_keep_their_form` first, on the old code, with a fixed line of each.

**Interfaces, consumed:** `Administrator::check`, `Word`, `Operation`, `Peer`, Task 3's `listeners::run`, Task 4's `Serving`, `approver::enrolment::label_shown`, `audit_throttle`.

**Interfaces, produced:**

```rust
// proto/src/phone.rs
pub fn commitment(approval: &DeviceKey, call: &DeviceKey, phone_nonce: &[u8; 32]) -> [u8; 32];
// proto/src/approver.rs
impl CheckCode { pub fn for_phone(keys: (&DeviceKey, &DeviceKey), receipt: &[u8; 32], listener: &[u8; 32], nonces: (&[u8; 32], &[u8; 32])) -> Self; }

// standalone/administrator.rs: one more operation. `check` and `text` stay as the core has them
pub enum Operation { StartOver(Id), BeginFirstPhone { ticket: Id } }      // Task 7: ConfirmFirstPhone, Task 14: BeginRecovery

// standalone/places.rs: see "Places" below
/// One source: an IPv4 address, an IPv6 /64, or all of loopback. An IPv4-mapped address is its IPv4 one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] pub(crate) struct Source(/* … */);
impl Source { pub(crate) fn of(address: IpAddr) -> Self; }
pub(crate) struct Places { /* Mutex of the counts */ }
impl Places { pub(crate) fn newcomer(self: &Arc<Self>, source: Source) -> Option<Place>; }
/// The place of one connection, which dropping it gives back.
pub(crate) struct Place { /* … */ }
impl Place { pub(crate) fn prove(&self); pub(crate) fn has_proved(&self) -> bool; }

// standalone/phones/link.rs
/// The five lines of `warden-link-v1`, the addresses with loopback last.
fn link_text(addresses: &[SocketAddr], listener: &[u8; 32], secret: &[u8; 16], ends_at: i64) -> Zeroizing<String>;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")]
pub(crate) enum Purpose { First }   // Later: Task 12, Recovery: Task 14
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub(crate) enum LinkEnd { TimeOver, TwoDevices, Cancelled }     // WrongCodes: Task 7
pub(crate) struct Links { /* Mutex; at most one for each purpose */ }
impl Links {
    pub(crate) fn ticket(&self, now: i64) -> Result<Ticket, LinkError>;                     // the one-time ID
    pub(crate) fn begin(&self, purpose: Purpose, id: Id, now: i64) -> Result<Begun, LinkError>;  // Begun has the secret
    pub(crate) fn join(&self, secret: &[u8; 16], label: String, commitment: [u8; 32], now: i64) -> Result<Joined, LinkError>;
    pub(crate) fn reveal(&self, id: &Id, keys: PhoneKeys, nonce: &[u8; 32], now: i64) -> Result<(), LinkError>;
    pub(crate) fn state(&self, id: &Id, now: i64) -> Option<LinkState>;
    pub(crate) fn end(&self, id: &Id, why: LinkEnd) -> bool;
}
pub(crate) struct PhoneKeys { pub(crate) approval: CheckedDeviceKey, pub(crate) call: CheckedDeviceKey }

// standalone/begin.rs
/// At most `per_window` in 600 seconds.
pub(crate) struct BeginLimit { /* … */ }
impl BeginLimit { pub(crate) fn take(&self, now: i64) -> Result<(), RetryAfter>; }

// testkit
/// Every caller of the control socket counts as root, for the rest of this process.
pub fn callers_are_root();
/// A root helper's key, and what it signs. It builds the five lines by itself.
pub struct StandInHelper { /* … */ }
impl StandInHelper {
    pub fn new() -> Self;
    pub fn public_key(&self) -> String;                  // for --administrator
    /// `signed_at` and `signature`, to merge into a body.
    pub fn word(&self, operation: &str, deployment: &str, about: &str, at: i64) -> Value;
}
pub struct SoftPhone { /* two keys, a nonce, what it pinned */ }
impl SoftPhone {
    pub fn new() -> Self;
    /// Scan the text of a QR code: read it, connect with its pin, join and reveal. Returns the link's ID.
    pub async fn scan(&mut self, link: &str) -> Result<String, String>;
    pub fn code(&self) -> String;
    pub async fn link_state(&self) -> Value;
}
```

`Serving` gains `deployment: Deployment`, which the administrator's word is checked against. `config::Standalone` gains `phone_listen` (`WARDEN_PHONE_LISTEN`), with the checks of Task 3. `For` gains `Phones`. Routes: on the socket `POST /v1/ticket`, `/v1/begin/first_phone`, `GET /v1/links/{id}` and `POST /v1/links/{id}/cancel`; for phones the first three of the spec's table. `begin/first_phone` needs `Caller::Root`, a ticket, the administrator's word about it, `no_owner`, a listener for phones that listens, and an entry `PhoneLinkBegun` that the log took, in this order. `Ticket`, `Begun` and `Joined` hold what the spec's table answers. The secret is compared with `subtle`. `join` refuses a label that `label_shown` does not take. The lifetimes 120 s and 600 s are tested through `now`, beside the code. One `BeginLimit` of 10 is the administrator's.

`reveal` checks the keys against the commitment and keeps only that it came. Task 7 keeps the keys, with the code that reads them.

**Status and log.** The status gains `link`, by the spec: purpose and state, never the ID. A link that ends, by its time too, writes `PhoneLinkEnded` with its ID and why. The loop of `start.rs` looks for links whose time is over. Requests refused with 403, and wrong secrets, go through two `audit_throttle`s, `phone_refusals` with the route as the key, and `link_secrets`.

**Places** on the phone listener, by the spec: 48 for newcomers, 8 of them for one source, 16 for those that proved themselves. `TlsListener::new` gains `places: Option<Arc<Places>>`, `None` for agents. The one `Places` is shared by all addresses for phones. With places: a connection is accepted, asks for a place, and is closed at once if there is none. Its `Io` ends with `TimedOut` if it has not proved itself 10 seconds after its handshake. This time is a constant and not a `Limit`: `settle_sooner` does not lower it, so that a slow machine does not cut a phone off between its handshake and its `join`. Its `Peer` carries `Arc<Place>`, which handlers read from the request's extensions. `join` with the right secret and a call about a live link's ID call `prove`, unless another open connection proved itself by the same link: the link keeps a `Weak<Place>` of the one that did. `ServeLimits` for phones: 64 connections, the constant that `open_files.rs` then uses.

**In the real binary of a test,** `TESTKIT_CALLERS_ARE_ROOT` calls `callers_are_root`, and `TESTKIT_SOURCE_PER_CONNECTION` makes each connection a source of its own, by a static flag in `places.rs` that `testkit::each_connection_is_a_source()` sets. The connections of agents stay 256 in tests. `Running::start_with_helper(settings, &StandInHelper)` prepares the database for that helper. A test of a caller that is not root leaves the first variable out.

- [ ] **Step 1: Write the failing tests of the texts**: in `proto/src/phone.rs`, `the_commitment_and_the_code_are_the_documented_ones` (fixed inputs, bytes built by hand in the test, one expected value of each); beside `link.rs`, `the_link_text_is_the_documented_one`.
- [ ] **Step 2: Write the failing tests of `Links`**, beside the code

```rust
#[test] fn a_second_device_ends_the_link() {
    // join; the same join again: the same answer. Another commitment with the same secret: TwoDevices for
    // it, for the first phone's reveal, and in `state`. The secret works for nobody afterwards.
}
#[test] fn a_reveal_opens_only_its_commitment() { /* another key, another nonce, a swapped pair, a second reveal: refused */ }
#[test] fn a_link_ends_with_its_time() { /* at 599 s it lives, at 600 it is TimeOver; a clock set back ends it */ }
#[test] fn a_ticket_is_good_once_and_for_two_minutes() {}
#[test] fn one_waits_and_ten_begin() { /* a second begin of a purpose: refused, the first unharmed; the 11th in 600 s: RetryAfter */ }
#[test] fn a_label_is_one_line() { /* a line feed, a hidden character, 65 characters, none: refused, and the secret still works */ }
// Beside places.rs:
#[test] fn sources_are_counted_as_the_spec_says() { /* ::1 = 127.0.0.2; one /64; ::ffff:192.0.2.1 = 192.0.2.1 */ }
#[test] fn newcomers_leave_places_for_those_that_proved_themselves() {
    // Eight of one source: a ninth is refused, another source is not. 48 of many: the next is refused.
    // One proves itself: its source and the 48 have room again. 16 proved: the 17th keeps its newcomer's
    // place. A dropped place is free at once.
}
#[test] fn a_link_proves_one_connection_at_a_time() {
    // Beside link.rs: a second open connection with the same secret or ID stays a newcomer. The first
    // dropped: the next one proves itself.
}
```

- [ ] **Step 3: Write the failing tests of the service** (`link.rs`)

```rust
#[tokio::test] async fn a_phone_scans_and_shows_a_code() {
    // With a stand-in helper's key: ticket, statement, begin, SoftPhone::scan; the state is waiting; the
    // code is what CheckCode::for_phone gives for the service's own listener key. The log has
    // phone_link_begun before the answer; no answer, entry or log line holds the secret but `link`. The
    // status has the link's purpose and state, and its ID nowhere.
}
#[tokio::test] async fn a_relayed_connection_gives_another_code() {
    // A TLS relay of the test with its own key, and a link text that names it: the phone links through it,
    // and its code differs from the service's.
}
#[tokio::test] async fn beginning_needs_the_administrator() {
    // Not root: 403 needs_root. Root without a statement, with one for start_over, for confirm_first_phone,
    // for begin_recovery, for another ticket, by another key: 403 needs_statement, names the app. No ticket:
    // 404. With --administrator root: a statement is refused, none is needed.
}
#[tokio::test] async fn only_a_warden_that_never_had_an_owner_begins() { /* a removed phone by SQL: 409 has_owner */ }
#[tokio::test] async fn an_unknown_field_is_refused_whole() { /* one more field in the body of each route so far: 400, nothing begins */ }
#[tokio::test] async fn agents_cannot_shut_out_a_phone() {
    // 256 finished handshakes on the agent listener, the product's number: one more is closed, and a phone
    // scans and is answered. The service was started with a soft limit of 256 open files, as all are.
}
#[tokio::test] async fn a_connection_that_proves_nothing_is_closed() {
    // TESTKIT_SOURCE_PER_CONNECTION is not set. Nine are opened at once on the phone listener and finish
    // their handshake or are closed: one is closed without one. Then wait until the service closes the
    // other eight, which takes its real 10 s, well within the hang limit, and a phone is answered. Which
    // of the nine is closed, and when, is not asserted.
}
#[tokio::test] async fn nothing_begins_when_the_log_takes_no_entry() { /* as the core breaks the log: 503, no link */ }
```

- [ ] **Step 4: Run.** Expected: does not compile.
- [ ] **Step 5: Implement, run**, the core's tests of the administrator unedited, **commit** `Begin to link a phone by QR code (<bead>)`.

---

### Task 7: The first phone is linked

**Files:** Create `standalone/phones/store.rs`, `main/link_phone.rs`. Modify `proto/src/phone.rs`, `standalone/{administrator,begin,control,serving,phones}.rs`, `standalone/phones/{link,api}.rs`, `audit/event/phones.rs`, `main/standalone.rs`, `requests/approver_device.rs`. Test: `tests/it/standalone/link.rs`.

**Interfaces, produced:**

```rust
// standalone/administrator.rs
Operation::ConfirmFirstPhone { link: Id, key_sha256: [u8; 32] }     // about: the ID, a space, the hash in hex

// proto/src/phone.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum LinkedBy { Administrator, Phone, Recovery }
pub struct Linked<'a> { pub audience: &'a Audience, pub phone: &'a Id, pub approval_sha256: [u8; 32], pub call_sha256: [u8; 32], pub listener: [u8; 32], pub by: LinkedBy, pub at: UnixSeconds }
impl Linked<'_> { pub fn message(&self) -> String; }

// standalone/phones/link.rs
impl Links {
    /// Whether `code` is the link's. Counts a wrong one; the fifth ends the link.
    pub(crate) fn check_code(&self, id: &Id, code: &CheckCode, now: i64) -> Result<NewPhone, LinkError>;
    /// Take the link to store its phone. `Storing` puts it back, or ends it, by what became of that.
    pub(crate) fn consume(&self, id: &Id, now: i64) -> Result<Storing, LinkError>;
}
pub(crate) struct NewPhone { pub(crate) id: Id, pub(crate) label: String, pub(crate) keys: PhoneKeys }

// standalone/phones/store.rs
pub(crate) enum Voucher { Administrator }        // Phone(Id): Task 12, Recovery(Id): Task 15
/// Add `phone` in `tx`. Refuses a key that is or was linked, in either role.
pub(crate) async fn add(tx: &mut WriteTx, phone: &NewPhone, receipt: &str, by: &Voucher, now: i64) -> Result<AuditEvent, RequestError>;

// standalone/phones.rs, for the binary
pub async fn link_on_terminal(socket: &Path) -> anyhow::Result<()>;
```

`AuditEvent::ApproverDeviceEnrolled` keeps its fields: `app` and `passkey_id` become optional, left out when absent, and it gains optional `call_key_sha256`, `linked_by` and `vouched_by`. An entry of today must read and write byte for byte as before.

`Serving` gains `state_dir: Arc<Path>`, which `mark::advance` needs.

Confirming, in this order: root; `check_code`; the word for `ConfirmFirstPhone`; `consume`; one transaction (`requests::begin_recorded`, the free function, not the method of a device's proof) that reads `had_owner` again, calls `add` and ends with `commit_recorded`; `mark::advance`; the answer. An error after the commit answers 503 `not_yet_certain`.

The phone's ID is the link's. `GET /v1/phone/links/{id}` asks the database for that ID first. If the phone is there it calls `mark::advance`, and says `linked`, with the fields of the spec, only after `Ok`. `at` is the row's `created_at`, so the signed text is the same each time. If that phone is removed it is `ended` with `removed`. `LinkEnd` gains `WrongCodes`. A link that ended stays readable for 600 s.

`link-phone` asks the socket, prints the text, reads the code from standard input, and exits 0 only on "linked". The service decides whether the caller is root and whether a helper is needed, and the command prints its refusal. It calls `check_phones_offered` first.

- [ ] **Step 1: Write the failing tests** (`link.rs`)

```rust
#[tokio::test] async fn the_owner_links_the_first_phone() {
    // The whole exchange with a stand-in helper. The phone's state is linked; its signature verifies
    // against the receipt key; every value is the phone's own. Status: owner_linked. One row in
    // approver_devices, without app and passkey; linked_by administrator. A second begin: 409.
}
#[tokio::test] async fn each_statement_is_good_once_and_for_its_stage() {
    // The begin statement sent as the confirmation; a confirmation for another phone's key; for another
    // link; none: each 403, nothing linked. After a link that ended, both old statements: refused.
}
#[tokio::test] async fn five_wrong_codes_end_the_link() {
    // Four wrong and the right one: linked. Five wrong: ended with wrong_codes, for the phone too, and the
    // right code comes too late. `code` and `confirm` count together.
}
#[tokio::test] async fn linked_is_said_only_with_the_mark() {
    // The mark made to fail (Builder decisions) between the code and the confirmation: 503 not_yet_certain,
    // and the phone and GET /v1/links/{id} read the same. Repaired: both read linked. The mark holds the
    // entry then.
}
#[tokio::test] async fn two_confirmations_at_once_link_one_phone() {}
#[tokio::test] async fn a_key_that_was_linked_is_refused() { /* a removed phone's approval key as either key: refused, says to start again */ }
// entries_of_today_keep_their_form, of Task 6, still passes unedited.
#[tokio::test] async fn link_phone_works_without_a_helper() {
    // The binary, prepared with root: the test reads the text from stdout, scans, types the code: exit 0.
    // Prepared with a helper: exit 1, names the app. A caller that does not count as root: exit 1.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Link the first phone (<bead>)`.

---

### Task 8: A phone's calls, and ending access

**Files:** Create `signed/{fuzzing,phone}.rs`, `standalone/phones/{calls,ending}.rs`, `tests/it/standalone/calls.rs`. Modify `signed.rs`, `standalone/gate.rs`, `standalone/phones/{api,store}.rs`, `requests/{pending,grants,automatic}.rs`, `requests/automatic/end.rs`, the callers of the two functions below, `audit/event.rs`, `testkit/soft_phone.rs`.

**First, a commit of its own:** move the module `fuzzing` out of `signed.rs` into `signed/fuzzing.rs`, as it is. What this task adds for phones goes into `signed/phone.rs`.

**Interfaces, produced:**

```rust
// signed.rs
/// Whose keys a route takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub(crate) enum Callers { AgentsAndApps, Phones }
impl SignedRoute { pub(crate) const fn of(self, callers: Callers) -> Self; }     // new() is AgentsAndApps

// signed/phone.rs
/// Request extension: the phone whose call key signed. Only this module makes one.
#[derive(Debug, Clone)] pub(crate) struct SignedPhone(Id);
impl SignedPhone { pub(crate) const fn id(&self) -> &Id; }                       // also an extractor: 401 without it

// standalone/phones/store.rs
/// The phone that has this call key, removed ones too. `is_linked` is false for one that was removed or
/// that learned another receipt key.
pub(crate) struct PhoneCaller { pub(crate) id: Id, pub(crate) key: PublicKey, pub(crate) is_linked: bool }
pub(crate) async fn caller(pool: &PgPool, call_fingerprint: &str, receipt: &str) -> Result<Option<PhoneCaller>, RequestError>;

// requests: who ended it, for the entry. `None` for every caller of today
pub async fn revoke_agent(&self, name: &AgentName, by_phone: Option<&Id>) -> /* as today */;
pub(crate) async fn stop_automatic_rule(&self, id: Id, deleted: bool, by_phone: Option<&Id>) -> /* as today */;
/// Beside `deny_in_app`: deny `id` for the phone `by`, whose ID the entry names.
pub(crate) async fn deny_on_phone(&self, id: &Id, by: &Id) -> /* as deny_pending */;

// standalone/phones/ending.rs
/// Send a successful answer of `next` only once the mark is on the disk.
pub(crate) async fn after_mark(State(serving): State<Serving>, req: Request, next: Next) -> Response;

// testkit
impl SoftPhone {
    /// Set this phone's own clock off by `secs`. It starts at 0.
    pub fn set_clock_off(&mut self, secs: i64);
    /// The service's time, as this phone knows it: its own clock and the difference that it learned.
    pub fn now(&self) -> i64;
    /// Sign and send. Answered `stale`, it learns the service's time from `now` and tries once more.
    pub async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value);
}
```

The phone's ID is 32 characters of hex, so it is an `AgentName`: `Warden-Agent` holds it, and the nonces are stored under it. On a route of `Phones` an unsigned call, and a key of an agent or an app, is 401; on the others nothing looks into `phone_keys`. A phone that `is_linked` no longer is 401 with the code `phone_removed`, and only after its signature verified and before its nonce is stored: `Refusal` gains that variant.

**A wrong clock does not stop a phone.** On a route of `Phones` the time is checked after the signature, and not before it as for agents: the order is key, body, signature, name, `phone_removed`, time, nonce. A time over 60 s off is 401 with the code `stale` and `now`, the service's time in Unix seconds: a second new variant of `Refusal`. So whoever merely knows a public key learns nothing from it. These two are the only ones with a `code`, and agents and apps are answered as today. Without `usable_now` there is no time to send: the call is refused as today. Every later `stale` on the phone listener has `now` too.

Every other refusal on these routes reads as today. A call that verified calls `Place::prove`.

`after_mark` lies on the five routes below and on the routes of the gate's list that end something, and on no other. An error of `mark::advance` turns a successful answer into 503 `not_yet_certain` with "The access was ended. Warden could not yet record this outside the database. Ask again." Approving gives access, so Task 9's routes do not have it; Task 11 says what a change does. Routes here: `requests/{id}/deny`, `grants/{id}/revoke`, `agents/{name}/revoke`, `rules/{id}/pause`, `rules/{id}/delete`, by `deny_on_phone`, `revoke_grant`, `revoke_agent` and `stop_automatic_rule`. `Requests::revoke_grant` gets `by` `"phone <id>"`. `AuditEvent::Denied`, `AgentRevoked` and `AutomaticRuleStopped` each gain an optional `device_id`, left out when absent, and `entries_of_today_keep_their_form` gains a line of each. The tests of today that call the two functions pass `None`. Revoking, pausing or deleting again what has ended is 200, so that a phone can ask again after a 503: treat the error that today's functions give for it as done, once the row says so. Denying a request that is over is 404 `not_pending`, as today.

- [ ] **Step 1: Write the failing tests** (`calls.rs`)

```rust
#[tokio::test] async fn a_phones_key_means_nothing_to_agents_and_the_reverse() {
    // A signed call of a phone to GET /v1/grants on the agent listener: 401. An agent's and a bearer key
    // on POST /v1/phone/grants/{id}/revoke: 401, and the grant lives. The approval key as the caller: 401.
}
#[tokio::test] async fn a_call_is_good_once() {
    // The same bytes again: 401. Another body, target or method under the signature: 401. Two minutes old:
    // 401 stale. After a restart the replay is still refused.
}
#[tokio::test] async fn a_phone_whose_clock_is_off_is_told_the_time() {
    // An hour ahead, and an hour behind: a call sent without the second try is 401 stale with `now`;
    // `call` then ends a grant. The same bytes again: 401. A signature of another key under the phone's
    // public key, an hour off: 401 without `code` and `now`. An agent an hour off: the answer of today.
}
#[tokio::test] async fn a_phone_ends_access() {
    // Requests, a grant, a rule and an agent as the hosted tests make them: each route ends it, names the
    // phone in the log, and a second call is 200, but 404 for the request that was denied.
}
#[tokio::test] async fn an_ending_is_answered_only_with_the_mark() {
    // The mark made to fail: revoking by the phone, and by the agent of its own grant: 503
    // not_yet_certain, the text says that the access was ended, and the grant is revoked. Repaired: 200,
    // and the mark's seq is that of the entry or later.
}
#[tokio::test] async fn a_removed_phone_is_told_so() {
    // Removed by the host's command: 401 phone_removed; a phone with another receipt key: the same. Its
    // public key with a signature of another: 401 without that code.
}
#[tokio::test] async fn a_connected_phone_ends_access_while_the_listener_is_full() {
    // TESTKIT_SOURCE_PER_CONNECTION. A phone makes one call and keeps its connection. Others are opened
    // until one is closed at once. The phone revokes a grant on its connection: 200.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**, run these and the hosted tests of `signed`, **commit** `Let a phone call warden and end access (<bead>)`.

---

### Task 9: Approving on a phone

**Files:** Modify `approver/{challenge,proof,display}.rs`, `approver/challenge/tests.rs` (`take` has another argument and `Chosen` another field: its assertions stay), `testkit/soft_device.rs`, `api.rs` (`approver` becomes `pub(crate)`), `api/approver.rs`, `api/approver/decision.rs`, `approval/refusal.rs`, `requests/{pending,error}.rs`, `standalone/phones/api.rs`, `audit/event.rs`, `testkit/soft_phone.rs`. Test: `tests/it/standalone/decisions.rs`; `tests/it/approver_decisions/*` stay unedited.

**Interfaces, produced:**

```rust
// approver/challenge.rs
/// Who brings a decision to the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Carrier { App { id: Id, name: AppName }, Phone(Id) }
impl Carrier {
    /// An app uses the devices that it enrolled; a phone uses itself alone.
    pub(crate) fn may_use(&self, device: &ApproverDevice) -> bool;
    pub(crate) const fn app(&self) -> Option<&AppName>;
}
pub(crate) struct Chosen { /* `app: Id` becomes */ pub(crate) carrier: Carrier }
impl Challenges { pub(crate) fn take(&self, id: &Id, carrier: &Carrier, now: i64) -> Result<Challenge, ApproverError>; }

// api/approver.rs and api/approver/decision.rs: what each handler does, for either carrier
pub(crate) async fn challenge_for(state: &AppState, carrier: Carrier, choice: Choice) -> Result<(StatusCode, Json<ChallengeBegun>), Refused>;
pub(crate) async fn decide_for(state: &AppState, carrier: Carrier, signed: Carried) -> Result<Json<Decided>, Refused>;
pub(crate) async fn show_for(state: &AppState, id: &str) -> Result<Json<Shown>, Refused>;
```

`DeviceProof.app`, and `app` in `AuditEvent::DeviceDecision`, become optional. `still_enrolled` asks `is_held` for a device with an app, and for one without asks nothing more: the row that is not removed is the check. That is safe for hosted warden, whose table cannot hold a device without an app (Task 2). For a phone, `Choice` has no `device`: the route fills it in with the caller. The code `needs_passkey` is `cannot_show` for a phone, and `NeedsPasskey` gets a second text for each variant that names no passkey and no page. `RequestError::PasskeyOnly` reads the same way there. `stale` has `now` for a phone, added by the phone's route: the answer to an app keeps its form. `SoftPhone` signs a decision with `now()`.

- [ ] **Step 1: Write the failing tests** (`decisions.rs`)

```rust
#[tokio::test] async fn a_phone_approves_what_it_showed() {
    // An API request of an agent on the agent listener. Display, whose statement verifies; challenge;
    // decision: the outcome verifies, the agent's long poll has the grant, a call through it is 200. The
    // log has device_decision with the phone's text and signature and no app. History names the phone.
}
#[tokio::test] async fn an_app_cannot_use_a_phone_and_a_phone_no_other() {
    // Two phones: one takes the other's challenge: 404, and it is still there for its own. Beside
    // challenge.rs: Carrier::App with a device without an app, and with another app's: false.
}
#[tokio::test] async fn a_decision_is_good_once_and_for_one_request() {
    // Again: 404. The text of another request, window, scope or display under the signature: 403. A time
    // a minute in the past: 403 stale, with `now`. Signed by the call key: 403.
}
#[tokio::test] async fn a_phone_approves_while_the_clocks_differ() { /* SoftPhone an hour off: the whole exchange, 200 */ }
#[tokio::test] async fn an_approval_does_not_wait_for_the_mark() { /* the mark made to fail: the decision is 200, the grant lives */ }
#[tokio::test] async fn a_phone_removed_in_between_approves_nothing() { /* challenge, removal, decision: refused, still pending */ }
#[tokio::test] async fn a_phone_saves_a_rule() { /* a scope that a launch call offers: the rule is there, the next call asks nobody */ }
#[tokio::test] async fn what_cannot_be_shown_can_be_denied() {
    // A request whose text is over 16 KiB: display 409 cannot_show, whose words have neither "passkey" nor
    // "page"; deny: 200.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**, run with `-E 'test(/approver/) | test(/standalone::decisions/)'`, **commit** `Approve requests on a linked phone (<bead>)`.

---

### Task 10: The lists, and news

**Files:** Create `standalone/phones/{lists,now,wake}.rs`, `tests/it/standalone/lists.rs`. Move `tests/it/common/own_database.rs` to `testkit/own_database.rs`, but for `run_server`, `run` and `run_as`, which need the binary's path and stay in `tests/it` as an extension trait of `OwnDatabase`, so that their callers stay as they are: tests beside the code need such a database from here on. Modify `standalone/{control,serving}.rs`, `standalone/phones/api.rs`, `notify/mod.rs`, `testkit.rs`.

**Interfaces, produced:**

```rust
// standalone/phones/wake.rs
/// Wakes the phones that wait for news. It carries nothing.
#[derive(Clone)] pub(crate) struct Wake(/* watch::Sender<u64> */);
impl Wake { pub(crate) fn wake(&self); pub(crate) fn listen(&self) -> watch::Receiver<u64>; }
// ring: Ok("phones") if a phone waits, and Ok("no_phone_waiting") if none does, never an error: an error
// would end the request. It takes the place of the private notifier of Task 4.
#[async_trait] impl Notifier for Wake { /* name "phones" */ }

// standalone/phones/lists.rs: one function for each list, for both routers
/// What every list is: `certain` is whether `mark::advance` is Ok now.
#[derive(Serialize)] pub(crate) struct Listed<T> { pub(crate) certain: bool, pub(crate) entries: Vec<T> }
/// The whole answer of `/v1/lists/waiting`. Task 11 adds `changes`, Task 15 `recovery`.
#[derive(Serialize)] pub(crate) struct Waiting { certain: bool, clock_wrong: bool, requests: Vec<RequestEntry> }
pub(crate) async fn waiting(serving: &Serving) -> Result<Waiting, RequestError>;
pub(crate) async fn access(serving: &Serving) -> Result<Listed<AccessEntry>, RequestError>;
pub(crate) async fn rules(serving: &Serving) -> Result<Listed<RuleEntry>, RequestError>;
pub(crate) async fn history(serving: &Serving) -> Result<Listed<HistoryLine>, RequestError>;   // the last 100
pub(crate) async fn agents(serving: &Serving) -> Result<Listed<AgentEntry>, RequestError>;
pub(crate) async fn phones(serving: &Serving) -> Result<Listed<PhoneEntry>, RequestError>;     // Task 13 adds `recovery_key`

// standalone/phones/now.rs
#[derive(Serialize)] pub(crate) struct Now { tag: String, addresses: Vec<SocketAddr>, #[serde(flatten)] waiting: Waiting }
```

They read `Requests::{pending_requests, active_grants, listed_rules, history}`, `agents::list` and `approver::list`, and joins `phone_keys` for phones. **The fields of each entry are those of the spec's ["The lists in JSON"](../specs/2026-12-31-phone-owner-design.md#the-lists-in-json)**, one struct for each list, with `skip_serializing_if` for what can be absent. `active_grants` does not say who approved, so `given_by` comes from one more query, over the grants' requests, for `approver_device_id` and the rule. `what`, `goal` and `session` go through `display::plain`.

The tag is the SHA-256 of `Now` without `tag` and without the recovery's time left, together with the list of phones. A wait ends at 30 seconds, looks every 2 seconds (a `Limit`, which `settle_sooner` lowers to 50 ms) and at each wake. It subscribes to `Wake` before it looks the first time, so no wake is lost between the two.

- [ ] **Step 1: Write the failing tests** (`lists.rs`)

```rust
#[tokio::test] async fn a_new_request_wakes_a_phone_that_waits() {
    // now, then now?seen=<tag> in a task; an agent asks: the wait answers with another tag and the request.
    // This holds whether the wait began before the agent asked or after. Then no phone waits, another
    // request: the log says channel no_phone_waiting, and the request still waits.
}
#[tokio::test] async fn the_channel_says_whether_a_phone_waits() { /* beside wake.rs: ring without and with a receiver */ }
#[tokio::test] async fn a_wake_is_enough() {
    // Beside now.rs, with testkit's OwnDatabase: the function that waits takes how often it looks, and its
    // receiver. With an hour: change the database, `wake`, and it answers. The receiver is made first.
}
#[tokio::test] async fn a_wait_sees_what_nobody_rang_for() { /* a phone removed by the host's command: the wait answers */ }
#[tokio::test] async fn each_list_has_what_can_be_ended() {
    // One readable and one damaged row of requests, grants and rules: both listed, and each ID ends its
    // own by the routes of Task 8. The keys of each entry are exactly the spec's. A grant that a phone
    // approved, and one of a rule, have their given_by.
}
#[tokio::test] async fn a_list_says_when_it_is_not_certain() { /* the mark made to fail after a revocation: certain false; repaired: true */ }
#[tokio::test] async fn an_agents_words_stay_in_their_field() {
    // A goal and a session label with line feeds, bidirectional marks and "approved by": in `goal` alone,
    // escaped as `plain` does, never in `what`.
}
#[tokio::test] async fn the_socket_lists_the_same_and_ends_nothing() {
    // Each /v1/lists/… equals the phone's, and `waiting` is `now` without `tag` and `addresses`: it has
    // `certain` and `clock_wrong`. POST on them: 405. No list has a secret, a link or a nonce.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `List what waits and what is live on a phone (<bead>)`.

---

### Task 11: Changes, and removing a phone

**Files:** Create `proto/src/phone/change.rs`, `standalone/changes.rs`, `standalone/changes/{kinds,decide}.rs`, `tests/it/standalone/changes.rs`. Modify `proto/src/words.rs`, `approver/challenge.rs`, `requests.rs`, `requests/approver_device.rs`, `standalone/{begin,socket,serving,start}.rs`, `standalone/phones/{api,lists}.rs`, `audit/event.rs`, `audit/event/phones.rs`, `testkit/soft_phone.rs`, the callers of `remove_to`.

**Interfaces, produced:**

```rust
// standalone/socket.rs
impl Peer { pub(crate) const fn uid(self) -> u32; }

// proto/src/phone/change.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum ChangeKind { RemovePhone }              // Tasks 12, 13 and 15 add theirs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum Verb { Approve, Refuse }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum ChangeOutcome { Done, Refused, Nothing }
/// The SHA-256 of `warden-change-subject-v1`, the kind and each of `values`, every one followed by a line feed.
/// A hash among them is 64 lowercase hex characters. Two keys are two values, never one hash over both.
pub fn subject(kind: ChangeKind, values: &[&str]) -> [u8; 32];
pub struct ChangeDisplay<'a> { /* audience, change, kind, subject, display_sha256, ends_at */ }
pub struct ChangeDecision<'a> { /* audience, phone, change, kind, verb, subject, display_sha256, challenge, signed_at */ }
pub struct ChangeResult<'a> { /* audience, phone, change, kind, outcome, challenge, at */ }
// each: pub fn message(&self) -> String, by the spec's lines

// proto/src/words.rs
/// One word for `id`: the first 8 bytes of the SHA-256 of its 32 characters, big-endian, modulo the list.
pub fn short_word(id: &Id) -> &'static str;

// approver/challenge.rs
pub(crate) trait About { fn device(&self) -> &Id; fn carrier(&self) -> &Carrier; }
pub(crate) struct Challenges<T>(/* as today */);  // Challenges<Chosen> for requests, Challenges<ChosenChange> here
// standalone/changes/decide.rs: what a challenge is for
pub(crate) struct ChosenChange { phone: Id, carrier: Carrier, change: Id, kind: ChangeKind, verb: Verb, subject: [u8; 32], display_sha256: [u8; 32] }

// standalone/changes.rs
pub(crate) enum Origin { Socket { uid: u32 }, Phone(Id) }
pub(crate) struct Changes { /* those that wait, two BeginLimits, challenges */ }
impl Changes {
    pub(crate) async fn begin(&self, serving: &Serving, kind: Asked, origin: Origin) -> Result<Begun, ChangeError>;
    pub(crate) fn cancel(&self, id: &Id) -> Option<ChangeKind>;
}
// standalone/changes/kinds.rs
pub(crate) enum Asked { RemovePhone(Id) }
/// The text that the phone shows now, and what the subject is.
pub(crate) async fn shown(serving: &Serving, change: &Change) -> Result<ShownChange, ChangeError>;   // Change: one that waits, of changes.rs
// standalone/changes/decide.rs
pub(crate) async fn decide(serving: &Serving, phone: &Id, signed: CarriedChange) -> Result<Json<DecidedChange>, Refused>;

// requests/approver_device.rs: who removed it. Takes the place of `Option<&ActingApp>`
pub(crate) enum RemovedBy { Host, App(ActingApp), Phone(Id) }        // Recovery(Id): Task 15
/// What `remove_to` does between its begin and its commit, so that a change can do it in its own
/// transaction. `remove_to` calls it. Returns the entries, and the IDs of the requests that ended with the
/// phone, as `stop_without_approver` gives them.
pub(crate) async fn remove_in(tx: &mut WriteTx, id: &Id, by: &RemovedBy, now: i64) -> Result<(Vec<AuditEvent>, Vec<Id>), RequestError>;
```

**Whoever calls `remove_in` passes each of those IDs to `Requests::publish_ended` after its commit**, and not before: otherwise an agent that waits for such a request hears nothing until its poll ends. `remove_to` still returns them, and `Requests::remove_approver_device` publishes them as today. A change on a phone (this task) and a recovery that takes effect (Task 15, which removes several) collect them and publish them. The host's command drops them, as today: it is another process. `publish_ended` becomes `pub(crate)`.

**Routes:** the spec's `/v1/begin/remove_phone`, `GET /v1/changes/{id}` and `/v1/changes/{id}/cancel` on the socket, and the five under `/v1/phone/changes` for phones. `now` and `waiting` gain `changes`.

**Limits:** for each origin, the socket or all phones together, at most 3 wait, one of each kind, and 10 begin in 600 s. A change ends after 600 s. What became of one can be read for 600 s more, and then it is 404. The loop of `start.rs` ends those whose time is over and writes `ChangeEnded`. A change does not outlive a restart.

**`begin`** writes `ChangeBegun`, with the user ID of the socket's caller or the phone's ID, and shows the change only once the log took it.

**`decide`** runs in this order: take the challenge; the phone is still linked; verify the text that the service builds; make the display again and compare; one transaction with `PhoneDecision` first, then what the change does; the signed outcome. `Refuse` is answered with `not_refusable` for the kinds of this task: they are cancelled. What the transaction is depends on the kind:

- **A removal ends access.** It runs inside `end_access`, as `remove_to` does: it is done also when the log takes no entry, and its entries then wait, `PhoneDecision` first. The transaction reads again, under the write lock, that the deciding phone is not removed. Afterwards `mark::advance`: an error is 503 `not_yet_certain`, and the change's state is that too.
- **Every other kind gives something** (Tasks 12, 13): `begin_recorded` and `commit_recorded`. Without the log nothing happens.

**Every read that says `done` for a removal calls `mark::advance` first**, by both `GET`s, and says `not_yet_certain` until it is `Ok`.

`ApproverDeviceRemoved` gains optional `by_phone` and, in Task 15, `by_recovery`.

The text of `remove_phone` has the label, when it was linked, "This is the phone you are holding" where it is, and for the last: "No phone is left after this. Only starting over links another, which empties warden." Task 13 adds the case of a recovery key.

- [ ] **Step 1: Write the failing tests of the texts** in `proto/src/phone/change.rs`: `each_text_is_the_documented_one`, `no_text_passes_for_another` (the first lines differ from each other and from every text in `proto/src/approver.rs`), and in `words.rs`, `the_short_word_is_fixed`.
- [ ] **Step 2: Write the failing tests of the service** (`changes.rs`)

```rust
#[tokio::test] async fn a_phone_removes_another() {
    // Begun on the socket: change_begun has the user ID; the phone's `now` wakes with it, "from the computer
    // that runs warden", and the same word on both sides. Approved: the outcome verifies; the other phone is
    // 401 phone_removed; its rule stays; what it approved and was not sent ended, and an agent's long poll
    // on that request answers then.
}
#[tokio::test] async fn nothing_changes_without_the_approval_key() {
    // Signed by the call key, by another phone for this one's challenge, with verb approve under a
    // challenge for refuse, with another subject: 403. The socket has no route that decides.
}
#[tokio::test] async fn the_text_is_compared_again() {
    // Phones A and B. A reads the text of removing A itself and gets a challenge. The host's command removes
    // B. A decides: 409 display_changed, as A is the last now, and A is still linked.
}
#[tokio::test] async fn the_last_phone_can_go_and_says_what_follows() { /* the sentence; then owner_lost; begin/first_phone: 409 */ }
#[tokio::test] async fn two_phones_that_remove_each_other_leave_one() {}
#[tokio::test] async fn the_sockets_changes_leave_room_for_a_phone() {
    // The socket begins until 429 with when to try again. The phone still begins. A second one of the kind:
    // 409, the first is unchanged. Without an owner: 409.
}
#[tokio::test] async fn a_change_ends_after_ten_minutes_and_by_cancel() { /* beside the code, with `now`; change_ended has why */ }
#[tokio::test] async fn a_removal_reads_done_only_with_the_mark() {
    // The mark made to fail, then a removal approved: 503 not_yet_certain. GET /v1/changes/{id} and
    // GET /v1/phone/changes/{id} say not_yet_certain, and the list of phones has certain false. Repaired:
    // both say done, and certain is true.
}
#[tokio::test] async fn a_removal_does_not_need_the_log() {
    // The log broken as the core breaks it, after the change began: the removal is done. Repaired: the log
    // has phone_decision, then approver_device_removed.
}
#[tokio::test] async fn no_change_begins_when_the_log_takes_no_entry() { /* from the socket and from a phone: 503, nothing in `now` */ }
#[tokio::test] async fn a_change_with_an_unknown_field_is_refused() { /* on each route with a body: 400 */ }
```

- [ ] **Step 3: Run, implement, run**, with today's tests of `challenge.rs` unedited but for the type, **commit** `Confirm changes on a phone, and remove a phone (<bead>)`.

---

### Task 12: Later phones

**Files:** Modify `proto/src/phone/change.rs`, `standalone/changes.rs`, `standalone/changes/{kinds,decide}.rs`, `standalone/phones/{link,api,store}.rs`, `standalone/{begin,control}.rs`. Test: `tests/it/standalone/later_phones.rs`.

**Interfaces, consumed:** `Links::{begin, check_code, consume}`, `store::add`, `Changes`.

**Interfaces, produced:** `ChangeKind::{PhoneCode, AddPhone}`, `Asked::{PhoneCode, AddPhone(NewPhone)}`, `Voucher::Phone(Id)`, `Purpose::Later`.

**Who gets the link.** Beginning `phone_code` on the socket answers a `token` of 32 random bytes in hex, which the service keeps as a SHA-256. `POST /v1/changes/{id}/link` with that token answers the link once the change is done; another token is 404. `GET /v1/phone/changes/{id}` has `link` only for the phone that began it. No list and no other answer has it.

`phone_code` and `add_phone` can both wait, so `three_wait` can be tested here only for the socket with Task 11's kinds: beside `changes.rs`, with changes put in by hand.

**The subject of `add_phone`** has four values, in this order: the link's ID; the SHA-256 of the 65 bytes of the approval key; the same of the call key; the label. Each hash is lowercase hex on a line of its own. Add its fixed value to `each_text_is_the_documented_one`.

Approving `phone_code` calls `Links::begin(Purpose::Later, …)`. `POST /v1/phone/links/{id}/code` checks the code and begins `add_phone`, whose text has the label in a field of its own, the approval key's SHA-256 in five words (`Fingerprint` from its first 48 bits), and "This phone will be able to do everything that yours can." Approving that calls `consume` and `add` in the decision's transaction. The link lives until its own end or until the change ends, whichever is first. Cancelling the change ends the link.

- [ ] **Step 1: Write the failing tests** (`later_phones.rs`)

```rust
#[tokio::test] async fn a_linked_phone_links_another() {
    // Begun on the socket, and in a second run on the phone. Before the approval there is no link; after it,
    // there is. Scan, code, second approval: both phones work; linked_by phone, vouched_by the first; the
    // new phone's signed text says phone. Each sees the other in the list.
}
#[tokio::test] async fn only_who_began_gets_the_link() {
    // Begun on the socket: another token is 404, and neither GET, nor a list, nor another phone has the
    // link. Begun on a phone: a second linked phone reads the change without it.
}
#[test] fn three_wait_for_each_origin() { /* beside changes.rs: a fourth is refused, one of the other origin is not */ }
#[tokio::test] async fn a_code_without_an_approval_does_not_exist() { /* no secret works before the approval; begin/first_phone: 409 */ }
#[tokio::test] async fn the_code_must_be_the_new_phones() {
    // Another code: 400 mismatch, the fifth ends the link. A second device: two_devices, and the change ends.
    // The code typed right and add_phone never approved: nobody is linked after the end.
}
#[tokio::test] async fn a_phone_removed_meanwhile_vouches_for_nobody() { /* the voucher is removed before its second approval: refused */ }
```

- [ ] **Step 2: Run, implement, run, commit** `Link another phone with the approval of one (<bead>)`.

---

### Task 13: The recovery key

**Files:** Create `proto/src/phone/recovery.rs`, `standalone/recovery.rs`, `standalone/recovery/key.rs`, `tests/it/standalone/recovery_key.rs`. Modify `standalone.rs`, `proto/src/phone/change.rs`, `standalone/changes.rs`, `standalone/changes/{kinds,decide}.rs`, `standalone/phones/{api,lists}.rs`, `audit/event.rs`, `audit/event/phones.rs`, `testkit.rs`, `testkit/soft_phone.rs`, `main/startup.rs`.

**Interfaces, produced:**

```rust
// standalone.rs: of the same form as check_phones_offered. No task of this plan removes it. With `testkit` it
// refuses too while a static flag is set, by testkit::recovery_is_not_offered(), which the real binary calls
// for TESTKIT_RECOVERY_NOT_OFFERED: so a test sees that each request asks it
pub fn check_recovery_offered() -> Result<(), RecoveryNotOffered>;

// proto/src/phone/recovery.rs
/// `warden-recovery-key-v1`: that whoever registers the key has its private half.
pub fn possession(audience: &Audience, key_sha256: &[u8; 32]) -> String;

// standalone/recovery/key.rs
pub(crate) struct RecoveryKey { pub(crate) fingerprint: String, pub(crate) key: CheckedDeviceKey }
pub(crate) async fn in_use(conn: &mut PgConnection) -> Result<Option<RecoveryKey>, sqlx::Error>;
/// Register `key` in `tx`, ending the one in use as `replaced`.
pub(crate) async fn register(tx: &mut WriteTx, key: &RecoveryKey, by: &Id, now: i64) -> Result<Vec<AuditEvent>, RequestError>;
```

`ChangeKind::RecoveryKey`, `Asked::RecoveryKey(RecoveryKey)`. **Only a linked phone begins it**, with `POST /v1/phone/changes` and `{kind, public_key, signature}`, and only that phone may approve it: another is refused with `not_yours` when it asks for a challenge. Any linked phone may cancel it. The control socket has no route for it.

In this order: `check_recovery_offered`, whose refusal is 409 `recovery_not_offered` with "Warden cannot alert your phones yet, so it offers no recovery."; the signature over `possession`, before anything is stored, written or shown; then the key. A key that is or was registered, that is a phone's in either role, or whose five words are those of the key in use, is `key_known`. While a row of `recoveries` waits it is `recovery_waits`. Both are read again in the transaction that registers.

The text: five words of the fingerprint (`Fingerprint` from its first 48 bits), the words of the key that it replaces, and "Whoever has this key and the password of your Mac can link a new phone. If no phone refuses, that takes 24 hours and removes every other phone."

The list `phones` gains `recovery_key`. The text of Task 11 for the last phone says "Only the recovery key links another, or starting over, which empties warden." when a key is in use and `check_recovery_offered` is `Ok`.

- [ ] **Step 1: Write the failing tests** (`recovery_key.rs`)

```rust
#[tokio::test] async fn a_phone_registers_the_key() {
    // The words in the text are those of the fingerprint that the socket's list then shows. A second key
    // replaces it: its text has both keys' words, recovery_key_ended has replaced. One is in use.
}
#[tokio::test] async fn nothing_on_the_computer_registers_a_key() {
    // As root and as a user, POST /v1/begin/recovery_key on the socket: 404. Begun by phone A: phone B asks
    // for a challenge: 409 not_yours. B cancels it: done.
}
#[test] fn a_release_offers_no_recovery() { /* beside standalone.rs, as Task 3's test of its refusal, for this one */ }
#[tokio::test] async fn no_key_is_registered_while_none_is_offered() { /* TESTKIT_RECOVERY_NOT_OFFERED: 409 recovery_not_offered, no change waits */ }
#[tokio::test] async fn the_last_phones_text_says_which_case_holds() { /* without a key, and with one */ }
#[tokio::test] async fn a_body_with_a_private_key_is_refused_whole() {
    // With private_key, private or d beside the two fields: 400, nothing begins, and neither the answer nor
    // the service's log has the value.
}
#[tokio::test] async fn a_key_that_nobody_proves_is_never_shown() {
    // No signature: 400. Another key's, another audience: 403. Neither `now` nor the log has a change.
}
#[tokio::test] async fn a_known_key_is_refused() {
    // One that was replaced, a phone's approval key, its call key: 409 key_known. Equal words: beside
    // key.rs, on the function that compares two fingerprints. A waiting recovery by SQL: recovery_waits.
}
```

- [ ] **Step 2: Run, implement, run, commit** `Register a recovery key with a phone's approval (<bead>)`.

---

### Task 14: A recovery begins and waits

After this task a recovery can only wait or be withdrawn. It takes effect in Task 15. No release offers one in between, or after.

**Files:** Create `standalone/recovery/store.rs`, `tests/it/standalone/recovery.rs`. Modify `proto/src/phone/recovery.rs`, `standalone/{administrator,begin,control,recovery,phones}.rs`, `standalone/phones/{link,api}.rs`, `main/{standalone,link_phone}.rs`, `audit/event.rs`, `audit/event/phones.rs`, `testkit/soft_phone.rs`.

**Interfaces, produced:**

```rust
// standalone/administrator.rs
Operation::BeginRecovery { ticket: Id }              // the operation is `begin_recovery`, about the ticket

// proto/src/phone/recovery.rs, by the spec's lines
pub struct RecoveryLink<'a> { pub audience: &'a Audience, pub link: &'a Id, pub approval_sha256: [u8; 32], pub call_sha256: [u8; 32], pub listener: [u8; 32], pub receipt: &'a [u8; 32], pub ends_at: UnixSeconds }
impl RecoveryLink<'_> { pub fn message(&self) -> String; }
pub fn withdraw(audience: &Audience, recovery: &Id, at: UnixSeconds) -> String;

// standalone/recovery/store.rs
pub(crate) const WAIT_SECS: u32 = 24 * 60 * 60;
pub(crate) enum RecoveryEnd { Withdrawn }            // the others: Task 15
pub(crate) struct Recovery { pub(crate) phone: NewPhone, pub(crate) counted_secs: u32 }   // began_at, removed_phones: Task 15
/// Store the recovery that `phone` waits for. Its ID is the link's. Counts the removed phones in `tx`.
pub(crate) async fn wait(tx: &mut WriteTx, phone: &NewPhone, key: &RecoveryKey, now: i64) -> Result<AuditEvent, RequestError>;
pub(crate) async fn waiting(conn: &mut PgConnection) -> Result<Option<Recovery>, RequestError>;
/// How one ended, for the state of its link after a restart.
pub(crate) async fn ended(conn: &mut PgConnection, id: &Id) -> Result<Option<RecoveryEnd>, RequestError>;
pub(crate) async fn end(tx: &mut WriteTx, id: &Id, why: RecoveryEnd, now: i64) -> Result<AuditEvent, RequestError>;

// testkit
impl SoftPhone { /// Sign this phone's link with `key`, as the iPhone app does, and send it.
    pub async fn recover(&self, key: &p256::ecdsa::SigningKey) -> (u16, Value); }
```

**`POST /v1/begin/recovery`** takes the ticket and the limit of Task 6's begin, and needs in this order: `Caller::Root`; `check_recovery_offered`; the ticket; the administrator's word for `BeginRecovery`; a recovery key in use, or `no_recovery_key`; none that waits, or `recovery_waits`; a phone listener that listens; an entry `PhoneLinkBegun` that the log took. It begins a link of `Purpose::Recovery`, whose ID is the ticket's. It does not look at whether a phone is linked.

**`POST /v1/phone/links/{id}/recover`** is for a link of that purpose whose keys were revealed. The service builds the text from its own values, its own listener and receipt key among them, and takes only `ends_at` and the signature. `ends_at` is over by at most 30 s and at most 630 s ahead, or else `stale`, with `now`, in both directions. The key in use verifies it. A phone's key that is or was linked is `key_known`. Then one transaction with `begin_recorded` and `commit_recorded`: the key is still in use, none waits, `wait`. Then the link is consumed, and the notifier rings. A signature that does not verify leaves the link as it is.

**`POST /v1/phone/links/{id}/withdraw`:** the signature of the new phone's approval key over `withdraw`, 30 s either way, or `stale`. It ends the recovery without depending on the log, and answers after `mark::advance`: an error is 503 `not_yet_certain`.

**The state of the link** is read from `recoveries` when no link in memory and no phone has the ID: `recovering` with `remaining_secs` and, until Task 15, `counting: false` without `paused`; or `ended` with its `why`. **`ended` of a recovery is said only after `mark::advance` is `Ok`**, and `not_yet_certain` until then, on the phone listener and by `GET /v1/links/{id}`. Otherwise a database put back could revive it. Asking for a recovery by its ID does not call `Place::prove`: the lists show that ID to anyone on the computer.

`link-phone --recovery` begins, prints the text, and waits on `GET /v1/links/{id}` until it says `recovering`: exit 0, with "The recovery waits."

- [ ] **Step 1: Write the failing tests of the texts** in `proto/src/phone/recovery.rs`: `each_text_is_the_documented_one`, and add them to `no_text_passes_for_another`.
- [ ] **Step 2: Write the failing tests of the service** (`recovery.rs`)

```rust
#[tokio::test] async fn a_recovery_waits() {
    // With a stand-in helper and a key of the test: ticket, statement, begin, scan, recover. The new phone
    // reads recovering with 86400 seconds left, and every signed call of it is 401. The log has
    // recovery_waiting. The old phone still works.
}
#[tokio::test] async fn beginning_a_recovery_needs_the_administrator_too() {
    // Not root: 403. Root with no statement, one for begin_first_phone, for another ticket, one used
    // before: 403. With the statement and never a signature of the recovery key: the link ends with its
    // time (beside link.rs, with `now`), and `recoveries` is empty.
}
#[tokio::test] async fn only_the_key_recovers() {
    // Another key; a text for another phone, another link, another listener key, another receipt key; over
    // its end; an end 11 minutes ahead: 403. The key replaced in between: 403. Nothing waits.
    // The phone's clock an hour ahead, and in a second run an hour behind: `recover` is 403 stale with
    // `now`; signed again with that time, it waits.
}
#[tokio::test] async fn a_second_recovery_is_refused() { /* begin: 409 recovery_waits, and no phone is rung again */ }
#[tokio::test] async fn no_recovery_without_a_key() { /* 409 no_recovery_key */ }
#[tokio::test] async fn none_begins_while_none_is_offered() { /* a key by SQL, TESTKIT_RECOVERY_NOT_OFFERED: begin is 409 recovery_not_offered */ }
#[tokio::test] async fn a_recovery_survives_a_restart() { /* stop, start: recovering, and the count is not lower than stored */ }
#[tokio::test] async fn the_new_phone_withdraws_it() {
    // ended, withdrawn; with its call key or another's: 403; also after a restart; with a clock an hour off:
    // stale with `now`, then done. With the mark made to fail: 503 not_yet_certain, and the state says the
    // same until it is repaired.
}
#[tokio::test] async fn nothing_waits_when_the_log_takes_no_entry() { /* 503, `recoveries` is empty */ }
#[tokio::test] async fn recoveries_and_first_phones_have_a_limit_of_their_own() { /* the socket's users used up theirs: root begins */ }
```

- [ ] **Step 3: Run, implement, run, commit** `Let a new phone ask in with the recovery key (<bead>)`.

---

### Task 15: A recovery is decided, or takes effect

**Files:** Create `standalone/recovery/{count,evidence}.rs`, `standalone/pinned.rs`. Modify `testkit/pinned.rs` (it calls `standalone/pinned.rs`), `crates/broker/Cargo.toml` (`nix.workspace = true` with the feature `net`, for `getifaddrs`; it brings `memoffset` into `Cargo.lock`), `fuzz/Cargo.lock`, `standalone.rs`, `standalone/recovery.rs`, `standalone/recovery/store.rs`, `standalone/{start,control,places,serving}.rs`, `proto/src/phone/change.rs`, `standalone/changes.rs`, `standalone/changes/{kinds,decide}.rs`, `standalone/phones/{api,lists,now,store}.rs`, `requests/approver_device.rs`, `audit/event/phones.rs`, `testkit.rs`, `main/startup.rs`. Test: `tests/it/standalone/recovery.rs`, beside `count.rs`, `evidence.rs`, `places.rs` and `recovery.rs`.

**Interfaces, produced:**

```rust
// standalone/places.rs
impl Places { /// Whether a connection was turned away since this was last asked, for want of one of the 48 or
    /// of one of its source's 8; and `true` too while the 48, or the 8 of any source, are all taken when asked.
    pub(crate) fn turned_away(&self) -> bool; }

// standalone/recovery/evidence.rs
/// An interface's address, as the system lists it. `up` is both IFF_UP and IFF_RUNNING.
pub(crate) struct Interface { address: IpAddr, up: bool, loopback: bool, point_to_point: bool }
/// By `nix::ifaddrs::getifaddrs`. If it fails there is none, and nothing counts.
pub(crate) fn interfaces() -> Vec<Interface>;
/// The addresses that listen on an interface that is up and neither loopback nor point-to-point.
pub(crate) fn on_a_network(listeners: &[Listener], interfaces: &[Interface]) -> Vec<SocketAddr>;
/// Whether the service answers a phone that comes anew at one of `addresses`: a GET of the state of `recovery`'s
/// link, which must be `recovering`. A new connection to each, all at once, over TLS with the pinned key, with
/// no proxy, and 3 seconds for all.
pub(crate) async fn answers(addresses: &[SocketAddr], key_sha256: [u8; 32], recovery: &Id) -> bool;
/// What a turn found. `NoPhoneAddress` without an address; the order of the reasons is that of `Paused`.
pub(crate) fn reach(clock_is_usable: bool, addresses: &[SocketAddr], turned_away: bool, answered: bool) -> Result<(), Paused>;

// standalone/recovery/count.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")]
pub(crate) enum Paused { Starting, ClockWrong, NoPhoneAddress, PlacesFull, NoAnswer }
/// Two turns further apart than this count nothing, nor two between which the time of day moved by this much more or
/// less than the clock of the process: the process or the computer stood still, or somebody set the clock.
const LONGEST_GAP: Duration = Duration::from_secs(30);
pub(crate) struct Count { /* whose count; the last turn: when by both clocks, and whether phones could reach it; the time not yet stored */ }
impl Count {
    /// The time that this turn adds to `recovery`, or why it adds none. `at` is the clock of the process and `now`
    /// the time of day. Another recovery than at the last turn starts from nothing.
    pub(crate) fn turn(&mut self, recovery: &Id, at: Instant, now: i64, reach: Result<(), Paused>) -> Result<Duration, Paused>;
    /// The database did not answer: the next turn adds nothing either.
    pub(crate) fn forget(&mut self);
}

// standalone/recovery/store.rs
pub(crate) enum RecoveryEnd { InEffect, Approved, Refused, Withdrawn, PhoneRemoved, KeyLinked }
pub(crate) struct Recovery { /* as before, and */ pub(crate) began_at: i64, pub(crate) removed_phones: i64 }

// standalone/recovery.rs
/// One turn: end a recovery whose number of removed phones changed or whose new phone has a linked key,
/// add to the count, and let the new phone in if this turn counted and the count is full.
pub(crate) async fn turn(serving: &Serving, count: &mut Count, at: Instant, reach: Result<(), Paused>, now: i64) -> Result<Option<RecoveryEnd>, RequestError>;
```

`ChangeKind::Recovery`, `Voucher::Recovery(Id)` and `RemovedBy::Recovery(Id)` come with this task, their first use.

**The turn** is taken by the loop of `start.rs` at each round, every 5 s, before `mark::advance`. A round in which the database does not answer calls `forget`, and so does a round in which no recovery waits: nothing of a count outlives its recovery. Nothing else ever adds to `counted_secs`. Only while a recovery waits does the loop gather the evidence: it calls `interfaces`, `on_a_network` and `answers`, then `turned_away`, which so covers the question too, then `reach`. `at` and `now` are read after that. `answers` uses nothing of the service but its address and key: no shortcut past `TlsListener`, `Places` or the router.

`turn` of `Count` gives the time since the last turn only if `reach` was `Ok` at both, at most `LONGEST_GAP` lies between them, and `now` moved as `at` did, within `LONGEST_GAP`. A stretch that is refused for its length or for the time of day, and the first turn of a process, give `Starting`. Whole seconds are stored once 60 have come together, or once they fill the count: a crash loses time and never adds any.

**It takes effect** only in a turn that added time, at `WAIT_SECS`, in one transaction with `begin_recorded` and `commit_recorded`: read the recovery again, count the removed phones, remove every linked phone with `RemovedBy::Recovery`, add the new one with `Voucher::Recovery`, end the recovery as `InEffect`. If `add` finds a key that is linked, the recovery ends as `KeyLinked` and no phone is removed.

**Deciding.** A recovery is shown as a change that is made from its row, so it outlives a restart. Its text names the label, both keys' words and what approving and refusing do, and never the time left. Its statement ends 600 s after it was made. Approving gives access: the phone is added, the others stay, the recovery ends as `Approved`. Refusing ends the recovery and the key, both as `Refused`; it runs inside `end_access` and does not depend on the log. **A refusal is answered like a removal**: after `mark::advance`, and an error is 503 `not_yet_certain`. Until it is `Ok`, both `GET`s of the change say `not_yet_certain` in place of `refused`, as Task 14's state of the link does. `cancel` is `not_cancellable`. The subject has four values: the recovery's ID, and then the two hashes and the label as for `add_phone` (Task 12).

**What the owner sees.** `recovering`, `now`, `waiting` and the status have `remaining_secs`, `counting`, and `paused` if it is not counting, by the spec. `Serving` gains `counting: watch::Sender<Result<(), Paused>>`, which holds the last turn's result and starts as `Err(Starting)`: `recovery::turn` sends what `Count::turn` gave, and each round that calls `forget` sends `Err(Starting)`. All four read it: `Ok` is `counting: true`, and `Err` is `counting: false` with its `paused`. The tag of `now` covers the recovery's ID alone.

**In the real binary of a test,** `TESTKIT_LOOPBACK_REACHES` makes `on_a_network` take loopback for a network. The service asks itself all the same.

- [ ] **Step 1: Write the failing tests** beside `count.rs`, `evidence.rs`, `places.rs` and `recovery.rs`. Times are an `Instant` of the test plus a `Duration`; none waits

```rust
#[test] fn only_time_between_two_good_turns_counts() {
    // The first turn: Starting. 5 s later: 5 s. 30 s later: 30 s. 31 s later: nothing, and the next turn
    // counts again. A turn that phones cannot reach: its reason, and the one after it adds nothing.
    // Another recovery's ID: Starting, and nothing of the first one's time passes to it.
}
#[test] fn time_the_service_was_off_does_not_count() {
    // A new Count, as after a restart: nothing. A sleep: `at` moved 5 s and `now` a day: nothing, and the
    // turn after it counts again.
}
#[test] fn every_reason_stops_it() {
    // reach: no address, turned_away, not answered, an unusable clock: each its reason. All good: Ok.
}
#[test] fn a_tunnels_address_does_not_count_by_itself() {
    // on_a_network with a given list of interfaces: an address on one that is point-to-point, loopback, or
    // down, on none, or `taken`: left out. One on an ordinary interface beside them: that one alone.
}
#[tokio::test] async fn only_the_services_own_answer_is_evidence() {
    // answers, against listeners of the test: TLS with another key; a port that accepts and says nothing; one
    // that accepts nothing; the right key with the state `ended`, a 404 and a 503: false. `recovering`: true,
    // also beside a dead address. Time paused with tokio for the silent ones.
}
#[test] fn a_source_that_is_full_counts_as_full() {
    // Beside places.rs. Eight of one source held, no ninth: turned_away is true each time it is asked. A
    // ninth, then one of the eight closed: true once, then false. The same for 48 of many sources and a 49th.
    // Places that fill neither: false.
}
#[tokio::test] async fn nothing_takes_effect_early() {
    // counted_secs 86399 and a turn that adds nothing: None. One that adds 1 s: InEffect. 86400 stored and
    // the first turn of a process: None. Two at once: one InEffect, one phone.
}
#[tokio::test] async fn a_clock_set_forward_does_not_shorten_it() {
    // `now` jumps a year ahead, and later a year back: the turn of the jump adds nothing, and those after it
    // add what `at` says. FAR_FUTURE, the clock that cannot be used: nothing.
}
#[tokio::test] async fn removing_a_phone_ends_a_recovery() {
    // remove_approver_device, the function of the host's command, then a turn that would fill the count:
    // PhoneRemoved, and the new phone is not linked. The key stays in use.
}
#[tokio::test] async fn a_key_linked_meanwhile_ends_it() { /* KeyLinked, no phone is removed, another recovery can begin */ }
#[tokio::test] async fn it_waits_also_without_a_phone() { /* the last phone removed first, then wait(): a turn below the end is None */ }
```

- [ ] **Step 2: Write the failing tests of the service** (`recovery.rs`)

```rust
#[tokio::test] async fn an_unanswered_recovery_takes_over() {
    // The old phone's `now` wakes with the recovery, which is counting. SQL sets counted_secs to 86399: the
    // new phone reads linked, by recovery; the old one is 401 phone_removed; a rule and a grant of it stay
    // and are listed; the key is in use.
}
#[tokio::test] async fn a_taken_phone_port_stops_the_wait() {
    // counted_secs 86399, the service stopped, the test takes the port, the service started: the status says
    // paused, no_phone_address. Still recovering. The port let go: the new phone is linked.
}
#[tokio::test] async fn a_full_listener_stops_the_wait() {
    // TESTKIT_SOURCE_PER_CONNECTION. The test opens connections until one is turned away, and goes on: the
    // status says paused, places_full. It stops: counting again. Without that variable, and with connections
    // of one source alone: the same.
}
#[tokio::test] async fn a_phone_refuses_a_recovery_while_the_clock_is_an_hour_off() {
    // The old SoftPhone's clock an hour ahead, and in a second run an hour behind, while the recovery counts:
    // it reads `now`, takes a challenge and refuses. Ended, refused.
}
#[tokio::test] async fn a_refusal_is_answered_only_with_the_mark() {
    // While the recovery waits, the service is stopped, the database copied and the service started again:
    // the recovery still waits. The mark made to fail, then refused: 503
    // not_yet_certain. The change, the new phone's state and GET /v1/links/{id} say not_yet_certain. Repaired:
    // refused, and ended. The service is stopped and the copy put in place: refused, database_restored, and
    // the new phone is not linked. To copy and to put the copy in place, close `sql()` and the pool of
    // `OwnDatabase`, copy and rename from a connection to the shared database, then open both again (or
    // use the helper of the core's restore.rs, if it has one).
}
#[tokio::test] async fn loopback_alone_never_counts() { /* without TESTKIT_LOOPBACK_REACHES: paused, no_phone_address */ }
#[tokio::test] async fn a_linked_phone_lets_it_in_at_once() { /* approved: both phones work, the recovery ended as approved */ }
#[tokio::test] async fn a_linked_phone_refuses_and_the_key_is_gone() {
    // Refused with the approval key: the new phone reads ended, refused; begin: 409 no_recovery_key. A
    // refusal by the call key: 403. `cancel`: 409. With a broken log the refusal is done too.
}
```

- [ ] **Step 3: Run, implement, run, commit** `Let a recovery take effect after 24 counted hours (<bead>)`.

---

### Task 16: Starting over, the documents, and releases

**This task lifts the refusal of Task 3, and not that of Task 13.** Merge it only when Tasks 1 to 15 and the core's Task 11 are on `main`. After it a release links phones and offers no recovery.

**Files:** Create `docs/phone-protocol.md`, `tests/it/standalone/phone_walk.rs`. Modify `standalone.rs` (delete `check_phones_offered`, its error, calls and tests), `config/standalone.rs`, `main/{standalone,link_phone}.rs`, `doctor/standalone.rs`, `docs/{standalone,configuration,approver-devices,agent-usage,agent-protocol,interfaces,threat-model,assurance-case,security-assessment}.md`, `README.md`, `CHANGELOG.md`.

**The documents say that no recovery is offered yet and why**, and that an owner who loses every phone can only start over: `standalone.md`, `threat-model.md` and the changelog. `a_release_offers_no_recovery` stays. Doctor's `recovery_key` says that none can be registered yet, without a warning, while `check_recovery_offered` refuses.

`phone-protocol.md` has every text and route of the spec, the errors with their codes, what the iPhone app and the helper must check, how a phone signs with the service's time after a `stale`, and test vectors: one fixed value for the commitment, the code and each signed text. `threat-model.md` has the eight points of the spec, and drops the core's "nothing listens". The changelog says that the iPhone app does not exist yet. Doctor gains `listeners` (a taken address is a warning) and `recovery_key` (none is a warning).

- [ ] **Step 1: Write the tests**

```rust
#[tokio::test] async fn a_whole_life() {
    // The real binary: prepare, serve, link the first phone, a signing agent with its pin asks, the phone approves,
    // the agent calls; a second phone; the recovery key; remove the second; revoke; doctor has no FAIL but
    // the core's database.directory; audit verify passes.
}
#[tokio::test] async fn a_database_from_before_is_refused() {
    // Copies taken before the first link, and before a phone was removed, with the service stopped for each.
    // Each put in place: the service is refused, database_restored; neither listener answers; no first phone
    // can begin. To take a copy and to put it in place, close `sql()` and the pool of `OwnDatabase`, copy
    // and rename from a connection to the shared database, then open both again, as in Task 15.
}
#[tokio::test] async fn after_starting_over_no_phone_of_before_has_power() {
    // The service is stopped, as start-over refuses while it runs, then started again. Its role can connect.
    // The phone's pinned client fails in the handshake. With the new key by force, its signed call is 401.
    // The waiting recovery and the key are gone. SoftPhone with new keys links as the first phone.
}
#[test] fn the_documented_vectors_are_right() { /* read docs/phone-protocol.md, compute each value */ }
```

- [ ] **Step 2: Run.** The first three are expected to PASS if Tasks 1 to 15 are right: a failure is a bug in one of them, to fix at its cause. The last FAILS until the document exists.
- [ ] **Step 3: Write the documents.** Check each claim of the threat model against a test, and name it in the pull request. A claim without one is reworded or gets its test here.
- [ ] **Step 4: Run** `scripts/gate.sh`, on Linux and on a Mac, with and without `testkit`. Try the guide once with a release build and a real second user. In that trial the real `warden` command also calls the service, logged in with `--server-key` and the hash of the listener's key as `service_keys` holds it: no test runs it against the real listener. The pull request says whether that was done.
- [ ] **Step 5: Commit** `Offer and document phones in standalone mode (<bead>)`.

---

## For the parts that follow

- **The Mac app:** the helper's rules of the spec, above all that it serves only the genuine app and that the second prompt repeats the typed code. **First, on a real Mac:** that the prompt shows the code, with a password and with Touch ID, when a launch daemon asks. If it does not, the choice goes back to the owner. The helper also signs `begin_recovery`. The app never holds a recovery key.
- **The iPhone app:** `docs/phone-protocol.md`. It makes, saves, reads back and wipes the recovery key, and names the code that the Mac's prompt must show. **First, on a real phone:** that it can save into 1Password and read back, and that a signature of the secure chip fits `warden-request-v1`. If saving cannot be done, the spec's fallback goes to the owner.
- **The push relay:** a `Notifier` beside `Wake`, that reaches every phone for a recovery, not the first that answers. It replaces `check_recovery_offered` with a check that such a channel is set up, and takes the owner's answer on whether the 24 hours also wait for the relay. **First, on a real Mac, before it lifts that refusal:** that an interface which lost its network loses its address, also a fixed address with the cable out. macOS keeps such an interface "up and running", so "on no network the count stands still" rests on that.
- **Reaching the service:** adding and removing addresses while it runs. Here they come from settings. It gives `Places` the real source of a connection, or places of its own, and tells `on_a_network` when a tunnel's way is up, by evidence and not by its address: until then a tunnel's address never counts for a recovery.
- **Agents, secrets, tailnet:** new variants of `ChangeKind` and `Asked`, each with its text, subject and tests like those of Task 11. The pairing code of the part for agents is what gives an agent's operator the server's key for `warden login --server-key`: no task here shows it.

No new fuzz target: the new bodies are JSON with fixed fields, and the keys and signatures in them go through the parsers that `approver_signature` and the signed-request targets already cover.

## Open questions for the owner

None that a task here waits for. The owner decided four on 2027-01-01, which the spec has under "Decisions". One is for the push relay's part: whether the 24 hours start only once the relay accepted the alert. Recommended: yes.
