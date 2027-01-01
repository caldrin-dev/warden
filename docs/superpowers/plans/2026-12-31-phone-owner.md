# Phone owner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** In standalone mode a linked phone is the owner: it is linked by QR code, approves, ends access, links and removes other phones, and is replaced with a recovery key, over a listener whose key every client pins.

**Architecture:** A TLS listener with the core's `listener.key` serves today's agent API behind a gate, and a second one serves phones. A phone is a new kind of caller of `warden-request-v1`; its approvals go through today's `approval::checked`. Links and changes wait in memory, recoveries in the database. Hosted code changes only where a type must allow "no app".

**Tech Stack:** Rust (workspace toolchain), `axum`, `rustls` and `tokio-rustls` with `aws-lc-rs`, `rcgen`, `p256`, `sqlx` on PostgreSQL 16+, `reqwest`, `cargo nextest`.

**Spec:** `docs/superpowers/specs/2026-12-31-phone-owner-design.md`. Read it first, whole, then the core's (`2026-12-31-standalone-core-design.md`). Where this plan and the spec differ, the spec wins: stop and say so.

## Global Constraints

- Existing deployments do not change: no setting, route, answer or migration. Today's tests pass unedited, but for a constructor or a field that a task names.
- Fail closed. When state is unreadable or ambiguous, refuse and audit.
- No secret in a log, an error, a file in clear or a report. The secret of a link is a secret: `secrecy` type, no `Debug`.
- Public repository: generic names only in code, tests, docs and commits. No AI attribution.
- Every merged change passes `scripts/gate.sh`, is signed and signed off (`git commit -s`), and says in its pull request what was and was not verified.
- **No release has this part before Task 15.** Every way into it goes through `standalone::check_phones_offered()` (Task 3), which refuses unless the build has the `testkit` feature. It is apart from the core's `check_offered()`, which the core's Task 11 removes. Tasks 2 to 14 add no line to `CHANGELOG.md` and no user documentation, but for Task 5.
- `unsafe_code` is forbidden. Clippy pedantic is denied, with and without `testkit`. No `unwrap`, `expect` or `panic!` outside tests. `unreachable_pub` is denied. No `TODO`.
- **Add an item in the task that first uses it.** An unused `pub(crate)` item fails the build. Do not make it `pub` to silence that.
- The binary and `tests/it` see only `pub` items of public modules. Of the modules added here, `standalone::phones` is `pub mod` (Task 6) for what the command `link-phone` calls. All others are private. `tests/it` reaches the service by its listeners, its control socket and SQL.
- A test of a private function is beside the code. This plan says "beside the code" for those, and names the file in `tests/it/standalone/` for the others.
- Never edit a released file in `crates/broker/postgres`. The state version of the shared series does not change.
- Tests never depend on timing: wait on a condition, within `warden_broker::test_wait::within_hang`. Intervals and lifetimes that a test must shorten are a `Limit` (`limit.rs`), or a function that takes `now`. No test needs root, a phone or a network beyond loopback.
- Every test that touches `warden_standalone` uses a database of its own (`tests/it/common/own_database.rs`). Canonicalize each `TempDir`.
- Keep files under about 800 lines. `config.rs`, `config/tests.rs`, `audit/event.rs`, `api.rs`, `doctor/mod.rs` and `store.rs` are near or over it: put new code in the new files below. A variant of `AuditEvent` is one line, its body a struct in `audit/event/phones.rs`.
- Run one test with `bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E 'test(<name>)'`. Run `scripts/gate.sh` before each push.
- A test block whose body is comments lists the assertions that the test must make. Write each as code before implementing.

## Review Focus

- **A program on the same computer links its own phone**: it scans first, swaps the QR code, replays a statement or races the code. Pinned in Task 6, `a_second_device_ends_the_link` and `a_relayed_connection_gives_another_code`, and Task 7, `each_statement_is_good_once_and_for_its_stage`.
- **A phone or an agent is told that access ended, and a restart brings it back.** Pinned in Task 8, `an_ending_is_answered_only_with_the_mark`, and Task 15, `a_database_from_before_is_refused`.
- **A recovery skips its 24 hours**: phones removed first, a restart, a second recovery, a clock that cannot be used. Pinned in Task 14, `removing_a_phone_ends_a_recovery`, `a_recovery_survives_a_restart` and `nothing_takes_effect_early`.
- **An agent crowds the owner out**: every connection, every place for a change. Pinned in Task 6, `agents_and_one_source_cannot_shut_out_a_phone`, and Task 11, `the_sockets_changes_leave_room_for_a_phone`.
- **Hosted warden changes by accident**: a phone's key works there, or an approver device loses its app check. Pinned in Task 2, `a_hosted_device_must_have_an_app`, and Task 9, `an_app_cannot_use_a_phone_and_a_phone_no_other`.

## Builder decisions

| Left open by the spec | Decision | Reason |
|---|---|---|
| How hosted settings are set apart | A type `ApprovalState` for the approval router, with `FromRef` to `AppState` | The compiler then proves that no other code uses them |
| The owner's page links in this mode | `Requests::new` gets `https://warden.invalid/`, in a constant with its reason | A doorbell must carry a URL, and this mode's notifier sends none of it. `.invalid` resolves nowhere |
| How a test is root on the socket | `Caller::of(uid)` is `Root` for 0. Under `#[cfg(feature = "testkit")]` it also is while a static flag in `socket.rs` is set, by `testkit::callers_are_root()` | No test can be root. A release compiles the 0 alone. A `Limit` cannot go below 0 |
| Where the pinned check lives | Once in the CLI, once in `testkit` | They check each other. The service itself is no client |
| When a recovery takes effect | The loop of `start.rs` that moves the mark also calls `Recoveries::settle(now)` | One loop, and it needs the mark anyway |

## File Structure

**New**

| File | Task | Responsibility |
|---|---|---|
| `crates/broker/src/approval/state.rs` | 1 | `ApprovalState` |
| `crates/broker/postgres/standalone/0002_phones.sql` | 2 | The tables of this part |
| `crates/broker/src/standalone/tls.rs`, `listeners.rs` | 3 | The TLS listener; binding, trying again, reporting |
| `crates/broker/src/standalone/gate.rs`, `serving.rs` | 4 | The gate; assembling `AppState` in this mode |
| `crates/cli/src/pin.rs` | 5 | The check of a pinned key |
| `crates/proto/src/phone.rs`, `phone/change.rs`, `phone/recovery.rs` | 6, 11, 13 | The signed texts |
| `crates/broker/src/standalone/begin.rs` | 6 | The control socket's requests that begin something, and their limits |
| `crates/broker/src/standalone/phones.rs`, `phones/link.rs`, `phones/api.rs` | 6 | The links that wait; the phone router |
| `crates/broker/src/audit/event/phones.rs` | 6 | Bodies of the new entries |
| `crates/broker/src/standalone/phones/store.rs` | 7 | Phones in the database |
| `crates/broker/src/main/link_phone.rs` | 7 | The command `link-phone` |
| `crates/broker/src/standalone/phones/calls.rs`, `ending.rs` | 8 | Signed calls of a phone; ending access |
| `crates/broker/src/standalone/phones/lists.rs`, `now.rs`, `wake.rs` | 10 | The lists; `now`; the notifier |
| `crates/broker/src/standalone/changes.rs`, `changes/{kinds,decide}.rs` | 11 | Changes |
| `crates/broker/src/standalone/recovery.rs`, `recovery/key.rs` | 13, 14 | The recovery key and recoveries |
| `crates/broker/src/testkit/{pinned,soft_phone}.rs` | 3, 6 | A pinned client, a stand-in phone |
| `crates/broker/tests/it/common/running.rs` | 3 | A standalone service for a test |
| `crates/broker/tests/it/standalone/{listeners,agents,link,calls,decisions,lists,changes,later_phones,recovery_key,recovery,phone_walk}.rs` | 3 on | Tests |
| `docs/phone-protocol.md` | 15 | Every message and route, with test vectors |

## Pull requests and order

Each task is one pull request with its own bead under `warden-t6ea.10`. "Core n" is Task n of `2026-12-31-standalone-core.md`.

| Task | Needs | `main` after it |
|---|---|---|
| 1. Hosted state apart | none | No change of behaviour |
| 2. A database that can hold phones | Core 4 | The same |
| 3. The encrypted listener | Core 9 | Settings that releases refuse |
| 4. Agents behind the gate | 1, 3, Core 10 | The same |
| 5. `warden` pins a key | none | A new option of the CLI |
| 6. Linking begins | 2, 4, Core 5 | The same as 3 |
| 7. The first phone is linked | 6 | The same |
| 8. A phone's calls, and ending access | 7 | The same |
| 9. Approving on a phone | 8 | The same |
| 10. The lists, and news | 9 | The same |
| 11. Changes, and removing a phone | 10 | The same |
| 12. Later phones | 11 | The same |
| 13. The recovery key | 12 | The same |
| 14. Recovering | 13 | The same |
| 15. Starting over, the documents, and releases | 14, Core 11 | The part works and is documented |

**In parallel:** Tasks 1, 2 and 5 share no file and can be built side by side, and 1 and 5 before the core is done. Task 3 can run beside them. From Task 4 on each starts from a `main` that has the one before it: they all extend `phones/api.rs`, `begin.rs` or `start.rs`.

---

### Task 1: Hosted state apart

**Files:** Create `approval/state.rs`. Modify `lib.rs`, `identity.rs`, `approval/{mod,devices,pending,automatic,decision,sets,renew}.rs`, `main/startup.rs`, `testkit/broker.rs`, `testkit/broker/approval.rs`, `crates/demo/src/{lib,parts}.rs`, `scripts/check-demo-not-shipped.sh`, and each place that reads `state.config`: `api/proxy_call.rs`, `api/launch/agent.rs` (`device_of`), `api/launch/call/ssh.rs`, `delegate/run.rs`, `launcher/call/destination.rs`, `operation/nomad.rs`, `operation/nomad/streams.rs`, `operation/{cloudflare,tailscale}/send.rs`, `upstream/{aws,nomad}.rs`, `upstream/nomad/{login,health}.rs`. Test: `tests/it/` unedited, and beside `identity.rs`.

**Interfaces, produced:**

```rust
// lib.rs: AppState loses `config` and `passkeys`, and gains
pub limits: Arc<ServingLimits>,
/// What both modes limit.
#[derive(Debug, Clone)]
pub struct ServingLimits { pub proxy: ProxyLimits, pub relay_sessions: usize }

// approval/state.rs, re-exported by `approval`
/// What only the approval pages use. Hosted alone has it.
#[derive(Clone)]
pub struct ApprovalState { pub app: AppState, pub config: Arc<Config>, pub passkeys: Arc<Passkeys> }
impl FromRef<ApprovalState> for AppState { /* clones app */ }

pub fn build_routers(state: ApprovalState) -> (axum::Router, axum::Router);

// identity.rs: the trait gains, without a default
/// The trusted device that the network says `headers` come from.
fn device(&self, headers: &HeaderMap) -> Option<AgentName>;
```

`ProxyLimits` is `proxy::client`'s, which `Config::proxy` holds. `relay_sessions` is `config.relay.max_sessions`. `Owner` is extracted from a state `S` with `ApprovalState: FromRef<S>`. The body of `device_of` moves into `TailscaleServeIdentity::device`, and the free function goes: its callers use `state.identity.device(…)`. The demo's source answers `None`, as no Tailscale is in front of it; run its tests to see that nothing relied on more.

- [ ] **Step 1: Write the failing test**, beside `identity.rs`

```rust
#[tokio::test] async fn the_source_alone_says_which_device_calls() {
    // A source of the test that answers None for `device`: a request with a valid
    // Tailscale-App-Capabilities header of an enrolled device is 401 on GET /v1/grants.
    // With TailscaleServeIdentity the same request is 200.
}
```

- [ ] **Step 2: Run** `-E 'test(the_source_alone_says_which_device_calls)'`. Expected: does not compile.
- [ ] **Step 3: Move the code.** Handlers that use the passkeys or the configuration take `State<ApprovalState>`; the others keep `State<AppState>`. In `check-demo-not-shipped.sh` nothing changes unless a listed line does: then edit `expected_identities` and say so in the pull request.
- [ ] **Step 4: Run** the whole suite with `scripts/gate.sh`. Expected: PASS, with no assertion of a test edited.
- [ ] **Step 5: Commit** `Keep the hosted settings and passkeys out of the shared state (<bead>)`.

---

### Task 2: A database that can hold phones

**Files:** Create `postgres/standalone/0002_phones.sql`. Modify `store/standalone.rs`, `store/standalone/{prepare,start_over}.rs`, `postgres/standalone/grants.sql`, `approver/{store,proof,challenge}.rs`, `api/approver.rs`, `api/approver/decision.rs`, `requests/{history,approver_device}.rs`, the callers of `DeviceInfo::app` and `ApprovedBy::Device`. Test: `tests/it/standalone/update.rs`, `tests/it/standalone/commands.rs`, beside `approver/store.rs`.

**Interfaces, produced:**

```rust
pub const LAYOUT_VERSION: i32 = 2;               // store/standalone.rs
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
    effective_at BIGINT NOT NULL,
    -- How many phones were removed when it began. Another number ends it.
    removed_phones BIGINT NOT NULL,
    ended_at BIGINT,
    ended_by TEXT CHECK (ended_by IN ('in effect', 'approved', 'refused', 'withdrawn', 'phone removed')),
    CHECK ((ended_at IS NULL) = (ended_by IS NULL))
);
CREATE UNIQUE INDEX recoveries_waiting ON recoveries ((true)) WHERE ended_at IS NULL;
UPDATE warden_standalone.layout SET version = 2;
```

`prepare` applies it to a new database after `make_state` and `0001`, and to one of version 1 in its transaction, under the lock that keeps a service out. `start_over` applies it to the new schema. `look()` reports a version 1 as `Found::Older`. `grants.sql`, below `-- standalone`: `REVOKE DELETE` on the three tables and `REVOKE UPDATE` on `phone_keys`, from the service's role. The checks `device.app_id == app.id` become `device.app_id.as_ref() == Some(&app.id)`. `still_enrolled` refuses a device without an app with `RequestError::NoApprovalScreen` until Task 9. `list` uses a `LEFT JOIN`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn an_earlier_layout_gets_the_phones_tables() {     // update.rs
    // Make version 1 by applying 0001 and the state schema as the core's fixture does; a row in
    // approver_devices with an app. prepare-database: exit 0, "from 1 to 2" in its words, the row is
    // unchanged. Again: "up to date". The service before the run: status waiting, database_older.
}
#[tokio::test] async fn the_service_cannot_delete_a_phone_or_a_recovery() {
    // As the service's role: DELETE on the four tables, and UPDATE on phone_keys: permission denied.
}
#[tokio::test] async fn starting_over_leaves_no_phone() {
    // A phone, a recovery key and a waiting recovery by SQL; start-over; the four tables are empty, and
    // the same public key can be inserted again.
}
#[tokio::test] async fn a_phone_without_an_app_is_listed_and_removed() {  // commands.rs
    // A phone by SQL without app and passkey. approver-device list: its label, and "linked phone" where
    // an app's name stands. approver-device remove: exit 0. history of a request that it approved lists it.
}
#[tokio::test] async fn a_hosted_device_must_have_an_app() {              // beside approver/store.rs
    // The hosted fixture: INSERT without app_id fails. In the standalone fixture, app_id without
    // passkey_id fails, and a challenge for a device without an app by an approval screen is 403
    // unknown_device.
}
```

- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Let the standalone database hold phones that no app enrolled (<bead>)`.

---

### Task 3: The encrypted listener

**Files:** Create `standalone/{tls,listeners}.rs`, `testkit/pinned.rs`, `tests/it/common/running.rs`, `tests/it/standalone/listeners.rs`. Modify `standalone.rs`, `standalone/{start,control,setup}.rs`, `config/standalone.rs`, `config/warnings.rs`, `serve.rs`, root `Cargo.toml`, `crates/broker/Cargo.toml`, `docs/building.md` if it lists dependencies.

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
pub(crate) struct TlsListener { /* TcpListener, acceptor, JoinSet of handshakes, per-source counts */ }
impl TlsListener { pub(crate) fn new(tcp: TcpListener, tls: Arc<rustls::ServerConfig>, per_source: usize) -> Self; }
impl Accept for TlsListener { type Io = Counted<TlsStream<TcpStream>>; type Peer = SocketAddr; /* … */ }
/// One source: an IPv4 address, an IPv6 /64, or all of loopback. An IPv4-mapped address is its IPv4 one.
fn source(address: IpAddr) -> Source;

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
pub fn pinned_client(key_sha256: [u8; 32]) -> reqwest::Client;
```

`rustls` becomes a direct dependency (`std`, `aws_lc_rs`), and `rcgen` and `tokio-rustls` stop being optional. The certificate comes from `rcgen` with `KeyPair::try_from(pkcs8)`, for the name `warden`. The accept loop goes on while handshakes run: `accept` selects between a new TCP connection, if fewer than 64 handshakes run and its source has room, and the next finished handshake. A failed or slow one (10 s, a `Limit`) is dropped and logged at debug. The count of a source goes down when the connection is dropped. In this task the router has `GET /healthz` and `GET /v1/info` only, with `audience`. `ServeLimits::API` for agents; no limit per source there (`usize::MAX`).

`WARDEN_AGENT_LISTEN` calls `check_phones_offered` when set. It refuses an unspecified address, a duplicate, port 0 unless `testkit`, and more than 8. The status gains `listeners`.

`running.rs`: `Running::start(settings: &[(&str, &str)]) -> Running` prepares an `OwnDatabase`, makes the directories, starts the real binary and waits until its status is `running`. Methods: `socket(method, path, body) -> (u16, Value)`, `listener(whom) -> SocketAddr` from the status, `key() -> [u8; 32]` from `service_keys`, `sql() -> &PgPool`, `stop()`, `start_again()`.

- [ ] **Step 1: Write the failing tests** (`listeners.rs`, and beside the code for `source` and the settings)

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
#[test] fn the_addresses_are_checked() {
    // "0.0.0.0:7443", "[::]:7443", "nonsense", the same twice, nine: each refused, naming the setting.
    // "127.0.0.1:7443, [::1]:7443": both.
}
#[test] fn sources_are_counted_as_the_spec_says() { /* ::1 = 127.0.0.2; one /64; ::ffff:192.0.2.1 = 192.0.2.1 */ }
#[test] fn a_release_has_no_listener_yet() { /* like the core's test of check_offered, for this refusal */ }
```

- [ ] **Step 2: Run.** Expected: does not compile.
- [ ] **Step 3: Implement.** Run `scripts/gate.sh deny demo` early, as the dependencies change, and `cargo update --workspace` in `fuzz/`.
- [ ] **Step 4: Run, commit** `Serve over TLS with the listener's own key in standalone mode (<bead>)`.

---

### Task 4: Agents behind the gate

**Files:** Create `standalone/{gate,serving}.rs`, `tests/it/standalone/agents.rs`. Modify `identity.rs`, `standalone/{start,setup,state}.rs`, `config/standalone.rs`, `approver.rs`, `requests/create.rs`, `scripts/check-demo-not-shipped.sh`.

**Interfaces, consumed:** Task 1's `AppState`, `ServingLimits`, `IdentitySource::device`; Task 3's `listeners::run`; `setup::Facts`.

**Interfaces, produced:**

```rust
// identity.rs
/// For a listener on which no header says who calls.
pub(crate) struct Nobody;                        // both methods answer None

// config::Standalone gains
pub secrets: Option<LocalSettings>,              // WARDEN_SECRET_BACKEND=local and its two settings

// Facts::read gains the fact it could not know
pub async fn read(pool: &PgPool, receipt: &str, has_store: bool) -> Result<Self, sqlx::Error>;

// approver.rs
impl ApproverState { pub(crate) fn with_receipt(receipt: ReceiptKey) -> Self; }

// standalone/serving.rs
/// Everything that answers calls, once the service runs.
#[derive(Clone)]
pub(crate) struct Serving { pub(crate) app: AppState, pub(crate) state_dir: Arc<Path>, pub(crate) deployment: Deployment, pub(crate) has_store: bool }
pub(crate) async fn assemble(/* pool, deployment, audit, keys, settings, clock */) -> Result<Serving, ServiceState>;

// standalone/gate.rs
/// Hold what `router` answers unless an owner and a secret store exist.
pub(crate) fn behind(router: Router, serving: Serving) -> Router;

// requests.rs
/// Refuse at creation what only the passkey could approve: this mode has none.
pub(crate) const fn without_passkeys(self) -> Self;
```

`assemble` follows `build_app` in `main/startup.rs`: `Requests::new` with the constant URL, no relay, the default limits; the throttle of the local backend; `end_unscoped_github`'s call; `Ledger::end_lost_calls`; `report_cut_publishes`; `start_sweeping`. Without `secrets` the backend is a private type whose every call answers that no secret store is linked. `Reason` gains `SecretStoreUnusable`, which can pass. The notifier, until Task 10, is a private one that answers `Ok("no_phone_waiting")`: a ring that fails ends its request (`requests/create.rs`, `notify`), and here nobody listening is no failure. `Keys` gains `pub(crate) fn into_parts(self) -> (ReceiptKey, ListenerKey)`. The gate is a layer around the whole router, matched by method and `MatchedPath`; what it lets through is a list in `gate.rs`, by the core's rule 2.

`without_passkeys` refuses `Access::Release`, `Access::ReleasePermission` and `Access::TrustedApp` with `RequestError::Rejected` and the text "warden in standalone mode cannot do this yet: a phone cannot show it in full".

- [ ] **Step 1: Write the failing tests** (`agents.rs`)

```rust
#[tokio::test] async fn everything_is_held_until_there_is_an_owner_and_a_store() {
    // An agent by SQL. GET /v1/grants, POST /v1/requests, a launch route, a delegate route and a path that
    // does not exist: 503 with a reason without an owner, without a store, and with approver_devices
    // locked. The unknown path shows that a new route is held by default. Each of the core's list is let
    // through: an answer other than 503. With an owner and a store: 200 on GET /v1/grants.
}
#[tokio::test] async fn no_header_says_who_calls() {
    // Owner and store present, the real binary: Tailscale-User-Login of an owner with no key, a trusted
    // device by SQL with its Tailscale-App-Capabilities, both together: each 401. The bearer key alone: 200.
}
#[tokio::test] async fn an_agent_uses_a_secret_from_local_files() {
    // A grant by SQL as the hosted tests make one, a call through it to testkit::HttpsUpstream: 200.
    // The status: secret_store true. The policy file damaged and the service started again: waiting,
    // secret_store_unusable; repaired: running.
}
#[tokio::test] async fn what_no_phone_can_show_is_refused_at_once() {
    // A request for a release, for releases ahead, and to trust an app: 400 with the text, nothing pending.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Add the lines of `Nobody` to `expected_identities`, and explain it in the pull request.
- [ ] **Step 4: Run, commit** `Serve agents in standalone mode once there is an owner (<bead>)`.

---

### Task 5: `warden` pins a key

**Files:** Create `crates/cli/src/pin.rs`. Modify `crates/cli/src/{config,client,login,cli,doctor}.rs`, `crates/cli/src/launch/broker.rs`, `crates/cli/Cargo.toml`, `docs/{agent-usage,agent-protocol}.md`, `CHANGELOG.md`. Test: `crates/cli/src/pin/tests.rs`, `crates/cli/src/launch/broker/tests.rs`.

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
```

`warden login --server-key <hex>`, in each form of `login`. The verifier takes the end-entity certificate, reads `webpki::EndEntityCert::subject_public_key_info()`, compares its SHA-256, ignores name and dates, and leaves the handshake's signature to `rustls::crypto::verify_tls13_signature`. It offers no TLS 1.2. Every place that builds a client for the broker goes through one function that takes the configuration: `client.rs` and `launch/broker.rs`. Changing `server_key` at a login for a known server is refused as a changed audience is today. A pin on a plain `http` URL is refused.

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
```

- [ ] **Step 2: Run** with `-p warden-broker-cli`. Expected: does not compile.
- [ ] **Step 3: Implement, run, commit** `Let warden accept exactly one server key (<bead>)`. The changelog has a line under Added.

---

### Task 6: Linking begins

**Files:** Create `proto/src/phone.rs`, `standalone/{begin,phones}.rs`, `standalone/phones/{link,api}.rs`, `audit/event/phones.rs`, `testkit/soft_phone.rs`, `tests/it/standalone/link.rs`. Modify `proto/src/approver.rs`, `standalone/{administrator,socket,control,start,listeners}.rs`, `config/standalone.rs`, `audit/event.rs`, `testkit.rs`, `main/startup.rs`.

**Interfaces, consumed:** `Administrator::check`, `Word`, `Operation`, `Caller`, Task 3's `listeners::run`, Task 4's `Serving`.

**Interfaces, produced:**

```rust
// proto/src/phone.rs
pub fn commitment(approval: &DeviceKey, call: &DeviceKey, phone_nonce: &[u8; 32]) -> [u8; 32];
// proto/src/approver.rs
impl CheckCode { pub fn for_phone(keys: (&DeviceKey, &DeviceKey), receipt: &[u8; 32], listener: &[u8; 32], nonces: (&[u8; 32], &[u8; 32])) -> Self; }

// standalone/administrator.rs: `about` is text now, and
pub enum Operation { StartOver, BeginFirstPhone, ConfirmFirstPhone }
pub(crate) fn check(&self, word: Option<&Word>, operation: Operation, deployment: &Id, about: &str, now: i64) -> Result<(), NotAllowed>;
pub fn text(operation: Operation, deployment: &Id, about: &str, signed_at: i64) -> String;

// standalone/socket.rs: who is at the other end
#[derive(Debug, Clone, Copy)] pub struct Peer { pub caller: Caller, pub uid: u32 }

// standalone/phones/link.rs
/// The five lines of `warden-link-v1`, the addresses with loopback last.
fn link_text(addresses: &[SocketAddr], listener: &[u8; 32], secret: &[u8; 16], ends_at: i64) -> Zeroizing<String>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub(crate) enum Purpose { First }   // Later: Task 12, Recovery: Task 14
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")]
pub(crate) enum LinkEnd { TimeOver, TwoDevices, WrongCodes, Cancelled }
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
pub struct SoftPhone { /* two keys, a nonce, what it pinned */ }
impl SoftPhone {
    pub fn new() -> Self;
    /// Scan the text of a QR code: read it, connect with its pin, join and reveal. Returns the link's ID.
    pub async fn scan(&mut self, link: &str) -> Result<String, String>;
    pub fn code(&self) -> String;
    pub async fn link_state(&self) -> Value;
}
```

`config::Standalone` gains `phone_listen` (`WARDEN_PHONE_LISTEN`), with the checks of Task 3. `For` gains `Phones`, with 64 connections and 8 for a source. Routes: on the socket `POST /v1/first-phone/id`, `/v1/begin/first_phone` and `/v1/first-phone/{id}/cancel`; for phones the first three of the spec's table. `begin/first_phone` needs `Caller::Root`, a ticket, the administrator's word about it, `no_owner`, and an entry `PhoneLinkBegun` that the log took, in this order. Bodies: `deny_unknown_fields`, 16 KiB. `Ticket`, `Begun` and `Joined` hold what the spec's table answers. The secret is compared with `subtle`. The lifetimes 120 s and 600 s are tested through `now`, beside the code. Without a phone listener that listens, `begin` is refused and says so.

The binary calls `callers_are_root` beside `settle_sooner`, under `testkit` only, when `WARDEN_TEST_CALLERS_ARE_ROOT` is set. `Running::start` takes that variable like any setting. A test of a caller that is not root leaves it out. The refusal of unknown settings lets it through under `testkit` only.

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
```

- [ ] **Step 3: Write the failing tests of the service** (`link.rs`)

```rust
#[tokio::test] async fn a_phone_scans_and_shows_a_code() {
    // With a stand-in helper's key: ticket, statement, begin, SoftPhone::scan; the state is waiting; the
    // code is what CheckCode::for_phone gives for the service's own listener key. The log has
    // phone_link_begun before the answer; no answer, entry or log line holds the secret but `link`.
}
#[tokio::test] async fn a_relayed_connection_gives_another_code() {
    // A TLS relay of the test with its own key, and a link text that names it: the phone links through it,
    // and its code differs from the service's.
}
#[tokio::test] async fn beginning_needs_the_administrator() {
    // Not root: 403. Root without a statement, with one for start_over, for confirm_first_phone, for
    // another ticket, by another key: 403, names the app. No ticket: 404. With --administrator root: a
    // statement is refused, none is needed.
}
#[tokio::test] async fn only_a_warden_that_never_had_an_owner_begins() { /* a removed phone by SQL: 409 */ }
#[tokio::test] async fn agents_and_one_source_cannot_shut_out_a_phone() {
    // 256 connections to the agent listener: a phone is answered. Eight open on the phone listener from
    // loopback: a ninth is closed; one of them dropped: the next is answered.
}
#[tokio::test] async fn nothing_begins_when_the_log_takes_no_entry() { /* as the core breaks the log: 503, no link */ }
```

- [ ] **Step 4: Run.** Expected: does not compile.
- [ ] **Step 5: Implement, run**, the core's tests of the administrator with `about` as text only, **commit** `Begin to link a phone by QR code (<bead>)`.

---

### Task 7: The first phone is linked

**Files:** Create `standalone/phones/store.rs`, `main/link_phone.rs`. Modify `proto/src/phone.rs`, `standalone/{begin,control}.rs`, `standalone/phones/{link,api}.rs`, `audit/event.rs`, `main/standalone.rs`, `requests/approver_device.rs`. Test: `tests/it/standalone/link.rs`.

**Interfaces, produced:**

```rust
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
pub(crate) enum Voucher { Administrator }        // Phone(Id): Task 12, Recovery(Id): Task 14
/// Add `phone` in `tx`. Refuses a key that is or was linked, in either role.
pub(crate) async fn add(tx: &mut WriteTx, phone: &NewPhone, receipt: &str, by: &Voucher, now: i64) -> Result<AuditEvent, RequestError>;

// standalone/phones.rs, for the binary
pub async fn link_on_terminal(socket: &Path) -> anyhow::Result<()>;
```

`AuditEvent::ApproverDeviceEnrolled` keeps its fields: `app` and `passkey_id` become optional, left out when absent, and it gains optional `call_key_sha256`, `linked_by` and `vouched_by`. An entry of today must read and write byte for byte as before.

Confirming, in this order: root; `check_code`; the word about `"<id> <hex SHA-256 of the approval key>"`; `consume`; one transaction (`begin_recorded`) that reads `had_owner` again, calls `add` and commits; `mark::advance`; the answer. An error after the commit answers 503 `not_yet_certain`. The phone's state asks the database for its ID first, then calls `mark::advance`, and says `linked` only after `Ok`. The device's ID is the link's.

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
    // The state directory made read-only between the code and the confirmation: 503 not_yet_certain, and
    // the phone reads the same. Writable again: the phone reads linked. The mark holds the entry then.
}
#[tokio::test] async fn two_confirmations_at_once_link_one_phone() {}
#[tokio::test] async fn a_key_that_was_linked_is_refused() { /* a removed phone's approval key as either key: refused, says to start again */ }
#[test] fn entries_of_today_keep_their_form() { /* a fixed line of a hosted enrolment and removal: read, written, equal */ }
#[tokio::test] async fn link_phone_works_without_a_helper() {
    // The binary, prepared with root: the test reads the text from stdout, scans, types the code: exit 0.
    // Prepared with a helper: exit 1, names the app. A caller that does not count as root: exit 1.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `Link the first phone (<bead>)`.

---

### Task 8: A phone's calls, and ending access

**Files:** Create `standalone/phones/{calls,ending}.rs`, `tests/it/standalone/calls.rs`. Modify `signed.rs`, `standalone/gate.rs`, `standalone/phones/api.rs`, `requests/pending.rs`, `audit/event.rs`, `testkit/soft_phone.rs`.

**Interfaces, produced:**

```rust
// signed.rs
/// Whose keys a route takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub(crate) enum Callers { AgentsAndApps, Phones }
impl SignedRoute { pub(crate) const fn of(self, callers: Callers) -> Self; }     // new() is AgentsAndApps
/// Request extension: the phone whose call key signed. Only this module makes one.
#[derive(Debug, Clone)] pub(crate) struct SignedPhone(Id);
impl SignedPhone { pub(crate) const fn id(&self) -> &Id; }                       // also an extractor: 401 without it

// standalone/phones/store.rs
/// The phone that has this call key. `Err(Removed)` if it was removed or learned another receipt key.
pub(crate) async fn caller(pool: &PgPool, call_fingerprint: &str, receipt: &str) -> Result<Option<(Id, PublicKey)>, CallerError>;

// standalone/phones/ending.rs
/// Send a successful answer of `next` only once the mark is on the disk.
pub(crate) async fn after_mark(State(serving): State<Serving>, req: Request, next: Next) -> Response;

// testkit
impl SoftPhone { pub async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value); }
```

The phone's ID is 32 characters of hex, so it is an `AgentName`: `Warden-Agent` holds it, and the nonces are stored under it. On a route of `Phones` an unsigned call, and a key of an agent or an app, is 401; on the others nothing looks into `phone_keys`. Reading bodies: a `BodyBudget` and `BodyShares` of the phone router's own.

`after_mark` lies on every route of the phone router that is not a `GET`, but the first two of linking, and on the routes of the gate's list that end something. Routes here: `requests/{id}/deny`, `grants/{id}/revoke`, `agents/{name}/revoke`, `rules/{id}/pause`, `rules/{id}/delete`, by `deny_pending`, `revoke_grant`, `revoke_agent` and `stop_automatic_rule`. `Requests::revoke_grant` gets `by` `"phone <id>"`. `AuditEvent::Denied` gains an optional `device_id`. Revoking, pausing or deleting again what has ended is 200, so that a phone can ask again after a 503: treat the error that today's functions give for it as done, once the row says so. Denying a request that is over is 404 `not_pending`, as today.

- [ ] **Step 1: Write the failing tests** (`calls.rs`)

```rust
#[tokio::test] async fn a_phones_key_means_nothing_to_agents_and_the_reverse() {
    // A signed call of a phone to GET /v1/grants on the agent listener: 401. An agent's and a bearer key
    // on POST /v1/phone/grants/{id}/revoke: 401, and the grant lives. The approval key as the caller: 401.
}
#[tokio::test] async fn a_call_is_good_once() {
    // The same bytes again: 401. Another body, target or method under the signature: 401. 61 s old: 401.
    // After a restart the replay is still refused.
}
#[tokio::test] async fn a_phone_ends_access() {
    // Requests, a grant, a rule and an agent as the hosted tests make them: each route ends it, names the
    // phone in the log, and a second call is 200, but 404 for the request that was denied.
}
#[tokio::test] async fn an_ending_is_answered_only_with_the_mark() {
    // The state directory read-only: revoking by the phone, and by the agent of its own grant: 503, the
    // text says that the access was ended, and the grant is revoked. Writable: 200, and the mark's seq is
    // that of the entry or later.
}
#[tokio::test] async fn a_removed_phone_is_told_so() { /* removed by the host's command: 401 phone_removed; a phone with another receipt key: the same */ }
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**, run these and the hosted tests of `signed`, **commit** `Let a phone call warden and end access (<bead>)`.

---

### Task 9: Approving on a phone

**Files:** Modify `approver/{challenge,proof,display}.rs`, `api/approver.rs`, `api/approver/decision.rs`, `approval/refusal.rs`, `requests/{pending,error}.rs`, `standalone/phones/api.rs`, `audit/event.rs`, `testkit/soft_phone.rs`. Test: `tests/it/standalone/decisions.rs`; `tests/it/approver_decisions/*` stay unedited.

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

`DeviceProof.app`, and `app` in `AuditEvent::DeviceDecision`, become optional. `still_enrolled` asks `is_held` for a device with an app, and for one without asks nothing more: the row that is not removed is the check. That is safe for hosted warden, whose table cannot hold a device without an app (Task 2). For a phone, `Choice` has no `device`: the route fills it in with the caller. The code `needs_passkey` is `cannot_show` for a phone, and `NeedsPasskey` gets a second text for each variant that names no passkey and no page. `RequestError::PasskeyOnly` reads the same way there.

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
    // Again: 404. The text of another request, window, scope or display under the signature: 403. 31 s
    // off: 403 stale. Signed by the call key: 403.
}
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

**Files:** Create `standalone/phones/{lists,now,wake}.rs`, `tests/it/standalone/lists.rs`. Modify `standalone/{control,serving}.rs`, `standalone/phones/api.rs`, `notify/mod.rs`.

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
pub(crate) async fn waiting(serving: &Serving) -> Result<Waiting, RequestError>;     // requests; Tasks 11, 14 add to it
pub(crate) async fn access(serving: &Serving) -> Result<Vec<AccessEntry>, RequestError>;
pub(crate) async fn rules(serving: &Serving) -> Result<Vec<RuleEntry>, RequestError>;
pub(crate) async fn history(serving: &Serving) -> Result<Vec<HistoryLine>, RequestError>;   // the last 100
pub(crate) async fn agents(serving: &Serving) -> Result<Vec<AgentEntry>, RequestError>;
pub(crate) async fn phones(serving: &Serving) -> Result<Phones, RequestError>;       // with the recovery key's fingerprint

// standalone/phones/now.rs
#[derive(Serialize)] pub(crate) struct Now { tag: String, clock_wrong: bool, addresses: Vec<SocketAddr>, #[serde(flatten)] waiting: Waiting }
```

They read `Requests::{pending_requests, active_grants, listed_rules, history}`, `agents::list` and `approver::list`. Each entry has `id` (or `name`), `what`, the agent's own words in `goal`, times in Unix seconds, `given_by` (`{"phone": …}` or `{"rule": …}`), and `readable`. An unreadable record has `readable: false` and what is left of it. `what` puts every value through `display::plain`. The tag is the SHA-256 of `Now` without `tag`, together with the list of phones. A wait ends at 30 seconds, looks every 2 seconds (a `Limit`) and at each wake.

- [ ] **Step 1: Write the failing tests** (`lists.rs`)

```rust
#[tokio::test] async fn a_new_request_wakes_a_phone_that_waits() {
    // now, then now?seen=<tag> in a task; an agent asks: the wait answers with another tag and the request.
    // The log says notified, channel phones. Without a phone that waits: channel no_phone_waiting, and the
    // request still waits.
}
#[tokio::test] async fn a_wake_is_enough() {
    // Beside now.rs: the function that waits takes how often it looks. With an hour, `wake` after a change
    // in the database makes it answer.
}
#[tokio::test] async fn a_wait_sees_what_nobody_rang_for() { /* a phone removed by the host's command: the wait answers */ }
#[tokio::test] async fn each_list_has_what_can_be_ended() {
    // One readable and one damaged row of requests, grants and rules: both listed, and each ID ends its
    // own by the routes of Task 8.
}
#[tokio::test] async fn an_agents_words_stay_in_their_field() {
    // A goal and a session label with line feeds, bidirectional marks and "approved by": in `goal` alone,
    // escaped as `plain` does, never in `what`.
}
#[tokio::test] async fn the_socket_lists_the_same_and_ends_nothing() {
    // Each /v1/lists/… equals the phone's. POST on them: 405. No list has a secret, a link or a nonce.
}
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement, run, commit** `List what waits and what is live on a phone (<bead>)`.

---

### Task 11: Changes, and removing a phone

**Files:** Create `proto/src/phone/change.rs`, `standalone/changes.rs`, `standalone/changes/{kinds,decide}.rs`, `tests/it/standalone/changes.rs`. Modify `proto/src/words.rs`, `approver/challenge.rs`, `requests/approver_device.rs`, `standalone/begin.rs`, `standalone/phones/{api,lists}.rs`, `audit/event/phones.rs`, `testkit/soft_phone.rs`.

**Interfaces, produced:**

```rust
// proto/src/phone/change.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum ChangeKind { RemovePhone }              // Tasks 12, 13 and 14 add theirs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")]
pub enum Verb { Approve, Refuse }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum ChangeOutcome { Done, Refused, Nothing }
pub fn subject(kind: ChangeKind, values: &[&str]) -> [u8; 32];
pub struct ChangeDisplay<'a> { /* audience, change, kind, subject, display_sha256, ends_at */ }
pub struct ChangeDecision<'a> { /* audience, phone, change, kind, verb, subject, display_sha256, challenge, signed_at */ }
pub struct ChangeResult<'a> { /* audience, phone, change, kind, outcome, challenge, at */ }
// each: pub fn message(&self) -> String, by the spec's lines

// proto/src/words.rs
/// One word for `id`: the first 8 bytes of its SHA-256, as a number, modulo the list.
pub fn short_word(id: &Id) -> &'static str;

// approver/challenge.rs
pub(crate) trait About { fn device(&self) -> &Id; fn carrier(&self) -> &Carrier; }
pub(crate) struct Challenges<T>(/* as today */);  // Challenges<Chosen> for requests, Challenges<ChosenChange> here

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
pub(crate) async fn shown(serving: &Serving, change: &Waiting) -> Result<ShownChange, ChangeError>;
// standalone/changes/decide.rs
pub(crate) async fn decide(serving: &Serving, phone: &Id, signed: CarriedChange) -> Result<Json<DecidedChange>, Refused>;

// requests/approver_device.rs: who removed it
pub(crate) enum RemovedBy { Host, App(ActingApp), Phone(Id) }        // Recovery(Id): Task 14
```

`decide` runs in this order: take the challenge; the phone is still linked; verify the text that the service builds; make the display again and compare; one transaction with `PhoneDecision` first, then what the change does; `after_mark`; the signed outcome. `Refuse` is answered with `not_refusable` for the kinds of this task: they are cancelled. The transaction of a removal reads again, under the write lock, that the deciding phone is not removed. A change does not outlive a restart.

The text of `remove_phone` has the label, when it was linked, "This is the phone you are holding" where it is, and for the last: "No phone is left after this. Only the recovery key links another, or starting over, which empties warden."

- [ ] **Step 1: Write the failing tests of the texts** in `proto/src/phone/change.rs`: `each_text_is_the_documented_one`, `no_text_passes_for_another` (the first lines differ from each other and from every text in `proto/src/approver.rs`), and in `words.rs`, `the_short_word_is_fixed`.
- [ ] **Step 2: Write the failing tests of the service** (`changes.rs`)

```rust
#[tokio::test] async fn a_phone_removes_another() {
    // Begun on the socket: change_begun has the user ID; the phone's `now` wakes with it, "from the computer
    // that runs warden", and the same word on both sides. Approved: the outcome verifies; the other phone is
    // 401 phone_removed; its rule stays; what it approved and was not sent ended.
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
```

- [ ] **Step 3: Run, implement, run**, with today's tests of `challenge.rs` unedited but for the type, **commit** `Confirm changes on a phone, and remove a phone (<bead>)`.

---

### Task 12: Later phones

**Files:** Modify `proto/src/phone/change.rs`, `standalone/changes/{kinds,decide}.rs`, `standalone/phones/{link,api,store}.rs`, `standalone/begin.rs`. Test: `tests/it/standalone/later_phones.rs`.

**Interfaces, consumed:** `Links::{begin, check_code, consume}`, `store::add`, `Changes`.

**Interfaces, produced:** `ChangeKind::{PhoneCode, AddPhone}`, `Asked::{PhoneCode, AddPhone(NewPhone)}`, `Voucher::Phone(Id)`, `Purpose::Later`, and `link: Option<Zeroizing<String>>` in the answer to a change that is a `phone_code` and done.

Approving `phone_code` calls `Links::begin(Purpose::Later, …)`. `POST /v1/phone/links/{id}/code` checks the code and begins `add_phone`, whose text has the label in a field of its own, the approval key's SHA-256 in five words (`Fingerprint` from its first 48 bits), and "This phone will be able to do everything that yours can." Approving that calls `consume` and `add` in the decision's transaction. The link lives until its own end or until the change ends, whichever is first. Cancelling the change ends the link.

- [ ] **Step 1: Write the failing tests** (`later_phones.rs`)

```rust
#[tokio::test] async fn a_linked_phone_links_another() {
    // Begun on the socket, and in a second run on the phone. Before the approval GET /v1/changes/{id} has no
    // link; after it, it has. Scan, code, second approval: both phones work; linked_by phone, vouched_by the
    // first; the new phone's signed text says phone. Each sees the other in the list.
}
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

**Files:** Create `proto/src/phone/recovery.rs`, `standalone/recovery.rs`, `standalone/recovery/key.rs`, `tests/it/standalone/recovery_key.rs`. Modify `proto/src/phone/change.rs`, `standalone/{begin,changes/kinds}.rs`, `standalone/phones/lists.rs`, `audit/event/phones.rs`.

**Interfaces, produced:**

```rust
// proto/src/phone/recovery.rs
/// `warden-recovery-key-v1`: that whoever registers the key has its private half.
pub fn possession(audience: &Audience, key_sha256: &[u8; 32]) -> String;

// standalone/recovery/key.rs
pub(crate) struct RecoveryKey { pub(crate) fingerprint: String, pub(crate) key: CheckedDeviceKey }
pub(crate) async fn in_use(conn: &mut PgConnection) -> Result<Option<RecoveryKey>, sqlx::Error>;
/// Register `key` in `tx`, ending the one in use as `replaced`.
pub(crate) async fn register(tx: &mut WriteTx, key: &RecoveryKey, by: &Id, now: i64) -> Result<Vec<AuditEvent>, RequestError>;
```

`ChangeKind::RecoveryKey`, `Asked::RecoveryKey(RecoveryKey)`. The body is `{public_key, signature}` with `deny_unknown_fields`. The text: five words of the fingerprint, "Compare them with the Mac", whether it replaces one, and "Whoever has this key can link a new phone. If no phone refuses, that takes 24 hours and removes every other phone." A key that is or was registered, or that is a phone's, is refused.

- [ ] **Step 1: Write the failing tests** (`recovery_key.rs`)

```rust
#[tokio::test] async fn a_phone_registers_the_key() {
    // The words in the text are those of the fingerprint that the socket's list then shows. A second key
    // replaces it: recovery_key_ended has replaced. One is in use.
}
#[tokio::test] async fn a_body_with_a_private_key_is_refused_whole() {
    // With private_key, private or d beside the two fields: 400, nothing begins, and neither the answer nor
    // the service's log has the value.
}
#[tokio::test] async fn a_key_that_nobody_proves_is_refused() { /* no signature, another key's, another audience: 400 */ }
#[tokio::test] async fn a_swapped_key_shows_other_words() { /* two begun in turn: their texts and subjects differ */ }
```

- [ ] **Step 2: Run, implement, run, commit** `Register a recovery key with a phone's approval (<bead>)`.

---

### Task 14: Recovering

**Files:** Modify `proto/src/phone/recovery.rs`, `proto/src/phone/change.rs`, `standalone/recovery.rs`, `standalone/{begin,start}.rs`, `standalone/changes/{kinds,decide}.rs`, `standalone/phones/{link,api,lists,now}.rs`. Test: `tests/it/standalone/recovery.rs`, beside `recovery.rs`.

**Interfaces, produced:**

```rust
// proto/src/phone/recovery.rs
pub fn begin(audience: &Audience, nonce: &[u8; 32], at: UnixSeconds) -> String;                      // warden-recovery-begin-v1
pub fn link(audience: &Audience, link: &Id, approval: &[u8; 32], call: &[u8; 32], ends_at: UnixSeconds) -> String;
pub fn withdraw(audience: &Audience, recovery: &Id, at: UnixSeconds) -> String;

// standalone/recovery.rs
pub(crate) const WAIT_SECS: i64 = 24 * 60 * 60;
pub(crate) enum RecoveryEnd { InEffect, Approved, Refused, Withdrawn, PhoneRemoved }
pub(crate) struct Recoveries { /* the pool and what it needs of Serving */ }
impl Recoveries {
    /// Store the recovery that `phone` waits for, and ring.
    pub(crate) async fn wait(&self, phone: NewPhone, now: i64) -> Result<i64, RequestError>;          // when it takes effect
    pub(crate) async fn waiting(&self) -> Result<Option<Recovery>, RequestError>;
    /// End one whose number of removed phones changed, or let in the phone of one whose time has come.
    pub(crate) async fn settle(&self, now: i64) -> Result<Option<RecoveryEnd>, RequestError>;
}
```

`Purpose::Recovery`, `ChangeKind::Recovery`, `Voucher::Recovery` and `RemovedBy::Recovery` come with this task, their first use. `wait` counts the removed phones in the transaction that stores the recovery. Begin: the key in use verifies the text, the time is within 2 minutes back and 30 seconds ahead, the nonce was not seen in that time, none waits, and a `BeginLimit` of its own. Only a signature that verified takes a place. Confirm: the code, then the link's signature, whose `ends_at` is not over and at most 10 minutes away. `settle` does nothing by a clock that cannot be used. All it does is one transaction under the write lock: read the recovery again, count the removed phones, remove the others with `RemovedBy::Recovery`, add the new one, commit. The loop in `start.rs` calls it before `mark::advance`. A recovery is shown as a change that is made from its row, so it outlives a restart; approving adds the phone and ends the recovery as `Approved`; refusing also ends the key as `refused`.

- [ ] **Step 1: Write the failing tests** beside `recovery.rs`, with `settle(now)`

```rust
#[tokio::test] async fn nothing_takes_effect_early() {
    // At effective_at - 1: None. By FAR_FUTURE, the unusable clock: None. At effective_at: InEffect.
    // Twice at once: one InEffect, one phone.
}
#[tokio::test] async fn removing_a_phone_ends_a_recovery() {
    // remove_approver_device, the function of the host's command, then settle at effective_at:
    // PhoneRemoved, and the new phone is not linked. The key stays in use.
}
#[tokio::test] async fn it_waits_also_without_a_phone() { /* the last phone removed first, then wait(): settle before the end is None */ }
```

- [ ] **Step 2: Write the failing tests of the service** (`recovery.rs`)

```rust
#[tokio::test] async fn an_unanswered_recovery_takes_over_after_a_day() {
    // The exchange with a key of the test. The new phone reads `recovering` with effective_at a day ahead,
    // and every other call of it is 401. The old phone's `now` wakes with it. SQL sets effective_at to the
    // past: the new phone reads linked, by recovery; the old one is 401; a rule and a grant of it stay and
    // are listed; the key can recover again.
}
#[tokio::test] async fn a_linked_phone_lets_it_in_at_once() { /* approved: both phones work, the recovery ended as approved */ }
#[tokio::test] async fn a_linked_phone_refuses_and_the_key_is_gone() {
    // Refused with the approval key: the new phone reads ended; begin with the same key: 403. A refusal by
    // the call key, and `cancel`: refused.
}
#[tokio::test] async fn a_recovery_survives_a_restart() { /* stop, start: it waits with the same end, and can be refused */ }
#[tokio::test] async fn only_the_key_recovers() {
    // Another key, an old nonce, a begin text as the link's, a link text for another phone, for another link,
    // over its end: 403. Twenty of them do not keep the right key from beginning. A second recovery: 409.
}
#[tokio::test] async fn the_key_withdraws_it() {}
```

- [ ] **Step 3: Run, implement, run, commit** `Link a new phone with the recovery key (<bead>)`.

---

### Task 15: Starting over, the documents, and releases

**This task lifts the refusal of Task 3.** Merge it only when Tasks 1 to 14 and the core's Task 11 are on `main`.

**Files:** Create `docs/phone-protocol.md`, `tests/it/standalone/phone_walk.rs`. Modify `standalone.rs` (delete `check_phones_offered`, its error, calls and test), `main/standalone.rs`, `doctor/standalone.rs`, `docs/{standalone,configuration,approver-devices,agent-usage,agent-protocol,interfaces,threat-model,assurance-case,security-assessment}.md`, `README.md`, `CHANGELOG.md`.

`phone-protocol.md` has every text and route of the spec, the errors with their codes, what the iPhone app and the helper must check, and test vectors: one fixed value for the commitment, the code and each signed text. `threat-model.md` has the eight points of the spec, and drops the core's "nothing listens". The changelog says that the iPhone app does not exist yet. Doctor gains `listeners` (a taken address is a warning) and `recovery_key` (none is a warning).

- [ ] **Step 1: Write the tests**

```rust
#[tokio::test] async fn a_whole_life() {
    // The real binary: prepare, serve, link the first phone, an agent with its pin asks, the phone approves,
    // the agent calls; a second phone; the recovery key; remove the second; revoke; doctor has no FAIL but
    // the core's database.directory; audit verify passes.
}
#[tokio::test] async fn a_database_from_before_is_refused() {
    // Copies taken before the first link, and before a phone was removed. Each put in place: the service is
    // refused, database_restored; neither listener answers; no first phone can begin.
}
#[tokio::test] async fn after_starting_over_no_phone_of_before_has_power() {
    // The phone's pinned client fails in the handshake. With the new key by force, its signed call is 401.
    // The waiting recovery and the key are gone. SoftPhone with new keys links as the first phone.
}
#[test] fn the_documented_vectors_are_right() { /* read docs/phone-protocol.md, compute each value */ }
```

- [ ] **Step 2: Run.** The first three are expected to PASS if Tasks 1 to 14 are right: a failure is a bug in one of them, to fix at its cause. The last FAILS until the document exists.
- [ ] **Step 3: Write the documents.** Check each claim of the threat model against a test, and name it in the pull request. A claim without one is reworded or gets its test here.
- [ ] **Step 4: Run** `scripts/gate.sh`, on Linux and on a Mac, with and without `testkit`. Try the guide once with a release build and a real second user. The pull request says whether that was done.
- [ ] **Step 5: Commit** `Offer and document phones in standalone mode (<bead>)`.

---

## For the parts that follow

- **The Mac app:** the helper's rules of the spec, above all that it serves only the genuine app and that the second prompt repeats the typed code. It must prove on a Mac that the prompt can. It makes, stores and wipes the recovery key.
- **The iPhone app:** `docs/phone-protocol.md`. First thing to try on a real phone: that a signature of the secure chip fits `warden-request-v1`.
- **The push relay:** a `Notifier` beside `Wake`, that reaches every phone for a recovery, not the first that answers.
- **Reaching the service:** adding and removing addresses while it runs. Here they come from settings.
- **Agents, secrets, tailnet:** new variants of `ChangeKind` and `Asked`, each with its text, subject and tests like those of Task 11.

No new fuzz target: the new bodies are JSON with fixed fields, and the keys and signatures in them go through the parsers that `approver_signature` and the signed-request targets already cover.

## Open questions for the owner

One, in the brief: whether the second system prompt repeats the typed code. No task here depends on the answer.
