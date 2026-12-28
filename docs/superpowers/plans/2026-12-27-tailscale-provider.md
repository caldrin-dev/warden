# Tailscale Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A session asks for any Tailscale API call as an ordinary warden request, and the broker makes it with a token that holds only that call's scopes and is ended right after, with no Tailscale secret stored.

**Architecture:** The broker gains its own signing identity (an issuer with two public files). For each approved call it exchanges a signed pass for a parent token, creates a child federated identity with exactly the call's scopes and tags, exchanges a pass for the child's token, sends the call, and deletes the child. Classification, pages, rules and the launcher follow the Nomad provider, which becomes one of two.

**Tech Stack:** Rust (workspace toolchain), `aws-lc-rs` for RS256, `reqwest` with rustls, `sha2`, `base64`, `zeroize`, PostgreSQL migrations, `cargo nextest`, the `testkit` fakes. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-27-tailscale-provider-design.md`. Read it first: its table "What Tailscale does, as tested" is the behaviour every fake must have.

## Global Constraints

- One bead, one branch, one pull request per part below. Each pull request waits for the previous merge's `ci` run on `main`.
- `scripts/gate.sh` passes before every push. Every commit uses `git commit -s`.
- No pass, token or key in a log, an audit entry, an error or an answer. Hold them in `zeroize::Zeroizing`, as the Nomad login does, and send them with `set_sensitive(true)`.
- Fail closed: unreadable or ambiguous state refuses and audits.
- A pass lives 60 seconds. The child's subject is `warden:tailscale:call:<request id>` and its description `warden-<request id>`. The parent's subject is `warden:tailscale:parent`.
- An unknown call is sent with every scope and tag of the ceiling except `federated_keys`.
- Never edit a released migration. The next PostgreSQL migration is `0012`. (`main` has since taken `0014`, for approvers: Part 5 uses the next free number where this plan says `0014`.) Every place that lists migrations is updated with it: `crates/broker/src/store.rs` (list and `MissingMigration`), `crates/broker/src/doctor/audit_log.rs`, `scripts/migrate_postgres.py`, `scripts/test_stage_catalog.py`, `crates/broker/tests/it/missing_migrations.rs`, `crates/broker/tests/it/database_unavailable.rs`, `docs/postgres.md`, `docs/upgrading.md`.
- Tests do not wait on time: use `testkit::clock::ManualClock` and the sweep's step helper.
- No file passes about 800 lines. New integration tests are modules declared in `crates/broker/tests/it/main.rs` or `crates/cli/tests/it/main.rs`.
- Examples and tests use generic names only: `tailnet-01`, `example.ts.net`, `https://issuer.example.org`, `tag:ci`.
- Each pull request adds its line under `## [Unreleased]` in `CHANGELOG.md` and updates the docs it makes untrue.
- Approval page changes follow `docs/design-language.md` and attach screenshots from `scripts/screenshot-pages.sh`.

## Review Focus

- **Tailscale answers 429 or 5xx to the broker's own identity calls.** The request ends as not sent, with the status, and the agent can ask again. Pinned in Part 5, Task 2.
- **The broker dies between creating a child and deleting it.** The sweep deletes it at the next start, and History says the token may have lived. Pinned in Part 5, Task 3.
- **A path that names another tailnet than the target's**, or `-` when the target names one. `-` is the target's tailnet; any other name is refused before the owner is asked. Pinned in Part 4, Task 2.
- **A create-key body that warden cannot fully read** (unknown field, wrong type, two key types). It is an unknown call, never a known one with a guessed kind. Pinned in Part 4, Task 3.
- **The issuer's public file is right but served with a redirect, a wrong content type or over 64 KiB.** Doctor fails and names the URL. Pinned in Part 2, Task 3.

---

## Part 1: Say when a call was never sent (bead `warden-ripo.1`)

Shared code. Today an approval is spent before the adapter runs, and any adapter failure, a failed Nomad login included, is recorded as "may have been carried out".

**Files:**
- Create: `crates/broker/postgres/0012_operation_not_sent.sql`
- Modify: `crates/broker/src/operation.rs`, `crates/broker/src/operation/dispatch.rs`, `crates/broker/src/operation/ending.rs`, `crates/broker/src/operation/nomad.rs`, `crates/broker/src/api/launch/operation.rs`, `crates/broker/src/requests/call_outcome.rs`, `crates/broker/src/requests/ended.rs`, `crates/broker/src/audit/event.rs`, `crates/proto/src/launch.rs`, the migration lists in Global Constraints
- Test: `crates/broker/tests/it/operation.rs`, `crates/broker/tests/it/native/nomad/exchange/launch/` (a new module `not_sent.rs`)

**Interfaces, produced for later parts:**

```rust
// crates/broker/src/operation/dispatch.rs
/// What an adapter knows when it returns.
pub enum Sent<T> {
    /// The provider answered the call itself.
    Answered(T),
    /// The call was never sent: the provider refused warden's own login or setup.
    /// The status is the provider's, if it gave one.
    Never(Option<u16>),
    /// The call may have been sent.
    Unknown,
}
// Dispatch::run takes `send: impl AsyncFnOnce(Guard<'_>) -> Sent<T>`.

// crates/broker/src/operation.rs
pub enum Error { Refused, Unavailable, Uncertain, Unconfirmed, NeverSent(Option<u16>) }
pub enum Status { Approved, Expired, Revoked, Uncertain, Completed, NeverSent(Option<u16>) }

// crates/broker/src/operation/ending.rs
EndedBy::LoginRefused  // as_str() == "login refused"

// crates/proto/src/launch.rs
Status::NeverSent { status: Option<u16> }
```

- Storage: the row moves from `consumed` to `revoked` with `ended_by = 'login refused'` and a new nullable column `login_status` (100 to 999). The migration extends the `ended_by` and `proxy_operations_ended` checks for exactly this case.
- Audit: a `proxy_operation` entry with `outcome` `"never-sent"`, `by` `"login refused"` and `http_status` the login's status.
- Words, the same in History, the agent's status and the launcher: `Not sent: {provider} refused warden's own login ({status}). Nothing was changed, and you can ask again.` Without a status nothing says that the provider refused (a secret backend or catalog failure, or an unreachable provider), so the words are `Not sent: warden could not log in to {provider}. Nothing was changed, and you can ask again.`

### Task 1: The ledger and the migration

- [ ] Write `never_sent_is_recorded_and_can_be_asked_again` in `tests/it/operation.rs`: approve a call, run a dispatch whose `send` returns `Sent::Never(Some(403))`; assert `run` returns `Err(Error::NeverSent(Some(403)))`, the row has phase `revoked`, `ended_by` `login refused`, `login_status` 403, the audit log has the `never-sent` entry, and a second approval of the same call can be created.
- [ ] Write `unknown_still_reads_as_uncertain`: `Sent::Unknown` gives `Err(Error::Uncertain)` and the row stays `consumed`.
- [ ] Run both: they fail to compile.
- [ ] Add the migration, `Sent`, the two enum variants, `EndedBy::LoginRefused` and `Ledger::never_sent(&Operation, Option<u16>)`. Register the migration everywhere Global Constraints lists.
- [ ] Run `cargo nextest run -p warden-broker -E 'test(/^operation::/)'`: pass. Commit.

### Task 2: Nomad uses it, and every reader says it

- [ ] Write `a_refused_nomad_login_reads_as_not_sent` in the new `not_sent.rs`: the fake cluster answers the JWT login with 403; assert the launcher receives `Status::NeverSent { status: Some(403) }`, History and `GET /v1/requests/{id}` show the words above with `Nomad`, and no request reached the fake's `/v1/jobs`.
- [ ] Write `a_login_that_times_out_reads_as_not_sent_without_a_status`.
- [ ] Run: fail.
- [ ] Make `nomad::execute` return `Sent<Reply>`: `Never` when `prepare` fails before the application request, `Unknown` after. Map it in `api/launch/operation.rs::execute`, `call_outcome.rs` (`Sent::of`, `words`), `requests/ended.rs` and the launcher's status printing in `crates/cli/src/launch/`.
- [ ] Update `docs/proxy-operation.md` (the outcome table), `docs/agent-protocol.md`, `docs/upgrading.md`, `CHANGELOG.md`.
- [ ] `scripts/gate.sh`. Commit, push, pull request.

---

## Part 2: The issuer (bead `warden-ripo.2`)

**Files:**
- Create: `crates/broker/src/issuer.rs`, `crates/broker/src/policy/onepassword/issuer.rs`, `crates/broker/src/doctor/issuer.rs`, `crates/broker/postgres/0013_federation_kinds.sql`
- Modify: `crates/broker/src/policy/mod.rs`, `crates/broker/src/policy/onepassword.rs`, `crates/broker/src/policy/onepassword/catalog.rs`, `crates/broker/src/policy/onepassword/item_probe.rs`, `crates/broker/src/doctor/mod.rs`, `crates/broker/src/doctor/live.rs`, `crates/broker/src/main.rs`, `crates/broker/src/testkit/backend.rs`, `docs/1password-items.md`, `docs/configuration.md`, `docs/deployment.md`
- Test: unit tests beside `issuer.rs`, `crates/broker/src/doctor/tests.rs`, `crates/broker/tests/it/` (a new module `issuer_files.rs`)

**Interfaces, produced:**

```rust
// crates/broker/src/issuer.rs
pub struct Issuer { /* url, key: Arc<aws_lc_rs::rsa::KeyPair>, kid */ }
impl Issuer {
    /// `field` reads `issuer` and the concealed `jwt_key`, as `NomadTarget::parse` does.
    pub fn parse(id: &str, field: impl FnMut(&str) -> Result<Zeroizing<String>, PolicyError>)
        -> Result<Self, PolicyError>;
    pub fn url(&self) -> &Url;
    /// SHA-256 of the signer's SPKI DER, for the uniqueness check.
    pub fn key_digest(&self) -> [u8; 32];
    /// RS256, claims iss, sub, aud, iat, nbf, exp = now + 60, jti = 16 random bytes in hex.
    pub fn pass(&self, subject: &str, audience: &str, now: i64) -> Result<Zeroizing<String>, PolicyError>;
    /// `{"keys":[...]}` with kty, alg RS256, use sig, kid, n, e. `also` lists a second public key.
    pub fn jwks(&self, also: Option<&[u8]>) -> Result<String, PolicyError>;
    /// issuer, jwks_uri = <issuer>/.well-known/jwks.json, id_token_signing_alg_values_supported
    /// ["RS256"], response_types_supported ["id_token"], subject_types_supported ["public"].
    pub fn discovery(&self) -> String;
}
// crates/broker/src/policy/mod.rs, default NotFound
trait SecretBackend { async fn issuer(&self) -> Result<Issuer, PolicyError>; }
```

- `kid` is the RFC 7638 thumbprint: base64url without padding of SHA-256 of `{"e":"…","kty":"RSA","n":"…"}`.
- The item: tag `warden:issuer`, field `issuer`, slot `jwt_key`. At most one item. `issuer` is `https`, has a host, no query, no fragment, no trailing slash.
- The migration adds `warden:issuer` and `warden:tailscale` to the catalog's kinds. `0002_catalog.sql` is released and stays as it is, so a fresh catalog applies `0002` then `0013`: change `catalog.rs` `insert()` and `scripts/postgres-test.sh` to load both.
- A signer that a Nomad or GitHub item also uses is refused, in `Batch::check`'s way, and reported by `connect.items`.

### Task 1: Passes and public files

- [ ] Write unit tests in `issuer.rs` with a test RSA key: `a_pass_verifies_against_the_published_key` (decode the JWKS, rebuild the key, verify the signature; assert `exp - iat == 60`, `kid` in the header equals the JWKS `kid`), `the_key_id_is_the_rfc7638_thumbprint` (the RFC's own example key and thumbprint `NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs`), `an_issuer_with_a_trailing_slash_or_http_is_refused`, `a_key_under_2048_bits_is_refused`, `two_passes_have_different_jti`.
- [ ] Run: fail. Implement `Issuer`, reusing `parse_rsa_key` from `policy/github_app.rs`. Run: pass. Commit.

### Task 2: The item, the catalog kind, the command

- [ ] Write `issuer_files_writes_both_files` in `tests/it/issuer_files.rs`: with a staged catalog holding one issuer item, `warden-server issuer files <dir>` writes `<dir>/.well-known/openid-configuration` and `<dir>/.well-known/jwks.json`, mode 0644, and prints the issuer URL. `--also <public-key.pem>` gives a JWKS with two keys. Two issuer items, or none, exit non-zero with a message that names the tag.
- [ ] Write `a_signer_shared_with_a_nomad_item_is_refused` in the item probe's tests.
- [ ] Run: fail. Implement `onepassword/issuer.rs`, the kind in `catalog.rs` (`public_fields`, `is_slot`, slot count 1), `ItemsProbe.issuer`, `Command::Issuer { Files { dir, also } }` in `main.rs`, and the migration. Run: pass. Commit.

### Task 3: Doctor checks what is published

- [ ] Write in `doctor/tests.rs`: `issuer_files_that_match_pass`, `a_different_key_fails_and_names_the_url`, `a_missing_file_fails`, `a_redirect_fails`, `a_file_over_64_kib_fails`, `another_issuer_in_the_discovery_file_fails`, `no_issuer_item_reports_nothing`.
- [ ] Run: fail. Add `Environment::fetch_public(&Url) -> Result<Vec<u8>, String>` (the `github_http::client(None)` client, no redirect, 64 KiB cap, 10 s) and the check `issuer.files` in `doctor/issuer.rs`. Run: pass.
- [ ] Docs: a `## Issuer` section in `docs/1password-items.md`; the command in `docs/configuration.md`; in `docs/deployment.md` how to publish the two files, that whoever can change them can pose as warden, and how to replace the key (`--also`, publish, switch the item, publish without the old key).
- [ ] `scripts/gate.sh`. Commit, push, pull request.

---

## Part 3: The Tailscale target and its ceiling (bead `warden-ripo.3`)

**Files:**
- Create: `crates/broker/src/policy/tailscale.rs`, `crates/broker/src/policy/onepassword/tailscale.rs`, `crates/broker/src/tailscale.rs`, `crates/broker/src/tailscale/api.rs`, `crates/broker/src/tailscale/ceiling.rs`, `crates/broker/src/doctor/tailscale.rs`, `crates/broker/src/testkit/tailscale.rs`
- Modify: `crates/broker/src/policy/mod.rs`, `crates/broker/src/policy/onepassword.rs`, `crates/broker/src/policy/onepassword/catalog.rs`, `crates/broker/src/policy/onepassword/item_probe.rs`, `crates/broker/src/policy/onepassword/listing.rs`, `crates/broker/src/api/offers.rs`, `crates/proto/src/offers.rs`, `crates/cli/src/list.rs`, `crates/cli/src/prime.rs`, `crates/broker/src/doctor/mod.rs`, `docs/1password-items.md`
- Test: `crates/broker/tests/it/tailscale/` (modules `api.rs`, `ceiling.rs`), `crates/broker/src/doctor/tests.rs`

**Interfaces, produced:**

```rust
// crates/broker/src/policy/tailscale.rs
pub struct TailscaleTarget {
    pub tailnet: String,        // 1..=253 of [A-Za-z0-9.-]
    pub parent: String,         // client ID, 1..=128 of [A-Za-z0-9-]
    pub origin: Url,            // always https://api.tailscale.com, except in tests: no item field
    pub client: reqwest::Client,// https only, no proxy, no redirect, no retry
    pub destination: String,    // SHA-256 over "tailscale-v1", item id, origin, tailnet, parent
}
trait SecretBackend { async fn tailscale(&self, name: &TargetName) -> Result<TailscaleTarget, PolicyError>; }

// crates/broker/src/tailscale/api.rs
pub struct Token(Zeroizing<String>);
/// A step that Tailscale refused or that failed before an answer: its status, if any.
pub struct Refusal(pub Option<u16>, pub Option<String> /* a scope or tag it named */);
pub struct Child<'a> { pub request: &'a Id, pub scopes: &'a [String], pub tags: &'a [String] }
pub struct Api<'a> { /* &TailscaleTarget, &Issuer, &dyn Clock, timeout */ }
impl Api<'_> {
    pub async fn token(&self, client_id: &str, subject: &str) -> Result<Token, Refusal>;
    pub async fn parent(&self) -> Result<Token, Refusal>; // subject warden:tailscale:parent
    pub async fn create(&self, parent: &Token, child: &Child<'_>) -> Result<String, Refusal>;
    pub async fn delete(&self, parent: &Token, id: &str) -> Result<(), Refusal>; // 404 is Ok
    pub async fn read(&self, parent: &Token, id: &str) -> Result<Ceiling, Refusal>;
    pub async fn children(&self, parent: &Token) -> Result<Listing, Refusal>;
}
pub struct Listing { pub children: Vec<Listed>, pub skipped: usize } // skipped: may be warden's, unreadable
pub struct Listed { pub id: String, pub request: Id, pub created: i64 } // of warden's own issuer only

// crates/broker/src/tailscale/ceiling.rs
pub struct Ceiling { pub scopes: BTreeSet<String>, pub tags: BTreeSet<String>, pub read_at: i64 }
impl Ceiling {
    /// Err names the first scope or tag that is missing.
    pub fn allows(&self, scopes: &[String], tags: &[String]) -> Result<(), String>;
    /// Every scope but federated_keys and federated_keys:read, and every tag.
    pub fn for_unknown(&self) -> (Vec<String>, Vec<String>);
}
pub struct Ceilings; // in AppState: get(&TargetName, destination) -> Option<Ceiling>, set, refresh(backend, clock)

// crates/broker/src/testkit/tailscale.rs
pub struct FakeTailscale; // start(issuer_jwks) -> Self; origin(); add_parent(scopes, tags) -> id;
                          // identities(); calls(); fail_next(path, status); issued tokens die
                          // when their identity is deleted
```

- `allows`: a scope `x` is covered by `x`, by `all`, and if it ends in `:read` also by its write form and by `all:read`. A tag is covered only by itself.
- The fake behaves as the spec's table: `scope` at exchange ignored; `expires_in` 3600; a child's scopes and tags must be among its maker's (`403 actor cannot set scopes: [x]`, `400 requested tags [x] are invalid or not permitted`); `auth_keys` needs a tag; delete ends tokens; a pass is verified against the JWKS, its audience and its subject, and accepted twice.
- Timeouts: 10 seconds per call. Answers over 256 KiB are refused. A token that an answer echoes is redacted with `proxy::redact`.

### Task 1: The client against the fake

- [ ] Write in `tests/it/tailscale/api.rs`: `a_parent_token_then_a_child_then_its_token`, `the_child_cannot_have_a_scope_the_parent_lacks` (the `Refusal` names `dns`), `deleting_the_child_ends_its_token`, `deleting_twice_is_ok`, `a_pass_for_one_child_does_not_work_for_another`, `a_429_is_a_refusal_with_its_status`, `no_token_or_pass_is_in_the_debug_form_or_the_logs` (capture logs at `trace`).
- [ ] Run: fail. Implement `FakeTailscale`, `TailscaleTarget`, `Api`. Run: pass. Commit.

### Task 2: The item and the ceiling

- [ ] Write `ceiling.rs` tests: `a_write_scope_covers_its_read`, `all_read_covers_no_write`, `a_missing_tag_is_named`, `unknown_calls_never_get_federated_keys`, `the_broker_reads_the_ceiling_at_start_and_on_the_sweep` (drive the sweep's step, not time), `a_ceiling_that_cannot_be_read_keeps_the_last_one_with_its_time`.
- [ ] Run: fail. Implement `onepassword/tailscale.rs` (tag `warden:tailscale`, fields `tailnet`, `parent`, optional `description`, no slot), `Ceiling`, `Ceilings`, and the refresh call from `requests/expiry.rs`'s sweep every ten minutes by the clock. Run: pass. Commit.

### Task 3: Doctor and the list

- [ ] Write doctor tests: `the_parent_and_its_ceiling_are_reported`, `a_parent_without_federated_keys_warns`, `a_target_without_an_issuer_fails`, `a_refused_exchange_fails_with_the_status`.
- [ ] Write an offers test: `GET /v1/offers` lists `tailscale: [{name, tailnet, scopes, tags, read_at}]`, and `warden list` prints `Tailscale: tailnet-01: tailnet example.ts.net, may be given: dns:read, devices:core (tag:ci)`, or `ceiling not read yet`.
- [ ] Run: fail. Implement the check `tailscale.parent`, `Offers.tailscale` (`#[serde(default)]`), `list.rs`, `prime.rs`. Run: pass.
- [ ] Docs: a `## Tailscale target` section in `docs/1password-items.md`, with how to create the parent identity; `docs/agent-protocol.md` for the offer.
- [ ] `scripts/gate.sh`. Commit, push, pull request.

---

## Part 4: What a Tailscale call is, and what the owner is told (bead `warden-ripo.4`)

**Files:**
- Create: `crates/broker/src/operation/tailscale.rs`, `crates/broker/src/operation/tailscale/actions.rs`, `actions/routes.rs`, `actions/words.rs`, `actions/scopes.rs`, `actions/keys.rs`, `actions/named.rs`, `actions/tests.rs`, `crates/broker/tests/data/tailscale-openapi.yaml`, `fuzz/fuzz_targets/tailscale_classify.rs`, `fuzz/seeds/tailscale_classify/`
- Modify: `crates/proto/src/operation.rs`, `crates/broker/src/operation/permission.rs`, `crates/broker/src/approval/pages/operation_details.rs`, `crates/broker/src/approval/pages/operation_rule.rs`, `crates/broker/src/approval/pages/tests/operation_fixtures.rs`, `crates/broker/src/signed.rs`, `fuzz/Cargo.toml`, every irrefutable `Provider::Nomad` and `Action::Nomad` pattern: `proto/src/operation.rs:69`, `operation/permission.rs:99,114,132,140,146,163`, `operation/nomad/actions/named.rs:119,212`, `approval/pages/operation_details.rs:60,110`
- Test: `actions/tests.rs`, `crates/broker/src/approval/pages/tests/` (a new `tailscale_page.rs`), `crates/proto/src/operation/tests.rs`

**Interfaces, produced:**

```rust
// crates/proto/src/operation.rs
pub enum Provider { Nomad { namespace: String, region: String }, Tailscale { tailnet: String } }
// name() == "Tailscale"; check(): tailnet is 1..=253 of [A-Za-z0-9.-]

// crates/broker/src/operation/permission.rs
pub enum Action { Nomad(nomad::Action), Tailscale(tailscale::Action) }
// place() for Tailscale: Place { namespace: None, region: None, tailnet: Some(…) }

// crates/broker/src/operation/tailscale.rs
pub struct Classification {
    pub provider: Provider,
    pub authority: Digest,     // domain "tailscale-federation-v1"
    pub output: Digest,        // domain "tailscale-response-v1"
    pub effects: String,       // for a key: what the body asks, in words
    pub permission: Permission,
    pub needs: Needs,
    pub returns_secret: bool,
}
pub enum Needs { Known { scopes: Vec<&'static str>, tags: Tags }, Ceiling }
pub enum Tags { None, Ceiling, Named(Vec<String>) }
pub fn classify(request: Request<'_>, tailnet: &str) -> Result<Classification, Refusal>;
pub enum Refusal { Call, Untagged } // its text is the reason, for the agent
```

**Actions** (`#[serde(rename_all = "snake_case")]`, names never change meaning). The resource is in brackets.

| Group | Actions |
|---|---|
| Devices | `list_devices`, `read_device` [device], `rename_device` [device], `authorize_device` [device], `expire_device_key` [device], `set_device_routes` [device], `set_device_tags` [device], `set_device_ip` [device], `set_device_posture` [device], `delete_device` [device] |
| DNS | `read_dns`, `change_dns` |
| Policy | `read_policy`, `preview_policy`, `validate_policy`, `replace_policy` |
| Ways in | `list_keys`, `read_key` [key], `create_auth_key` [canonical line], `delete_key` [key], `list_device_invites`, `invite_device` [device], `list_user_invites`, `invite_user` |
| Standing credentials | `create_oauth_client` [canonical line], `create_federated_identity` [canonical line], `change_credential` [key] |
| People | `list_users`, `read_user` [user], `change_user_role` [user], `suspend_user` [user], `restore_user` [user], `approve_user` [user], `delete_user` [user] |
| Where data goes | `read_webhooks`, `create_webhook`, `change_webhook` [webhook], `delete_webhook` [webhook], `read_log_streaming`, `change_log_streaming`, `read_logs`, `read_network_logs`, `read_posture_integrations`, `change_posture_integrations` |
| Settings and services | `read_settings`, `change_settings`, `read_contacts`, `change_contacts`, `read_services`, `change_service` [service], `delete_service` [service] |
| Unknown | `unclassified { method, path }` |

- The canonical line of a create-key call, from `actions/keys.rs`: `scopes=a,b;tags=tag:x,tag:y;reusable=no;ephemeral=yes;preauthorized=no;seconds=3600`, lists sorted, absent parts left out. That of a federated identity starts with `issuer=…;subject=…;audience=…;claims=name=pattern,…`, with `%`, `;`, `,` and `=` escaped in each value, so a rule covers one exact identity. `returns_secret` is true for `create_auth_key`, `create_oauth_client`, `create_webhook` and `unclassified`, and false for `create_federated_identity`, which has no secret.
- `keyType: api` is `unclassified`: Tailscale documents no way to create such a token. So are a scope that Tailscale does not publish, and a body with more than 20 scopes, 20 tags or 10 claims.
- `change_credential` reads its body as a create call does, and `effects` says what the credential becomes. A body that warden cannot fully read is `unclassified`.
- The scopes of `create_oauth_client`, `create_federated_identity` and `change_credential` are their own and those of the body, because Tailscale lets a maker give only what it holds.
- `Refusal::Untagged`: a key or a credential that Tailscale refuses for want of a tag never reaches the owner, and the agent is told why. Part 5 returns that text.
- `Tags::Named` for a call that creates a key or changes a credential (the body's tags, never an empty list), `Tags::Ceiling` for every device action and for any other known call whose scopes include `auth_keys` or `devices:core` (write forms), `Tags::None` otherwise. Changed while building: Tailscale makes no identity with one of these scopes and without a tag, so `delete_key` and the service calls that need `devices:core` get the ceiling's tags too. The page says so, in the same words as for a device.
- `Needs::Ceiling` only for `unclassified`.
- Words and danger follow the spec's table "What the owner is told". `danger()` is `None` exactly for the `list_`, `read_`, `preview_` and `validate_` actions except `read_policy`, `read_logs` and `read_network_logs`, which carry a note that is not red. So do `list_device_invites` and `list_user_invites`, because their answers have the invite links.

### Task 1: The provider and the patterns

- [ ] Write in `proto/src/operation/tests.rs`: `a_tailscale_provider_round_trips` (`{"tailscale":{"tailnet":"example.ts.net"}}`), `a_tailnet_with_a_slash_is_refused`, and that an operation bound for Nomad keeps its digest (a pinned hex value taken before the change).
- [ ] Add the variant, and turn each irrefutable pattern listed above into a `match`. Run the workspace tests: pass. Commit.

### Task 2: Routes

- [ ] Write a table test `every_listed_operation_has_an_action_and_its_scopes` in `actions/tests.rs`: parse the pinned `tailscale-openapi.yaml`, and for every path and method under `/tailnet/`, `/device/`, `/users/`, `/webhooks/`, `/posture/` assert that `classify` gives a known action whose scopes equal those in the description's `OAuth Scope:` lines. Operations left out on purpose are in a list in the test, each with its reason.
- [ ] Write: `a_dash_is_the_targets_tailnet`, `another_tailnet_is_refused`, `an_encoded_slash_is_unclassified`, `an_empty_path_part_is_unclassified`, `a_method_override_header_is_refused`, `a_body_on_a_get_is_refused`, `a_path_outside_api_v2_is_refused`, `a_body_over_1_mib_is_refused`.
- [ ] Run: fail. Implement `routes.rs` and `scopes.rs`. Run: pass. Commit.

### Task 3: Keys, bound to their body

- [ ] Write: `an_auth_key_is_named_by_its_capabilities` (the exact canonical line), `a_different_lifetime_is_a_different_resource`, `an_unknown_field_makes_it_unclassified`, `two_key_types_make_it_unclassified`, `a_federated_identity_shows_its_issuer_and_subject_in_effects`, `duplicate_json_keys_are_unclassified`.
- [ ] Run: fail. Implement `keys.rs` with a strict visitor, as `nomad/actions.rs` reads a job. Run: pass. Commit.

### Task 4: Words, pages, rules

- [ ] Write in `tailscale_page.rs`: one test per group asserting the page's sentence and whether `p.danger-note` is present; `an_unknown_call_says_it_gets_the_whole_ceiling`; `a_key_page_lists_what_the_key_can_do_and_that_the_session_receives_it`; `a_rule_for_a_key_names_the_same_line`; `a_call_beyond_the_ceiling_never_reaches_a_page` is in Part 5.
- [ ] Add fixtures to `operation_pages()` and `operation_rule_pages()` for: a read, a device delete, a policy replace, an auth key, an unknown call, and a rule for each.
- [ ] Run: fail. Implement `words.rs`, `named.rs` (the names for asking ahead, with ` DEVICE`, ` USER`, ` KEY`), and the Tailscale arms of `operation_details.rs` and `operation_rule.rs`. Run: pass.
- [ ] Add the fuzz target: `signed::fuzzing::tailscale_classify(&[u8])` builds a request from the input and asserts that a known action's scopes are never empty and that `classify` is deterministic. Seeds: one per group. `cargo update --workspace` in `fuzz/` if a requirement changed.
- [ ] Screenshots with `scripts/screenshot-pages.sh`, attached to the pull request. Docs: `docs/proxy-operation.md` gains a Tailscale section with the action table.
- [ ] `scripts/gate.sh`. Commit, push, pull request.

---

## Part 5: Sending a call (bead `warden-ripo.5`)

**Files:**
- Create: `crates/broker/src/operation/tailscale/send.rs`, `crates/broker/src/tailscale/children.rs`, `crates/broker/postgres/0014_tailscale_children.sql`
- Modify: `crates/broker/src/api/launch/operation.rs`, `crates/broker/src/api/launch/operation/workflow.rs`, `crates/broker/src/requests/automatic/operation.rs`, `crates/broker/src/requests/expiry.rs`, `crates/broker/src/requests/call_outcome.rs`, `crates/broker/src/main/startup.rs`, `crates/broker/src/audit/event.rs`, `docs/threat-model.md`, `docs/assurance-case.md`, `docs/security-assessment.md`
- Test: `crates/broker/tests/it/tailscale/` (modules `launch.rs`, `endings.rs`, `sweep.rs`, `rules.rs`)

**Interfaces:**
- Consumes: `Sent` (Part 1), `Issuer` (Part 2), `Api`, `Ceilings`, `FakeTailscale` (Part 3), `tailscale::classify`, `Needs` (Part 4).
- Produces:

```rust
// crates/broker/src/operation/tailscale/send.rs
pub struct Reply { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
pub async fn execute(guard: Guard<'_>, request: Request<'_>) -> Sent<Reply>;

// crates/broker/src/tailscale/children.rs
/// Noted before the child is created, so that a dropped call still gets its child deleted.
pub struct Children; // note(target, request) -> Noted; created(&Noted, id); spawn_delete(Noted)
pub async fn sweep(state: &AppState) -> usize; // deleted
```

- Table `tailscale_children(request_id PK, target, child_id NULL, noted_at, deleted_at NULL)`. A row without `deleted_at` means the call's token may live; `call_outcome` adds `Its token may still work until {time}.` with `noted_at` + 1 hour, until the deletion is confirmed.
- Order in `execute`: ceiling check; `note`; parent token; `create`; child token; `guard.before_send()`; the call; `spawn_delete`. A failure before `before_send` returns `Sent::Never(status)`. After it, a missing answer is `Sent::Unknown`.
- After a `create` that Tailscale refuses for a scope or a tag (a `Refusal` that names one), refresh that target's ceiling at once with `Ceilings::refresh`, in the background: the ceiling that warden has is out of date.
- The sweep deletes `Listing::children` whatever `Listing::skipped` says, and doctor reports a `skipped` over zero.
- Returned headers: `content-type`, `etag`, `retry-after`. The body is whole, capped at the configured response limit and 1 MiB. `Accept-Encoding` is refused before approval, as for Nomad.
- Before the owner is asked, in `propose`: `Needs::Known` is checked with `Ceiling::allows`. A missing scope refuses with `Tailscale target {name} may not be given {scope}: it is not in the parent identity's scopes.` and creates no request. With no ceiling read, the request is created and its page carries `Warden could not read what it may do in Tailscale. This call may be refused.`
- Also before the owner is asked: a `PUT` or a `DELETE` of `…/keys/{key}` whose key is the target's own parent identity gets words of its own, on the page and in a rule: it changes or ends warden's own login to this tailnet. `classify` does not know the parent's client ID, so `propose` compares it. The usual words say that the credential "lives outside warden", which is wrong for this one.
- Audit: `tailscale_child` entries `created`, `deleted`, `swept`, with `request_id` and the child's ID, never a token.

### Task 1: A call through the launch route

A policy read is rehearsed against the live service in Part 7, because Tailscale's docs name extra scopes for it (`devices:core:read`, `devices:posture_attributes:read`) that the API file does not.

- [ ] Write in `launch.rs` with `FakeTailscale`: `an_approved_read_is_sent_with_a_child_that_has_only_its_scope` (the fake records the child's scopes as `["devices:core:read"]`, the call's bearer as the child's token, and the child deleted afterwards), `the_parent_token_is_never_used_for_the_call`, `the_answer_is_returned_whole_with_its_etag`, `a_call_beyond_the_ceiling_is_refused_before_a_request_exists`, `an_unknown_call_gets_the_ceiling_without_federated_keys`, `an_auth_key_call_gets_the_bodys_tags`.
- [ ] Run: fail. Implement `send.rs`, and the provider `match` at each call site the Part 1 survey lists: `api/launch/operation.rs:125,290,324,389,425,690,742,757`, `workflow.rs:153,159,174,233,373`, `requests/automatic/operation.rs:304`. Streams and deployments stay Nomad-only: a Tailscale request for either is refused. Run: pass. Commit.

### Task 2: Endings

- [ ] Write in `endings.rs`: `a_refused_parent_exchange_is_not_sent_with_its_status`, `a_429_on_create_is_not_sent`, `a_scope_the_ceiling_lost_is_not_sent_and_names_the_scope`, `a_revocation_in_flight_still_deletes_the_child`, `a_caller_timeout_before_the_call_deletes_the_child`, `a_failed_delete_is_retried_and_history_says_the_token_may_work`.
- [ ] Run: fail. Implement `Children` so that the deletion runs in `Background::spawn`, outside the call's future, with a new parent token. Run: pass. Commit.

### Task 3: The sweep, and rules

- [ ] Write in `sweep.rs`: `a_child_left_by_a_dead_broker_is_deleted_at_start`, `a_child_younger_than_ten_minutes_is_left`, `an_identity_that_is_not_wardens_is_never_deleted` (another subject prefix), `a_sweep_that_tailscale_refuses_changes_nothing_and_doctor_reports_the_children`.
- [ ] Write in `rules.rs`: `a_rule_for_list_devices_covers_the_next_read_and_each_gets_its_own_child`, `a_rule_for_one_device_does_not_cover_another`, `a_changed_parent_puts_the_rule_in_review`, `a_rule_for_an_auth_key_does_not_cover_another_lifetime`.
- [ ] Run: fail. Implement `children::sweep`, called at start (`main/startup.rs`, beside `end_lost_calls`) and from the sweep loop every ten minutes by the clock; `launches_to` and `covering_rule` use `backend.tailscale` for a Tailscale target. Run: pass.
- [ ] Docs: the new risks of the spec into `docs/threat-model.md`; a claim and its evidence in `docs/assurance-case.md`; `docs/security-assessment.md` with today's date; `docs/proxy-operation.md` for the lifecycle; `docs/postgres.md` and `docs/upgrading.md` for `0014`.
- [ ] `scripts/gate.sh`. Commit, push, pull request.

---

## Part 6: The launcher and the commands (bead `warden-ripo.6`)

**Files:**
- Modify: `crates/cli/src/launch.rs`, `crates/cli/src/launch/supervisor.rs`, `crates/cli/src/launch/supervisor/http.rs`, `crates/cli/src/launch/broker.rs`, `crates/cli/src/launch/call.rs`, `crates/cli/src/cli.rs`, `crates/cli/src/check.rs`, `crates/cli/src/needs.rs`, `crates/cli/src/guidance.rs`, `crates/proto/src/launch.rs`, `crates/proto/src/operation.rs`, `crates/broker/src/api/launch/` (registration), `docs/agent-instructions.md`, `docs/agent-usage.md`, `docs/agent-protocol.md`
- Create: `crates/cli/src/needs/tailscale.rs`, `crates/cli/src/launch/provider.rs`
- Test: `crates/cli/tests/it/e2e_signed/launch/` (a new `tailscale.rs`), unit tests beside `http.rs` and `supervisor.rs`

**Interfaces:**
- `launch::Registered` gains `provider: Provider` (`#[serde(default)]` to the Nomad default, for an older broker).
- `Profile` gains `targets: Vec<TargetName>` (`#[serde(default)]`). `target` stays and is the default. `warden launch --target <NAME>` must name `target` or one of `targets`.
- `crates/cli/src/launch/provider.rs`: `pub fn environment(provider: &Provider, local: &Endpoint) -> Vec<(&'static str, String)>` and `pub fn capture_rules(provider: &Provider) -> Rules { drop_authorization: bool, local_token: bool, returned: &'static [&'static str] }`.
- For Tailscale: the environment has `TAILSCALE_API_KEY=tskey-api-warden-placeholder`, `TAILSCALE_TAILNET=<tailnet>`, the CA and proxy variables, and no `NOMAD_*`. `authorization` is dropped. `POST /api/v2/oauth/token` is answered locally with `{"access_token":"tskey-api-warden-placeholder","token_type":"Bearer","expires_in":3600}` and never sent. `if-match` passes. Returned headers: `content-type`, `etag`, `retry-after`.
- For Nomad nothing changes: `authorization` is still a reserved header.
- `Request::digest` in proto keeps refusing `authorization`: the launcher drops it before binding.
- `TailscaleNeed { action, resource, target, project, repository, window = 8h }` sends `action: {"tailscale": name}`; `warden check tailscale <ACTION> [RESOURCE]` and `warden request tailscale … --goal`.

### Task 1: Targets and the tool's environment

- [ ] Write: `a_profile_with_targets_accepts_one_of_them`, `a_target_the_profile_does_not_name_is_refused`, `a_tailscale_launch_sets_the_placeholder_and_no_nomad_variable`, `a_nomad_launch_is_unchanged` (the exact variable set of today).
- [ ] Run: fail. Implement `provider.rs`, the profile field, `--target`, `Registered.provider`. Run: pass. Commit.

### Task 2: What the launcher does with a request

- [ ] Write in `http.rs` tests: `authorization_is_dropped_for_tailscale_and_never_bound`, `authorization_still_fails_a_nomad_call`, `the_oauth_token_call_is_answered_locally`, `if_match_is_kept_and_etag_returned`, `a_cookie_is_still_refused`.
- [ ] Write the end-to-end `tailscale.rs` with `FakeTailscale` and the enrolled `curl`: `curl_lists_devices_after_approval`, `a_tool_that_asks_for_an_oauth_token_first_works`, `a_not_sent_call_prints_that_nothing_was_changed`.
- [ ] Run: fail. Implement. `call.rs` `only_reads` gains the Tailscale read actions. Run: pass. Commit.

### Task 3: Asking ahead, and the guide

- [ ] Write: `check_tailscale_list_devices_is_sent_as_a_permission`, `a_wrong_action_lists_the_names`, `request_tailscale_needs_a_goal`.
- [ ] Run: fail. Implement `needs/tailscale.rs`, `RequestKind::Tailscale`, `Kind::Tailscale`. Run: pass.
- [ ] Docs: `docs/agent-instructions.md` (the text of `warden prime`): how to call Tailscale and ask ahead, and that `tailscale` the command does not pass through warden; `docs/agent-usage.md`; `docs/agent-protocol.md`; `README.md` and `site/index.html` where they list what warden brokers.
- [ ] `scripts/gate.sh`. Commit, push, pull request.

---

## Part 7: Rehearse against a real tailnet, release, upgrade (bead `warden-ripo.7`)

Needs the owner: a 1Password issuer item, the two public files published, and a parent identity in Tailscale. Each is asked for when this part starts.

- [ ] With the owner's approval, on a broker built from `main`: `warden-server doctor` shows `issuer.files` and `tailscale.parent` passing, with the ceiling.
- [ ] Through `warden launch` with `curl`: list devices (approved once), then with a rule; a call beyond the ceiling; an unknown call; a single-use auth key that expires in five minutes, deleted afterwards. Check in Tailscale that no `warden:tailscale:call:` identity is left.
- [ ] Check three things that the fake assumes and nobody has seen: (a) a parent that holds `devices:core` can make a child with `devices:core:read`; (b) the list of keys gives `subject` and `issuer` for federated identities, whether the issuer comes back spelled exactly as it was sent, whether deleted ones are in it, with `invalid`, and that a live one has no `revoked` with a zero time, which would hide it from the sweep; (c) whether the `tags` of a parent without a tag are absent, empty or null. Correct the fake and the client if one differs.
- [ ] Read the policy file through `warden launch`, with only `policy_file:read` on the token. Tailscale's docs name extra scopes for it (`devices:core:read`, `devices:posture_attributes:read`) that the API file does not. If it is refused, add them in a pull request of its own before releasing.
- [ ] Prove the placeholder credential with a second real tool beside `curl`: a Go program that loads the launcher's certificate file itself. Terraform and OpenTofu are not rehearsed: the launcher runs a single program, and they start their providers as programs of their own. A Go program with default settings is not rehearsed either: on macOS it rejects the launcher's certificate. Lifting both limits is the work of bead `warden-xpyb`, after this release (owner's decision, 2026-12-28).
- [ ] Kill the broker between create and delete, start it, and check that the sweep deleted the child and History says the token may have worked.
- [ ] Record what was and was not rehearsed in the release pull request. Release by `docs/releasing.md`, upgrade the running broker by `docs/deployment.md#upgrades`, then `warden-server doctor` and `warden status` clean.
- [ ] The owner revokes the static Tailscale API key and removes the old API secret item. Close `warden-ripo` and `warden-rrq.17`.
