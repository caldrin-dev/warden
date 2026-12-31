# AWS Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A session runs the stock `aws` command through `warden launch`, and the broker makes each approved call with a credential of its own that AWS limits to that call's actions, with no AWS secret stored anywhere.

**Architecture:** The broker signs a pass with its existing issuer and exchanges it at STS (`AssumeRoleWithWebIdentity`) for a 15-minute credential narrowed by a session policy, signs the call with SigV4 and sends it once. A generated catalog, built from botocore's service models and AWS's Service Reference, names each call and its IAM actions. The launch protocol gains a host, because AWS calls go to many host names.

**Tech Stack:** Rust (workspace toolchain), `aws-sigv4` and `aws-credential-types` (already dependencies), `aws-lc-rs` for RS256, `reqwest` with rustls, `quick-xml`, PostgreSQL migrations, `cargo nextest`, the `testkit` fakes, Python with `uv` for the catalog generator. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-30-aws-provider-design.md`. Read it first: its section "What AWS does" is the behaviour every fake must have, and Part 1 corrects it from a live test.

## Global Constraints

- One bead, one branch, one pull request per part below. Each pull request that changes shipped code waits for the previous merge's `ci` run on `main`.
- `scripts/gate.sh` passes before every push. Every commit uses `git commit -s`.
- No pass, access key, secret key or session token in a log, an audit entry, an error or an answer. Hold them in `zeroize::Zeroizing` or `secrecy` types.
- Fail closed: unreadable or ambiguous state refuses and audits. No fallback to a stored key, ever.
- A pass for AWS: `aud` `sts.amazonaws.com`, `sub` `warden:aws:<target name>`, session duration 900, source identity and session name `warden-<request id>` for a launch call.
- A session policy is `Allow` of the call's actions on `*` plus `Deny` of `NotAction`, at most 1,800 characters in canonical form (`PolicyDocument`). It is never shortened by dropping the `Deny`: a policy that does not fit makes the call a whole-role call.
- A whole-role call is sent with no session policy and says so in red on its page and in its rule.
- Commercial partition only. A host is `<prefix>.<region>.amazonaws.com` with a region of the target, or the host of a global service of the catalog. The host without a region of any other service, such as `s3.amazonaws.com`, needs `us-east-1` among the target's regions. Anything else is refused before the owner is asked.
- Never edit a released migration. The next PostgreSQL migration is `0027`: take the next free number if `main` moved, and register it everywhere the Tailscale plan's Global Constraints list (`store.rs`, `doctor/audit_log.rs`, `scripts/migrate_postgres.py`, `scripts/test_stage_catalog.py`, `tests/it/missing_migrations.rs`, `tests/it/database_unavailable.rs`, `docs/postgres.md`, `docs/upgrading.md`).
- Tests fake STS and the services at the HTTP level, never call AWS and never wait on time (`testkit::clock::ManualClock`).
- No file passes about 800 lines. New integration tests are modules declared in `crates/broker/tests/it/main.rs` or `crates/cli/tests/it/main.rs`.
- Examples and tests use generic names only: target `build`, account `123456789012`, role `arn:aws:iam::123456789012:role/warden-build`, region `eu-west-1`, issuer `https://issuer.example.org`.
- Each pull request adds its line under `## [Unreleased]` in `CHANGELOG.md` and updates the docs it makes untrue. Approval page changes follow `docs/design-language.md` and attach screenshots from `scripts/screenshot-pages.sh`.

## Review Focus

- **The tool's signature names another region or service than the host.** The call is refused before the owner is asked, and the answer names both. Pinned in Part 5, Task 1.
- **A query-protocol body with two `Action` fields, or an `X-Amz-Target` for another service's prefix.** It is refused as ambiguous, never read as the first one. Pinned in Part 5, Task 1.
- **STS answers 403, 5xx, or a credential that is not temporary or lives over 16 minutes.** The request ends as not sent, nothing reaches the service, and the agent can ask again. Pinned in Part 6, Task 1.
- **An answer that echoes the session token or the secret key** (STS `GetCallerIdentity` does not, a misbehaving proxy could). The exchange stops and nothing is returned. Pinned in Part 6, Task 2.
- **A broker of the new version and a launcher of the old one, or the reverse.** Each refuses the other's AWS calls with words that say to upgrade, and Nomad, Tailscale and Cloudflare launches keep working. Pinned in Part 2, Task 2.

---

## Part 1: Live test, and the CLI under the sandbox (bead `warden-rrq.3.7`)

Nothing ships. The result is a section "Tested on <date>" added to the spec, which later parts treat as truth, and a go or no-go on each point the spec marks **(test)**.

**Files:**
- Create: `scripts/aws-live-test.py` (run by hand with `uv run`; reads the issuer's key from a file path given as an argument, prints no secret)
- Modify: `docs/superpowers/specs/2026-12-30-aws-provider-design.md`

### Task 1: The login against a real account

- [ ] The owner creates, in a test account: an IAM OIDC provider for the issuer's URL with audience `sts.amazonaws.com`, and a role `warden-live-test` with `ReadOnlyAccess` whose trust policy pins `aud` and `sub` `warden:aws:live-test` and allows `sts:AssumeRoleWithWebIdentity` and `sts:SetSourceIdentity`. This is the one step that needs the owner: say exactly what to create, with both documents.
- [ ] Write the script: sign a pass with the claims of Global Constraints plus `https://aws.amazon.com/roles`, call `AssumeRoleWithWebIdentity` with a session policy that allows only `ec2:DescribeRegions`, then call `ec2:DescribeRegions` (expect 200) and `ec2:DescribeInstances` (expect `UnauthorizedOperation`).
- [ ] Record, each as observed: whether the four `https://aws.amazon.com/` claims are honoured; the error when the trust policy lacks `sts:SetSourceIdentity`; the error for a role not in the `roles` claim; the latency of the STS call; what CloudTrail shows as session name and source identity; whether a pass with a 60-second life is accepted.
- [ ] Write the results into the spec. A claim that AWS ignores or refuses is removed from the design in the same commit, with what replaces it.

### Task 2: The stock CLI behind a proxy, in the sandbox

- [ ] With a throwaway local TLS proxy (in the script, not in warden): run `aws ec2 describe-regions`, `aws s3api list-buckets`, `aws s3 cp s3://<bucket>/<key> -` and `aws s3 cp - s3://<bucket>/<key>` under the environment and config file that the spec's "What the session does" lists, with placeholder credentials.
- [ ] Record: the exact headers of each request, whether an upload body is chunked with a trailer when `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` is set, whether `preferred_transfer_client = classic` and path addressing take effect from `AWS_CONFIG_FILE`, and whether `--cli-read-timeout 0` waits past 60 seconds.
- [ ] Run the same `aws` binary under the launcher's sandbox profile (`crates/cli/src/launch.rs`) with read access to its installation folder. Record every path it is denied and whether it still works.
- [ ] Write the results into the spec. Commit, push, pull request (docs and a script: done at merge).

---

## Part 2: A launch call carries its host (bead `warden-rrq.3.8`)

**Files:**
- Modify: `crates/proto/src/launch.rs`, `crates/proto/src/operation.rs`, `crates/cli/src/launch/tls.rs`, `crates/cli/src/launch/supervisor/http.rs`, `crates/broker/src/api/launch/operation.rs`, `docs/agent-protocol.md`, `docs/proxy-operation.md`, `docs/upgrading.md`
- Test: `crates/proto/src/tests.rs`, `crates/cli/src/launch/tls/tests.rs`, `crates/broker/tests/it/launch.rs`, `fuzz/fuzz_targets/proxy_operation.rs`

**Interfaces, produced:**

```rust
// crates/proto/src/launch.rs
pub struct Request {
    pub transport: Transport,
    pub method: String,
    /// The host the tool called, lowercase, without a port. Only an AWS launch sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

// crates/proto/src/operation.rs
pub struct Request<'a> { /* as today, plus */ pub host: Option<&'a str> }
// digest(): a request with a host hashes under the tag b"warden-proxy-request-v2\0" and
// frames the host after the target. Without one, the bytes hashed are those of today.

// crates/cli/src/launch/tls.rs
/// Whether the listener answers a CONNECT or an SNI for `name`.
pub(super) enum Names { One(String), Under(&'static str) }   // Under("amazonaws.com")
```

### Task 1: The digest

- [ ] Write `a_request_without_a_host_hashes_as_before` (a pinned digest of a fixed request, copied from the current code's output before the change) and `the_host_is_bound` (two requests that differ only by host have different digests; a host with an upper-case letter, a port, a trailing dot or over 253 bytes is `Err`).
- [ ] Run: fail to compile. Add the field and the `v2` branch. Run: pass. Commit.

### Task 2: The launcher and the broker's route

- [ ] Write `a_connect_under_amazonaws_gets_a_certificate_for_that_name` and `a_connect_elsewhere_is_refused` in `tls/tests.rs`: with `Names::Under("amazonaws.com")`, `ec2.eu-west-1.amazonaws.com` is served with a leaf for exactly that name under the launch's authority; `amazonaws.com.example.org`, `example.org` and an IP address are refused.
- [ ] Write `a_host_is_refused_for_a_launch_that_is_not_aws` in `tests/it/launch.rs`: a Nomad launch that sends `host` gets 400 and nothing is stored.
- [ ] Write `an_older_peer_is_told_to_upgrade`: a request with an unknown field to today's `deny_unknown_fields` type fails. Pin the launcher's words for that failure: `this broker is older than this launcher and cannot take AWS calls: upgrade the broker`.
- [ ] Implement: the listener mints a leaf per accepted name and caches it for the launch; `supervisor/http.rs` keeps the host for `Names::Under` instead of dropping it; the broker's route passes it into `operation::Request`.
- [ ] Extend the `proxy_operation` fuzz target with the host. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 3: The keyless login, and the native controller moves to it (bead `warden-rrq.3.9`)

**Files:**
- Create: `crates/broker/src/upstream/aws/login.rs`, `crates/broker/src/doctor/aws.rs`, `crates/broker/src/testkit/aws.rs`, `docs/aws.md`
- Modify: `crates/broker/src/issuer.rs`, `crates/broker/src/upstream/aws.rs`, `crates/broker/src/policy/mod.rs`, `crates/broker/src/policy/onepassword/aws.rs`, `crates/broker/src/doctor/connect_items.rs`, `crates/broker/src/doctor/live.rs`, `crates/broker/src/testkit/backend.rs`, `docs/1password-items.md`, `docs/native-controller.md`, `docs/threat-model.md`, `docs/security-assessment.md`, `docs/upgrading.md`
- Test: unit tests beside `issuer.rs` and `login.rs`, `crates/broker/src/doctor/tests/aws.rs`, `crates/broker/tests/it/native/` (the existing AWS tests)

**Interfaces, produced:**

```rust
// crates/broker/src/issuer.rs
impl Issuer {
    /// As `pass`, with further claims. A claim named iss, sub, aud, iat, nbf, exp or jti is an error.
    pub fn pass_with(&self, subject: &str, audience: &str, now: i64,
        claims: &serde_json::Map<String, serde_json::Value>) -> Result<Zeroizing<String>, PolicyError>;
}

// crates/broker/src/policy/mod.rs
pub struct AwsTarget { /* role, regions: Vec<String> (1 to 16, first is the default),
    whole_role: Vec<String> ("service:Operation"), destination: String, and the native-only fields as today */ }
// AwsKey and Backend::aws_key are deleted.

// crates/broker/src/upstream/aws/login.rs
pub(crate) struct Session { /* access key id, secret, token: zeroized; expires: i64 */ }
pub(crate) struct Names<'a> { pub source_identity: &'a str, pub session_name: &'a str }
/// `policy` None is the whole role. Err(Refused(status)) means AWS answered and nothing was sent on.
pub(crate) async fn login(state: &AppState, target: &TargetName, role: &AwsTarget, region: &str,
    names: Names<'_>, policy: Option<&PolicyDocument>, now: i64) -> Result<Session, LoginError>;
pub(crate) enum LoginError { Refused(u16), Unavailable }

// crates/broker/src/testkit/aws.rs
pub struct FakeAws { /* serves sts and any service host */ }
impl FakeAws {
    pub async fn start(issuer_jwks: &str) -> Self;
    pub fn role(&self, arn: &str, subject: &str);           // trusts that subject
    pub fn refuse_login(&self, status: u16);
    pub fn calls(&self) -> Vec<Seen>;   // host, method, path, headers, body, and the session policy of the credential used
}
```

### Task 1: Passes with claims, and the login against the fake

- [ ] Write `a_pass_carries_the_aws_claims` and `a_reserved_claim_is_refused` beside `issuer.rs`.
- [ ] Write in `login.rs` tests: `login_sends_the_policy_and_the_names` (the fake sees `Action=AssumeRoleWithWebIdentity`, `DurationSeconds=900`, the canonical policy, a token whose claims are those of Global Constraints and whose `roles` claim is the one role); `login_without_a_policy_sends_none`; `a_refusal_keeps_its_status` (fake answers 403: `Err(LoginError::Refused(403))`); `a_credential_that_is_not_temporary_is_unavailable` (key not starting with `ASIA`, empty token, expiry over `now + 960`).
- [ ] Run: fail. Implement `pass_with`, `FakeAws` (it verifies the token's signature against the JWKS, the audience, the subject and the `roles` claim, as Part 1 found AWS does) and `login`. The STS host is `sts.<region>.amazonaws.com`, unsigned POST. Run: pass. Commit.

### Task 2: The target item, the retired key, the native adapter

- [ ] Write item tests in `policy/onepassword/aws.rs`: `regions_are_required` (an item without them is invalid and the error names the field), `regions_are_region_names` (`eu-west-1 us-east-1` parses; `EU-WEST-1`, `eu_west_1`, 17 regions and a duplicate do not), `whole_role_lines_are_service_operation`, `the_destination_changes_with_the_role_the_regions_the_whole_role_list_and_the_issuer`.
- [ ] Write `a_key_item_is_an_error_that_says_to_delete_it` in the doctor tests: a `warden:aws` item makes `connect.items` fail with `the item <title> holds an AWS access key that warden no longer uses: delete the item and its IAM user`.
- [ ] Change the existing native AWS tests in `tests/it/native/` to run against `FakeAws`: they keep asserting source identity = the session UUID and session name = the fingerprint, and now assert that no `Authorization` header reaches STS.
- [ ] Run: fail. Implement: parse `regions` and `whole_role`, delete `AwsKey`, make `upstream/aws.rs::execute` call `login` with the first region. Run: pass. Commit.

### Task 3: Doctor logs in

- [ ] Write `doctor_reports_the_account_and_the_role` and `doctor_names_the_step_that_failed` in `doctor/tests/aws.rs`: with the fake, the live check for each target logs in with a policy that allows only `sts:GetCallerIdentity`, calls it and reports `account 123456789012, role warden-build`; a refused login reports `AWS refused warden's login for the target build (403): check the identity provider and the role's trust policy`.
- [ ] Implement. Write `docs/aws.md`: the identity provider and the trust policy, ready to paste, and the target item. Update the other docs listed. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 4: The catalog (bead `warden-rrq.3.10`)

**Files:**
- Create: `scripts/aws-catalog.py`, `crates/proto/src/aws/catalog.tsv`, `crates/proto/src/aws/catalog.rs`, `crates/proto/src/aws/tests.rs`, `scripts/test_aws_catalog.py`
- Modify: `crates/proto/src/aws.rs` (becomes the module root), `scripts/gate.sh`, `NOTICE` or the licences file that lists bundled data (botocore models are Apache-2.0)

**Interfaces, produced:**

```rust
// crates/proto/src/aws/catalog.rs
pub enum Protocol { Query, Ec2, Json, RestJson, RestXml, Cbor }
pub struct Service {
    pub prefix: &'static str,          // endpoint prefix, "ec2"
    pub signing_name: &'static str,
    pub iam: &'static str,             // the service part of its actions
    pub protocols: &'static [Protocol],
    pub target_prefixes: &'static [&'static str],   // for Json
    pub cbor_name: Option<&'static str>,
    pub global_host: Option<&'static str>,     // "iam.amazonaws.com"; signed for us-east-1
    pub global: bool,                  // no endpoint of any region; false for health, s3, sdb and sts
    pub bearer: bool,                  // takes a token, not a signature: refused
}
pub struct Operation {
    pub name: &'static str,
    pub routes: &'static [(&'static str, &'static str)],  // method and template, for REST
    pub actions: &'static [Action],    // empty: the Service Reference gives none
    pub target_prefixes: &'static [&'static str],  // set only where the name has several entries
    pub form: bool,                    // has routes, and a query API of the prefix has it too
    pub sensitive_output: bool,        // botocore marks something in its answer as sensitive
    pub unsigned: bool,                // botocore says that it needs no signature
}
pub struct Action { pub name: &'static str, pub write: bool, pub list: bool, pub permissions: bool, pub tagging: bool }
pub fn service(prefix: &str) -> Option<&'static Service>;
pub fn service_of_host(host: &str) -> Option<&'static Service>;   // global hosts
// Several entries where the APIs of one prefix need different actions for a name.
pub fn operations(service: &Service, name: &str) -> &'static [Operation];
pub fn routes(service: &Service) -> impl Iterator<Item = &'static Operation>;
```

### Task 1: The generator

- [ ] Write `scripts/aws-catalog.py` after `scripts/cloudflare-catalog.py`: constants for the botocore release tag, the SHA-256 of its source archive, and the SHA-256 of a tar of the Service Reference files fetched on a named date. It takes both local paths, checks the digests, and writes `catalog.tsv` sorted, one service line then its operation lines. An operation of botocore without an entry in the Service Reference gets no actions. A service of the reference that botocore lacks is skipped and counted on stderr.
- [ ] Add its own test (`scripts/test_aws_catalog.py`, run in the gate group that runs `test_migrate_postgres.py`): from two small fixture inputs it writes an exact expected file, covering one service of each protocol, an operation with a conditional action, and one with no reference entry.
- [ ] Generate the file. In the pull request, state its size and the counts: services, operations, operations without actions.

### Task 2: Reading it

- [ ] Write tests in `aws/tests.rs` against the real file: `ec2_describe_instances_needs_one_action`; `ec2_run_instances_lists_pass_role` (`iam:PassRole` is among its actions); `iam_is_global` (`service_of_host("iam.amazonaws.com")` is `iam`, signed as `iam`); `dynamodb_has_its_target_prefix` (`DynamoDB_20120810`); `every_line_parses` (the whole file loads, no service prefix twice); `the_file_is_sorted`.
- [ ] Implement the reader: parsed once into static tables behind a `LazyLock`. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 5: What an AWS call is, and what the owner is told (bead `warden-rrq.3.11`)

**Files:**
- Create: `crates/broker/src/operation/aws.rs`, `crates/broker/src/operation/aws/wire.rs` (the operation per protocol), `aws/routes.rs` (method and template matching), `aws/danger.rs` with `aws/danger.tsv` (the curated list), `aws/words.rs`, `aws/tests.rs`, `fuzz/fuzz_targets/aws_classify.rs`
- Modify: `crates/proto/src/operation.rs` (`Provider::Aws`), `crates/broker/src/operation/permission.rs` (`Action::Aws`), `crates/broker/src/operation.rs`, `crates/broker/src/approval/words.rs`, `crates/broker/src/approval/pages/operation_details.rs`, `operation_rule.rs`, `crates/broker/src/approver/display/launch.rs`, `crates/broker/src/requests/automatic/operation.rs`, `fuzz/Cargo.toml`
- Test: `aws/tests.rs`, `crates/broker/src/approval/pages/tests/` (a new `aws_page.rs`), `scripts/screenshot_pages.py` fixtures

**Interfaces, produced:**

```rust
// crates/proto/src/operation.rs
Provider::Aws { account: String, role: String, region: String }   // name() == "AWS"

// crates/broker/src/operation/permission.rs
Action::Aws { service: String, operation: String }
// For an operation that the catalog lacks: operation is the wire name, or "METHOD /exact/path?a&b" with the
// sorted names of the query's fields.

// crates/broker/src/operation/aws.rs
pub(crate) enum Narrowing { Actions(Vec<&'static str>), WholeRole(Whole) }
pub(crate) enum Whole { Unknown, NoActions, TooLarge, Listed }
pub(crate) struct Classification {
    pub provider: Provider, pub permission: Permission, pub authority: Digest, pub output: Digest,
    pub effects: String, pub disclosure: &'static str,
    pub service: &'static catalog::Service, pub region: String, pub narrowing: Narrowing,
}
/// # Errors
/// The words for a call that warden does not send, said to the agent.
pub(crate) fn classify(request: Request<'_>, target: &AwsTarget) -> Result<Classification, String>;
/// The session policy of `narrowing`, or None for the whole role.
pub(crate) fn policy(narrowing: &Narrowing) -> Option<PolicyDocument>;
```

### Task 1: The host, the operation, the refusals

- [ ] Write tests, one per line, in `aws/tests.rs`:
  - `a_regional_host_names_service_and_region`; `a_region_outside_the_target_is_refused` (words: `the target build may not call eu-north-1: its regions are eu-west-1`); `an_unknown_prefix_is_refused` (`warden does not know the AWS service at foo.eu-west-1.amazonaws.com`); `a_bucket_in_the_host_is_refused` (words say to use the path form); `a_dualstack_or_fips_host_is_refused`.
  - `query_reads_action_from_the_form`; `two_action_fields_are_refused`; `an_action_in_the_query_string_is_read_for_get`; `json_reads_the_target_header`; `a_target_for_another_prefix_is_refused`; `cbor_reads_the_path`; `rest_matches_method_and_template`; `rest_prefers_the_longest_literal_match`; `a_json_request_without_a_target_is_refused`.
  - `the_tools_own_scope_must_agree` (an `Authorization` scope naming `us-east-1/ec2` on a call to `ec2.eu-west-1` is refused, naming both). The launcher sends the scope it read as the headers `x-warden-aws-region` and `x-warden-aws-service`, which the classifier consumes and which are not signed or forwarded.
  - `an_unknown_operation_of_a_known_service_is_whole_role_unknown`, with `Action::Aws.operation` equal to the wire name; for REST, `"GET /2015-03-31/unlisted"`.
- [ ] Run: fail. Implement `wire.rs` and `routes.rs`. Run: pass. Commit.

### Task 2: Narrowing and danger

- [ ] Write: `a_known_operation_is_narrowed_to_its_actions`; `the_policy_allows_and_denies` (canonical text equals `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances"],"Resource":"*"},{"Effect":"Deny","NotAction":["ec2:DescribeInstances"],"Resource":"*"}]}` in `PolicyDocument`'s canonical order); `no_actions_is_whole_role`; `a_policy_over_1800_is_whole_role_too_large` (a synthetic operation with enough actions); `an_operation_the_target_lists_is_whole_role_listed`.
- [ ] Write danger tests: `get_secret_value_returns_a_secret`; `send_command_runs_code`; `put_role_policy_is_permissions`; `terminate_instances_is_a_deleting_change`; `describe_instances_is_read_only`; `an_operation_in_two_groups_has_both`; `every_line_of_the_curated_list_names_a_catalog_operation` (a stale line fails the build).
- [ ] Implement `danger.rs`: groups in the spec's order; "deletes" is an operation name starting with `Delete`, `Terminate`, `Remove`, `Deregister` or `Purge`, or with the word `Delete` after `Start…` or `And`. An operation that the catalog marks with `sensitive_output` returns a secret, whatever the curated file says. The curated file has `service:Operation<TAB>group<TAB>reason`. Run: pass. Commit.

### Task 3: Words, pages, rules

- A read is never worded as harmless: it returns data from the account to the session. Neither AWS's `sensitive` marks nor the curated list is complete. Test the words of a call that is only in the group `read`.
- [ ] Write page tests in `aws_page.rs` after `tailscale_page.rs`: the page names account, role, region, service and operation, lists the allowed actions, shows the request's fields; a whole-role call shows `AWS limits this call only by the role warden-build` in the strongest warning; a rule page says `any ec2:StopInstances call in eu-west-1, on anything the role warden-build can reach`.
- [ ] Write rule tests in `requests/automatic/`: a rule for `ec2:DescribeInstances` in `eu-west-1` does not match `eu-central-1`, another role or `ec2:DescribeImages`; a rule for an unknown operation matches only that wire name.
- [ ] Implement the words and pages. Add fixtures to `scripts/screenshot_pages.py` and attach the screenshots. Add the fuzz target (`classify` on arbitrary host, method, path, headers and body never panics) and its seeds. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 6: Sending a call (bead `warden-rrq.3.12`)

**Files:**
- Create: `crates/broker/src/operation/aws/send.rs`, `crates/broker/tests/it/aws.rs`
- Modify: `crates/broker/src/api/launch/operation/provider.rs` (`Policy::aws`, `destination`, `send`), `crates/broker/src/api/launch.rs` (the origin `https://amazonaws.com`), `crates/broker/src/policy/` (launcher enrolment for the origin), `crates/broker/src/api/offers.rs`, `crates/broker/src/audit/event.rs`, `docs/proxy-operation.md`, `docs/postgres.md`, `docs/threat-model.md`, `docs/assurance-case.md`
- Test: `crates/broker/tests/it/aws.rs`

**Interfaces:**
- Consumes: `login`, `Names`, `Session` (Part 3); `classify`, `policy`, `Narrowing` (Part 5); `Sent<Reply>`, `Guard` (existing); `upstream::aws::signed` (existing).
- Produces: `pub(crate) async fn execute(guard: Guard<'_>, request: Request<'_>) -> Sent<Reply>` in `operation/aws/send.rs`, and `crate::policy::aws::ORIGIN: &str = "https://amazonaws.com"`.

### Task 1: A call through the launch route

- [ ] Write `an_approved_call_is_sent_once_with_a_narrowed_credential`: enrol a launcher for target `build`, propose `POST https://ec2.eu-west-1.amazonaws.com/` with `Action=DescribeInstances`, approve it; assert the fake saw one login with the Part 5 policy and source identity `warden-<request id>`, one service call signed for `eu-west-1/ec2` with that credential, no `x-warden-aws-*` header, and that the launcher got the fake's body and status.
- [ ] Write `a_global_service_is_signed_for_us_east_1` (`iam.amazonaws.com`, login at `sts.us-east-1.amazonaws.com`).
- [ ] Write `a_whole_role_call_logs_in_without_a_policy`.
- [ ] Write `a_refused_login_reads_as_not_sent` (403: `Sent::Never(Some(403))`, History says `Not sent: AWS refused warden's own login (403).`, no service call) and `a_bad_credential_reads_as_not_sent_without_a_status`.
- [ ] Write `the_target_changed_since_approval_is_refused`: change `regions` after approval; the call is not sent.
- [ ] Run: fail. Implement `execute`, `Policy::aws` and the `Provider::Aws` arms. Run: pass. Commit.

### Task 2: Answers and endings

- [ ] Write `answer_headers_follow_the_rule`: the fake answers with `x-amz-version-id`, `x-amzn-requestid`, `Last-Modified`, `Content-Range`, `Set-Cookie` and `Server`; the launcher gets the first four and not the last two.
- [ ] Write `an_answer_that_echoes_the_token_stops_the_exchange` and `...the_secret_key...`.
- [ ] Write `a_service_error_is_an_answer` (a 403 `UnauthorizedOperation` from the service is `Sent::Answered`, returned whole) and `a_lost_connection_after_sending_is_unknown`.
- [ ] Write `a_rule_gives_each_call_its_own_login` (two calls under one rule: two logins, two source identities).
- [ ] Implement. Audit entries name the account, role, region, service, operation and the kind of narrowing, never the policy's credential. Update the docs listed. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 7: The launcher and the commands (bead `warden-rrq.3.13`)

**Files:**
- Create: `crates/cli/src/launch/aws.rs` (environment, config file, the request's headers), `crates/cli/src/needs/aws.rs`
- Modify: `crates/cli/src/launch.rs` (tool arguments, the sandbox's read access to the tool's folder), `crates/cli/src/launch/provider.rs`, `crates/cli/src/launch/supervisor/http.rs`, `crates/cli/src/needs.rs`, `crates/cli/src/request/permission.rs`, `crates/cli/src/guidance.rs` (prime), `docs/agent-usage.md`, `docs/aws.md`, `docs/configuration.md`, `docs/agent-instructions.md`
- Test: unit tests beside each, `crates/cli/tests/it/e2e_launch.rs` (a new module `e2e_launch_aws.rs` if the file would pass 800 lines)

**Interfaces, produced:**

```toml
# launch.toml: a tool is a path, or a table with fixed leading arguments
[tools]
curl = "/usr/bin/curl"
aws = { path = "/opt/aws-cli/aws", args = ["--cli-read-timeout", "0"] }
```

**What Part 1 found, binding here** (the spec's "Tested on 2026-12-31, without an AWS account" has the evidence, and "What the session does" the rule):

- The launcher exits nonzero whenever a call of the launch ended as a caller timeout, whatever the tool's exit status. Test `a_caller_timeout_fails_the_launch_even_when_the_tool_exits_zero`.
- A session's own `--cli-read-timeout` wins over the fixed one and is not refused.
- The sandbox for `aws`: read of the installation folder, `file-read-metadata` on each folder above it, read of the generated config file by name. Nothing wider.
- `supervisor/http.rs` accepts `Transfer-Encoding: chunked` for an AWS launch, undoes it and the `aws-chunked` trailer, and answers `Expect: 100-continue`. Test with the framing the spec records.
- The answer to a `HEAD` carries the real `Content-Length` (Part 6 on the broker's side, here on the launcher's).
- `docs/aws.md` says: one `aws s3 cp` is several calls; an upload over 1 MiB is refused; a command that writes to a path fails after its call was sent; `AWS_MAX_ATTEMPTS=1` is required.
- A global host (IAM, Route 53, CloudFront) is signed for `us-east-1`; CloudWatch is `monitoring`.

### Task 1: The tool's environment and arguments

- [ ] The target of an AWS launch (spec, "Which target"; bead `warden-rrq.3.18`). Write `the_profile_names_the_target` (`--profile build` and `AWS_PROFILE=build`, each alone), `the_only_aws_target_needs_no_name`, `several_targets_and_no_name_exits_64_naming_them`, `an_unknown_profile_exits_64_naming_the_targets`, `a_profile_that_differs_from_the_target_flag_exits_64`, and `the_profile_does_not_reach_the_tool` (neither the flag nor the variable). Then implement.
- [ ] Plain `aws` (spec, "Plain `aws`"). Write `started_under_a_tools_name_it_launches_that_tool` (a link named `aws` to the test binary, `WARDEN_GOAL` set: the launch is that of `warden launch --goal … -- aws …`), `without_a_goal_it_exits_64_naming_the_variable`, `a_name_that_is_no_enrolled_tool_is_refused`, and the tests of `warden setup launch-links <folder>`: one link per enrolled tool, an existing file that is not such a link is left alone and reported. Then implement, and document both in `docs/agent-usage.md` and `docs/aws.md`.

- [ ] Write `the_aws_environment_is_complete_and_nothing_else`: exactly the variables of the spec's "What the session does", `AWS_CONFIG_FILE` naming a file the launcher wrote next to the certificate whose content is pinned in the test, `AWS_SHARED_CREDENTIALS_FILE=/dev/null`, and none of the launcher's own environment.
- [ ] Write `fixed_arguments_come_first` (`aws --cli-read-timeout 0 ec2 describe-instances`) and `a_tool_as_a_plain_path_still_parses`.
- [ ] Implement, with the sandbox change that Part 1, Task 2 found necessary and nothing wider. Commit.

### Task 2: What the launcher does with a request

- [ ] Write `the_signature_is_read_then_removed`: a request with `Authorization: AWS4-HMAC-SHA256 Credential=warden-placeholder/20261230/eu-west-1/ec2/aws4_request, …` reaches the broker without `Authorization`, `X-Amz-Date`, `X-Amz-Security-Token`, `X-Amz-Content-Sha256`, and with `x-warden-aws-region: eu-west-1`, `x-warden-aws-service: ec2`.
- [ ] Write `a_request_without_a_signature_is_refused_locally` and `a_presigned_query_is_refused_locally` (any `X-Amz-` query parameter).
- [ ] Write `a_chunked_upload_is_undone_or_refused`, with the exact framing that Part 1 recorded.
- [ ] Write the end-to-end test: a fake `aws` binary (a test program that makes the CLI's recorded request through the proxy) against the test broker and `FakeAws`; the call is approved and its answer printed.
- [ ] Implement. Commit.

### Task 3: Asking ahead, and the guide

- [ ] Write tests for `warden check aws build ec2:DescribeInstances --region eu-west-1 --for 8h` and `warden request aws …`: the permission sent is `Action::Aws { service: "ec2", operation: "DescribeInstances" }` with the target's provider; an operation that the catalog lacks is accepted and the output says it would be sent with the whole role; a region outside the target exits 64 naming the regions.
- [ ] Write the `warden prime` and `warden list` tests: the target, its regions and the two command forms appear.
- [ ] Implement, update the docs. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 8: S3 through the path form (bead `warden-rrq.3.14`)

S3 is the one service whose operations differ by query string and headers, not by path alone.

**Files:**
- Create: `crates/broker/src/operation/aws/s3.rs`
- Modify: `crates/broker/src/operation/aws/routes.rs`, `scripts/aws-catalog.py` (S3's query-string discriminators), `crates/proto/src/aws/catalog.tsv`, `docs/aws.md`
- Test: `crates/broker/src/operation/aws/tests.rs` (a module `s3`), `crates/broker/tests/it/aws.rs`

- [ ] Write: `get_object_and_get_object_acl_differ_by_query` (`GET /bucket/key` against `GET /bucket/key?acl`); `list_objects_v2_needs_list_bucket` (`GET /bucket?list-type=2` is `s3:ListBucket`); `copy_object_is_told_by_its_header` (`x-amz-copy-source`); `a_key_with_slashes_and_escapes_is_one_key`; `an_upload_of_1_mib_and_one_byte_is_refused_naming_the_limit`; `a_multipart_upload_is_three_operations`.
- [ ] Write the integration test: `aws s3 cp - s3://bucket/key` as recorded in Part 1, through the launch route, lands in the fake with the body's SHA-256 signed.
- [ ] Implement. `scripts/gate.sh`. Commit, push, pull request.

---

## Part 9: Rehearse against the real account, release, upgrade (bead `warden-rrq.3.15`)

- [ ] On a broker built from `main`, with the test role of Part 1: `warden launch --target live-test -- aws ec2 describe-regions`, approved once; the same under a saved rule; a write the role lacks (AWS's own refusal comes back whole); an operation narrowed away by the session policy does not exist to test from the CLI, so run `scripts/aws-live-test.py` once more against the released code's policy shape.
- [ ] Check CloudTrail for the session name and source identity of those calls.
- [ ] Finish `docs/aws.md`, the README, `docs/design.md`, `docs/roadmap.md`, `docs/interfaces.md`, `docs/security-assessment.md` with its date.
- [ ] Release by `docs/releasing.md` (the owner's phone approval of the release grant), upgrade the running broker as `docs/deployment.md#upgrades` says, `warden-server doctor` and `warden status` clean.
- [ ] The owner's setup for real use: the identity provider and one role in the real account, the target item with its regions, the launcher's enrolment for the origin `https://amazonaws.com`, `aws` in `launch.toml`. Then delete the `warden:aws` item and its IAM user, and remove the long-lived login from `~/.aws`.
- [ ] Update `rules/warden.md` in dotfiles with the AWS line, and file the bead for the later mode that hands a session a credential.
