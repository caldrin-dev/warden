# One Approval Path Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Nomad operations become ordinary warden requests with the ordinary rules, requests wait 30 minutes, and the second system is deleted.

**Architecture:** `requests` holds every decision. `proxy_operations` keeps only what single use needs, and gets its row from the approval's transaction. Request bytes stay in the in-memory `Reviews`, keyed by request ID. Rules for operations are a new `RuleTarget` in the existing engine.

**Tech Stack:** Rust 2024, axum, sqlx on PostgreSQL, maud, WebAuthn, plain JavaScript.

**Spec:** `docs/superpowers/specs/2026-12-26-one-approval-path-design.md` (approved). It wins over this plan.

## Global Constraints

- Warden informs and enforces. Never refuse, hide or cap a choice because it seems unwise. Refuse only what warden cannot identify, show truthfully or enforce, and say so.
- No query value, header value or body byte of an operation in the database, logs, audit log or notification.
- A change that gives access commits in one transaction with its audit entries; what a passkey approves goes through the enrolled-passkey check in that transaction (`Assertion::begin_recorded` / `still_enrolled`).
- A consumed operation is never sent again. Unreadable or ambiguous state refuses.
- One new migration, `crates/broker/postgres/0010_one_approval_path.sql`, extended by each task until released. Never edit 0001–0009. Register it where `store.rs`, `scripts/migrate_postgres.py`, `docs/postgres.md` and `docs/upgrading.md` list migrations.
- Delete what the change makes unused in the same commit: functions, routes, columns, CSS, JavaScript, fixtures, tests, docs. No compatibility shim except those named here.
- Files stay under about 800 lines: split by responsibility in the same change.
- Clippy `all`+`pedantic` denied; no `unwrap`/`expect`/`panic` outside tests; no `#[allow]`.
- Public repository: generic names only. No AI attribution. Commit with `git commit -s`.
- Tests: `~/.claude/rules/testing.md`. Wait on conditions, never sleep. While iterating run only the affected crate's tests.
- Update docs and `CHANGELOG.md` (`## [Unreleased]`) with the behaviour they describe.
- Pages follow `docs/design-language.md`.

## Branches

Stacked, one per bead, each its own worktree and pull request. Nothing merges until 0.36.0 is published.

| PR | Bead | Tasks |
|---|---|---|
| A | `warden-49bn.6` | 1, 2 |
| B | `warden-49bn.1` | 3, 4, 5 |
| C | `warden-49bn.2` | 6, 7 |
| D | `warden-49bn.3` | 8 |
| E | `warden-49bn.4` | 9 |
| F | `warden-49bn.5` | 10, 11, 12, 13 |

## Review Focus

1. The owner approves in the same second as the agent disappears: exactly one wins, and the page says which. (Task 1)
2. The broker restarts while requests wait: ordinary ones survive, operations end as cancelled with the reason. (Tasks 1, 3)
3. An approval arrives 25 minutes after the operation was proposed: the call is still sent, within five minutes of the approval. (Task 5)
4. The same action arrives for another job, or a job whose body names another namespace than its query: the rule does not match. (Task 6)
5. An operation path or job name with control characters, bidirectional marks or HTML: Pending, the page, History and Access show it escaped. (Task 4)

---

### Task 1: A request waits a configurable time and ends when nobody listens (broker)

**Files:**
- Create: `crates/broker/src/requests/listening.rs`, `crates/broker/postgres/0010_one_approval_path.sql`
- Modify: `crates/broker/src/config.rs`, `requests.rs`, `requests/{create,insert,limits,expiry,decide,history}.rs`, `requests/automatic/issue.rs`, `audit/event.rs`, `main/startup.rs`, `approval/pages/{history,pending}.rs`, `crates/proto/src/lib.rs`
- Test: `crates/broker/tests/it/requests/listening.rs`, `crates/broker/src/config` tests

**Interfaces — Produces:**
- `Requests::with_pending_secs(self, secs: u32) -> Self`; `pub const DEFAULT_PENDING_SECS: u32 = 1800`; `pub const MAX_PENDING_SECS: u32 = 86_400`
- `CreatedResponse.expires_at: Option<i64>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`)
- `listening::Listening` on `Requests`, with `Requests::listen(&self, id: &Id) -> Result<ListenGuard, RequestError>` (counts one waiter until dropped) and `Requests::cancel_unheard(&self) -> Result<usize, RequestError>`
- `pub const UNHEARD_AFTER: Duration = Duration::from_secs(120)`; `Requests::with_unheard_after(self, Duration)` for tests
- `AuditEvent::RequestUnheard { id: Id }`

**Decisions:**
- `WARDEN_REQUEST_PENDING_SECS`: default 1800, 60 to 86400, refused outside like its neighbours.
- Queries that bound pending rows by `created_at > now - PENDING_TTL_SECS` use `MAX_PENDING_SECS`, so rows made under a longer setting still count. `expires_at` decides.
- `requests.listened BOOLEAN NOT NULL DEFAULT false`, set once by the first long poll (`wait` > 0). At start, every pending row with `listened` is given a fresh period.
- The time since the last waiter is measured with `tokio::time::Instant`, so a wall-clock step cancels nothing. Several waiters count; the last to leave starts the period.
- `sweep_loop` calls `cancel_unheard` each tick. It sets `status='cancelled'`, `error='the agent stopped waiting'`, `decided_at`, only `WHERE status='pending'`, commits as other endings do (`commit_ending`), and publishes the ID. A request whose waiter returned between the scan and the update is not cancelled: hold the `Listening` lock's decision for that ID across the update.
- History and an open approval page show the reason; the agent sees plain `cancelled`.

- [ ] **Step 1: Write failing tests**
  - `waits_as_long_as_configured`: with 1800, pending at +1799 s and expired at +1800 s; `expires_at` in the create response equals `created_at + 1800`.
  - `ends_when_the_last_listener_leaves`: two waiters; one leaves: still pending past the period; the second leaves: `cancelled` after it, audit has `RequestUnheard`, the History reason reads "the agent stopped waiting".
  - `a_returning_listener_keeps_it`, `a_plain_status_read_does_not_keep_it`, `never_listened_waits_until_its_deadline` as rows of one table.
  - `restart_begins_the_period_again`: a second `Requests` over the same database does not cancel at once, and does after the period.
  - `approval_and_abandonment_have_one_winner`: run both concurrently 20 times; the status is `approved` with a grant or `cancelled` without one.
  - Config table: `59` and `86401` refused, `60` and `86400` accepted, unset gives 1800.
- [ ] **Step 2:** `cargo nextest run -p warden-broker -E 'test(/listening|pending_secs/)'`: FAIL.
- [ ] **Step 3:** Implement the above.
- [ ] **Step 4:** Run the same, then `cargo nextest run -p warden-broker`: PASS.
- [ ] **Step 5:** Update `docs/{configuration,agent-protocol,threat-model,security-assessment,notifications,upgrading}.md`, README. The threat model today argues that polling must not end requests ("a network blip cost the owner's decision"): replace it with the new rule and what remains.
- [ ] **Step 6:** Commit: `End requests nobody waits for, and let them wait 30 minutes (warden-49bn.6)`

### Task 2: The CLI waits until the broker's expiry

**Files:** Modify `crates/cli/src/request.rs`, `guidance.rs`, `recover.rs`, `request/github.rs`, `prime` text, `docs/agent-usage.md`, `plugins/warden` text if it names a time. Test: `crates/cli/src/request/tests.rs`, `crates/cli/tests/it/e2e_exit_codes.rs`.

**Interfaces — Consumes:** `CreatedResponse.expires_at`.

**Decisions:** the deadline is `expires_at - now + 60 s`. A broker that sends none is older: use 11 minutes. `DECISION_TIMEOUT` and `PENDING_EXPIRY_SECS` go; one `OLD_BROKER_PENDING_SECS: i64 = 600` remains for that case. No text states a fixed time where the expiry is known. When the CLI gives up or is interrupted, the message says that the broker cancels an unattended request after two minutes.

- [ ] **Step 1:** Failing tests: `deadline_follows_the_brokers_expiry` (expiry in 1800 s gives 1860 s; absent gives 660 s); e2e `killed_client_ends_its_request` with a short `with_unheard_after`.
- [ ] **Step 2:** Run: FAIL. **Step 3:** Implement. **Step 4:** `cargo nextest run -p warden-cli`: PASS.
- [ ] **Step 5:** Commit: `Wait as long as the broker does (warden-49bn.6)`

### Task 3: An operation is a request (broker state)

**Files:**
- Modify: `crates/proto/src/{lib,operation,launch}.rs`, `crates/broker/src/operation.rs`, `operation/dispatch.rs`, `api/launch/operation.rs`, `api/launch/operation/workflow.rs`, `requests/{create,insert,limits,decide,expiry,pending,history}.rs`, `approval/{mod,decision,pending}.rs`, `approval/pages/approve.rs`, `api.rs`, migration 0010
- Create: `crates/broker/src/api/launch/reviews.rs` (`Review`, `Reviews`), `crates/broker/src/requests/operation.rs`
- Delete: `crates/broker/src/operation/rules.rs`, `api/launch/operation/repeat.rs` and the variable run digest in `workflow.rs`, `approval/operation.rs`, `approval/pages/operation.rs`, their routes, JavaScript, fixtures and tests, `ring_operation`, `reserve_review`
- Test: `crates/broker/tests/it/native/nomad/exchange/launch/*`, `crates/broker/tests/it/requests/kinds.rs`

**Interfaces — Produces:**
- `Access::Operation(OperationAccess)`, serde kind `operation`, with `provider, target, repository, project, transport, method, path, effects, digest, generation, deployment: bool`; `path` never holds a query
- `Requests::create_operation(&self, agent: &AgentName, access: OperationAccess, goal: &Goal, review: Review) -> Result<CreatedResponse, RequestError>`
- `Reviews::{insert(&self, id: &Id, Review), get(&self, id: &Id) -> Option<Arc<Review>>, end(&self, id: &Id)}`
- `Ledger::approve_in(self, tx: &mut Tx, request: &Id, review: &Review, passkey_id: &str) -> Result<(), Error>`

**Migration:** delete all rows of `proxy_operations`; drop `rule_id`, table `proxy_rules`, `automatic_checks.proxy_operation` and `proxy_deadline`; phases become `approved, consumed, completed, revoked`; add `request_id TEXT REFERENCES requests(id)`, null only when `parent` is set (CHECK), unique when set; `live_until BIGINT NOT NULL`.

**Decisions:**
- `CreateRequest.window` is `M15` for operations and is never shown.
- `POST /v1/requests` refuses the kind with "an operation is created by `warden launch`".
- `dedupe_key` is `{agent}|operation|{operation id}`. The place among new requests is taken before the backend is read, as for other kinds.
- Launch status answers from `requests.status` until approved, then from the ledger. The wire statuses are unchanged.
- Closing a launch, in one transaction: cancel its pending requests, revoke its ledger rows, add the tombstone. `POST /v1/requests/{id}/cancel` and launch cancel both work.
- At start, before serving: cancel every pending operation request with the reason `the broker restarted`.
- `GET /v1/requests` leaves operations out unless the query says `operations=true`.
- Derived deployment steps stay ledger children with a null `request_id`.
- "Always approve…" is not offered for operations until Task 6.

- [ ] **Step 1: Failing tests**
  - `every_kind_is_an_ordinary_request`: one table over all `Access` kinds: in Pending, in History, link replaceable by **Review**, deniable, expirable, cancellable by the agent, and notified once.
  - `stores_nothing_of_the_call`: an operation with marker strings in its query, a header and its body; dump every table, the audit entries and the notification: no marker.
  - `one_decision_wins`: approve against close, deny, expiry, unheard and cancel.
  - `restart_cancels_waiting_operations`; `an_approval_is_sent_once` (two concurrent executes); `closing_a_launch_cancels_its_requests`.
  - `a_waiting_operation_counts_once`: with 5 pending allowed, the fifth is accepted, the sixth refused, and denying one frees a place at once.
  - `older_clients_do_not_see_operations` in the list.
- [ ] **Step 2:** Run them: FAIL. **Step 3:** Implement. **Step 4:** `cargo nextest run -p warden-broker -p warden-broker-proto -p warden-cli`: PASS.
- [ ] **Step 5:** `rg -n 'proxy_rules|proxy-rules|/operation/|ring_operation|reserve_review|proxy_deadline' crates scripts` prints only old migrations.
- [ ] **Step 6:** Commit: `Store Nomad operations as requests (warden-49bn.1)`

### Task 4: Pages for operations

**Files:** Modify `crates/broker/src/approval/pages/{approve,pending,history,grants}.rs`, `approval/{pending,mod}.rs`, `approval/warden.js`, CSS, `scripts/screenshot_pages.py`, `scripts/check-grants-live.py`, page fixtures. Create `approval/pages/operation_details.rs`.

**Interfaces — Consumes:** Task 3's types. **Produces:** `requests::ActiveOperation { request: Id, agent, access: OperationAccess, state: Running | Ready, live_until: i64 }`, `Requests::active_operations()`; route `POST /requests/{id}/revoke` for one operation.

**Decisions:** the approve page shows, in order: agent and goal, the call, effects, what the agent gets back, escaped headers and body under **Technical details**. In place of a duration: "One call", or "One deployment, up to 5 minutes from approval". Access has these entries among the others, with **Revoke**, and says that what was already sent may still take effect. History shows sent, completed or outcome unknown, and the number of deployment reads. Live refresh treats them like other rows.

- [ ] **Step 1:** Failing tests: page tests for each fact above; `hostile_text_is_escaped` for path, job and repository with `<script>`, U+202E and a newline on all four pages; revoke stops a running operation and its deployment's remaining steps.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** `cargo nextest run -p warden-broker`: PASS; `scripts/playwright-run.sh scripts/check-grants-live.py <out>` passes.
- [ ] **Step 5:** `scripts/screenshot-pages.sh <out>` at the template's sizes, light and dark; look at each changed page. Remove CSS and JavaScript no page uses.
- [ ] **Step 6:** Commit: `Show Nomad operations on the ordinary pages (warden-49bn.1)`

### Task 5: Time for operations

**Files:** Modify `crates/proto/src/launch.rs`, `crates/broker/src/api/launch.rs`, `api/launch/operation.rs`, `operation.rs`, `operation/dispatch.rs`, `api/launch/operation/{streaming,workflow}.rs`, `crates/cli/src/launch/{broker,supervisor}.rs`, `supervisor/http/transfer.rs`, `docs/proxy-operation.md`, `docs/agent-protocol.md`, `docs/threat-model.md`.

**Interfaces — Produces:** `Register.protocol: Option<u8>` (omitted when absent; the new CLI sends `2`); `proxy_launches.protocol BIGINT NOT NULL DEFAULT 1`, part of the identity that a renewal cannot change; `pub const LAUNCH_PROTOCOL: u8 = 2`.

**Decisions:**
- Protocol 2: the request waits like any other; the envelope's `dispatch_before` and `end_before` are `requests.expires_at + 300`. An operation is live while its launch's current lease is, not while `end_before <= lease`.
- Protocol 1: the request expires at the earlier of the ordinary expiry and the lease end, and the envelope ends with the lease, so an older CLI's checks hold.
- The approval sets `live_until = min(approved_at + 300, end_before)`. Every later check, stream and deployment step ends at `live_until`, as `end_before` did.
- `/v1/launch/status` counts as listening: it calls the Task 1 register as a waiter that has just left.
- The CLI renews every 5 minutes with the same registration, retries a failed renewal every 15 s, and ends the launch when the confirmed lease ends. The whole launch is no longer limited to 15 minutes.
- The broker is upgraded before the CLI: an older broker refuses protocol 2. `docs/upgrading.md` says so, and the CLI's error names it.

- [ ] **Step 1:** Failing tests: `approved_after_25_minutes_is_sent`; `not_sent_5_minutes_after_approval`; `a_stream_ends_5_minutes_after_approval`; `a_lapsed_lease_ends_waiting_and_approved_operations`; `protocol_1_ends_with_its_lease`; `a_renewal_cannot_change_protocol`; CLI `renews_until_the_tool_exits` with injected periods.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** broker, proto and cli tests: PASS.
- [ ] **Step 5:** Commit: `Let Nomad operations wait as long as other requests (warden-49bn.1)`

### Task 6: Operations in the ordinary rules, by type of permission

**Files:** Create `crates/broker/src/operation/permission.rs`, `crates/broker/src/operation/nomad/actions.rs`. Modify `operation/nomad.rs`, `operation/nomad/routing.rs`, `crates/broker/src/requests/automatic{.rs,/scope.rs,/issue.rs,/prepare.rs,/listed.rs}`, `requests/{history,operation}.rs`, `approval/automatic.rs`, `approval/pages/{automatic,history}.rs`, `approval/warden.js`, `audit/event.rs`, migration 0010. Split `automatic.rs` if it would pass 800 lines.

**Interfaces — Produces:**
- `Permission { action: Action, resource: Option<String> }` and `Action` (provider-neutral: a stable `id`, words for the page, and `Warning`); `nomad::permission(request: Request<'_>) -> Result<Permission, Error>`, also returned in `Classification`
- `enum Warning { None, Write, Delete, Exec, Logs, Unclassified }`
- `RuleTarget::Operation(OperationScope)`; `OperationScope { target, project, repository, provider, permission: Permission, logs: bool, destination: Digest, origin, policy_revision: i64 }`; `OperationScope::slot(&self) -> String`

**Decisions:**
- A rule matches the action and the context: agent, target, namespace, region, project, repository, resource. Never the body, headers, query values, polling position or IDs.
- Nomad actions: read jobs (list), read job, plan job, deploy job, stop job, scale job, dispatch job, force a periodic run, revert job, evaluate job, read nodes, drain node, set node eligibility, read allocations, restart allocation, signal allocation, stop allocation, exec, read logs, read evaluations, read deployments, change deployment, list variables, read variable, write variable, delete variable. Resource: the job for job actions, the node for node changes, the variable path for one variable. Any other method and path is `Unclassified`, with the method and full path (no query) as its action.
- The job comes from the path and, for a registration or plan, from the body; `routing.rs` already refuses when they disagree. A purge is a different action from a stop.
- A deployment (`deploy`) and a direct registration are both "deploy job". `logs` is true only if the reviewed deployment had a log; a deployment with a log needs a rule with `logs`.
- `slot` is the SHA-256 of target, project, repository, provider, permission and `logs`. Agent and key are the engine's own columns. Lookup reads only the database. Paused, ended or `needs_review`: ordinary request.
- Destination, origin or policy revision differ: mark `needs_review`, ordinary request.
- `automatic_decisions.grant_id` becomes nullable, plus `operation TEXT REFERENCES proxy_operations(operation)`, with a CHECK for exactly one.
- Delete `Classification::repeatable`. Every operation can have a rule.
- The review page has one sentence that says what the rule allows, "{agent} can deploy any version of job {job} in namespace {namespace}", then the context, the end date, and the warning in red. Deploy: "The agent can change everything in this job: image, commands, mounts and privileges." Exec: "The agent can run any command, in any job of this namespace." No exact or variable choice, no cap, no use count.
- Pausing or removing a rule revokes its approved and running operations.

- [ ] **Step 1:** Failing tests: `permission` table over every action above, plus unknown paths, encoded names and a trailing slash; a table over read, deploy, purge, exec, log stream, node drain, variable write and unclassified: save, then the same action with other arguments is approved without a notification, then paused, enabled, edited, removed; `asks_outside_the_context` (rows: another job, namespace, region, target, repository, project, agent, action, a log the rule lacks); `a_changed_destination_needs_review` (rows: destination, origin, policy revision); `removing_a_rule_stops_its_running_call`; the rule holds no query value.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS for the broker crate. **Step 5:** Screenshots of the rule pages.
- [ ] **Step 6:** Commit: `Approve types of operations with the ordinary rules (warden-49bn.2)`

### Task 7: Review and enable reads the destination again; no fixed cap

**Files:** Modify `requests/automatic/{prepare,scope}.rs`, `requests/automatic.rs`, `approval/automatic.rs`, `approval/pages/automatic.rs`, `docs/{agent-usage,design,threat-model}.md`.

**Decisions:**
- Editing a rule in `needs_review` resolves its current destination from the backend for `Exact` and `Operation` targets. The page lists old and new values that differ. Saving writes a new version. A rule not in review keeps its destination on a limit-only edit, as today.
- A pending request may replace the rule that holds its slot, if that rule needs review.
- `cap > H1` is no longer refused. The choices are those of an ordinary approval. Default 15 minutes. Above one hour the page warns "Each automatic approval lasts longer than an hour." The provider limit still applies.
- A release rule keeps its exact facts: there is nothing to read again, so the page says that a new request is needed.

- [ ] **Step 1:** Failing tests: `review_and_enable_clears_a_changed_destination` for SSH, API and an operation: the next request is approved automatically; `replaces_a_rule_in_review_from_a_new_request`; cap table: H4 accepted, above the provider limit refused.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit: `Let a rule be reviewed again and last longer than an hour (warden-49bn.2)`

### Task 8: Limits for rule-approved calls

**Files:** Modify `requests/{daily_use,limits,operation}.rs`, `api/launch/{operation,reviews}.rs`, migration 0010, `docs/configuration.md`, `docs/threat-model.md`.

**Decisions:**
- Order: slot, daily charge, destination read. `automatic_rules` gains `use_day`, `use_count`, `use_limit_noticed_day`, charged in one statement like `take_daily_use`. The charge stays on a mismatch, and the call then takes an ordinary place.
- At the limit: refuse with a `Limited` error that says when it resets, and tell the owner once a day.
- `Reviews`: an entry drops its bytes and permits when its call completes, is refused or ends. A deployment keeps them until its last step or `live_until`. One agent holds at most 32 of the 128 places and 4 of the 16 MiB.

- [ ] **Step 1:** Failing tests: `rule_approved_calls_take_no_place` (30 calls, then an ordinary request succeeds); `daily_limit_refuses_and_tells_once`; `one_agent_cannot_fill_the_reviews`; `finished_calls_free_their_place` (200 sequential calls).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit: `Give rule-approved calls their own limit (warden-49bn.3)`

### Task 9: Say why "Always approve…" is missing

**Files:** Create `crates/broker/src/requests/automatic/eligible.rs`; modify `approval/pages/{approve,pending}.rs`, `approval/automatic.rs`.

**Interfaces — Produces:** `Requests::rule_eligibility(&self, view: &PendingView) -> Result<Eligibility, RequestError>`; `enum Eligibility { Offered, NoKey, Partial, NoPasskey }`.

**Decisions:** every page and route asks this function; other conditions go. Text: `NoKey` "This agent uses a plain token, so warden cannot tie a rule to it. Enroll it with a key to use rules."; `Partial` "A rule needs the whole request. You are approving part of it."; `NoPasskey` keeps the page's present text. If the code has another reason that warden cannot enforce, add a variant with its reason; if the reason is only caution, offer the rule with a warning.

- [ ] **Step 1:** Failing test: a table over kinds and the reasons: button or its line, never neither.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit: `Say why a request cannot be always approved (warden-49bn.4)`

### Task 10: Filtered or full response

**Files:** Modify `operation/nomad.rs`, `operation/nomad/disclosure.rs`, `operation/dispatch.rs`, `operation.rs`, `api/launch/operation/workflow.rs`, `approval/{decision,passkeys,automatic}.rs`, `approval/pages/{operation_details,automatic}.rs`, `approval/warden.js`, `requests/automatic/scope.rs`, migration 0010.

**Interfaces — Produces:** `enum Output { Filtered, Full }` (snake_case serde), `proxy_operations.output TEXT NOT NULL CHECK (output IN ('filtered','full'))`, `OperationScope.returns: Output`; approval digest `sha256("warden-operation-approval-v1\0" ‖ operation digest ‖ output)`.

**Decisions:** Filtered is preselected. Full warns "The agent gets everything Nomad returns, which can include secrets." The ceremony commits to the choice; finishing with another is refused. Full returns the body unchanged with the same response headers as today. If the broker's own token appears in the body, nothing is returned. 1 MiB stays. One choice covers a deployment's plan, registration and reads. Choosing a different output is a different rule version, not a different slot. Streams already return what the owner reviewed and have no choice.

- [ ] **Step 1:** Failing tests: variables, node list, periodic and multiregion job reads: status only with Filtered, exact body with Full; `ceremony_binds_the_output`; `token_never_returned`; a rule saved with Full returns Full, and after a change to Filtered returns Filtered.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Screenshots. **Step 6:** Commit: `Let the owner return the full response (warden-49bn.5)`

### Task 11: Deployments without fixed limits (broker)

**Files:** Modify `operation/nomad/routing.rs`, `api/launch/operation/workflow.rs`, `api/launch/operation.rs`, `docs/proxy-operation.md`.

**Decisions:** a multiregion job is accepted and its effects name every region. A deployment works in any valid namespace and region; plan, run and child reads must agree on both. Periodic and parameterized jobs: registration with status 200 and no `EvalID` ends the workflow as completed; effects say "Later runs start without approval." A job that is neither and returns no `EvalID` stays an error. Protocol 2: a call that is not a step of the running deployment becomes its own request with `deployment: None`; revoking the deployment does not touch it. Protocol 1: refused before any notification. Ambiguous routing, encoded path aliases, credentials in the request and unknown transports stay refused, with a message that names which.

- [ ] **Step 1:** Failing tests, one table each: accepted jobs and their effects; the four refusals; separate call under both protocols.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Commit: `Deploy any job the owner approves (warden-49bn.5)`

### Task 12: Deployments without fixed limits (CLI)

**Files:** Modify `crates/cli/src/launch/supervisor/{deploy,http}.rs`, `crates/cli/src/launch/broker.rs`, `docs/agent-usage.md`; test `crates/cli/tests/it/e2e_signed/launch/*`.

**Decisions:** mirror Task 11: take namespace and region from the captured requests; accept no `EvalID` only for periodic or parameterized jobs and then print "registered; Nomad starts its runs later"; send a non-step call as an ordinary operation and expect `scope.deployment == None` for it.

- [ ] **Step 1:** Failing e2e tests for a job in another namespace and region, a periodic job, and a separate read during a deployment.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** `scripts/test-nomad-management.py` against a disposable cluster, as its header says; record the result.
- [ ] **Step 6:** Commit: `Deploy to any namespace and region from the CLI (warden-49bn.5)`

### Task 13: Nothing left over

**Files:** the whole repository.

- [ ] **Step 1:** List every item in the epic's diff base (`operation*`, `api/launch*`, `approval/*`, `requests/*`, `warden.js`, CSS, `scripts/`, fixtures, docs) that no caller, page or doc uses. Check `pub` items with one use, enum variants never built, columns never read, audit events never written (old entries must still render), CSS classes and JavaScript handlers with no markup, and helpers used only by deleted tests.
- [ ] **Step 2:** Delete them. Fold duplicate tests, naming the one that stays.
- [ ] **Step 3:** Read `docs/{threat-model,security-assessment,assurance-case,design,interfaces,proxy-operation,agent-protocol,agent-usage}.md`, README and `site/index.html` against the code; fix each statement the epic made untrue.
- [ ] **Step 4:** `scripts/gate.sh`: all pass.
- [ ] **Step 5:** Commit: `Remove what one approval path no longer needs (warden-49bn.5)`

### Task 14: Asking ahead (`warden-49bn.17`, after Task 9, before Task 13)

**Files:** Create `crates/proto/src/permissions.rs`, `crates/broker/src/requests/ahead.rs`, `crates/broker/src/api/permissions.rs`, `crates/broker/src/approval/pages/set.rs`, `crates/cli/src/check.rs`. Modify migration 0010 (`requests.set_id TEXT`), `requests/{create,insert,limits,listening}.rs`, `approval/{mod,decision,passkeys}.rs`, `approval/pages/{pending,approve}.rs`, `crates/cli/src/{cli,request}.rs`, prime text, `docs/agent-{usage,protocol}.md`. Delete `docs/design/advance-approval.md` and links to it.

**Interfaces — Produces:**
- `Need { access: Access, secs: u32 }`; `Access::Permission(OperationPermission { target, project, repository, provider, action, resource, logs })`
- `Answer { Allowed { until: Option<i64> }, Pending { id }, NeedsApproval, Impossible { reason } }`, one per need, in order
- `Requests::check_needs(&self, agent, key, &[Need]) -> Result<Vec<Answer>, RequestError>`; `Requests::request_needs(...) -> Result<SetCreated, RequestError>`

**Decisions:** `check_needs` uses the same functions that decide a real request (live grants, rules with their review state, pending slot), never a copy. It covers rule-approved kinds, and reads only the database. A set is stored in one transaction and rings once. The set challenge commits to every request ID, fingerprint, destination digest, duration and choice. Approving is one transaction: all chosen or none. The set has one link; each request also has its own.

- [ ] **Step 1:** Failing tests: `check_agrees_with_the_real_request`, a table over kinds with grant, rule, paused rule, rule in review, ending too soon, pending, nothing; `check_changes_nothing` (rows, audit and notifications before and after); `a_set_rings_once_and_takes_one_place`; `approves_only_the_chosen`; `a_changed_destination_refuses_the_whole_set`; `an_approved_permission_lets_the_nomad_call_through`, and ends at its time; e2e: `warden check` exit codes, then `warden request` from a file, approve, `warden check` is 0.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS. **Step 5:** Screenshots of the set page.
- [ ] **Step 6:** Commit: `Let agents ask for permissions before they start (warden-49bn.17)`

## After the last merge

Release by `docs/releasing.md` with the owner's approval of the grant, upgrade the broker with migration 0010 (`docs/deployment.md#upgrades`), then the CLI. Check `warden-server doctor`, `warden status`, and one real Nomad read: notification, Pending, approve, History, rule, automatic approval.
