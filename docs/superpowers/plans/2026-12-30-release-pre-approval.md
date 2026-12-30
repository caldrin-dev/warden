# Release pre-approval Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The owner approves "the next N releases of this repository until this date" once with the passkey, and an ordinary `warden request release` inside those bounds is then approved by a saved rule, which rings the owner.

**Architecture:** A new request kind, asked ahead like a Nomad permission, saves an ordinary automatic rule with a new target, `RuleTarget::Releases`. An ordinary release request finds that rule, is turned into the exact release it asks for, and goes through the existing issuing transaction. The count is not stored: it is the number approved by the rule's current revision minus the grants that this revision gave.

**Tech Stack:** Rust (workspace toolchain), `serde`, `sqlx` on PostgreSQL, `maud`, `clap`, `cargo nextest`, the `testkit` fakes. No new dependency and no migration.

**Spec:** `docs/superpowers/specs/2026-12-30-release-pre-approval-design.md`. Read it first. Where two of its sentences differ, "Using the rule" and "Telling the owner" win: the notification has no changelog, and a second request for a counted release never gets a second grant from the rule.

## Global Constraints

- Fail closed: an unreadable rule, count or policy never approves; it refuses and audits.
- Secrets never leak: nothing GitHub said, no key and no stored data is quoted in an error or a log.
- No dead code, no `TODO` comments. No suppressed lint without `#[expect(…, reason = "…")]`.
- The repository is public: tests and docs use generic names only (`example-owner/example-repo`, `build-agent`, `warden.example.ts.net`).
- Clippy pedantic is denied; no `unwrap`, `expect` or `panic!` outside tests; `unreachable_pub` is denied.
- No migration is needed. Never edit a released one in `crates/broker/postgres`.
- Tests never depend on timing: use `broker.clock` and wait on conditions, never sleep.
- Commit with `git commit -s` under the configured identity, signed, with no AI attribution of any kind.
- Keep files under about 800 lines. New code goes in the new files named below, as `issue.rs`, `create.rs`, `requests.rs`, `approval/automatic.rs` and `pages/automatic.rs` have 660 to 725 lines already.
- Run one test with `bash scripts/postgres-test.sh cargo nextest run -p <crate> --all-features --locked -E 'test(<name>)'`. Crates: `warden-broker-proto`, `warden-broker`, `warden-broker-cli`. Run `scripts/gate.sh` once before each push.
- A test block below whose body is comments lists the assertions that the test must make, with their values. Write each as code before implementing.
- Matches on `Access`, `Destination` and `RuleTarget` stay exhaustive: add an arm, never a `_`.

## Review Focus

- **Two requests at once for the last release.** Exactly one gets a grant, the other waits for the owner. Pinned in Task 3, `two_requests_at_once_share_one_last_release`.
- **The policy or the count changes between review and use.** A changed signing key stops the rule for review and gives nothing; a release taken while the owner reviews an edit or a replacement refuses that save. Pinned in Task 3, `a_changed_release_key_stops_the_rule`, Task 6, `a_release_taken_during_the_review_refuses_the_edit`, and Task 8, `a_release_taken_during_the_approval_refuses_it`.
- **The same release again, after a step or after its grant ended.** The rule never gives a second grant, also after an edit made a new revision. Pinned in Task 3, `the_rule_gives_one_grant_for_a_release`, and Task 6, `an_edit_does_not_give_a_counted_release_again`.
- **The rule ends while a grant is live.** The grant is cut at the rule's end, and pause, edit and replacement end it. Pinned in Task 3, `a_grant_ends_with_the_rule`, and Task 6, `an_edit_ends_the_release_in_progress`.
- **An approver device, or a client that does not know the kind.** A device can neither approve the request nor store the rule; an older CLI's list leaves the request out. Pinned in Task 9, `a_device_cannot_approve_releases_ahead` and `a_release_rule_is_not_stored_for_a_device`, and Task 7, `a_client_that_does_not_know_the_kind_is_not_shown_it`.

## Builder decisions

| Left open by the spec | Decision | Reason |
|---|---|---|
| Protocol shape | New variant `Access::ReleasePermission { repository, count }`, wire kind `release_permission` | `Access::Permission` is a flat struct about launches; widening it would change its wire form and every Nomad path |
| Where the count lives | Derived from `automatic_decisions`: rows of the rule's current revision with `reused = 0`, without the row of the request that asked for the rule | A revision already ties each grant to what the owner approved, so there is no counter to drift and no migration |
| A decision that lost its grant ID | Still counts | Damage must not give a release back |
| Atomic use | Counted inside the transaction of `issue_automatic`, which holds `recorded_change` and the write lock | Same place where the rule is already rechecked |
| "First request of a pair" | Looked up over all revisions of the rule | Otherwise an edit would allow a second signed manifest |
| Grant kind under the rule | The candidate's target becomes `RuleTarget::Exact` for the concrete release | `live_beside`, reuse and the page of the grant then work unchanged, as installation rules do with `RuleTarget::Github` |
| Slot of the rule | `("releases:<repository in lower case>", extras_slot(None))` | No other slot has this prefix, and it gives one rule per agent and repository |
| Slot of the pending request | `<agent>\|permission\|releases\|<repository in lower case>` | Matches `asks_permission!`, so the link between request and rule and the **Asked ahead** mark work unchanged |
| Exact rule and releases rule for one request | The exact rule is tried first | It takes none of the count |
| Why no rule covered a request | Broker text in a new optional field `rule_note` | Free text can gain reasons without breaking a CLI, as `Answer::Impossible` does |
| `cap` of the rule | `Window::MAX`, never shown | The request sets the grant's length and the rule's end cuts it |
| Number in a set of permissions | Approved as asked, with its duration editable as today | The set form has no such field; the owner can lower the number on the rule |
| **Always approve…** on this request | Not offered; the page says that approving saves the rule | It would allow a rule without an end |
| Notification | Existing `spawn_notify`, whose failure path changes only pending requests | Already records `Notified` or `NotifyFailed` |

## File Structure

**New**

| File | Responsibility |
|---|---|
| `crates/broker/src/requests/automatic/releases.rs` | `ReleasesScope`, the count, whether the rule can give a release, the note for the agent, the notification, `warden check` of one release |
| `crates/broker/src/requests/automatic/release_permission.rs` | What approving the new kind saves (`ReleasePermissionTerms`), its checks and its answer ahead |
| `crates/broker/src/approval/pages/release_rule.rs` | Words and warning of the rule on every page |
| `crates/broker/src/approval/pages/tests/release_rule_page.rs` | Page fixtures, page tests, pages for screenshots |
| `crates/broker/tests/it/release/pre_approval.rs`, `pre_approval/edit.rs`, `pre_approval/ask.rs` | Broker tests, over the fake GitHub of `tests/it/release.rs` |
| `crates/cli/tests/it/e2e_release_ahead.rs` | The real binary |

**Modified, by responsibility**

| Files | Change |
|---|---|
| `crates/proto/src/release.rs`, `lib.rs`, `permissions.rs`, `request_set.rs` | `ReleaseCount`, the new kind, `rule_note` |
| `crates/broker/src/requests/automatic.rs`, `automatic/{scope,issue,prepare,prepared,standing,permission,eligible,current,listed,overlap,call}.rs` | The target, matching, editing, saving |
| `crates/broker/src/requests.rs`, `requests/{release,create,create/sets,pending,ahead,decide,history,removed_secret,app_call,call_by_rule}.rs`, `api.rs` | Policy digest, destination, slots, lists |
| `crates/broker/src/approval/{mod,checked,decision,permission,automatic,sets,words,grant}.rs`, `warden.js`, `pages.rs`, `pages/{approve,automatic,automatic/cards,rule_changes,rule_ending,pending,history,sets,call_rule}.rs` | Approval, edit and list pages |
| `crates/broker/src/approver/{display,challenge}.rs`, `approver/display/launch.rs`, `testkit/broker/approval.rs` | Devices are excluded; the binding's new field |
| `crates/cli/src/{needs,main,recover,client,guidance,request}.rs`, `request/{setup,permission,set}.rs` | `--next` and its messages |
| Docs | See Tasks 11, 14 and 15 |

## Pull requests

| PR | Tasks | Depends on | State of `main` after it |
|---|---|---|---|
| 1. Rules for the next releases (broker) | 1 to 6 | none | Releasable. Nothing can create such a rule yet, so nothing changes for a user and no `CHANGELOG.md` line is due |
| 2. Ask for releases ahead (broker, protocol, pages) | 7 to 11 | 1 | The API and pages work. Carries the threat model, security assessment and protocol docs |
| 3. `--next` in the CLI | 12 to 14 | 2 | The commands work. Carries the usage docs and `warden prime` |
| 4. Our own release rules | 15 | 3, and the release that ships 3 | Docs only |

Each has its own bead under `warden-vfsa`. A PR waits for the previous merge's `ci` run on `main`.

---

# PR 1: Rules for the next releases

### Task 1: A number of releases, and the note that no rule covered

**Files:**
- Modify: `crates/proto/src/release.rs` (after `RepoName`, about line 75), `crates/proto/src/lib.rs:379-396`, `crates/proto/src/request_set.rs` (`Requested::Waiting`)
- Modify (new field in struct literals): `crates/proto/src/words.rs:227`, `crates/proto/src/tests.rs:635`, `crates/broker/src/requests/{device_read.rs:100,261, operation.rs:281, insert.rs:345,386, create/sets.rs:399, automatic/issue.rs:432}`, `crates/broker/tests/it/requests/create.rs:461`, `crates/cli/src/{guidance.rs, request/set.rs:415, request/tests.rs:264}`, `crates/cli/tests/it/e2e_leftover_grants.rs:140`
- Test: `crates/proto/src/tests.rs`

**Interfaces, produced:**

```rust
/// How many releases the owner approves ahead: from 1 to 20.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct ReleaseCount(u8);
impl ReleaseCount {
    pub const MIN: Self;   // 1
    pub const MAX: Self;   // 20
    pub const fn get(self) -> u8;
}
// TryFrom<u8>, From<ReleaseCount> for u8, FromStr and Display (plain decimal).
// Error: ParseError::new("number of releases", "must be a whole number from 1 to 20")

// CreatedResponse and Requested::Waiting both gain:
/// Why the owner's rule for releases of this repository did not approve the request.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub rule_note: Option<String>,
```

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn a_number_of_releases_is_from_1_to_20() {
    for (text, taken) in [("0", false), ("1", true), ("20", true), ("21", false), ("-1", false), ("1.5", false), ("", false)] {
        assert_eq!(text.parse::<ReleaseCount>().is_ok(), taken, "{text}");
    }
    for (wire, taken) in [("0", false), ("1", true), ("20", true), ("21", false), ("\"2\"", false), ("256", false)] {
        assert_eq!(serde_json::from_str::<ReleaseCount>(wire).is_ok(), taken, "{wire}");
    }
}
```

Extend the `CreatedResponse` test at `crates/proto/src/tests.rs:635`: `rule_note: None` is absent from the JSON, and JSON without the field reads as `None`.

- [ ] **Step 2: Run it.** `-p warden-broker-proto -E 'test(a_number_of_releases)'`. Expected: does not compile, `ReleaseCount` not found.
- [ ] **Step 3: Implement** as above; every existing literal gets `rule_note: None`.
- [ ] **Step 4: Run** the proto tests and `cargo check --workspace --all-targets --all-features --locked`. Expected: pass.
- [ ] **Step 5: Commit** `Add a number of releases and the note of an uncovered request to the protocol`.

### Task 2: The rule target, its count and its words

**Files:**
- Create: `crates/broker/src/requests/automatic/releases.rs`, `crates/broker/src/approval/pages/release_rule.rs`, `crates/broker/src/approval/pages/tests/release_rule_page.rs`
- Modify: `crates/broker/src/requests/release.rs` (`ReleasePolicy::new`, `digest`), `automatic.rs` (`rules_where!`, `Rule`, `from_row`, `validate`, `page_fixture`), `automatic/scope.rs` (`RuleTarget`, `slot`, `is_for_calls`)
- Modify (exhaustive arms): `automatic/{listed.rs:73, overlap.rs:41,62, call.rs:409,573,623, prepare.rs, issue.rs live_beside}`, `requests/{removed_secret.rs:53, call_by_rule.rs:88}`, `approver/{display.rs:355, display/launch.rs:133,166}`, `approval/pages/{call_rule.rs:50, rule_ending.rs, rule_changes.rs:146, automatic.rs, automatic/cards.rs:68}`
- Test: unit tests in `releases.rs`; `pages/tests/release_rule_page.rs`

**Interfaces, produced:**

```rust
// automatic/scope.rs
RuleTarget::Releases(ReleasesScope)              // serde name "releases"
impl RuleTarget {
    /// Whether the rule itself limits how long each grant lasts. Not for calls, which get none,
    /// nor for releases, where the request says it.
    pub(crate) const fn limits_each_grant(&self) -> bool;
}

// automatic/releases.rs
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleasesScope {
    pub repository: RepoName,
    /// How many releases this version of the rule approves.
    pub count: ReleaseCount,
    /// [`ReleasePolicy::digest`] as the owner saw it: the signing key, the tagger, the manifest,
    /// whether the broker publishes, and the App.
    pub destination_digest: String,
    pub key_fingerprint: String,
    /// The pattern of the manifest's file name, if the repository signs one.
    pub manifest: Option<String>,
    pub publish: bool,
}
impl ReleasesScope {
    pub(super) fn new(key: &ReleaseSigningKey, app: &ReleaseAppKey, count: ReleaseCount) -> Self;
    pub(super) fn slot(&self) -> (String, String);
}
/// The slot of the rule for the releases of `repository`.
pub(super) fn slot_of(repository: &RepoName) -> (String, String);

// requests/release.rs, used by ReleasePolicy::digest, ReleasePolicy::new and ReleasesScope::new
pub(super) fn policy_digest(key: &ReleaseSigningKey, app: &ReleaseAppKey) -> String;
impl ReleaseSettings { pub(super) fn of(key: &ReleaseSigningKey, app: &ReleaseAppKey) -> Self; }

// automatic.rs
pub(crate) struct Rule { /* … */ releases_given: i64 }
impl Rule {
    /// The releases that this version of the rule can still approve; `None` for another kind.
    pub(crate) fn releases_left(&self) -> Option<u8>;
}

// approval/pages/release_rule.rs
pub(super) fn permission(agent: &AgentName, scope: &ReleasesScope, left: Option<u8>) -> Html;
pub(super) fn warning(agent: &AgentName) -> Html;
```

The count is one SQL fragment in `releases.rs`, used by `rules_where!` and by Task 3:

```rust
/// SQL for how many grants the revision `$revision` of the rule `$rule` gave. A decision that lost
/// its grant counts; the request that asked for the rule does not.
macro_rules! releases_given {
    ($rule:literal, $revision:literal) => {
        concat!(
            "(SELECT count(*) FROM automatic_decisions d JOIN requests r ON r.id = d.request_id
              WHERE d.rule_id = ", $rule, " AND d.revision = ", $revision,
            " AND d.reused = 0 AND NOT ", asks_permission!(), ")"
        )
    };
}
```

In `rules_where!`: `CASE WHEN c.repository LIKE 'releases:%' THEN <fragment for c.id, c.revision> ELSE 0 END AS releases_given`. The `CASE` matters: a rule for calls can have a million decisions.

Decisions for this task:

- `RuleScope::validate` refuses a `Releases` target without `expires_at`: `refused("a rule for releases needs an end date")`. With one, it goes with the kinds that need room for a grant (`window_at`).
- `limits_each_grant` replaces `!is_for_calls()` at `pages/automatic.rs` `duration` and `limits`, and guards the "Each automatic approval lasts longer than an hour." warning there. `is_for_calls` is false for `Releases`.
- `live_beside` never gets a `Releases` target (Task 3 makes it exact): put it in the arm that returns `Corrupt("automatic rule has the wrong kind")`. `prepare.rs` `current_target` reads the key and the App again, as Task 6 needs; write that arm here:

```rust
RuleTarget::Releases(saved) => {
    let (key, app) = self.release_keys(&saved.repository).await?;
    (
        RuleTarget::Releases(ReleasesScope::new(&key, &app, saved.count)),
        Some(CurrentSettings::Release {
            signing_key: key.fingerprint(),
            settings: ReleaseSettings::of(&key, &app),
        }),
    )
}
```

  `Requests::release_keys(&self, repository: &RepoName) -> Result<(ReleaseSigningKey, ReleaseAppKey), RequestError>` is the pair of reads that `release_policy` and `release_candidate` repeat today; both use it.
- `rule_ending.rs`: same words as for an exact release: "its release grants", " A step that already started may still take effect."
- `display/launch.rs` `rule_in_words`: "`<agent>` can make `<n>` releases of `<repository>`". It is only for lists; a device saves no such rule.
- `rule_changes.rs` `between`: compare "Releases" (old and new count), "Signing key", "Manifest file pattern" and "Publishes the draft", and note "Something else in the release key's item or the release App changed." when only `destination_digest` differs.

Words of `permission`, without a trailing agent heading (`permission` in `pages/automatic.rs` prints it):

- `h2`: "`<agent>` can release `<repository>`"
- `p`: with `left`, "`<left>` of `<count>` releases left"; without, "The next `<count>` releases" ("The next release" for 1)
- `p.detail`: "Each one: sign and create the tag, sign `<manifest pattern>`, publish the draft." Only the steps that the scope has.
- `p.detail`: "Only commits on the default branch. Key `<key_fingerprint>`."
- then `warning`, a `div.sensitive-note role="note"` like `release::unmerged_note`: strong "You will not see a release before it is made", text "Not its version, its commit or its changelog. Whatever reaches the default branch can be released by `<agent>` until this ends. A published release cannot be recalled."

- [ ] **Step 1: Write the failing tests**

In `releases.rs`:

```rust
#[test]
fn a_rule_for_releases_needs_an_end_date() {
    let mut scope = page_fixture().0.scope;
    scope.target = RuleTarget::Releases(example(2)); // example(count): a ReleasesScope with fixed text
    scope.expires_at = None;
    assert_eq!(scope.validate(0).unwrap_err().to_string(), "a rule for releases needs an end date");
    scope.expires_at = Some(3600);
    scope.validate(0).unwrap();
}

#[test]
fn the_slot_is_the_repository_whatever_its_case_and_number() {
    let mut other = example(5);
    other.repository = "Example-Owner/Example-Repo".parse().unwrap();
    assert_eq!(example(2).slot(), other.slot());
    assert_eq!(example(2).slot(), ("releases:example-owner/example-repo".to_owned(), "none".to_owned()));
}

#[test]
fn an_incomplete_scope_is_not_read() {
    // Each field but `manifest` removed in turn from the JSON of a RuleScope: decode fails.
}
```

In `release_rule_page.rs`: `the_saved_rule_says_how_many_are_left_and_warns`. A card of a rule for 3 with `releases_given: 1` contains "2 of 3 releases left", "example-owner/example-repo", "You will not see a release before it is made" and "Until ", and neither "each time" nor "lasts longer than an hour". Add the card page to a `pages()` function as `"access-release-rule"` and chain it in `pages/tests.rs` `kind_pages`.

- [ ] **Step 2: Run them.** `-p warden-broker -E 'test(/releases::|release_rule_page/)'`. Expected: does not compile.
- [ ] **Step 3: Implement** as above.
- [ ] **Step 4: Run** the same and `-E 'test(/automatic|release/)'`. Expected: pass; the exact release rule's tests are unchanged.
- [ ] **Step 5: Commit** `Add a rule target for the next releases of a repository`.

### Task 3: An ordinary release request takes one of the count

**Files:**
- Modify: `crates/broker/src/requests/automatic/issue.rs` (`Candidate`, `automatic_request:119`, `issue_for_rule:152`, `Candidate::live`), `automatic/releases.rs`, `requests/create.rs` (`Checked`, `try_automatic`, `create_authenticated`), `requests/create/sets.rs`
- Create: `crates/broker/tests/it/release/pre_approval.rs`; declare `mod pre_approval;` in `tests/it/release.rs`

**Interfaces:**
- Consumes: `ReleasesScope`, `releases_given!`, `slot_of`, `Rule::releases_left`, `rule_note`.
- Produces:

```rust
// automatic/releases.rs
/// The release that a request takes from a rule for several.
pub(super) struct Taken { slot: String, commit: CommitId, count: ReleaseCount }

/// How many releases would be left after this one, or `None` if the rule with `id` and `revision`
/// cannot give it: none is left, or a version of the rule gave a grant for the same tag and commit.
/// Counted from what is stored, in the caller's transaction.
///
/// # Errors
/// Storage failures, and [`RequestError::Corrupt`] for a decision or request that cannot be read.
pub(super) async fn left_after(conn: &mut PgConnection, id: &Id, revision: i64, taken: &Taken)
    -> Result<Option<u8>, RequestError>;

impl Requests {
    /// The enabled rule of `agent` with `key` for releases of the repository of `access`.
    pub(super) async fn releases_rule(&self, agent: &AgentName, key: &str, access: &Access)
        -> Result<Option<Rule>, RequestError>;
    /// Why the rule for releases of this repository, if there is one in any state but removed, did
    /// not approve `access`.
    pub(in crate::requests) async fn release_rule_note(&self, agent: &AgentName, key: &str,
        access: &Access, facts: &ReleaseFacts) -> Result<Option<String>, RequestError>;
}
// issue.rs: struct Candidate gains `taken: Option<Taken>`
// create.rs: struct Checked gains `rule_note: Option<String>`
```

**How it fits:**

1. `automatic_request`: exact rule first, then for `Access::Release` the `releases_rule`, filtered by `is_usable`.
2. `issue_for_rule` gets an arm `(RuleTarget::Releases(scope), Access::Release { .. }, None)`:
   - `checked.release` is absent: `Internal`. `!facts.on_default_branch`: `Ok(None)`.
   - Read the destination; if `destination.digest() != scope.destination_digest`: `mark_rule_for_review`, `Ok(None)`.
   - Then exactly what the `Exact` arm does (view, `recheck_release`, `checked_grant`). Share that code in one helper; do not copy it.
   - Set `rule.scope.target = RuleTarget::Exact(ExactScope::new(…)?)` and `candidate.taken = Some(…)`.
3. `Candidate::live`: after `live_beside` says `Vacant` and `taken` is set, `left_after(…)` returning `None` gives `Live::NeedsReview`. `live` runs before the transaction and again in it, so the count is checked with the write lock held. `Equivalent` never looks at the count.
4. `left_after` fetches the bodies of `automatic_decisions d JOIN requests r` with `d.rule_id = $1 AND d.reused = 0 AND r.dedupe_key = $2` (all revisions; `release::slot` made the key) and compares the commit of each parsed `CreateRequest`. A body that does not parse, or is no release, is `Corrupt`.
5. `try_automatic`: on `Ok(None)` for `Access::Release` with a key, set `checked.rule_note` from `release_rule_note`. `create_authenticated` puts it in the `CreatedResponse` of the request it made, `create/sets.rs` in `Requested::Waiting`.

The notes, first that applies:

| Case | Text after "the owner's rule for releases of this repository does not cover this: " |
|---|---|
| needs review, or another key | "it waits for the owner's review" |
| paused | "the owner paused it" |
| no room for a grant before its end | "it has ended" |
| off the default branch | "the commit is not on the default branch" |
| this tag and commit had a grant from it | "it gives one grant for each release, and this one had it" |
| none left | "no release is left on it" |
| otherwise | "another grant for this tag is live, and only the owner replaces it" |

**Test helper**, in `pre_approval.rs` (Task 8 replaces its body with the real approval and keeps its signature):

```rust
/// A rule for the next `count` releases of [`REPO`] by [`AGENT`] until `until`, stored as an
/// approval stores it.
pub(super) async fn pre_approve(h: &Harness, count: u8, until: i64) -> Id
```

It inserts into `automatic_rules` (`repository` `releases:example-owner/example-repo`, `extras` `none`, revision and generation 1, `enabled`) and `automatic_rule_versions` (`passkey_id` `seeded`). The scope's `key_fingerprint` is `SELECT rule_identity FROM agent_identities WHERE name = $1`. Its `destination_digest` is `ReleasePolicy::new(&key, &app, &tag).digest()`, with the key rebuilt by `ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true)` and the App as `harness_with` makes it.

- [ ] **Step 1: Write the failing tests.** All use `harness(Shape::Everything)`, `broker.add_signing_agent(AGENT, Algorithm::Ed25519)` and `create`. `ask(tag, commit)` is `TestBroker::release_request("Release", REPO, tag, commit, Window::D1)`. `DAY` is 86400.

```rust
#[tokio::test]
async fn a_rule_approves_the_next_releases_and_then_the_owner_is_asked() {
    // pre_approve(&h, 2, NOW + 7 * DAY)
    // ask("v1.2.3", HEAD) and ask("v1.2.4", PARENT): automatic == Some(Granted), rule_note == None
    // the grant of v1.2.3 equals, but for its id, what the owner's approval gives: steps tag,
    //   manifest "warden-1.2.3-SHA256SUMS", publish; not_after == NOW + DAY
    // ask("v1.2.5", HEAD): automatic == None, status Pending, rule_note ends with "no release is left on it"
    // audit "automatically_approved": 2 entries with the rule's id and revision 1
}

#[tokio::test]
async fn two_requests_at_once_share_one_last_release() {
    // pre_approve(&h, 1, …); tokio::join!(create(v1.2.3), create(v1.2.4))
    // exactly one has automatic == Some(Granted); the other is pending
    // SELECT count(*) FROM grants == 1
}

#[tokio::test]
async fn the_rule_gives_one_grant_for_a_release() {
    // count 3. v1.2.3 at HEAD: Granted. Again: Some(Reused), same grant.
    // POST /v1/release/tag succeeds, then the same request: automatic None (the steps differ), pending;
    //   deny it.
    // revoke the grant, same request: automatic None, note "… and this one had it"; deny it.
    // v1.2.4 and v1.2.5: Granted (the repeats took none of the count).
}

#[tokio::test]
async fn the_same_tag_at_another_commit_is_another_release() {
    // count 2. v1.2.3 at PARENT: Granted; revoke it. v1.2.3 at HEAD: Granted.
    // v1.2.4 at HEAD: automatic None: both were taken.
    // And while the grant at PARENT is live, v1.2.3 at HEAD waits for the owner, with the note
    //   about another grant for this tag, and takes none.
}

#[tokio::test]
async fn what_the_rule_does_not_cover_asks_the_owner() {
    // Table over (setup, note), each on a fresh harness with count 2:
    //   commit SIDE                                 -> "the commit is not on the default branch"
    //   clock set to the rule's end                 -> "it has ended"
    //   POST /automatic/{rule}/pause                -> "the owner paused it"
    //   change_agent_key, ask with the new key      -> "it waits for the owner's review"
    // each: automatic None, status Pending, the notification is the ordinary one of a request,
    //   and SELECT count(*) FROM automatic_decisions == 0
    // Another agent, and another repository: rule_note == None
}

#[tokio::test]
async fn a_changed_release_key_stops_the_rule() {
    // replace_release_keys with a new random key; ask: automatic None
    // rule state "needs_review"; audit "automatic_rule_stopped" has needs_review true
}

#[tokio::test]
async fn a_grant_ends_with_the_rule() {
    // pre_approve(&h, 1, NOW + 3 * 3600); ask with Window::D1: not_after == NOW + 3 * 3600
}

#[tokio::test]
async fn a_damaged_count_approves_nothing() {
    // count 3; v1.2.3 Granted, then revoked. UPDATE requests SET body = '{}' for its request.
    // The same request again: refused with a server error, no new grant, and an audit "error"
    //   entry with context "automatic approval".
    // Then, with the body put back and the decision's grant_id set to NULL (the grant deleted from
    //   the decision only): v1.2.4 and v1.2.5 Granted, v1.2.6 not: the lost one still counts.
}

#[tokio::test]
async fn a_set_of_releases_takes_only_what_is_left() {
    // count 1; POST the set route with v1.2.3 and v1.2.4: one "approved", one "waiting" with a rule_note
}
```

- [ ] **Step 2: Run them.** `-E 'test(/release::pre_approval/)'`. Expected: every request that should be `Granted` is pending.
- [ ] **Step 3: Implement** as above.
- [ ] **Step 4: Run** `-E 'test(/release|automatic|ahead|permission_sets/)'`. Expected: pass.
- [ ] **Step 5: Commit** `Approve an ordinary release request by a rule for the next releases`.

### Task 4: The owner is told of each release

**Files:** Modify `automatic/releases.rs`, `automatic/issue.rs` (`issue_automatic`, after `commit_recorded`); test `pre_approval.rs`.

**Interfaces, produced:**

```rust
impl Requests {
    /// Tell the owner that a rule approved `request`, after its commit. A channel that fails stops
    /// nothing: the audit log says so and the request is in History.
    pub(super) fn tell_owner_of_release(&self, request: &Id, agent: &AgentName, grant: &ReleaseGrant, left: u8);
}
```

`left` is `left_after(…)` as the transaction saw it before storing. Call it only when the decision is not `reused` and `candidate.taken` is set. The doorbell goes through `spawn_notify(vec![request.clone()], bell)`:

- title: `warden: <agent> can release <tag>`
- message: `Your rule approved <repository> <tag> at <first 7 characters of the commit>. <left> more releases are left on it.` ("1 more release is left on it.", "No release is left on it."). For a tag that is not ASCII add: `The tag has characters that can look like others.`
- url: `<public url>/history?request=<id>`

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test]
async fn the_owner_is_told_once_of_each_release() {
    // count 2. v1.2.3: broker.capture.next().await has title "warden: bot can release v1.2.3",
    //   message "Your rule approved example-owner/example-repo v1.2.3 at 0123456. 1 more release is left on it.",
    //   url path "/history" and query "request=<id>"; GET of that path and query is 200 and contains "v1.2.3"
    // The same request again (Reused). Then v1.2.4: the next doorbell is that of v1.2.4 and says
    //   "No release is left on it."; broker.capture.rung().len() == 2
}

#[tokio::test]
async fn a_failed_notification_does_not_stop_the_release() {
    // broker.capture.set_outage(true); then the request is Granted; wait for the audit entry "notify_failed" with the request's id;
    // status is still approved and the tag step succeeds.
}
```

- [ ] **Step 2: Run them.** Expected: both fail, as no doorbell of a release arrives and no `notify_failed` is written.
- [ ] **Step 3: Implement.** **Step 4: Run** `-E 'test(/pre_approval/)'`. Expected: pass.
- [ ] **Step 5: Commit** `Notify the owner of each release that a rule approves`.

### Task 5: `check` answers for one release

**Files:** Modify `automatic/standing.rs` (`rule_ahead:39`), `automatic/releases.rs`; test `pre_approval.rs`.

`rule_ahead` finds no exact rule: for `Access::Release`, use `releases_rule`. Answer `NeedsApproval` (as `Ok(None)`) if `active_release` finds any live grant for the repository and tag (`held_until` answered already if it was usable), or if `left_after` says `None`. Otherwise `rule.scope.answer_until(end)`.

`check` reads only the database (`requests/ahead.rs:1-5`), so it cannot tell whether the commit is on the default branch or whether the policy changed. The real request finds out, as for every rule. Say so in the doc comment; Task 14 says it in `docs/agent-usage.md`.

- [ ] **Step 1: Write the failing test**

```rust
#[tokio::test]
async fn check_agrees_with_the_rule() {
    // count 1 until NOW + 7 * DAY. check(v1.2.3, HEAD, DAY) == Allowed { until: Some(NOW + 7 * DAY) }
    // check for 8 days: NeedsApproval
    // the check changes nothing: common::ahead::stored before == after
    // after v1.2.3 was granted: check(v1.2.3) == Allowed { until: Some(NOW + DAY) } (its live grant),
    //   check(v1.2.4) == NeedsApproval
    // after that grant was revoked: check(v1.2.3) == NeedsApproval
}
```

- [ ] **Step 2: Run it.** Expected: `NeedsApproval` instead of `Allowed`. **Step 3: Implement.** **Step 4: Run** `-E 'test(/ahead|pre_approval/)'`. Expected: pass.
- [ ] **Step 5: Commit** `Answer a check for a release from the rule for the next releases`.

### Task 6: Edit the rule, and enable it again after a review

**Files:**
- Modify: `automatic.rs` (`RuleInput`, `Replacement`), `automatic/prepare.rs` (`prepare_rule`, `edited_target`), `automatic/prepared.rs` (`check_plan`), `approval/automatic.rs` (`RuleForm`, `parse_form`, `rule_from_request`), `automatic/file.rs:37`, `approval/pages/automatic.rs` (`page`, `limits`, `review`)
- Create: `crates/broker/tests/it/release/pre_approval/edit.rs`

**Interfaces, produced:**

```rust
// RuleInput and RuleForm
/// The releases left from now on, for a rule for the next releases.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub releases: Option<ReleaseCount>,
// Replacement, part of the plan's digest
releases_given: i64,
```

Decisions:

- `edited_target` for `Releases`: take the target (read again when in review), then set `count = input.releases.ok_or_else(|| refused("choose how many releases are left"))?`. For any other target `input.releases.is_some()` is refused: `"only a rule for releases has a number of releases"`.
- `check_plan` counts again for a replacement of kind `Releases` (`releases_given!`) and answers `refused(REVIEWED_RULE_CHANGED)` when it differs from `Replacement::releases_given`. Without it, a release taken between the review and the passkey would be given back.
- The edit form (`limits`) for `Releases`: no cap field but the hidden one, a number field `releases` (`type="number" min="1" max="20" required`) labelled "Releases left from now on", holding `releases_left()` or 1, and the end date **required**, without "(optional)". `limits` therefore takes `left: Option<u8>` too.
- Both the edit form and its review say: "Saving this ends the release grants that the rule gave. A release in progress stops, and its remaining steps need your approval."
- `review` ends with "Matching requests are approved even if … the agent revokes a grant." That is untrue here. For `Releases` say: "Each release gets one grant. After a failed step, or once that grant ended, the agent asks you."
- `needs_new_request` stays false for this target, so a rule in review shows **Review and enable** with the current signing key, tagger and App.

- [ ] **Step 1: Write the failing tests**, with a helper `save_edit(broker, rule, releases, until) -> TestResponse` made like `enable_until` in `tests/it/requests/ahead.rs:139`, with `&releases=<n>` in the query and `"releases": n` in the input.

```rust
#[tokio::test]
async fn an_edit_sets_what_is_left_from_then_on() {
    // count 2, v1.2.3 taken. GET /automatic?edit=<rule> holds value="1" for the number.
    // save_edit(3): the Access page says "3 of 3 releases left"; v1.2.4 to v1.2.6 Granted, v1.2.7 not.
}
#[tokio::test]
async fn an_edit_ends_the_release_in_progress() {
    // v1.2.3 taken, save_edit(2): its status is Revoked, POST /v1/release/tag is refused,
    // audit "grant_revoked" by "automatic approval rule stopped"; the review page said it.
}
#[tokio::test]
async fn an_edit_does_not_give_a_counted_release_again() {
    // v1.2.3 taken, save_edit(2), v1.2.3 at HEAD again: automatic None; v1.2.4: Granted
}
#[tokio::test]
async fn a_release_taken_during_the_review_refuses_the_edit() {
    // count 2. Open the review and begin the ceremony, then v1.2.3 is Granted, then finish:
    // 409 with REVIEWED_RULE_CHANGED's text; revision still 1
}
#[tokio::test]
async fn an_edit_needs_a_number_and_an_end() {
    // Table: releases missing, 0, 21; expires_at missing or past: refused, revision still 1.
    // releases on the edit of an exact SSH rule: refused.
}
#[tokio::test]
async fn the_owner_accepts_a_changed_key_on_the_rules_page() {
    // replace_release_keys, one request (stops the rule), deny it. The review page shows the new
    // fingerprint under "Signing key". save_edit(1): v1.2.4 Granted under the new key.
}
```

- [ ] **Step 2: Run them.** Expected: the form has no number and the saves are refused. **Step 3: Implement.** **Step 4: Run** `-E 'test(/pre_approval|automatic|rule_review/)'`. Expected: pass.
- [ ] **Step 5: Commit** `Edit a rule for the next releases`. Add the edit and review pages to `release_rule_page.rs` `pages()` (`"automatic-release-edit"`, `"automatic-release-review"`), render with `scripts/screenshot-pages.sh <out-dir>`, and attach the screenshots to the PR. Run `scripts/gate.sh`.

---

# PR 2: Ask for releases ahead

### Task 7: The new kind can be asked for, checked and listed

**Files:**
- Create: `automatic/release_permission.rs`
- Modify: `crates/proto/src/lib.rs` (`Access`, `check_new`), `crates/proto/src/permissions.rs` (`StrictAccess`, `sample_after`), `requests.rs` (`Destination`, `digest`), `requests/create.rs` (`known_slot`, `check_form`, `check_against_policy`, `try_automatic:386`), `requests/{pending.rs (KnownKinds, pending_for_agent, destination), ahead.rs, decide.rs:109,219, history.rs:527, removed_secret.rs, app_call.rs:69}`, `automatic/{permission.rs:58, eligible.rs, current.rs}`, `api.rs:535`
- Modify (arms with final words): `approval/{words.rs:56, decision.rs:42,74, grant.rs:85}`, `approval/pages.rs:197,285,333`, `approval/pages/{history.rs:216, pending.rs:33,236}`, `approver/display.rs:123,434`; in the CLI `needs.rs:195`, `request/setup.rs:48,62,125`, `recover.rs:178`, `client.rs` (`pending`)
- Test: `crates/proto/src/permissions.rs`, `crates/broker/tests/it/release/pre_approval/ask.rs`, `tests/it/requests/kinds.rs` (its exhaustive `kind`)

**Interfaces, produced:**

```rust
// proto
/// The next releases of a repository, asked for before there is a tag or a commit. Approving it
/// saves a rule and gives no grant.
#[serde(rename = "release_permission")]
Access::ReleasePermission { repository: release::RepoName, count: release::ReleaseCount },
impl Access {
    /// Whether approving this saves a rule for later and gives nothing now.
    pub const fn asks_ahead(&self) -> bool;   // Permission and ReleasePermission
}

// broker
Destination::ReleasePermission(Box<ReleasePermissionTerms>),
impl Destination { pub(crate) const fn saves_rule(&self) -> bool; }  // the same two

pub struct ReleasePermissionTerms {
    /// With the number that the agent asked for.
    pub(crate) scope: ReleasesScope,
    /// The rule for the same repository, whatever its state, that the new version replaces.
    pub(crate) replaces: Option<Rule>,
    digest: String,
}
impl ReleasePermissionTerms { pub(crate) fn digest(&self) -> &str; }
pub(in crate::requests) fn release_permission_slot(agent: &AgentName, repository: &RepoName) -> String;
pub(in crate::requests) fn summary(repository: &RepoName, count: ReleaseCount) -> String;
    // "the next release of o/r", "the next 2 releases of o/r"
impl Requests {
    pub(in crate::requests) async fn check_release_permission(&self, agent: &AgentName, repository: &RepoName, count: ReleaseCount, window: Window) -> Result<(), RequestError>;
    pub(in crate::requests) async fn release_permission_terms(&self, agent: &AgentName, repository: &RepoName, count: ReleaseCount) -> Result<ReleasePermissionTerms, RequestError>;
    pub(in crate::requests) async fn releases_ahead(&self, agent: &AgentName, key: &str, repository: &RepoName, count: ReleaseCount, end: i64) -> Result<Answer, RequestError>;
}
// KnownKinds gains `release_permissions: bool`; Eligibility gains `SavesItsRule`
```

Decisions:

- `digest` covers the scope and, of the replaced rule, `(id, generation, revision, state, expires_at, releases_given)`, as `PermissionTerms::new` does.
- `check_release_permission` refuses in this order: allowed already (reuse `ALREADY_ALLOWED`), not configured (`release::NOT_CONFIGURED`, from `release_keys`), GitHub. The GitHub check is `ReleaseClient::connect`, with `github_failed` for its errors: it finds the App's installation on the repository and gets a token.
- `releases_ahead`: `Allowed { until }` if a usable rule has `releases_left() >= count` and `answer_until(end)` agrees; else `NeedsApproval`.
- `matches!(…, Access::Permission(_))` that means "gives no grant" becomes `asks_ahead()`: `automatic/permission.rs:58`, `create.rs:386`, `ahead.rs:181`, `history.rs:527`. In `decide.rs:109` both kinds go to `approved_permission`.
- `pending_for_agent` gains `AND ($6 OR starts_with(dedupe_key, agent || '|permission|releases|') IS NOT TRUE)`; `api.rs` reads `release_permissions=true`; the CLI sends it.
- `Eligibility::SavesItsRule`, checked first in `of`: reason "Approving this saves the rule, with the number and the end that you choose here." Its uses in `approval/automatic.rs:276,441` refuse like any other reason, not like `NotShown`.
- Words: `words.rs` `asks`: " to make releases without asking you". `pages.rs` `access_line` and History: `summary`. `connection_details`: key fingerprint and tagger. `destination_access`: `release_rule::permission(agent, &terms.scope, None)`. Pending card: `release_rule::warning`. CLI `describe`: "the next 2 releases of o/r"; `subject`: "for releases ahead"; `access_summary`: `release o/r --next 2`; `set_up`: the existing "cannot use a grant" refusal.
- `display.rs`: `lines_of` returns `NeedsPasskey::ReleaseRule`, message "releases are approved ahead only with the passkey".

- [ ] **Step 1: Write the failing tests.** In `permissions.rs`, add the kind to `sample_after` and to `refuses_an_unknown_field_of_each_kind_by_its_name`, and a need with `count` 0 and 21 to the refused table. In `ask.rs`, with `ahead(count, window)` making the request:

```rust
#[tokio::test]
async fn releases_can_be_asked_for_ahead() {
    // ahead(2, D7): pending; doorbell title "warden: bot wants the next 2 releases of example-owner/example-repo"
    // the same request again joins it (created == Some(false)); check answers Pending with its id
}
#[tokio::test]
async fn a_repository_that_cannot_be_released_is_refused_before_the_owner_is_asked() {
    // Table: a repository with no key -> release::NOT_CONFIGURED; set_release_app(None) -> the same;
    //   App not installed -> 4xx; GitHub answering 500 -> the text of ReleaseUnavailable.
    // Each: no request stored, broker.capture.rung() is empty
}
#[tokio::test]
async fn what_a_rule_allows_already_is_not_asked_again() {
    // pre_approve(2, NOW + 7 * DAY). check ahead(2, 7d): Allowed; the request is refused with ALREADY_ALLOWED
    // check ahead(3, 7d) and ahead(2, 8d): NeedsApproval. After one release: ahead(2, 1d) NeedsApproval,
    //   ahead(1, 1d) Allowed.
}
#[tokio::test]
async fn a_client_that_does_not_know_the_kind_is_not_shown_it() {
    // GET /v1/requests, ?permissions=true, ?operations=true&permissions=true&trusted_apps=true: empty
    // with release_permissions=true: one, of kind "release_permission"
}
```

- [ ] **Step 2: Run them.** Expected: does not compile. **Step 3: Implement.** **Step 4: Run** the proto tests, `-p warden-broker -E 'test(/release|ahead|kinds|permission|history/)'` and `cargo check --workspace --all-targets --all-features --locked`. Expected: pass.
- [ ] **Step 5: Commit** `Let an agent ask for the next releases of a repository`.

### Task 8: Approving it saves the rule, with the owner's number

**Files:**
- Modify: `approval/mod.rs:243` (`BeginApproval`), `approval/checked.rs` (`ApprovalBinding`, `check`), `approval/decision.rs` (`approve_begin`), `approval/permission.rs` (`plan`), `approval/automatic.rs:576`, `approval/sets.rs:364,497`, `automatic/prepare.rs` (`prepare_rule`), `automatic/permission.rs` (`PreparedPermission::new`), `approver/challenge.rs:73`, `testkit/broker/approval.rs`
- Test: `pre_approval/ask.rs`, and the body of `pre_approve`

**Interfaces:**

```rust
// BeginApproval and ApprovalBinding both gain
/// The number of releases that the owner chose; `None` for the number asked for, and for any other kind.
pub releases: Option<ReleaseCount>,
// approval/permission.rs
pub(crate) async fn plan(requests: &Requests, now: i64, view: &PendingView, window: Window,
    releases: Option<ReleaseCount>) -> Result<Option<RulePlan>, RequestError>;
```

Decisions:

- `approve_begin` refuses `releases` on another kind with 400, "only a permission for releases has a number of releases". The number is kept in the ceremony's binding, so `finish` takes nothing about it from the browser.
- `prepare_rule` with a pending `Destination::ReleasePermission`: target `Releases` with `count = input.releases.unwrap_or(terms.scope.count)`, `existing = terms.replaces.clone()`, `cap = Window::MAX`.
- `PreparedPermission::new` accepts `Operation` and `Releases`. `matches!(…, Destination::Permission(_))` that means "saves a rule" becomes `saves_rule()`: `approval/permission.rs:26`, `automatic.rs:576`, `sets.rs:497`.
- Sets and approver devices pass `None`.
- `pre_approve` now asks with `ahead(count, …)` and approves with the broker's passkey, for the window `until - now`. Its callers do not change.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test]
async fn approving_saves_the_rule_and_gives_no_grant() {
    // ahead(2, D7), approve for D7: status Allowed { until: Some(NOW + 7 * DAY) }, no grant,
    // answer has "rule_ends"; audit has permission_approved and automatic_rule_enabled with the rule's id;
    // Access shows "Asked ahead" and "2 of 2 releases left" (the asking request counts for nothing);
    // then v1.2.3 is Granted
}
#[tokio::test]
async fn the_owner_can_change_the_number_and_the_end() {
    // ahead(5, D30), begin with {"window":"1d","releases":1}: one release Granted, the second not;
    //   the rule ends at NOW + DAY
    // begin with releases 0 or 21: 4xx. releases on an SSH request: 400
}
#[tokio::test]
async fn a_new_approval_replaces_the_rule_and_nothing_carries_over() {
    // rule for 3, v1.2.3 taken. ahead(5, D30) approved: same rule id, revision 2, "5 of 5 releases left",
    // the grant of v1.2.3 is revoked; v1.2.3 again asks the owner
    // also when the replaced rule is paused: enabled again
}
#[tokio::test]
async fn a_release_taken_during_the_approval_refuses_it() {
    // rule for 3. ahead(5, D30), begin; v1.2.3 is Granted; finish: 409 and DESTINATION_CHANGED's text;
    // the rule keeps revision 1
}
#[tokio::test]
async fn releases_ahead_can_be_one_of_a_set() {
    // a set of commit signing and ahead(2, D7): decide_set approves both; the rule has 2 left.
    // The page offers no "Always approve" for it and says why. An "always" choice for it is refused.
}
```

- [ ] **Step 2: Run them.** Expected: the approval is refused or saves nothing. **Step 3: Implement.** **Step 4: Run** `-E 'test(/pre_approval|permission|approve|sets/)'`. Expected: pass, with all of PR 1's tests now over the real approval.
- [ ] **Step 5: Commit** `Save a rule for the next releases when the owner approves them`.

### Task 9: Only the passkey, never an approver device

**Files:** Modify `automatic/permission.rs` (`approve_permission`), `automatic/prepared.rs` (`store_versions`); test `tests/it/approver_decisions/refuses.rs`, `tests/it/approver_proof.rs`.

Three layers, each alone enough: no text, so no challenge and `checked::record` refuses (Task 7); `approve_permission` calls `proof.check_device(&id, || plan_is_for_releases)`; `store_versions` returns `RequestError::PasskeyOnly` for a `Releases` target unless `is_by_passkey`. The third also covers any later path that saves or edits a rule.

- [ ] **Step 1: Write the failing tests**

```rust
// refuses.rs, with release::ready(), as the release case at line 311
#[tokio::test]
async fn a_device_cannot_approve_releases_ahead() {
    // asking for a statement: 409 needs_passkey. A forced challenge, signed: assert_refused_with(…, ONLY_PASSKEY).
    // Nothing given, no new audit entry, status Pending, SELECT count(*) FROM automatic_rules == 0
}
// approver_proof.rs
#[tokio::test]
async fn a_release_rule_is_not_stored_for_a_device() {
    // broker.save_rule_by_device(token, D7, proof) == Err(RequestError::PasskeyOnly); no rule, still pending
}
```

- [ ] **Step 2: Run them.** Expected: the second fails, a rule is stored. **Step 3: Implement.** To see the third layer work alone, disable the second locally, run the test, and restore it.
- [ ] **Step 4: Run** `-E 'test(/approver/)'`. Expected: pass. **Step 5: Commit** `Keep the approval of releases ahead to the passkey`.

### Task 10: The approval page

**Files:** Modify `approval/pages/approve.rs` (`access_asked:122`, the button at `:220`, `window_picker:262`), `approval/pages.rs` (`destination_access`), `approval/pages/release_rule.rs`, `approval/pages/automatic.rs:309,409`, `approval/pages/sets.rs:38`, `approval/warden.js:384`; test `pages/tests/release_rule_page.rs`.

**Interfaces, produced:**

```rust
// release_rule.rs
/// What approving replaces, with what that rule had left.
pub(super) fn replaced(rule: Option<&Rule>) -> Html;
/// The number of releases, which the owner can change.
pub(super) fn count_field(asked: ReleaseCount) -> Html;   // input #release-count, number, 1 to 20, required
```

Decisions:

- Order on the page: headline, access sentence, **red warning**, steps and key, what it replaces, the number, reason. The number is in view without opening anything.
- `replaced`: "Approving this replaces your rule for this repository, which has `<n>` of `<m>` releases left and ends `<date>`." (or "is paused", "needs your review"), then "Nothing carries over. Release grants that it gave end: a release in progress stops, and its remaining steps need your approval."
- `window_picker` reads "Without asking you for", with the detail "The rule ends this long after you approve." The receipt has the exact end (`rule_ends`, already handled by `warden.js`).
- The button reads "Approve", not "Approve once". `words::COVERS_ALL` is about calls: do not show it here.
- `warden.js` adds `releases: Number(field.value)` to the body of `begin` only when `#release-count` is on the page.
- A set's card shows the number as text.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn the_page_says_what_is_approved_unseen() {
    // Contains: "The next 2 releases", the repository, KEY, "You will not see a release before it is made",
    // "Only commits on the default branch", id="release-count", value="2", "Without asking you for".
    // Lacks "Approve once" and "Always approve…". The warning comes before the reason of the agent.
}
#[test]
fn the_page_says_what_it_replaces() {
    // For an enabled rule with 1 of 3 left, a paused one, and one in review: the words above
}
```

- [ ] **Step 2: Run them.** Expected: fail on the first missing text. **Step 3: Implement.** Add `"approve-release-ahead"`, `"approve-release-ahead-replaces"`, `"approve-release-ahead-set"`, `"pending-release-ahead"` and `"history-release-ahead"` to `pages()`; the accessibility and self-contained tests then cover them.
- [ ] **Step 4: Run** `-E 'test(/pages::tests/)'`, then `scripts/screenshot-pages.sh <out-dir>` and look at every new page at the template's sizes, light and dark. Follow `docs/design-language.md`; if the number field needs a component it does not describe, describe it there. Attach the screenshots to the PR.
- [ ] **Step 5: Commit** `Show the owner what approving releases ahead allows`.

### Task 11: The documents of the new power

**Files:** Modify:

- `docs/threat-model.md`: "In short" (lines 80 to 90), the device bullet (about 746), "Automatic approvals" (2511): replace "No rule allows changing the release version or commit" with what each release rule binds. Say what a compromised agent, or whoever holds its key, can do: release up to N times whatever is on the default branch, under any tag, until the end; the owner learns of it from the notification, which can fail; signed objects cannot be recalled. Say what bounds it: repository, count, end, default branch, one grant per release, the passkey only. And that a review can accept a changed key without a new request.
- `docs/security-assessment.md`: a new dated entry in the form of the others (reviewed, new points), and the date.
- `docs/assurance-case.md`: R1 and the input table (count 1 to 20, window, repository).
- `docs/approver-devices.md`: the `needs_passkey` row.
- `docs/agent-protocol.md`: the kind, `rule_note`, `release_permissions=true`, the `check` answers.
- `docs/interfaces.md`, `docs/github-app.md:158` (this rule needs no new request after a change), `docs/notifications.md` (the new notification).
- `docs/upgrading.md`, a section "Upgrading from 0.43.0": no migration. An older CLI is not shown these requests. **An older broker cannot read such a rule or request**: a saved one that cannot be read stops the server from starting (`automatic/listed.rs`, `UnreadableRule::error`), and History keeps the request, so the way back is the backup made before the first such approval.
- `CHANGELOG.md`, `[Unreleased]` / Added: releases of a repository can be approved ahead, up to 20 until a date, with the passkey; each use notifies.

- [ ] **Step 1:** Write them. Read each touched paragraph whole and make it consistent with the code of PR 1 and 2, not with this plan.
- [ ] **Step 2:** `rg -n "exact repository, tag|needs a new request|only the passkey" docs` and fix what became untrue.
- [ ] **Step 3:** `scripts/gate.sh`. Expected: pass. **Step 4: Commit** `Document rules for the next releases`.

---

# PR 3: `--next` in the CLI

### Task 12: `--next` on the command line

**Files:** Modify `crates/cli/src/needs.rs` (`ReleaseNeed`, `asked`), `check.rs:67`, `main.rs:413`, `cli.rs:395` (help text); test `needs.rs`, `crates/cli/tests/it/e2e_check.rs`.

**Interfaces, produced:**

```rust
pub(crate) struct ReleaseNeed {
    pub repository: RepoName,
    /// The tag to release, such as v1.2.3, 2026.12.1 or cli/v1.2.0.
    #[arg(required_unless_present = "next", conflicts_with = "next")]
    pub tag: Option<ReleaseTag>,
    #[arg(long, required_unless_present = "next", conflicts_with = "next")]
    pub commit: Option<CommitId>,
    /// Ask ahead for the next releases, from 1 to 20, before there is a tag or a commit. Needs --for.
    #[arg(long, value_name = "N", requires = "window")]
    pub next: Option<ReleaseCount>,
    /// Requested duration, 1m to 365d (default 1d for one release).
    #[arg(long = "for")]
    pub window: Option<Window>,
}
impl ReleaseNeed { pub(crate) fn asked(self) -> Result<(Access, Window)>; }
```

A mix that clap let through is a usage error, never a guess. `main.rs`: `request_permission` when `access.asks_ahead()`, else `request_one`.

- [ ] **Step 1: Write the failing test** `a_release_is_named_or_counted`: a table over argument lists. Taken: `o/r v1.2.3 --commit <sha>` (window 1d), the same with `--for 2h`, `o/r --next 2 --for 7d`. Refused: `o/r`, `o/r v1.2.3`, `o/r --next 2`, `o/r v1.2.3 --next 2 --for 7d`, `o/r --commit <sha> --next 2 --for 7d`, `--next 0`, `--next 21`. In `e2e_check.rs`, `["check", "release", repository, "--next", "2", "--for", "7d"]` prints `needs the owner's approval: the next 2 releases of example-owner/example-repo` and exits 5, and the mixed form exits 64.
- [ ] **Step 2: Run.** Expected: `--next` is an unknown argument. **Step 3: Implement.** **Step 4: Run** `-p warden-broker-cli -E 'test(/needs|check|cli/)'`. Expected: pass.
- [ ] **Step 5: Commit** `Add --next to warden request release and warden check release`.

### Task 13: What the command says

**Files:** Modify `crates/cli/src/request/permission.rs` (`approved`, module doc), `request/set.rs:474`, `request.rs:351` (`answered_is_ours`), `request/set.rs` (waiting entries), `guidance.rs`; create `crates/cli/tests/it/e2e_release_ahead.rs`, declared in `tests/it/main.rs`.

- `approved(until)` becomes `approved(access: &Access, until: Option<i64>) -> String`. For releases: "until `<time>`. `warden request release` for a tag and commit on the default branch is then approved without asking, until the number is used up".
- When a new request has `rule_note`, print to stderr before waiting: `warden: <sanitize(note)>, so the owner is asked`. In a set, the same line with the release it is about.
- A broker without the kind refuses the check with 400 in its own words, which the CLI already prints. Check that this is what happens; add no special case unless the text is lost.

- [ ] **Step 1: Write the failing tests** in `e2e_release_ahead.rs`, with the fake GitHub as `offer_releases` in `e2e_github_token/set.rs:20` sets it up (move that helper to `tests/it/common` if both need it):

```rust
#[tokio::test(flavor = "multi_thread")]
async fn releases_approved_ahead_need_no_more_approval() {
    // request release REPO --next 1 --for 7d: approve; exits 0, stdout starts with
    //   "approved: the next release of example-owner/example-repo, until "
    // the same command again: exits 0 at once with "allowed already: …", no second doorbell of a request
    // request release REPO v1.2.3 --commit HEAD: exits 0 without an approval and prints its steps
    // request release REPO v1.2.4 --commit HEAD: stderr has "no release is left on it, so the owner is asked"
}
#[tokio::test(flavor = "multi_thread")]
async fn a_file_can_ask_for_releases_ahead() {
    // --file with {"access":{"kind":"release_permission","repository":REPO,"count":2},"secs":604800}, for check and request
}
#[tokio::test(flavor = "multi_thread")]
async fn an_older_brokers_refusal_is_shown() {
    // scripted_broker answering the check with 400 and an error message: exit 1, stderr has that message
}
```

- [ ] **Step 2: Run.** Expected: the messages are those for `warden launch`, and no note. **Step 3: Implement.** **Step 4: Run** `-p warden-broker-cli`. Expected: pass. **Step 5: Commit** `Say what releases approved ahead allow, and why a rule did not cover one`.

### Task 14: How to use it

**Files:** Modify `docs/agent-usage.md` (Releases, about 1282; `check` and `--file`), `docs/configuration.md:550` (command table; what a release request reads), `docs/agent-instructions.md:312-350` (the release section, which is `warden prime`), `README.md:387`, `CHANGELOG.md`.

Content that must be there: both commands; `--for` is required and `--next` is 1 to 20; only commits on the default branch; one grant per release, so after a failed step the owner is asked; an edit, a pause or a replacement ends a release in progress; `check` does not ask GitHub, so a commit off the default branch still needs the owner after "allowed". For `warden prime`: ask ahead only when the person asked for several releases or for approval in advance, never on your own; a rule approves the access and not the decision to release, so release only what you were told to.

- [ ] **Step 1:** Write them. **Step 2:** `-p warden-broker-cli -E 'test(/prime/)'` and `scripts/gate.sh`. Expected: pass. **Step 3: Commit** `Document asking for releases ahead`.

---

# PR 4: Our own release rules

### Task 15: What counts as the maintainer's yes

**Files:** Modify `AGENTS.md:255-259`, `docs/releasing.md:33-40` and `:116`. Merge only once a released version has the commands and the broker in use runs it.

- `AGENTS.md`: the yes for a release is the owner's approval of the grant for that version and commit, **or** a rule of the owner for the next releases of the repository that covers it. Such a rule covers only releases that the maintainer asked for. Without either, a yes for one release does not carry over to the next. Being able to run the command is still no permission to run it.
- `docs/releasing.md`: step 2 says that a covered request is approved at once, that a failed step asks the owner again, and that `warden check release <repo> --next <n> --for <window>` tells beforehand. Line 116 links to the rule.

- [ ] **Step 1:** Write them. **Step 2:** Read both sections beside `docs/agent-instructions.md`: they must agree. **Step 3: Commit** `Accept a saved rule as the yes for a release`.

---

## Open questions for the owner

1. **The same tag at another commit, while the first grant is still live, asks the owner.** The spec says that this "is another release and takes one". But `live_beside` (`crates/broker/src/requests/automatic/issue.rs:611-695`) answers `NeedsReview` for any live grant of the same agent, repository and tag that is not the same grant, and `ExactScope::is_same_as` (`automatic/scope.rs:163-196`) compares the commit. A grant lives one day by default, so an agent that corrects the commit of an untagged version within that day waits for the owner. Giving it at once would mean that a rule replaces a live grant, which was ruled out. The plan asks the owner in that case and takes one of the count only once the first grant ended (Task 3).
2. **`warden check release <repo> <tag> --commit <sha>` can say "allowed" for a commit that the rule does not cover.** The spec says it answers "allowed" when the rule would cover the request. But a check reads only the database, never GitHub or the secret backend (`crates/broker/src/requests/ahead.rs:1-5`, `automatic/standing.rs:1-4`), so it cannot tell whether the commit is on the default branch, nor whether the release policy changed. The plan keeps the check as it is for every other rule, and the documents say so (Tasks 5 and 14).

Neither stops the work: the plan follows the code as it is in both cases.
