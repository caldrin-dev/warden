# Release pre-approval: a rule for the next releases of a repository

Bead: `warden-vfsa`. Status: approved by the owner on 2026-12-30.

## Intent

Today a release grant covers one tag at one commit, and the owner approves it with the
passkey. The commit exists only once the release pull request has merged, so the approval
always lands at the last minute: the agent stops, and the release waits until the owner
picks up the phone.

The owner wants to agree ahead of time: "the next release of this repository, or the next
few, within some days", before the version or the commit exists. The agent then tags, signs
and publishes when the work is ready, without a new approval.

The owner's two constraints, as decided on 2026-12-30:

- **A number of releases in a time window**, for one repository. Not named versions, not a
  rule without bounds.
- **Reuse what warden has.** Permissions asked ahead and ordinary automatic rules exist
  already (`warden request nomad …` saves an ordinary rule with an end date). No second
  approval mechanism, no new kind of grant.

## What exists today

- `Access::Release { repository, tag, commit }` is the only form of a release request. The
  broker reads the release facts from GitHub (commit title, changelog section, steps, whether
  the commit is off the default branch) and the owner approves with the passkey.
- An approved release gives a release grant: three steps (`tag`, `sign-manifest`,
  `publish`), each taken once by the broker.
- A rule for a release exists (`RuleTarget::Exact` with `ExactDetails::Release`), but it
  binds the exact repository, tag, commit, policy and facts. It can only repeat a request
  the owner already approved, so it cannot pre-approve anything. The threat model says so:
  "No rule allows changing the release version or commit."
- A permission asked ahead (`Access::Permission`, `requests/automatic/permission.rs`) is a
  request that gives no grant: approving it saves an ordinary rule, with an end or without.
  It exists only for calls of `warden launch`.
- A rule has an agent, the agent's key, a target, a cap and an optional end date
  (`RuleScope`). It has no count of uses.
- `warden check` answers from the same functions that decide a request.

## Goals

1. The owner can approve, with the passkey, a permission for the next N releases of one
   repository by one agent until an end date, with no tag and no commit named.
2. While that rule is live, an ordinary `warden request release <repo> <tag> --commit <sha>`
   that the rule covers is approved at once, and gives the same release grant with the same
   steps as today.
3. The owner is told each time the rule is used, with the tag, the commit and the changelog
   section, and can pause or remove the rule at any time on the page of saved rules.
4. What the rule does not cover asks the owner as today. Nothing that works today changes.

## Non-goals

- Named versions approved ahead ("v0.44.0 at whatever commit"), and a rule without a count
  or without an end. The owner chose the bounded count.
- A check by the broker that CI passed for the commit. The repository's release workflow
  does that, and the broker does not learn CI results today.
- A restriction on the tag name under the rule. The agent picks it, within the rules that
  every release tag follows.
- Changing the exact release rule, the release steps, release signing or the release App.
- Bringing releases on the owner's Mac back onto warden (`warden-rrq.16`).

## Anti-goals

- A second approval path, or a release grant that is bound to its tag and commit only when
  first used. That is the mechanism the owner asked not to invent.
- A rule that an approver device, or anything but the owner's passkey, can save or widen.
- A release the owner never hears about.
- A count that two requests at the same moment can both take the last of.

## Approaches

**A. A release permission asked ahead, which saves an ordinary rule (chosen).** The agent
asks for "the next N releases of this repository for this long". Approval with the passkey
saves a rule with a new target, the releases of one repository, with the end date every
rule has and one new field, the number of releases. A later ordinary release request is
matched against the rule like any request against any rule. It reuses the permission
request, the rule store, the pages of saved rules, pause and removal, review after a policy
or key change, `warden check` and the audit trail. New: one permission kind, one rule
target, and the count.

**B. Widen the "save a rule" choice on the approval page of a normal release.** When the
owner approves v1.2.3, the page would offer "also the next N releases". Less new surface
for the agent, but the first release still waits for the owner at the last minute, which is
the problem to solve. It can be added later on top of A, since it would save the same rule.

**C. An open release grant, bound to a tag and commit at first use.** The closest to the
request as first worded, but it is a new kind of grant with its own lifetime, pages and
revocation, beside the rules that already do this for every other kind of access. Ruled out
by the owner.

The owner picked the bounded count and the reuse of rules, which is A.

## Design

### Asking ahead

```sh
warden request release example-owner/example-repo --next 2 --for 7d \
  --goal "[release 1.3] Two releases this week: 1.3.0, and a fix release if needed"
warden check release example-owner/example-repo --next 2 --for 7d
```

- `--next <n>` takes the place of the tag and `--commit`: giving both forms is refused on
  the agent's machine. `n` is from 1 to 20. `--for` is required with `--next` and follows
  the limits of a window (up to 365 days).
- It is a new kind of permission request: no grant comes of it, as for a Nomad permission.
  The command exits 0 when approved, and also, without asking the owner, when a live rule
  already allows at least that many releases until at least that time.
- It can be one of the needs of `warden request --file` and `warden check --file`.
- The broker checks before the owner is asked, and refuses at once: releases are not
  configured for the repository, or GitHub cannot be asked.

### What the owner sees and approves

One approval page, in the design language of the others, with the passkey as for a release
today and never an approver device's challenge alone:

- the agent, the repository, the number of releases, and the end date;
- the steps each release covers (create the tag, sign the manifest, publish), and the key
  that signs;
- a red warning: the owner will not see the version, the commit or the changelog before a
  release is made, and whatever reaches the default branch of the repository can be
  released by this agent until the rule ends;
- the goal, session label and link, as on every request.

The owner can change the number and the end date on the page before approving, as an end
date can be set on a rule today. Approving saves the rule. One rule per agent and
repository: approving a new one replaces the earlier one, and the page says what it
replaces and how many releases that one had left, as for a Nomad permission. The number on
the new one is the releases left from then on: nothing carries over.

Replacing, editing, pausing, removing or stopping the rule for review ends the release
grants it gave, as for every rule. A release that is in progress under the rule then stops,
and its remaining steps need the owner's approval. The pages that replace or edit the rule
say so.

### The rule

A new rule target for the releases of one repository. It binds:

- the agent and its enrolled key (as every rule);
- the repository, by name, as the release policy and the exact release rule do;
- the release policy as the owner saw it: the release signing key's fingerprint, the
  release App and the tagger settings, as the exact release rule binds them;
- the number of releases approved, and the end date.

A change of the bound policy or of the agent's key stops the rule for review, by the
existing mechanism. Unlike the exact release rule, it does not need a new request to be
enabled again: the owner can accept the change on the rule's page with the passkey.

### Using the rule

The agent asks as today: `warden request release <repo> <tag> --commit <sha>`. The broker
reads the release facts from GitHub as for any release request, then the rule covers the
request when all of these hold:

- the rule is enabled, its end has not passed, and the agent's key is the bound one;
- the policy still matches what the rule binds;
- the commit is on the repository's default branch;
- the tag is not in place yet;
- this tag and commit never had a release grant, from the rule or from the owner (below);
- a release is left.

Then the request is approved by the rule, in one transaction with the count, and gives the
ordinary release grant. Everything after is unchanged: the steps, their one-time use, the
checks at each step, the grant's end.

**What counts as one release.** One pair of tag and commit. The first request for a pair
takes one of the count and gets the one grant that the rule gives for it. The same tag at
another commit is another release and takes one.

**The rule gives one grant per release, never a second.** A later request for the same
pair takes none of the count. While the first grant is live and covers the same steps, the
agent gets that grant back, as today. When the steps differ, as for the "new grant for the
steps left" after a signing script failed, or when the first grant has ended, the owner is
asked with the passkey as today. It does not matter what gave the first grant: this rule in
any version, one that was removed since, a rule for exactly this release, or the owner. A
tag that is in place asks the owner too, whoever made it. So a counted release has one tag,
one signed manifest and one publication without the owner, and a failure brings the owner in.

**Not covered means asked, not refused.** A commit off the default branch, a tag in place, a
release that had its grant, a spent count, a passed end, a paused rule or a rule under
review: the request becomes an ordinary pending release request, and the owner is asked with
the passkey as today. The agent's output says that no rule covered it and why.

**Fail closed.** If the rule, the count or the policy cannot be read, or GitHub cannot say
whether the commit is on the default branch, the rule does not cover the request, and the
refusal or the pending request is audited as today.

**The grant's length** is the request's (one day by default), cut at the rule's end, as
other rules cut a grant.

### Telling the owner

- Each grant that the rule gives rings the owner once: a notification that names the
  agent, the repository, the tag, the short commit and how many releases are left, and
  links to the request in History as it is shown today. History gains no new view, and the
  changelog is not shown there. A grant handed back rings nobody. A failed notification
  does not stop the release: the request is in History either way, as for other requests
  approved by a rule.
- The page of saved rules shows the rule with the repository, releases left of the number
  approved, and the end. Pause and remove work as for every rule. Raising the number or
  moving the end later needs the passkey; lowering either does too, as rule edits do today.
- `warden check release <repo> <tag> --commit <sha>` answers "allowed" when the rule would
  cover it, and `warden check release <repo> --next <n> --for <window>` when a live rule
  already allows that.
- Audit: the permission's request, approval and the saved rule, and each approval by the
  rule, with the rule's id and version, as for other rules.

### Compatibility

- A broker older than this refuses the new permission kind in its fixed words; the CLI
  prints the broker's message. A CLI older than this cannot ask ahead, and its ordinary
  release requests are covered by a rule like any other.
- Agents' lists of grants and rules must stay readable by an older CLI that does not know
  the new kind, as `docs/upgrading.md` requires for earlier additions.

### Documents that change with the code

`docs/threat-model.md` (the paragraph on automatic approvals, and what a compromised agent
can do with such a rule), `docs/security-assessment.md` and its date, `docs/agent-usage.md`,
`docs/agent-protocol.md`, `docs/configuration.md` (the command table and what a release
request reads), `docs/releasing.md` and the Releases rules of `AGENTS.md` (the yes for a
specific version and commit, or a saved rule of the owner for the repository),
`docs/interfaces.md`, `docs/upgrading.md`, `docs/assurance-case.md`, `warden prime`, and
`CHANGELOG.md`. Screenshots of the new and changed pages, light and dark, as the pull
request template lists.

## The risk this moves

Today the passkey approval is the one moment where a person reads what is about to be
released. With this rule that moment is gone for N releases: an agent whose key is bound to
the rule, or whoever controls that agent, can release whatever it can get onto the default
branch, under the project's signing key, to everyone who installs the project. Signed
objects cannot be recalled by removing the rule. Warden states this on the approval page
and on the rule, and enforces the repository, the count, the end and the default branch. It
does not judge whether the owner should accept it.

## My calls, which the owner can override

- **[call]** The rule covers only commits on the default branch. Another commit asks the
  owner as today.
- **[call]** A number from 1 to 20, and an end date that is required.
- **[call]** The command is `warden request release <repo> --next <n> --for <window>`.
- **[call]** Each use notifies the owner, and a failed notification does not stop the
  release.
- **[call]** A request for the same tag and commit again takes none of the count, and the
  rule never gives a second grant for it: after a failed step the owner is asked.
- **[call]** A new approval or an edit sets the releases left from then on, and ends a
  release in progress under the rule, as edits end grants for every rule.
- **[call]** An approver device can neither approve this permission nor save or edit this
  rule: the passkey only.
- **[call]** The count is a field of this rule only, not a new option of every rule.
- **[call]** Approach B, the same choice on the approval page of a normal release, is left
  out.

## Left to the builder

- The shape in the protocol: a new `Access` variant, or a wider `Access::Permission`.
- Where the count lives, and how its use is made atomic with the approval: a column, or
  derived from the requests the rule approved. A new PostgreSQL migration file if storage
  changes; released migrations are never edited.
- The exact words of the pages, the notification and the CLI's messages, within
  `docs/design-language.md`.
- How the work splits into pull requests, each with its own bead under `warden-vfsa`.
