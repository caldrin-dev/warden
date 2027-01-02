# AGENTS.md

Instructions for coding agents (and humans) working on warden. The
README explains what warden is; `docs/design.md` and
`docs/threat-model.md` explain how and why it is built the way it is. Read
the threat model before touching anything that handles secrets, grants or
approval.

Done means: merged on main; for a change to shipped code, released by the [Releases](#releases) steps (the maintainer's yes for the release, as that section says, still required), the running broker upgraded as docs/deployment.md#upgrades says, and warden-server doctor and warden status clean against it; docs- or test-only changes are done at merge.

## Tracking work: beads

This section is for the maintainer and the maintainer's agents. An outside
contributor works from a GitHub issue, as `CONTRIBUTING.md` says, and needs no
beads.

The maintainer's work is tracked with
[beads](https://github.com/gastownhall/beads) (`bd`), prefix `warden-`, not
GitHub issues. GitHub issues stay open for reports from outside: each is
triaged into a bead whose description links the issue.

- `bd ready` lists work with no blockers.
- Create a bead before starting work, claim it (`bd update <id> --claim`) and
  close it when the change merges.
- No markdown TODO lists: tasks are beads.

The database runs as a local Dolt server that `bd` starts on demand. Its data
lives in `.beads/` in the main checkout and is never committed: worktrees use
the main checkout's database.

## Ground rules

- **No `TODO` comments.** Do the work now, or track it as a bead (an outside
  contributor: open an issue).
- **Fail closed.** Validation, error handling and the fail-closed path ship
  with the change. When state is unreadable or ambiguous, refuse and audit;
  never allow.
- **Secrets never leak.** Never log, print, format into errors or store a
  secret in clear. Keep secrets in `secrecy`/`zeroize` types, and redact
  anything an upstream might echo back (see `proxy/redact.rs`).
- **No dead code.** If something is unused, delete it.
- **Warden informs and enforces. It does not decide for the owner.** For every kind
  of access, show what a permission can do, with a warning when it is dangerous,
  then enforce exactly what the owner chose. Never refuse, hide or cap a choice
  because it seems unwise. Refuse only what warden cannot identify, show
  truthfully or enforce, and say so.

## This is a public repository

Never commit private infrastructure details: real hostnames, tailnet
names, IP addresses, user names, email addresses, device or gear names,
1Password account or vault names. Examples and tests use generic names
only, such as `build-agent`, `home-api`, `switch-01`, `warden.example.ts.net`
and documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`).

Commit messages and PR descriptions carry no AI attribution lines
(`Co-Authored-By`, session links, "Generated with"). A `Signed-off-by` line
is not one: see [Sign-off](#sign-off-dco).

## Layout

The paths that carry a rule:

| Path | Rule |
|---|---|
| `crates/broker/postgres` | PostgreSQL migrations, which the schema owner applies by hand to an existing database; never edit a released one, add a new file |
| `crates/broker/migrations` | the SQLite migrations of earlier versions, which only tests still apply; never edit one |
| `crates/broker/src/testkit` | test helpers (throwaway `sshd`, fixtures), behind the `testkit` feature |
| `crates/hook` | the pure detection library behind `warden hook check`: no I/O |
| `crates/demo` | the source-only local demo, excluded from images and release archives (`docs/demo.md`) |
| `plugins/warden` | the Claude Code plugin: two hooks that run `warden hook`, no logic of its own; its version equals the workspace's |
| `fuzz` | its own workspace, on its own nightly: `fuzz/AGENTS.md` |
| `scripts/` | CI guards, UI check tools and release signing: each script documents its usage |

## Before you push

```sh
scripts/gate.sh
scripts/gate.sh lint deny
```

The first runs every check and stops at the first that fails. The second runs only
the groups it names; the script's header lists them all.

Every check must pass. `ci.yml` calls the same script, so the list is there
only, and a check added to one of its groups runs in CI too. `dco` and `zizmor`
run in workflows of their own.

- The script needs `cargo-nextest`, `cargo-deny` and
  [uv](https://docs.astral.sh/uv/). `dco` and `crate-age` compare with
  `origin/main`, so fetch it first, or name another revision with `--base`.
  `dco` reads the commits, so commit before you run it.
- The tests run with `cargo nextest run` (`cargo install cargo-nextest
  --locked`), locally and in CI, which `.config/nextest.toml` configures: no
  fail-fast, so one run lists every failure, no retries, and a test that runs
  over 3 minutes is killed. A test that takes a second or longer fails the run, its
  setup and teardown included: `scripts/nextest_budget.py` checks every run of
  `scripts/postgres-test.sh`. Make the test faster, without a check less. Only the
  maintainer approves an exception, at most ten in all, each with its reason.
  nextest runs each test in its own process and does not run doctests,
  hence the separate `cargo test --doc` line. A routine Mac run has only the tests that
  `scripts/macos-tests.json` lists, each with the reason why it needs macOS: keep the list
  right when you add, move or rename one.
- A crate's integration tests are one binary, `tests/it/main.rs`: a new file is a
  module declared there as `#[cfg(test)] mod name;`, which also lets clippy see its
  helpers as test code. Run one with `-E 'test(/^name::/)'`. Some tests change what
  a process shares, so they need nextest.
- In CI, `test-build` compiles one nextest archive and runs doctests once.
  [PR scope](docs/ci-budgets.md) excludes only known prose from Rust checks
  and also avoids packaging for integration-test-only edits. Keep compiled
  documents out of the prose list in `.github/scripts/ci_scope.py`.
  Both partitions verify the digest from that job before running the archive.
  Only a tag with successful push CI for the same commit on main reuses CI.
  Native dependency caches belong to CI alone. Release builds stay clean.
- Warden uses advanced CodeQL setup in `.github/workflows/codeql.yml`.
  Keep GitHub default setup off because it blocks uploads from this workflow.
  Add new supported languages to the matrix when adding them to the repository.
- Coverage is for investigating a specific gap. A manual dispatch of `coverage.yml`
  produces the report. There is no percentage target or merge gate.
- The toolchain is pinned in `rust-toolchain.toml`. Clippy `all` and
  `pedantic` are denied workspace-wide and `unsafe_code` is forbidden. Clippy
  also refuses `unwrap`, `expect` and `panic!` outside tests, `#[allow]`, and an
  `#[expect]` without its `reason`; the gate's
  `inner-allow` refuses `#![allow]`, which clippy lets through.
  `unreachable_pub` is denied too: a check on macOS does not see code compiled only
  for Linux, so look for `pub` in it by hand.
- On Linux, the relay's password-target tests need
  `WARDEN_TEST_LOGIN_PASSWORD` (the current user's login password) and an
  OpenSSH server binary at `/usr/sbin/sshd`; they fail rather than skip
  without them. They do not exist on macOS.
- On Linux, one local-backend test needs a real bind mount of a single file,
  which takes root: `WARDEN_TEST_BIND_MOUNT_SOURCE` names a file you own, and
  `WARDEN_TEST_BIND_MOUNTED_FILE` names where it is mounted (`mount --bind`). It
  fails rather than skips without them. It does not exist on macOS.
- `doc_client` (the documented shell client) needs `ssh-keygen`, `ssh-agent` and
  `curl` on the `PATH`; it fails rather than skips without them.
- Tests must not depend on timing. Wait on a condition, not a sleep.
- Dependencies: add them to `[workspace.dependencies]` with a comment when
  the reason is not obvious, keep default features off where practical,
  and make sure `scripts/gate.sh deny` passes. reqwest must never gain a
  decompression feature (a CI script enforces it). A crate version must
  have been published at least 3 days before it lands in `Cargo.lock`,
  except the oldest release that fixes a security advisory (RUSTSEC or GHSA), listed in
  `.github/crate-age-allow.toml` (see "Dependency age" in the README).
- GitHub Actions are pinned to the full commit SHA of a release at least
  3 days old.

## CI time budgets

A pull request should be green within 10 minutes of its push. Every job has
`timeout-minutes`, set from the measured 95th percentile of its duration plus
about 30%. [`docs/ci-budgets.md`](docs/ci-budgets.md) lists the budgets: a
change to one changes it there and in the workflow.

CI's `critical-path` job (not a required check: it shows red but does not
block a merge) fails when the required checks of
`ci.yml` take more than 10 minutes from the start of the run, runner queue
included, and its summary splits each job's time into queue and run. A
timeout or a `critical-path` failure caused by a slow job is the change's to
fix: a pull request that pushes a job past its budget makes it fast again in
the same pull request, or raises the budget in `docs/ci-budgets.md` and in the workflow with the
owner's agreement. A failure the table puts on the runner queue is rerun, not
fixed. Caches are written only from `main`, so pull requests do not evict
`main`'s entries; a pull request's first run after a dependency change is
slower.

A new push to a pull request cancels the run that the previous push started in
the same workflow, so its runners are free for the new one. No other run of
those workflows is ever cancelled or made to wait: each run on `main`, on a
schedule or for a tag has a concurrency group of its own. A workflow that a pull request starts needs
the same `concurrency` block, which `.github/scripts/test_workflows.py` checks.
Rerunning an old run of a pull request by hand also cancels the current one.

## A red main

A failed `ci.yml` run on `main` opens an issue titled "CI failed on main", or
comments on the open one. Every pull request that merges onto a red main
fails, or hides a second failure, so:

- Check the latest `ci` run on `main` before branching and before merging:
  `gh run list --workflow ci.yml --branch main --limit 1`.
- Never merge while `main` is red. Fix it first, in a pull request that closes
  the issue.
- Merge ready pull requests one at a time, each once its own checks pass and
  GitHub shows no conflict with `main`. Branches are not updated onto `main`
  first: `main` does not require it, so that every merge does not rerun every
  open pull request. A break between two changes that merge cleanly shows in
  `main`'s own run.
- A pull request that changes shipped code, the build, a workflow or a
  dependency also waits until the previous merge's `ci` run on `main` passed.
  This catches interactions between changes merged separately. One
  that changes only tests, test helpers (`testkit`, `tests/`) or documentation
  need not wait for that run.

`server-macos.yml`, which builds and tests `warden-server` on macOS, is not part
of this: it is not a required check, and its failure on `main` opens an issue
of its own, "macOS server tests failed on main". It does not make `main` red or
stop a merge. Fix what that issue reports all the same.

## Fuzzing

Read [`fuzz/AGENTS.md`](fuzz/AGENTS.md) before changing anything in `fuzz/`,
`scripts/fuzz.sh` or the fuzzing workflow, before adding a target for a new parser
of untrusted input, or when a fuzz run fails. Also from outside `fuzz/`:

- A change to a requirement in `Cargo.toml` or to the workspace version
  needs `fuzz/Cargo.lock` updated too: `cargo update --workspace` in `fuzz/`.
  CI refuses a stale one. Keep the versions the root `Cargo.lock` has.
- A crash is treated as a possible vulnerability, because this repository is
  public: follow `SECURITY.md`. Do not put the input or its details in an
  issue, pull request or commit message until a fix is released, and add the
  input to `fuzz/seeds/` only in or after that release.
- Private steps reach the fuzz targets through `warden_broker::signed::fuzzing`,
  behind the `fuzzing` feature, which nothing that ships may enable.

## Changes and pull requests

- One branch and one pull request per bead, or per issue for an outside
  contributor. The pull request names the bead it delivers and links the issue
  if there is one. `main` is protected: squash merges only, and commits must be
  signed.
- Fill in `.github/pull_request_template.md`.
- Every user-visible change gets a line under `## [Unreleased]` in
  `CHANGELOG.md` ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/)).
- When behaviour changes, update the docs in the same pull request: the
  README, `docs/configuration.md`, `docs/deployment.md`,
  `docs/agent-usage.md`, `docs/agent-protocol.md`, `docs/building.md`,
  `docs/upgrading.md`, `docs/interfaces.md`, `docs/threat-model.md` and
  `docs/assurance-case.md` must stay consistent with the code. A change that moves a risk also updates `docs/security-assessment.md`
  and its date.
- **Approval UI pages** follow `docs/design-language.md`. Render and
  screenshot them with `scripts/screenshot-pages.sh <out-dir>` at the sizes
  the PR template lists, light and dark, and attach the screenshots.
  `scripts/playwright-run.sh scripts/check-grants-live.py <out-dir>` checks the live refresh of the
  grants and pending pages, and
  `scripts/playwright-run.sh scripts/check-devices.py <out-dir>/warden-pages` the script of the page of
  approver devices.

## Sign-off (DCO)

Every commit is signed off with `git commit -s`.
[`CONTRIBUTING.md`](CONTRIBUTING.md#sign-off-dco) says what that means and what the
`dco` check accepts.

**Agents.** A sign-off is a person's statement, and an agent cannot make it. An
agent adds one on behalf of the maintainer, only:

- with `git commit -s` under the maintainer's own git identity, as already
  configured: never by changing `user.name` or `user.email`, and never by typing
  the line or an address by hand;
- for work that maintainer asked for, who then answers for it as for any change
  they sign off.

If no person with that standing asked for the work, leave the commit without a
sign-off and say so: the check fails, and a person decides. The line names the
maintainer and never the agent, so it fits the rule against AI attribution, and
it does not replace that rule: add no other trailer for the agent.

## Releases

Semantic versioning, one version for the whole workspace. **Read
[`docs/releasing.md`](docs/releasing.md) before any release step**: a release
pull request, a release grant, a tag, signing, publishing, the Homebrew tap bump
or a rerun of the release workflow. These rules hold whatever else happens:

- An agent creates a tag or a release only if the maintainer asked for that
  release, and only with the maintainer's yes for it. The yes is one of two
  things, and the broker refuses the steps without a release grant from either:
  the owner's phone approval of the release grant for that specific version and
  commit, or a rule that the owner saved for the next releases of the repository
  and that covers this one. Such a rule covers only releases that the maintainer
  asked for: it approves the access, not the decision to release. Ask for
  releases ahead only when the maintainer asked for several releases or for
  approval in advance, never on your own. Without either form of yes, a yes for
  one release does not carry over to the next. Being able to run the command is
  not permission to run it.
- Never publish outside warden (the GitHub page, `gh release edit` or `gh release
  create`): releases are immutable, and one published without the signed files can
  never gain them.
- Never publish after `scripts/sign-release.sh` failed, whatever it failed on:
  `warden release publish` does not check what the script checks.
- Archives that are not the ones attested, or a Homebrew formula that does not
  match the signed manifest, are a possible compromise: investigate before
  rerunning anything.
- Never rerun all jobs of a release run, only the failed ones, and never rerun
  the release run of an older version.
