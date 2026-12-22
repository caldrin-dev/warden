# AGENTS.md

Instructions for coding agents (and humans) working on warden. The
README explains what warden is; `docs/design.md` and
`docs/threat-model.md` explain how and why it is built the way it is. Read
the threat model before touching anything that handles secrets, grants or
approval.

Done means: merged on main; for a change to shipped code, released by the [Releases](#releases) steps (the owner's phone approval of the release grant still required), the running broker upgraded as docs/deployment.md#upgrades says, and warden-server doctor and warden status clean against it; docs- or test-only changes are done at merge.

## Tracking work: beads

This section is for the maintainer and the maintainer's agents. An outside
contributor works from a GitHub issue, as `CONTRIBUTING.md` says, and needs no
beads.

The maintainer's work is tracked with
[beads](https://github.com/gastownhall/beads) (`bd`), prefix `warden-`, not
GitHub issues. GitHub issues stay open for reports from outside: each is
triaged into a bead whose description links the issue.

- `bd prime` loads the workflow; `bd ready` lists work with no blockers.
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

| Path | What |
|---|---|
| `crates/proto` | `warden-broker-proto`: wire types shared by broker and CLI, request signing |
| `crates/broker` | `warden-broker`: the server (`api`, `approval` UI, `policy` from 1Password, `ssh_ca`, `relay`, `proxy`, `notify`, `audit`, `store`) |
| `crates/broker/migrations` | SQLite migrations, applied at startup; never edit a released one, add a new file |
| `crates/broker/src/testkit` | test helpers (throwaway `sshd`, fixtures), behind the `testkit` feature |
| `crates/hook` | `warden-agent-hook`: the pure detection library behind `warden hook check` (no I/O); fuzzed by the `hook_check` and `git_config` targets in `fuzz/` |
| `crates/cli` | `warden-broker-cli`, the `warden` command agents run |
| `crates/demo` | `warden-demo`: the throwaway local demo, never in the image, released only as its own archive (`docs/demo.md`) |
| `.claude-plugin/` | the Claude Code marketplace file that lists the plugin |
| `plugins/warden` | the Claude Code plugin: two hooks that run `warden hook`, no logic of its own; its version equals the workspace's |
| `docs/` | user and design documentation |
| `site/` | the landing page on GitHub Pages: static HTML and CSS, no scripts, no external resources. It names no version and leaves setup commands to the README, so a release does not touch it |
| `deploy/systemd` | the systemd unit that `docs/deployment-systemd.md` installs |
| `packaging` | the nfpm configuration for the CLI's `.deb` and `.rpm` |
| `fuzz` | `cargo-fuzz` targets for code that parses untrusted input; its own workspace, on its own nightly |
| `scripts/` | CI guards, UI check tools and release signing (each script documents its usage) |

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
  over 5 minutes is killed. nextest runs each test in its own process and does
  not run doctests, hence the separate `cargo test --doc` line.
- CI's `coverage` job also measures test coverage with `cargo llvm-cov
  nextest`, shown in the run's summary with the lcov file as an artifact. It
  fails below 80% of lines (#97), but is not a required check.
- The toolchain is pinned in `rust-toolchain.toml`. Clippy `all` and
  `pedantic` are denied workspace-wide and `unsafe_code` is forbidden. Clippy
  also refuses `#[allow]`, and an `#[expect]` without its `reason`.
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
about 30% (`lint`, `test` and the fuzz jobs start from estimates, until runs with the
fixed caches are measured); those of the jobs a pull request waits for are:

| Workflow | Job | Budget (minutes) | Measured p95 before #289 |
|---|---|---:|---:|
| ci | `lint` (required) | 8, to lower once measured | `check` was 8.7 as one job, before the split |
| ci | `test` (required) | 10, to lower once measured | as above |
| ci | `image (*)` (required) | 9 | 5.6 |
| ci | `cli (*)` (required), `demo (*)`, `server (*)` | 11 (`demo (macos-arm64)`, the slowest, runs on main and releases only) | 2.6, 8.1, 6.1 |
| ci | `coverage` | 9 | 6.2 |
| ci | `deny`, `crate-age` (required) | 5 | 1.5, 0.2 |
| ci | `critical-path` | 5 | new |
| dco, zizmor, dependency-review | each job (required) | 5 | 0.3 or less |
| fuzz | `fuzz (<target>)`, on pull requests that change fuzzing | 12 (a cold cache builds the broker with ASan) | new: 31.6 as one job |
| fuzz | `fuzz-lint`, `targets` | 10, 5 | new |

CI's `critical-path` job (not a required check: it shows red but does not
block a merge) fails when the required checks of
`ci.yml` take more than 10 minutes from the start of the run, runner queue
included, and its summary splits each job's time into queue and run. A
timeout or a `critical-path` failure caused by a slow job is the change's to
fix: a pull request that pushes a job past its budget makes it fast again in
the same pull request, or raises the budget here and in the workflow with the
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
  dependency also waits until the previous merge's `ci` run on `main` passed:
  `main` runs jobs a pull request does not, such as the macOS demo build. One
  that changes only tests, test helpers (`testkit`, `tests/`) or documentation
  need not wait for that run.

## Fuzzing

`fuzz/` holds `cargo-fuzz` targets for the input an attacker reaches most
easily. It is its own workspace, so workspace builds and the image never
compile it, with the nightly pinned in `fuzz/rust-toolchain.toml` and its own
`fuzz/Cargo.lock`. The lints match the workspace's, `unsafe_code = "forbid"`
included.

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
scripts/fuzz.sh 60 redaction
scripts/fuzz.sh 60
```

The number is the seconds each target runs. Without a target name, every target runs.

`.github/workflows/fuzz.yml` runs each target for 3 minutes, each in its own
job, every night and on pull requests that change the fuzzing setup. It takes
the targets from `fuzz/Cargo.toml`. It also runs `cargo fmt` and clippy on the
crate from `fuzz/`, which `--workspace` does not reach.

- A change to a requirement in `Cargo.toml` or to the workspace version
  needs `fuzz/Cargo.lock` updated too: `cargo update --workspace` in `fuzz/`.
  CI refuses a stale one. Keep the versions the root `Cargo.lock` has.
- A crash is treated as a possible vulnerability, because this repository is
  public: follow `SECURITY.md`. Do not put the input or its details in an
  issue, pull request or commit message until a fix is released. CI withholds
  the fuzzer's output for the same reason; it logs the target and seed.
- Fix it, then add the input to `fuzz/seeds/<target>`, the committed
  corpus: every run replays it. Add the input in or after the release of the
  fix. A local run keeps what it discovers in the ignored `fuzz/corpus`.
- A new target needs a `[[bin]]` entry in `fuzz/Cargo.toml` and a seed.
  Check a property where one exists, not only that nothing panics.
- Private steps reach the targets through `warden_broker::signed::fuzzing`,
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
  `docs/upgrading.md`, `docs/interfaces.md`, `docs/threat-model.md`,
  `docs/assurance-case.md` and `site/index.html` must stay consistent with the
  code. A change that moves a risk also updates `docs/security-assessment.md`
  and its date.
- **Approval UI pages** follow `docs/design-language.md`. Render and
  screenshot them with `scripts/screenshot-pages.sh <out-dir>` at the sizes
  the PR template lists, light and dark, and attach the screenshots.
  `scripts/playwright-run.sh scripts/check-grants-live.py <out-dir>` checks the live refresh of the
  grants and pending pages.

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

Semantic versioning, one version for the whole workspace.

Before a release, read any open "Nightly dependency check failed" issue. An
advisory with no fixed release yet fails no check.

1. A release pull request bumps `version` in `Cargo.toml` (the workspace
   package and the internal crates' dependency entries) and in the internal
   crates' entries in `fuzz/Cargo.toml` and in
   `plugins/warden/.claude-plugin/plugin.json` (`scripts/check-plugin-version.sh`
   refuses a mismatch), updates `Cargo.lock` and
   `fuzz/Cargo.lock`, moves `## [Unreleased]` to a dated `## [x.y.z]`
   section in `CHANGELOG.md` (noting any new migration), and updates every
   mention of the previous version in the README and `docs/` (install
   commands, image tags, attestation examples). The notes saying that
   binaries start after v0.8.1 stay as they are. Keep 0.22.0 as the last
   pre-transfer release in historical verification instructions. For new
   install examples use `ghcr.io/caldrin-dev/warden` and the `caldrin-dev`
   attestation owner. A minor release also reviews
   `docs/security-assessment.md` and updates its date.
2. After it merges, the agent runs `scripts/check-image-public.sh`, which checks that
   anyone can pull the image's package. GHCR makes a package private when it is first
   pushed to an account or organization, as after a repository transfer, and only the
   owner can make it public, on the settings page the script names. A package that does
   not exist yet gives the same refusal: the owner then makes it public once the
   workflow has pushed the image, before step 3. The agent then asks for the release grant:
   `warden request release caldrin-dev/warden vx.y.z --commit <sha> --goal "[release x.y.z] Release x.y.z: ..."`,
   with the merge commit on `main`. The owner approves it on the phone, which is the yes
   for that version and commit. The agent then runs
   `warden release tag caldrin-dev/warden vx.y.z`, and the broker creates the signed
   annotated tag with its release key, which `docs/release-signers` lists for
   `warden-release`. A tag cannot be replaced afterwards, and step 3 refuses one
   from another key. `.github/workflows/release.yml` refuses a tag that
   does not match the version, reruns CI, builds the multi-arch image,
   pushes it to `ghcr.io/caldrin-dev/warden`, builds and attests the CLI archives and its
   `.deb` and `.rpm`, then the server's archives, then the demo's, and leaves a draft release for the tag, with the archives attached
   and the changelog section as its notes. If a later step fails, what came before it
   exists but no draft does, and the run's summary says so: rerun the
   failed jobs, never all jobs. A version's image tag is set once and never moves
   (`scripts/tag-image.sh`), so that a manifest already signed on the draft always names
   the image that users pull. A rerun of all jobs rebuilds the image, which then differs,
   and is refused at the `merge` job; rerunning again cannot clear that. The draft and
   its manifest are left as they were: if an earlier attempt finished the draft, go on
   with step 3, or with step 4 if the script printed Signed for it. Otherwise release a
   new version. Once the release is published, a rerun is refused too. Both
   refusals exist only for releases after 0.27.0: a rerun uses the workflow as it
   was at its tag, so never rerun the release run of an older version. A refusal that the archives are not the ones attested is a possible
   compromise: investigate before rerunning.
3. When the workflow has finished, the agent runs
   `token=$(warden github token) && GH_TOKEN=$token scripts/sign-release.sh vx.y.z`
   (the script refuses to run without `GH_TOKEN`, so that `gh` never falls back to a
   stored login). It checks the tag's signature, that GitHub holds that same tag, that
   anyone can pull the image, and the attestations of the draft's
   archives and of the image, builds `warden-x.y.z-SHA256SUMS` and has
   `warden release sign-manifest` sign it and attach it, with its `.sig`, to the
   draft. It then downloads both and verifies them against `docs/release-signers`,
   with the same key as the tag, before it prints Signed. The key is the broker's and
   never on GitHub or on the agent's machine, so the workflow cannot do this step.
   The broker signs once per release grant. The script can be rerun until
   `sign-manifest` has succeeded; after that, if a rerun of the workflow replaces the draft's files (it
   removes the manifest) or the script fails, ask for a new release grant for the same tag and
   commit, which covers only the steps left, and run the script again.
4. Only after the script printed Signed for this tag, the agent checks the draft and
   publishes it: `warden release publish caldrin-dev/warden vx.y.z`. Never publish
   after a failure, whatever the script failed on: `publish` only checks that the
   draft holds the files the broker signed, not what the script checks. `publish`
   refuses a draft without the manifest, but a publish outside warden, from the GitHub
   page or with `gh release edit` or `gh release create` and admin rights, can skip it,
   so never publish that way: releases are immutable, so a release published without
   the files can never gain them, including the signed manifest.
5. Right after publishing, the agent starts the `bump` workflow in
   [caldrin-dev/homebrew-tap](https://github.com/caldrin-dev/homebrew-tap). Unless
   `warden status` shows a live grant with `+actions:write` on the tap, it first asks
   for one:
   `warden request github caldrin-dev/homebrew-tap --extra-permissions actions:write --for 1h --goal "[release x.y.z] Start the tap's bump workflow for x.y.z"`.
   It then runs
   `token=$(warden github token --repo caldrin-dev/homebrew-tap --permissions actions:write) && [ -n "$token" ] && GH_TOKEN=$token gh workflow run bump.yml -R caldrin-dev/homebrew-tap`
   and revokes that grant once the run has started. The workflow's hourly schedule
   stays as a fallback, because GitHub can delay scheduled runs by hours (the 0.17.0
   bump waited about 7). The workflow opens a pull request that bumps the formula,
   rendered from the signed manifest, with auto-merge on. Its checks verify it
   against the manifest and install it on each platform; it merges when they pass,
   and Homebrew users get the release. If they fail, read why before anything else:
   a formula that does not match the signed manifest is a possible compromise.

An agent creates a tag or a release only after asking the maintainer and
getting a yes for that specific version and commit: the owner's phone approval
of the release grant is that yes, and the broker refuses the steps without it.
A yes for one release does not carry over to the next, and being able to run the
command is not permission to run it.
