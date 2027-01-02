# CI time budgets

Every job has `timeout-minutes`, set from the measured 95th percentile of its
duration plus about 30%, and no lower than 5 minutes; those of the jobs a pull
request waits for are below. [`AGENTS.md`](../AGENTS.md#ci-time-budgets) has the
rules: read them before changing a budget here and in the workflow.

The last column is from the last 60 successful runs of `ci.yml` and the last 24 of
`fuzz.yml` on 2026-12-22, all since 2026-12-20. Time spent waiting for a runner is
not in it. Runs without any cache, as after a change to the toolchain or to
`Cargo.toml` other than Warden's own version, took up to 2.9 minutes for `lint` and
5.3 for `test`. The slowest of about 130 runs, failed ones included, took 2.9 and 6.1.
On 2026-12-26 a `test` run without a cache was stopped at its limit of 8 minutes: 3.1
to build and 4.4 for the tests. The test jobs share one nextest archive and
run a part of the tests each: two at first, three since 2026-12-29, when a part took
up to 7.2 minutes and the required checks 10.5. The build runs doctests once. The
required `test` check requires the build and every part to pass. Only a release tag can reuse
successful main CI on the exact commit. The new jobs have no measured p95 yet.

`lint` was one job until 2027-01-01. By then it took up to 3.7 minutes with a cache, and
four runs without one were stopped at its limit of 5. Two clippy and two rustdoc checks
each work through the whole workspace, and the broker's source had more than doubled in ten
days. None can use another's results: clippy keeps its results apart from the
compiler's, and the checks differ in features or in rustdoc's arguments. So two jobs now
share the checks, and the required `lint` passes only when both do.

On pull requests, compare the merge commit with its first parent, counting
both paths of a rename. Only the prose files listed in
[`ci_scope.py`](../.github/scripts/ci_scope.py) can omit Rust compilation and tests.
Those changes still check the documented commands. Changes confined to that
prose and the CLI or broker integration test sources omit packaging and image
builds. The named platform checks still report their decisions. All other
changes, scheduled runs and pushes to main run the full build.

Native CI builds can restore an earlier dependency set for the same product,
platform, toolchain, Dockerfile and packaging script. Cargo checks the locked
graph and rebuilds changed dependencies. Only main saves the result after
verification. Release builds never use this cache.

`server tests (macos-arm64)` is not a required check. It has a workflow of its own,
[`server-macos.yml`](../.github/workflows/server-macos.yml), so `critical-path` does not count
it, and a failure or timeout on `main` does not make `main` red: it opens its own issue.
Releases do not run it, as the broker is released for Linux only. On 2026-12-31, without a
cache, the 3-core runner took 2.1 minutes to check the broker, 6.3 to build its tests and 23.5
to run all 4279 of them: 32.4 for the job, and 31.9 the second time. The daily run does all of
that, and so does one started by hand (`gh workflow run server-macos.yml --ref <branch>`).
Every other run builds all the tests and runs the ones that need macOS, which
[`scripts/macos-tests.json`](../scripts/macos-tests.json) lists
([Tests that need macOS](building.md#tests-that-need-macos)). The times below are from before
that list, when those runs left out only most of the longest integration modules. Without a
cache the job then took 9.0, 13.7 and 12.7 minutes, and 14.3, 14.0, 12.9, 15.1 and 14.7 with
61 more tests. One more run, on a slower runner, was stopped at a limit of 19 minutes with 14
of 2558 tests left: its build alone took 9.7. The whole suite once took 41 minutes on a slow
runner.

So eight of the nine took longer than the 10 minutes in which a pull request should be green.
On 2026-12-31 the owner agreed to that exception, for a check that is not required, has a
timeout of 18 minutes and never blocks a merge by itself. The time with a cache is not
measured yet, as only main saves one. After about 20 runs with a cache, measure the 95th
percentile, and revisit this budget if it is still over 10 minutes.

All of the times above include the check of the broker as it ships, which took 1.3 to 3.2
minutes without a cache. It has since had a job of its own in the same workflow,
`server as it ships (macos-arm64)`, so that it no longer counts against the limit of the
tests. Its budget allows for the 3.2 minutes and about one more to set up the runner and
save the cache, plus about 30%.

CodeQL runs all five analyses on PRs, on pushes to main and nightly. GitHub
requires a report for each category on main. For prose-only PRs the Rust
job can reuse extraction from the published database for the exact base
commit and CLI version. It runs fresh queries either way. Other changes
always extract from source. The Rust extractor reuses Cargo dependencies
saved after successful analysis on pushes to main. The cache is separate
from release builds and keyed by runner OS, architecture, CodeQL version
and Rust toolchain. Cargo builds missing or changed dependencies on demand.
A cache miss runs a cold extraction. All queries run on every scan.

For the ten successful managed scans sampled on 2026-12-26,
the slowest Rust job took 704 seconds and the other jobs took at most 84 seconds.
The new workflow keeps the same analysis categories and default queries.

| Workflow | Job | Budget (minutes) | Measured p95 (minutes) |
|---|---|---:|---:|
| ci | `lint-workspace`, `lint-shipped` | 5 | not yet measured; 2.2 was the p95 of the one job that they replaced |
| ci | `lint` (required) | 5 | not measured, it only reads the results of the two above |
| ci | `test-build` (includes doctests and upload) | 8 | not yet measured |
| ci | `test part (*)` (includes download) | 8 | not yet measured |
| ci | `test` (required) | 5 | not measured, it only reads the result of the parts |
| ci | `image (*)` (required) | 9 | 5.4 |
| ci | `cli (*)` (required), `server (*)` | 11 | 2.9, 5.6 |
| server-macos | `server tests (macos-arm64)` | 18, an exception, and 55 for a run of the whole suite | not yet measured: 9.0 to over 19 in nine runs without a cache, and 31.9 to 41.0 in three of the whole suite, see above |
| server-macos | `server as it ships (macos-arm64)` | 6 | not yet measured: its one step took 1.3 to 3.2 without a cache as part of the tests' job |
| server-macos | `changes`, `report-failure` | 5 | not yet measured |
| coverage | `coverage` (manual dispatch only) | 9 | 6.8 |
| ci | `main-ci` (PR scope or tag lookup) | 5 | not yet measured |
| ci | `deny`, `crate-age` (required) | 5 | 1.5, 0.2 |
| ci | `critical-path` | 5 | 0.2 |
| CodeQL | `Analyze (*)` | 16 | 11.7 for Rust in the ten-run sample |
| dco, zizmor, dependency-review | each job (required) | 5 | 0.3 or less, measured before #289 |
| fuzz | `fuzz (<target>)`, on pull requests that change fuzzing | 12, less than the 30% margin (a cold cache builds the broker with ASan) | 10.2 (10.9 at most) |
| fuzz | `fuzz-cache`, on main only: a build without fuzzing | 12 | 7.5 without a cache, one run |
| fuzz | `fuzz-lint`, `targets` | 5 | 1.2, 0.1 |
