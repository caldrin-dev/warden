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
to build and 4.4 for the tests. Since then two jobs, `test part (1/2)` and `(2/2)`, run
half of the tests each, and `test` passes only if both do. Their p95 is not measured yet.

| Workflow | Job | Budget (minutes) | Measured p95 (minutes) |
|---|---|---:|---:|
| ci | `lint` (required) | 5 | 2.2 |
| ci | `test part (*)`, which `test` (required) waits for | 8 | 5.7, before the split |
| ci | `test` (required) | 5 | not measured, it only reads the result of the parts |
| ci | `image (*)` (required) | 9 | 5.4 |
| ci | `cli (*)` (required), `server (*)` | 11 | 2.9, 5.6 |
| coverage | `coverage` (manual dispatch only) | 9 | 6.8 |
| ci | `archive-check` (tags only) | 5 | One read of the main run status |
| ci | `deny`, `crate-age` (required) | 5 | 1.5, 0.2 |
| ci | `critical-path` | 5 | 0.2 |
| dco, zizmor, dependency-review | each job (required) | 5 | 0.3 or less, measured before #289 |
| fuzz | `fuzz (<target>)`, on pull requests that change fuzzing | 12, less than the 30% margin (a cold cache builds the broker with ASan) | 10.2 (10.9 at most) |
| fuzz | `fuzz-cache`, on main only: a build without fuzzing | 12 | 7.5 without a cache, one run |
| fuzz | `fuzz-lint`, `targets` | 5 | 1.2, 0.1 |
