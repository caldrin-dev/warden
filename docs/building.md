# Building and dependencies

The Cloudflare route catalog is checked in. Regenerate it from the pinned schema using `scripts/cloudflare-catalog.py`. Builds need no Cloudflare connection. See [Cloudflare](cloudflare.md).

The AWS catalog, `crates/proto/src/aws/catalog.tsv`, is checked in too.
`scripts/aws-catalog.py` generates it from a pinned botocore release and a dated copy
of the AWS Service Reference, and its header says how to get both. Never edit the file
by hand: a test compares its digest with the one in the script.

Install PostgreSQL 16 or later with `pg_config`, `initdb`, `pg_ctl` and
`psql` from the same installation. Run broker tests with
`bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked`.
The gate creates disposable databases with private Unix sockets, one server for
each test that runs at a time. `scripts/postgres-slot.sh` gives a test the server of
its nextest slot, as creating schemas at once on one server takes each several times
longer. Set the number of workers with `NEXTEST_TEST_THREADS`, not `--test-threads`:
a worker without a server fails its tests.
When the same PostgreSQL installation includes `pg_dump`, the test harness
applies the migrations once and checks that recreating the schema produces
the same definitions and initial data. Each in-process test broker still
gets its own schema, deployment and audience. Database initialization and
migration tests use the original migrations. Without `pg_dump`, every broker
applies those migrations itself.
For workspace tests on Macs with `diskutil image`, it keeps the servers' files in
a private sparse disk image (16 GB maximum) and ejects it on exit. This avoids
deleting each table and index individually. Package runs, the demo and Macs
without image support use ordinary temporary storage.
On Macs with more than ten CPUs, nextest runs default to ten workers to
limit database contention. Set `NEXTEST_TEST_THREADS` to override this.
Prefix individual nextest examples below with `bash scripts/postgres-test.sh`.

If a remote worker already runs this wrapper, the submitting machine can
install a private executable at `~/.config/warden/nextest-runner`. It must
be a regular file owned by the user. The wrapper hands it the entire
`cargo nextest run` command before starting PostgreSQL. The runner must
forward the arguments unchanged, wait for the worker and return its exit
status. Leave the runner absent on the worker so the worker starts its
own cluster. Submission failures stop the gate. Other commands still use
the local fixture.

For the managed database transport test, build `warden-server` and set
`WARDEN_TEST_SERVER` to the binary. Run
`uv run --python 3.13 --with 'psycopg[binary]==3.3.11' scripts/test_postgres_tls.py`.
It uses OpenSSL and a disposable PostgreSQL server on loopback.
With the same binary, exercise offline catalog edits and preserved grants
using `bash scripts/postgres-test.sh uv run --python 3.13 --with 'psycopg[binary]==3.3.11' scripts/test_stage_catalog.py`.

Use `cargo nextest run -p warden-broker --all-features --locked -E 'test(/^(native|delegate_auth|delegate_cli)::/)'`
for the [native controller](native-controller.md). The integration tests use
disposable TLS and SSH endpoints. Fuzz targets `controller_envelope` and
`controller_transport` check the time and identity fields, Git packet
directions and GraphQL operation classification without a network.

To check Nomad's management token lifetime, set `NOMAD_LINUX` to the
unpacked Linux arm64 executable from the
[Nomad 2.1.1 release](https://releases.hashicorp.com/nomad/2.1.1/).
Run `uv run scripts/test-nomad-management.py` with Docker on an arm64 host.
The script checks the executable digest, then runs a disposable ACL server
with no network or host mounts. It generates its own certificates and JWT
issuer, tests client certificate enforcement and the management binding,
and checks a privileged read before and after the two-minute token expires.
This checks Nomad's contract only. It neither contacts a deployed cluster
nor exercises Warden's approval path.

For the launcher rehearsals on macOS arm64, also set `NOMAD_DARWIN`
to the unpacked Darwin arm64 executable from that release. Both executable
hashes are checked. With the same Docker, uv and PostgreSQL prerequisites,
run these opt-in tests from the repository root.

```sh
bash scripts/postgres-test.sh cargo nextest run -p warden-broker-cli --locked --test it --run-ignored only -E 'test(real_nomad_approval)'
```

Each test starts a disposable ACL server and worker together with no host
mounts or network. A loopback relay carries encrypted traffic over Docker
stdio. A local broker simulates Serve for a device login or verifies
signatures from a throwaway SSH agent. A software passkey approves operations.
The tests cover upfront and on-demand approval, denial, interruption
mid-approval, stock status and curl, plan, registration, evaluation, logs,
noninteractive exec with separate output streams, and purge. One saves
rules through the pages, runs four changed versions of the job with their
monitoring while nobody is asked, in more calls than the agent's limit on new
requests allows, and checks that another job asks, and so
does the same one once its rule is removed. Another stops the `nomad`
process before the owner answers. The request then ends as a caller timeout,
a later approval is refused and nothing reached the cluster. The worker
uses the raw_exec driver inside a non-root container only. The guest
verifies after each test that no job is left.

Use the nextest filter `test(automatic::file)` to exercise installation
file changes during passkey verification and token issuance.

The GitHub installation tests use a local HTTPS fixture and a software
passkey. Run them with `cargo nextest run -p warden-broker --all-features --locked -E 'test(installation_approval)'`.

The trusted device tests use simulated Serve headers and a local HTTPS
fixture. Run `cargo nextest run --workspace --all-features --locked -E 'test(device)'`
for this subset. Verify the actual proxy separately before deployment.

How to build warden from source, and how its dependencies are chosen, obtained
and tracked. To run warden rather than work on it, see
[Deployment](deployment.md) and [Agent usage](agent-usage.md).

## Tools

| Tool | For |
|---|---|
| [rustup](https://rustup.rs/) | Installs the Rust toolchain pinned in [`rust-toolchain.toml`](../rust-toolchain.toml) when you first run `cargo` here |
| A C toolchain | Native dependencies. On Debian or Ubuntu, install `build-essential` |
| Docker with Buildx | Only to build the image |

The checks in [`AGENTS.md`](../AGENTS.md#before-you-push) also need:

- an OpenSSH server binary at `/usr/sbin/sshd`, for the relay tests;
- [cargo-deny](https://github.com/EmbarkStudios/cargo-deny);
- Python 3 for the crate age check and `/usr/bin/python3` for the loopback
  SSH tests, whose remote commands wait on a file lock until teardown.
- [uv](https://docs.astral.sh/uv/): `scripts/gate.sh` uses it to run zizmor, and Python when
  `python3` is older than 3.12.

## Build

Always pass `--locked`, so that the build uses exactly the versions in
`Cargo.lock`.

```sh
git clone https://github.com/caldrin-dev/warden && cd warden
```

Everything, for development (`target/debug/warden-server`, `warden`,
`warden-demo`):

```sh
cargo build --workspace --locked
```

The CLI alone (`target/release/warden`):

```sh
cargo build --release --locked -p warden-broker-cli
```

The server (`target/release/warden-server`):

```sh
cargo build --release --locked -p warden-broker
```

The image:

```sh
docker buildx build -t warden:dev --load .
```

## Test

For approval changes, run `scripts/screenshot-pages.sh <out-dir>` and
`scripts/playwright-run.sh scripts/check-grants-live.py <out-dir>`.
Include the saved rules and passkey review in the mobile layout checks. Run
`scripts/playwright-run.sh scripts/check-permissions.py <out-dir>/warden-pages`
on the rendered pages. It exercises both GitHub pickers with a local
fixture, including live changes, unavailable data and the exact set sent
for review. It does not send a grant to GitHub.
`scripts/playwright-run.sh scripts/check-set-page.py <out-dir>/warden-pages` checks the page
of several permissions asked for at once, and its card on Pending.
`scripts/playwright-run.sh scripts/check-devices.py <out-dir>/warden-pages` checks enrolling and
removing a phone on the page of approver devices.
`scripts/playwright-run.sh scripts/check-warnings.py <out-dir>/warden-pages` checks that no page
offers to approve while its warning is out of sight, on small screens and in large text.
`scripts/playwright-run.sh scripts/check-release-count.py <out-dir>/warden-pages` checks that the page
of the next releases says the number that Approve sends.

Run the full workspace test suite with the same checks as CI.

```sh
scripts/gate.sh test
```

The gate starts a disposable PostgreSQL cluster for [cargo-nextest](https://nexte.st/)
and runs doctests separately because nextest omits them. The configuration in
`.config/nextest.toml` lets the suite finish so you see every failure.
Each test has less than a second, as nextest reports it, with its setup and
teardown. `scripts/nextest_budget.py` checks that once all tests ran, and lists
those over the limit as `OVER BUDGET`. Wait on a condition, lower the limit under
test or move the clock instead of waiting, and share one broker between the scenes
of a test.

To compare worker counts, run the same revision with a warm build and no
other test suites running. For example, `NEXTEST_TEST_THREADS=6 scripts/gate.sh nextest`
runs just the nextest group with six workers. Compare the elapsed time in
the nextest summaries across repeated runs. Concurrent suites compete for
CPU and local TCP ports, which can distort timings and cause bind failures.
The thread limit applies to each test run separately.

The integration tests need nextest: each crate links them into one binary
(`tests/it/`), and some of them change what a whole process shares, such as the
log subscriber, so `cargo test` would let them disturb one another.

On Linux, the password-target tests of the relay also need
`WARDEN_TEST_LOGIN_PASSWORD`. [`AGENTS.md`](../AGENTS.md#before-you-push) has
this detail, and [`scripts/gate.sh`](../scripts/gate.sh) runs every check, as CI does.

After a change to the `Dockerfile`, or to what the server reads or writes, build
[the image](#build) and check that it serves with nothing it can write:

```sh
scripts/test-image-serving.sh warden:dev
```

It starts the image and a throwaway PostgreSQL, makes, approves and revokes requests, and
restarts the container. The script says what it leaves out. CI does not run it: compiling
its test client would add an estimated 3 to 4 minutes to the `image` jobs, which have [9
minutes](ci-budgets.md) and already take 5.4. CI does check in every built image that there
is nothing warden's user could write.

### Tests that need macOS

Linux runs every test. A routine run on a Mac has only the tests whose outcome can differ
there, and [`scripts/macos-tests.json`](../scripts/macos-tests.json) lists them: the binary,
patterns for the names and the reason. `scripts/macos_tests.py` turns the list into a filter
for nextest. Run them on a Mac with:

```sh
bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked \
  -E "$(python3 -I scripts/macos_tests.py)"
```

Add `--package warden-broker` to the script for a run that builds that package alone. The
daily run of `server-macos.yml`, and one started by hand, have the broker's whole suite.

**A new test that depends on macOS gets an entry**, in the same change. A test does if the
code it runs, in the product or in what it checks, can behave differently there:

- a branch on `target_os`, also in a function that it only reaches through others;
- file modes, owners, links (`/tmp` and `/var` are links on a Mac), locks and syncs;
- Unix sockets and who is at the other end, and connections that are refused, cut, stalled
  or reset;
- signals, process groups, terminals, and how a process ends;
- `sandbox-exec`, the Keychain, and the system's `ssh`, `sshd`, `ssh-agent`, `ssh-keygen`,
  `git`, `curl` and shell.

If in doubt after reading the code, it does. Parsing, pages, SQL, and requests answered
through PostgreSQL alone do not. Nor does a test only because it starts `warden` or
`warden-server`: the branches that every command passes as it starts are for the tests that
check them.

`scripts/gate.sh scripts` fails for a pattern that matches no test, and for a branch on the
operating system in a test that is not selected, or in a module with no selected test. That
finds the likeliest omission, not every one: the script says what it cannot see. To check the
patterns against what nextest finds on a Mac:

```sh
cargo nextest list --workspace --all-features --locked --message-format json > tests.json
python3 -I scripts/macos_tests.py --check tests.json
```

## Dependencies

### How they are chosen

A dependency has to earn its place: warden holds credentials, and everything it
links runs in that process. When you add one:

- check that warden really needs it, and that the crate is maintained;
- add it to `[workspace.dependencies]` in [`Cargo.toml`](../Cargo.toml), with a
  comment when the reason is not obvious;
- keep default features off where practical. `reqwest` must never gain a
  decompression feature, which a CI script enforces;
- make sure its license and advisories pass `cargo deny check`, which applies
  the rules in [`deny.toml`](../deny.toml).

### How they are obtained

Everything comes through the standard tool for each ecosystem, pinned:

| What | From | Pinned by |
|---|---|---|
| Crates | Cargo, from crates.io only: `deny.toml` refuses other registries and Git sources | Version and checksum in [`Cargo.lock`](../Cargo.lock) |
| Rust toolchain | rustup | [`rust-toolchain.toml`](../rust-toolchain.toml) |
| Base images | Docker Hub and gcr.io | Digest in the [`Dockerfile`](../Dockerfile) |
| GitHub Actions | GitHub | Full commit SHA in each [workflow](../.github/workflows) |
| Lint tools for CI | pip | Hash in [`.github/requirements-lint.txt`](../.github/requirements-lint.txt) |

CI pulls Docker Hub images through Google's mirror, `mirror.gcr.io`, because Docker
Hub limits unauthenticated pulls by address and hosted runners share theirs.
[`scripts/docker-mirror.sh`](../scripts/docker-mirror.sh) sets this for Docker, and for
BuildKit with [`.github/buildkitd.toml`](../.github/buildkitd.toml). It first asks the
mirror for its API, for at most 10 seconds, and leaves Docker Hub in place when there is
no answer, so a lasting outage of the mirror needs no change and no new release. Docker
and BuildKit also ask Docker Hub when a request to the mirror fails: an error answer, a
missing image or a failed connection. A transfer that stalls is not such a failure, and
lasts until the job's timeout; rerunning the job asks the mirror again. Every image these
jobs pull is pinned by digest, so the mirror can refuse one but not change it. Keep it
that way: a tag alone would let the mirror choose the image.
[`.github/scripts/test_workflows.py`](../.github/scripts/test_workflows.py) checks the
pins and the order of the steps, and lists each action whose image a runner would pull
before the mirror is set. For cargo-deny's action it cannot read the base image's pin,
which its Dockerfile holds at the commit that
[`advisories.yml`](../.github/workflows/advisories.yml) names, so CI builds it in a step
after the mirror step.

A new crate version must be at least 3 days old, with one exception for security
fixes. See [Dependency age](../README.md#dependency-age).

### How they are tracked

- [Dependabot](../.github/dependabot.yml) proposes updates every week, and
  security updates as advisories appear.
- Dependency review checks the changes in each pull request.
- `cargo deny check` runs on each pull request, and its advisory check also runs
  every night on `main`. Current exemptions are listed, with reasons, in
  `deny.toml`.
- [`CHANGELOG.md`](../CHANGELOG.md) records the updates that matter to users.
