"""Tests for scripts/gate.sh: which commands each check runs, and that CI calls them all.

They run the real script in a temporary checkout whose tools only record how they were
called, so that a check dropped from the list, or no longer called by CI, fails here.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

DENY = "--log-level warn --manifest-path {} --all-features check"
CRATE_AGE = "python3 -I .github/scripts/crate_age.py --base {}"
DCO = "python3 -I .github/scripts/dco.py pull-request --base {} --head HEAD"
LINT = [
    "cargo fmt --check",
    "cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1",
    "check-no-reqwest-decompression.sh",
    "check-demo-not-shipped.sh",
    "check-plugin-version.sh",
    "python3 -I .github/scripts/docs_blocks.py",
    "test-sign-release.sh",
    "python3 -I .github/scripts/inner_allow.py",
    (
        "CARGO_BUILD_WARNINGS=deny cargo clippy --workspace --all-targets --all-features --locked "
        "-- -D warnings"
    ),
    "CARGO_BUILD_WARNINGS=deny cargo clippy --workspace --locked -- -D warnings",
    "RUSTDOCFLAGS=-D warnings cargo doc --workspace --all-features --no-deps --locked",
    (
        "RUSTDOCFLAGS=-D warnings cargo doc --workspace --all-features --no-deps --locked "
        "--document-private-items"
    ),
]
LINT_NAMES = [
    "fmt",
    "fuzz-lock",
    "reqwest",
    "demo",
    "plugin-version",
    "docs-blocks",
    "sign-release",
    "inner-allow",
    "clippy",
    "clippy-shipped",
    "doc",
    "doc-private",
]
TEST = [
    "pg_config --bindir",
    "initdb",
    "pg_ctl start",
    "psql",
    "pg_ctl stop",
    "pg_ctl start for a slot",
    "rustc -vV",
    "cargo nextest run --workspace --all-features --locked",
    "cargo test --doc --workspace --all-features --locked",
]
CARGO_DENY = [f"cargo deny {DENY.format(name)}" for name in ("Cargo.toml", "fuzz/Cargo.toml")]
SCRIPTS = [
    "python3 -I -m venv VENV",
    (
        "pip install --quiet --disable-pip-version-check --require-hashes --only-binary :all: "
        "-r .github/requirements-lint.txt"
    ),
    "ruff check .github/scripts",
    "ruff format --check .github/scripts",
    "python3 -I -m unittest discover -s .github/scripts -p test_*.py",
    "python3 -I -m unittest discover -s scripts -p test_aws_catalog.py",
    "python3 -I -m unittest discover -s scripts -p test_nextest_budget.py",
    "python3 -I -m unittest discover -s scripts -p test_macos_tests.py",
]
ZIZMOR = "uvx zizmor@1.31.1 ."

# Records the call, and fails if it is the one named in FAIL_ON.
RECORD = """#!/usr/bin/env bash
call="${RUSTDOCFLAGS:+RUSTDOCFLAGS=$RUSTDOCFLAGS }${0##*/} $*"
call="${CARGO_BUILD_WARNINGS:+CARGO_BUILD_WARNINGS=$CARGO_BUILD_WARNINGS }$call"
call="${call% }"
"""
FINISH = """echo "$call" >> "$GATE_LOG"
[[ -z "${FAIL_ON:-}" || "$call" != *"$FAIL_ON"* ]]
"""
# Answers the version probe, and makes a virtual environment of recording tools.
PYTHON = """case "$*" in
  '-I -c '*) exit 0 ;;
  '-IB scripts/nextest_budget.py'*) exec "$REAL_PYTHON" "$@" ;;
  '-I -m venv '*)
    mkdir -p "$4/bin"
    cp "$(dirname "$0")/cargo" "$4/bin/pip"
    cp "$(dirname "$0")/cargo" "$4/bin/ruff"
    call='python3 -I -m venv VENV'
    ;;
esac
"""
# Reports one test that took TEST_SECONDS and a fast one that ran after it.
CARGO = """if [[ "${0##*/} $*" == 'cargo nextest run --config-file '* ]]; then
  report=$(sed -n 's/^path = "\\(.*\\)"$/\\1/p' "$4")
  {
    echo '<testsuites tests="2"><testsuite>'
    echo "<testcase classname=\\"broker::it\\" name=\\"slow\\" time=\\"${TEST_SECONDS:-0.999}\\"/>"
    echo '<testcase classname="broker::it" name="later" time="0.010"/>'
    echo '</testsuite></testsuites>'
  } > "$report"
  call="cargo nextest run ${*:5}"
  call="${call% }"
fi
"""
# The server that is prepared has the default limits, and that of a slot its own.
PG_CTL = """call="pg_ctl ${!#}"
[[ "$*" != *max_wal_size* ]] || call+=" for a slot"
"""


class GateTest(unittest.TestCase):
    """What the script runs."""

    def setUp(self) -> None:
        """Make a checkout holding the script and recording stand-ins for its tools."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/gate.sh", self.root / "scripts/gate.sh")
        shutil.copy(ROOT / "scripts/postgres-test.sh", self.root / "scripts/postgres-test.sh")
        shutil.copy(ROOT / "scripts/nextest_budget.py", self.root / "scripts/nextest_budget.py")
        (self.root / ".config").mkdir()
        shutil.copy(ROOT / ".config/nextest.toml", self.root / ".config/nextest.toml")
        for name in (*LINT[2:5], LINT[6]):
            self.tool(f"scripts/{name}")
        (self.root / "bin").mkdir()
        for name in ("docker", "uvx"):
            self.tool(f"bin/{name}")
        self.tool("bin/cargo", CARGO)
        self.tool("bin/python3", PYTHON)
        self.tool("bin/pg_config", 'dirname "$0"\n')
        # The cluster directory is generated anew for each run.
        for name in ("initdb", "psql"):
            self.tool(f"bin/{name}", 'call="${0##*/}"\n')
        self.tool("bin/pg_ctl", PG_CTL)
        self.tool("bin/rustc", "echo 'host: aarch64-example-os'\n")

    def tool(self, path: str, extra: str = "") -> None:
        """Write a recording tool."""
        file = self.root / path
        file.write_text(RECORD + extra + FINISH)
        file.chmod(0o755)

    def gate(self, *args: str, **env: str) -> tuple[int, list[str], str]:
        """Run the gate; return its status, the calls it made and its error output."""
        log = self.root / "log"
        log.write_text("")
        result = subprocess.run(
            ["bash", "scripts/gate.sh", *args],
            cwd=self.root,
            env={
                "PATH": f"{self.root}/bin:{os.environ['PATH']}",
                "GATE_LOG": str(log),
                # One test at a time has the one server that is prepared.
                "NEXTEST_TEST_THREADS": "1",
                "REAL_PYTHON": sys.executable,
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode, log.read_text().splitlines(), result.stderr

    def test_no_argument_runs_every_check(self) -> None:
        """A local run compares with origin/main and leaves nothing out."""
        status, calls, _ = self.gate()
        self.assertEqual(status, 0)
        self.assertEqual(
            calls,
            [
                DCO.format("origin/main"),
                *LINT,
                *TEST,
                *CARGO_DENY,
                *SCRIPTS,
                CRATE_AGE.format("origin/main"),
                ZIZMOR,
            ],
        )

    def test_the_groups_ci_calls(self) -> None:
        """Each of CI's jobs gets exactly its own commands."""
        for args, expected in (
            (("lint",), LINT),
            (("lint-workspace",), LINT[:9]),
            (("lint-shipped",), LINT[9:]),
            (("test",), TEST),
            (("scripts",), SCRIPTS),
            (("--base", "HEAD^1", "crate-age"), [CRATE_AGE.format("HEAD^1")]),
        ):
            with self.subTest(args=args):
                status, calls, _ = self.gate(*args)
                self.assertEqual((status, calls), (0, expected))

    def test_a_part_of_the_tests(self) -> None:
        """The part goes to nextest alone: it does not run doctests."""
        status, calls, _ = self.gate("test", WARDEN_TEST_PART="slice:1/2")
        nextest = "cargo nextest run --workspace --all-features --locked"
        expected = [f"{c} --partition slice:1/2" if c == nextest else c for c in TEST]
        self.assertNotEqual(expected, TEST)
        self.assertEqual((status, calls), (0, expected))
        status, calls, _ = self.gate(
            "nextest", WARDEN_TEST_ARCHIVE="tests.tar.zst", WARDEN_TEST_PART="slice:2/2"
        )
        run = (
            f"cargo nextest run --archive-file tests.tar.zst --extract-to {self.root} "
            f"--workspace-remap {self.root} --partition slice:2/2"
        )
        self.assertEqual((status, calls), (0, [*TEST[:7], run]))

    def test_nextest_runner_owns_postgres_even_when_submission_fails(self) -> None:
        """warden-5fr2.5: the gate must not create a second cluster on the submitter."""
        runner = ".config/warden/nextest-runner"
        path = self.root / runner
        path.parent.mkdir(parents=True)
        self.tool(runner)
        for failure, success in (("pg_config", True), ("nextest-runner", False)):
            with self.subTest(failure=failure):
                status, calls, _ = self.gate(
                    "nextest", HOME=str(self.root), WARDEN_TEST_PART="slice:2/3", FAIL_ON=failure
                )
                expected = (
                    "nextest-runner cargo nextest run --workspace --all-features --locked"
                    " --partition slice:2/3"
                )
                self.assertEqual(calls, [expected])
                self.assertEqual(status == 0, success)
        path.chmod(0o600)
        status, calls, _ = self.gate("nextest", HOME=str(self.root), FAIL_ON="pg_config")
        self.assertNotEqual(status, 0)
        self.assertEqual(calls, [])

    def test_deny_runs_from_the_image_ci_built(self) -> None:
        """Both manifests are checked with the same arguments as a local run."""
        status, calls, _ = self.gate("deny", WARDEN_DENY_IMAGE="built")
        self.assertEqual(status, 0)
        self.assertEqual(len(calls), 2)
        for call, manifest in zip(calls, ("Cargo.toml", "fuzz/Cargo.toml"), strict=True):
            self.assertTrue(call.startswith("docker run --rm -v "), call)
            self.assertTrue(call.endswith(f" built     {DENY.format(manifest)}"), call)

    def test_every_failing_command_fails_the_gate(self) -> None:
        """Nothing after a failure runs, and the failed check is named."""
        checks = {
            "dco": [DCO.format("origin/main")],
            **{name: [call] for name, call in zip(LINT_NAMES, LINT, strict=True)},
            "nextest": TEST[:-1],
            "doctest": TEST[-1:],
            "deny": CARGO_DENY,
            "scripts": SCRIPTS,
            "crate-age": [CRATE_AGE.format("origin/main")],
        }
        for name, commands in checks.items():
            for index, call in enumerate(commands):
                with self.subTest(call=call):
                    status, calls, errors = self.gate(name, "zizmor", FAIL_ON=call)
                    self.assertNotEqual(status, 0)
                    self.assertEqual(calls, commands[: index + 1])
                    self.assertIn(f"FAILED: {name}\n", errors)

    def test_failed_tests_show_which_connections_the_server_ended(self) -> None:
        """The server's log goes with the cluster, and a test sees only a broken pipe."""
        ended = "FATAL:  terminating connection due to idle-in-transaction timeout"
        lines = f"1 [2] {ended}\\n1 [2] STATEMENT:  SELECT 1\\n"
        # Called as: pg_ctl -D <data> -l <log> ...
        self.tool("bin/pg_ctl", f"{PG_CTL}printf '{lines}' > \"$4\"\n")
        status, _, errors = self.gate("nextest", FAIL_ON="cargo nextest")
        self.assertNotEqual(status, 0)
        self.assertIn(ended, errors)
        self.assertNotIn("STATEMENT", errors)
        status, _, errors = self.gate("nextest")
        self.assertEqual(status, 0)
        self.assertNotIn(ended, errors)

    def test_a_test_of_a_second_fails_the_run(self) -> None:
        """Every run has the limit. All its tests run, once, before it is checked."""
        for seconds, status in (("0.999", 0), ("1.000", 1), ("1.001", 1)):
            with self.subTest(seconds=seconds):
                failed, calls, errors = self.gate("nextest", TEST_SECONDS=seconds)
                self.assertEqual(failed != 0, status != 0)
                self.assertEqual(calls, TEST[:-1])
                self.assertEqual(f"OVER BUDGET [{seconds}s] broker::it slow" in errors, status != 0)
                self.assertNotIn("broker::it later", errors)

    def test_a_server_that_does_not_stop_leaves_no_other_running(self) -> None:
        """Every slot has a server, and the files stay for the one that may still run."""
        self.tool("bin/initdb", 'call=initdb\nmkdir "$2"\ntouch "$2/postmaster.pid"\n')
        refuse = '[[ "$call" != "pg_ctl stop data.1" ]] || FAIL_ON=$call\n'
        self.tool("bin/pg_ctl", PG_CTL + 'call+=" ${2##*/}"\necho "$2" >> dirs\n' + refuse)
        run = ["bash", "scripts/postgres-test.sh", "cargo", "nextest", "run"]
        path = f"{self.root}/bin:{os.environ['PATH']}"
        env = {"PATH": path, "GATE_LOG": "log", "NEXTEST_TEST_THREADS": "3"}
        env["REAL_PYTHON"] = sys.executable
        status = subprocess.run(run, cwd=self.root, env=env, check=False).returncode
        kept = Path((self.root / "dirs").read_text().split()[0]).parent
        self.addCleanup(shutil.rmtree, kept)
        calls = (self.root / "log").read_text().splitlines()
        self.assertEqual(status, 1)
        self.assertEqual(calls[-4], "cargo nextest run")
        self.assertEqual(calls[-3:], [f"pg_ctl stop data{slot}" for slot in ("", ".1", ".2")])
        starts = [call for call in calls if "for a slot" in call]
        self.assertEqual(len(starts), 3)

    def test_refuses_what_it_does_not_know(self) -> None:
        """A mistyped check, or a missing base, runs nothing."""
        for args in (("lint", "clipy"), ("--base",), ("--base", ""), ("",)):
            with self.subTest(args=args):
                status, calls, _ = self.gate(*args)
                self.assertEqual((status, calls), (2, []))


class WorkflowTest(unittest.TestCase):
    """CI calls the script for each group, from a job that a required check needs."""

    def test_ci_calls_every_group(self) -> None:
        """A pull request compares with the first parent of its merge commit."""
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        blocks = r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)"
        jobs = dict(re.findall(blocks, text, re.MULTILINE | re.DOTALL))
        for job, args in (
            ("lint-workspace", "lint-workspace"),
            ("lint-shipped", "lint-shipped"),
            ("test-build", "doctest"),
            ("test-part", "nextest"),
            ("deny", "deny"),
            ("crate-age", "scripts"),
            ("crate-age", "--base HEAD^1 crate-age"),
        ):
            with self.subTest(job=job, args=args):
                self.assertRegex(
                    jobs[job], rf"(?m)^ +(- )?run: scripts/gate\.sh {re.escape(args)}$"
                )

    def test_the_required_lint_check_needs_both_halves(self) -> None:
        """`lint` runs whatever happened to the halves, and reads the result of each."""
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        job = text.split("\n  lint:\n")[1].split("\n    steps:\n")[0]
        self.assertIn("    needs: [main-ci, lint-workspace, lint-shipped]\n    if: always()\n", job)
        self.assertIn("WORKSPACE: ${{ needs.lint-workspace.result }}\n", text)
        self.assertIn("SHIPPED: ${{ needs.lint-shipped.result }}\n", text)

    def test_the_required_test_check_needs_every_part(self) -> None:
        """All parts are there, and a part that failed or never ran fails `test`."""
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        parts = re.search(r"(?m)^ +part: \[(.*)\]$", text)
        self.assertIsNotNone(parts)
        listed = re.findall(r'"(\d+)/(\d+)"', parts.group(1))
        count = len(listed)
        self.assertEqual(listed, [(str(n), str(count)) for n in range(1, count + 1)])
        self.assertIn('WARDEN_TEST_PART: "slice:${{ matrix.part }}"\n', text)
        self.assertIn("needs: [main-ci, test-build, test-part]\n    if: always()\n", text)
        self.assertIn("RESULT: ${{ needs.test-part.result }}\n", text)
        self.assertIn("BUILD: ${{ needs.test-build.result }}\n", text)
        self.assertIn(
            "REUSED: ${{ github.ref_type == 'tag' && needs.main-ci.outputs.checked == 'true' }}",
            text,
        )


if __name__ == "__main__":
    unittest.main()
