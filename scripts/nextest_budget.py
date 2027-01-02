"""Run `cargo nextest run` and fail it if a test took a second or longer.

scripts/postgres-test.sh calls this for every `cargo nextest run`, so CI, the gate and the
remote workers all have the same limit. The time is the wall time that nextest reports for
the process of the test, with its own setup and teardown. Every test runs, once, whatever
the others took. A test that is over the limit is listed with its time.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from decimal import Decimal
from pathlib import Path
from typing import NamedTuple

CONFIG = Path(".config/nextest.toml")
LIMIT = Decimal(1)
MOST_EXCEPTIONS = 10


class Allowance(NamedTuple):
    """A test that may take longer, by its exact name. The owner approves each one."""

    binary: str
    test: str
    # The longest it took on any platform, in milliseconds.
    measured_ms: int
    # What needs the time, and what a shorter test would no longer check.
    reason: str


# The same ten places are for all platforms together.
APPROVED = ()


def limits(approved):
    """The limit in seconds of each approved test: its measurement, rounded up to 0.1 s."""
    if len(approved) > MOST_EXCEPTIONS:
        raise ValueError(f"more than {MOST_EXCEPTIONS} test exceptions")
    result = {}
    for entry in approved:
        key = entry.binary, entry.test
        if (
            key in result
            or not re.fullmatch(r"[A-Za-z0-9_-]+(?:::[A-Za-z0-9_/-]+)?", entry.binary)
            or not re.fullmatch(r"\w+(?:::\w+)*", entry.test, re.ASCII)
            or not isinstance(entry.reason, str)
            or not entry.reason.strip()
            or type(entry.measured_ms) is not int
            or not 1000 <= entry.measured_ms < 60000
        ):
            raise ValueError(f"duplicate or invalid test exception: {key}")
        result[key] = Decimal(entry.measured_ms // 100 + 1) / 10
    return result


def inventory(options):
    """Every test that can run, whatever this run selects."""
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--archive-file")
    parser.add_argument("--workspace-remap")
    known, _ = parser.parse_known_args(options)
    command = ["cargo", "nextest", "list", "--message-format", "json"]
    if known.archive_file:
        # Without --extract-to, nextest uses a temporary directory, and the run can still
        # extract into the checkout.
        command += ["--archive-file", known.archive_file]
        if known.workspace_remap:
            command += ["--workspace-remap", known.workspace_remap]
    else:
        command += ["--workspace", "--all-features", "--locked"]
    suites = json.loads(subprocess.check_output(command))["rust-suites"]
    return {
        (binary, test)
        for binary, suite in suites.items()
        for test, case in suite.get("testcases", {}).items()
        if case["ignored"] is False
    }


def check_policy(config, options, env):
    """Refuse a run that could retry, stop early, or take its settings from elsewhere."""
    settings = [s for line in config.splitlines() if (s := line.strip()) and s[0] != "#"]
    if settings != [
        "[profile.default]",
        'slow-timeout = { period = "60s", terminate-after = 3 }',
        "fail-fast = false",
        "retries = 0",
    ]:
        raise ValueError(f"{CONFIG} has other settings than the budget expects")
    refused = {
        "--config-file",
        "--tool-config-file",
        "--profile",
        "--retries",
        "--fail-fast",
        "--max-fail",
    }
    for option in options:
        if option.partition("=")[0] in refused or option.startswith("-P"):
            raise ValueError(f"{option} changes the policy of the test run")
    for name, value in {"NEXTEST_PROFILE": "default", "NEXTEST_RETRIES": "0"}.items():
        if env.get(name, value) != value:
            raise ValueError(f"{name} changes the policy of the test run")


def over_budget(report, budgets):
    """How many tests `report` has, and those that took their limit or longer."""
    root = ET.parse(report).getroot()
    cases = root.findall("./testsuite/testcase")
    if root.tag != "testsuites" or not cases or root.get("tests") != str(len(cases)):
        raise ValueError("the report of the tests is not complete")
    over = []
    for case in cases:
        seconds = case.get("time", "")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", seconds):
            raise ValueError("the report of the tests has no valid time")
        key = case.attrib["classname"], case.attrib["name"]
        if Decimal(seconds) >= budgets.get(key, LIMIT):
            over.append((*key, seconds))
    return len(cases), over


def main(args):
    budgets = limits(APPROVED)
    options = args[: args.index("--")] if "--" in args else args
    config = CONFIG.read_text()
    check_policy(config, options, os.environ)
    if budgets and (gone := budgets.keys() - inventory(options)):
        raise ValueError(f"exceptions for tests that do not run: {sorted(gone)}")
    # In a new directory, so that no other run supplies the report.
    with tempfile.TemporaryDirectory(prefix="warden-budget-") as directory:
        report = Path(directory).resolve() / "report.xml"
        with_report = report.with_name("nextest.toml")
        with_report.write_text(
            f"{config}\n[profile.default.junit]\npath = {json.dumps(str(report))}\n"
            "store-success-output = false\nstore-failure-output = false\n"
        )
        command = ["cargo", "nextest", "run", "--config-file", str(with_report), *args]
        status = subprocess.run(command, check=False).returncode
        if status and not report.exists():
            return status if status > 0 else 128 - status
        count, over = over_budget(report, budgets)
    for binary, test, seconds in over:
        print(f"OVER BUDGET [{seconds}s] {binary} {test}", file=sys.stderr)
    print(
        f"Test budget: {count} tests, {len(over)} over, {len(budgets)} exceptions",
        file=sys.stderr,
        flush=True,
    )
    if status:
        return status if status > 0 else 128 - status
    return 1 if over else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f"Cannot check the time of the tests: {error}")
