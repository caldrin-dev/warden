"""Tests for nextest_budget.py: the limit at its boundary, and who may raise it."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import nextest_budget as budget
from nextest_budget import Allowance, check_policy, inventory, limits, main, over_budget

CONFIG = (Path(__file__).resolve().parents[1] / ".config/nextest.toml").read_text()
CASE = Allowance("broker::it", "clock::wait", 1820, "The kernel's own timer is what it checks")


def report(*cases, count=None):
    rows = "".join(
        f'<testcase classname="{binary}" name="{test}" time="{seconds}"/>'
        for binary, test, seconds in cases
    )
    count = len(cases) if count is None else count
    return f'<testsuites tests="{count}"><testsuite>{rows}</testsuite></testsuites>'


class BudgetTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.report = Path(directory.name) / "report.xml"

    def over(self, text, budgets=None):
        self.report.write_text(text)
        return over_budget(self.report, budgets or {})

    def test_a_second_is_over_and_a_millisecond_less_is_not(self):
        for seconds, is_over in (("0.999", 0), ("1.000", 1), ("1.001", 1), ("61.2", 1)):
            with self.subTest(seconds=seconds):
                count, over = self.over(report(("broker", "renewal", seconds)))
                self.assertEqual((count, len(over)), (1, is_over))

    def test_a_report_without_all_its_times_is_refused(self):
        for text in (
            report(),
            report(("broker", "renewal", "0.1"), count=2),
            report(("broker", "renewal", "NaN")),
            report(("broker", "renewal", "-1")),
            report(("broker", "renewal", "")),
            "<testsuites",
        ):
            with self.subTest(text=text), self.assertRaises((ValueError, SyntaxError)):
                self.over(text)

    def test_an_exception_is_for_one_test_of_one_binary(self):
        budgets = limits([CASE])
        cases = [
            ("broker::it", "clock::wait", "1.899"),
            ("broker::it", "clock::wait", "1.900"),
            ("broker::it", "clock::wait_more", "1.000"),
            ("cli::it", "clock::wait", "1.000"),
        ]
        self.assertEqual(self.over(report(*cases), budgets), (4, cases[1:]))

    def test_ten_exceptions_at_most_each_complete(self):
        ten = [CASE._replace(test=f"clock::case_{n}") for n in range(10)]
        self.assertEqual(len(limits(ten)), 10)
        for refused in (
            [*ten, CASE],
            [CASE, CASE],
            [CASE._replace(binary="broker::*")],
            [CASE._replace(test="clock::wait) | all(")],
            [CASE._replace(test="")],
            [CASE._replace(measured_ms=999)],
            [CASE._replace(measured_ms=60000)],
            [CASE._replace(measured_ms=1820.0)],
            [CASE._replace(reason=" ")],
        ):
            with self.subTest(refused=refused), self.assertRaises(ValueError):
                limits(refused)

    def test_an_exception_for_a_test_that_cannot_run_is_refused(self):
        """A filter or a part of the tests does not hide that the test is still there."""
        listed = {
            "broker::it": {
                "testcases": {"clock::wait": {"ignored": False}, "old": {"ignored": True}}
            },
            "demo": {"testcases": {}},
        }
        archive = ["--archive-file", "a.tar.zst", "--workspace-remap", "here"]
        options = [*archive, "--extract-to", "here", "--partition", "slice:1/3", "-E", "test(x)"]
        with patch(
            "subprocess.check_output", return_value=json.dumps({"rust-suites": listed})
        ) as ran:
            self.assertEqual(inventory(options), {("broker::it", "clock::wait")})
            self.assertEqual(ran.call_args.args[0][5:], archive)
            inventory(["-p", "broker", "-E", "test(x)"])
            self.assertEqual(
                ran.call_args.args[0][5:], ["--workspace", "--all-features", "--locked"]
            )
            with (
                patch.object(budget, "APPROVED", [CASE._replace(test="old")]),
                patch.object(budget, "CONFIG", Path(__file__).parents[1] / ".config/nextest.toml"),
                patch("subprocess.run") as run,
                self.assertRaises(ValueError),
            ):
                main(options)
            run.assert_not_called()

    def test_nothing_else_can_change_the_policy(self):
        check_policy(CONFIG, ["--workspace", "-E", "test(x)"], {"NEXTEST_RETRIES": "0"})
        for config, options, env in (
            (CONFIG + "\n[[profile.default.overrides]]\n", [], {}),
            (CONFIG.replace("fail-fast = false", "fail-fast = true"), [], {}),
            (CONFIG, ["--tool-config-file=extra"], {}),
            (CONFIG, ["--config-file", "extra"], {}),
            (CONFIG, ["-Pcustom"], {}),
            (CONFIG, ["--retries=1"], {}),
            (CONFIG, [], {"NEXTEST_PROFILE": "other"}),
            (CONFIG, [], {"NEXTEST_RETRIES": "1"}),
        ):
            with self.subTest(options=options, env=env), self.assertRaises(ValueError):
                check_policy(config, options, env)


if __name__ == "__main__":
    unittest.main()
