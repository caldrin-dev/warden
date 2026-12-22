"""Tests for how the workflows run: which runs may cancel another, and who tags the image."""

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / "workflows"

# A top-level key and its indented block, the blank and comment lines inside it included.
BLOCK = r"^{}:[^\n]*\n((?:(?:[ #][^\n]*)?\n)*)"


def block(text: str, key: str) -> str:
    """Return the block of a top-level key without its comments, or nothing."""
    found = re.search(BLOCK.format(re.escape(key)), text, re.MULTILINE)
    if found is None:
        return ""
    lines = found[1].splitlines()
    return "\n".join(line for line in lines if line.strip() and not line.lstrip().startswith("#"))


def triggers(text: str) -> set[str]:
    """Return the events that start a workflow."""
    return set(re.findall(r"^  ([a-z_]+):", block(text, "on"), re.MULTILINE))


class ConcurrencyTest(unittest.TestCase):
    """Only a newer run for the same pull request may cancel a run."""

    def test_a_pull_request_run_replaces_only_its_own_older_run(self) -> None:
        """Every other run gets a group of its own, so none waits for or replaces another.

        GitHub keeps one pending run per group even with cancel-in-progress false, so a
        group shared by the runs on main would drop some of them. The group starts with
        the workflow's own name, written out: in a called workflow, github.workflow is
        the caller's.
        """
        checked = set()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text()
            events = triggers(text)
            self.assertTrue(events, path.name)
            if "pull_request" not in events:
                continue
            checked.add(path.stem)
            if events == {"pull_request"}:
                number = "github.event.pull_request.number"
                cancel = "true"
            else:
                number = "github.event.pull_request.number || github.run_id"
                cancel = "${{ github.event_name == 'pull_request' }}"
            with self.subTest(workflow=path.name):
                self.assertEqual(
                    block(text, "concurrency"),
                    f"  group: {path.stem}-${{{{ {number} }}}}\n  cancel-in-progress: {cancel}",
                )
        self.assertLessEqual({"ci", "dco", "dependency-review", "fuzz", "zizmor"}, checked)

    def test_a_release_run_is_in_no_group(self) -> None:
        """A release is never cancelled or queued, nor are the workflows it calls."""
        self.assertNotIn("concurrency:", (WORKFLOWS / "release.yml").read_text())
        self.assertNotIn("concurrency:", (WORKFLOWS / "build-archives.yml").read_text())

    def test_a_replaced_run_reports_nothing(self) -> None:
        """critical-path needs its jobs to succeed, and report-red-main needs main."""
        text = (WORKFLOWS / "ci.yml").read_text()
        critical = text.split("\n  critical-path:\n")[1].split("\n    steps:\n")[0]
        self.assertIn("\n    if: github.event_name == 'pull_request'\n", critical)
        report = text.split("\n  report-red-main:\n")[1].split("\n    steps:\n")[0]
        self.assertIn(
            "always() && (github.event_name == 'push' || github.event_name == 'schedule')\n"
            "      && github.ref == 'refs/heads/main'\n",
            report,
        )


class ReleaseImageTest(unittest.TestCase):
    """The image's tag is set by the script that refuses to move it."""

    def test_only_the_script_sets_the_tag(self) -> None:
        """It runs once, right after the check that the release is not published."""
        text = (WORKFLOWS / "release.yml").read_text()
        self.assertNotIn("imagetools create", text)
        self.assertEqual(text.count("scripts/tag-image.sh "), 1)
        steps = re.findall(r"^      - .*(?:\n(?:        .*)?(?=\n))*", text, re.MULTILINE)
        tagging = next(i for i, step in enumerate(steps) if "scripts/tag-image.sh " in step)
        self.assertIn("Refuse to replace the image of a published release", steps[tagging - 1])


if __name__ == "__main__":
    unittest.main()
