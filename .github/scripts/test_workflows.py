"""Tests for how the workflows run.

Which runs may cancel another, who tags the image, and where images are pulled from.
"""

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / "workflows"
SCRIPTS = WORKFLOWS.parent.parent / "scripts"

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


STEP = r"^      - .*(?:\n(?:        .*)?(?=\n))*"


def jobs(text: str) -> dict[str, tuple[str, list[str]]]:
    """Return each job's keys and its steps, without comments and with aliases resolved."""
    anchors = {
        found[1]: step
        for step in re.findall(STEP, text, re.MULTILINE)
        if (found := re.match(r" *- &([\w-]+)\n", step))
    }
    result = {}
    for job in re.split(r"^  (?=[\w-]+:$)", block(text, "jobs") + "\n", flags=re.MULTILINE)[1:]:
        head, _, body = job.partition("\n    steps:\n")
        steps = [
            anchors[alias[1]] if (alias := re.match(r" *- \*([\w-]+)$", step)) else step
            for step in re.findall(STEP, body, re.MULTILINE)
        ]
        result[head.partition(":")[0]] = (head, steps)
    return result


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
        steps = re.findall(STEP, text, re.MULTILINE)
        tagging = next(i for i, step in enumerate(steps) if "scripts/tag-image.sh " in step)
        self.assertIn("Refuse to replace the image of a published release", steps[tagging - 1])


# What makes Docker pull images: its commands, its actions, and the scripts that run it.
PULL_COMMAND = r"\bdocker (?:build|buildx build|create|pull|run) "
# gate.sh is not one: it runs only the image that its job built.
PULLING_SCRIPTS = frozenset(
    path.name
    for path in SCRIPTS.glob("*.sh")
    if path.name != "gate.sh"
    and re.search(rf"^[^#\n]*{PULL_COMMAND}", path.read_text(), re.MULTILINE)
)
PULLS = re.compile(
    PULL_COMMAND + r"|uses: docker/(?:setup-buildx|setup-qemu|build-push|bake)-action@"
    r"|scripts/(?:" + "|".join(map(re.escape, sorted(PULLING_SCRIPTS))) + r")(?!\S)"
)


class DockerMirrorTest(unittest.TestCase):
    """Docker Hub limits what a runner may pull, so CI pulls through a mirror."""

    BUILDKIT = re.compile(
        r"^          driver-opts: image=(moby/buildkit:\S+@sha256:[0-9a-f]{64})$", re.MULTILINE
    )

    def test_every_job_that_pulls_images_sets_the_mirror_first(self) -> None:
        """Only a job on macOS, which has no Docker, may do without."""
        self.assertLessEqual(
            {"package-binary.sh", "test-linux-packages-docker.sh", "test-systemd-unit-docker.sh"},
            PULLING_SCRIPTS,
        )
        checked = set()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for name, (head, steps) in jobs(path.read_text()).items():
                pulls = [i for i, step in enumerate(steps) if PULLS.search(step)]
                if not pulls or "\n    runs-on: macos-" in head:
                    continue
                checked.add(f"{path.stem}/{name}")
                with self.subTest(workflow=path.name, job=name):
                    mirror = [
                        i for i, step in enumerate(steps) if "run: scripts/docker-mirror.sh" in step
                    ]
                    self.assertEqual(len(mirror), 1, "one step runs scripts/docker-mirror.sh")
                    self.assertLess(mirror[0], pulls[0], "the mirror comes before the first pull")
                    conditions = re.findall(r"^        if: (.*)$", steps[mirror[0]], re.MULTILINE)
                    self.assertLessEqual(set(conditions), {"runner.os == 'Linux'"})
        self.assertLessEqual(
            {
                "build-archives/build",
                "ci/binaries",
                "ci/deny",
                "ci/image",
                "release/build",
                "release/merge",
                "repeatable-build/binaries",
                "repeatable-build/image",
            },
            checked,
        )

    def test_every_builder_uses_the_mirror_and_the_same_pinned_buildkit(self) -> None:
        """A builder ignores the daemon's mirrors, and its default image is a moving tag."""
        images = []
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for name, (_, steps) in jobs(path.read_text()).items():
                for step in steps:
                    if "uses: docker/setup-buildx-action@" not in step:
                        continue
                    with self.subTest(workflow=path.name, job=name):
                        self.assertRegex(
                            step,
                            r"\n          buildkitd-config: "
                            r"(?:\$\{\{ matrix\.attempt\.checkout \}\}/)?"
                            r"\.github/buildkitd\.toml(?:\n|$)",
                        )
                        image = self.BUILDKIT.search(step)
                        self.assertIsNotNone(image, "BuildKit is pinned by digest")
                        images.append(image[1])
        self.assertTrue(images)
        self.assertEqual(len(set(images)), 1, images)


if __name__ == "__main__":
    unittest.main()
