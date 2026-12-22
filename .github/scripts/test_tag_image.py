"""Tests for scripts/tag-image.sh, which otherwise only runs during a release.

`docker` and `curl` are stand-ins that answer from files and record how they were
called, so nothing here reaches a registry.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

IMAGE = "ghcr.io/example/warden"
REF = f"{IMAGE}:1.2.3"
AMD64 = "sha256:" + "a" * 64
ARM64 = "sha256:" + "b" * 64
TAGGED = "sha256:" + "c" * 64
SOURCES = f"{IMAGE}@{AMD64} {IMAGE}@{ARM64}"
CREATE = f"buildx imagetools create --tag {REF} {SOURCES}"
SECRET = "test-token"  # noqa: S105 - a made-up value
INDEX = {"schemaVersion": 2, "manifests": [{"digest": AMD64}, {"digest": ARM64}]}

DOCKER = """#!/usr/bin/env bash
echo "$*" >> "$STUB/docker-calls"
case "$*" in
  *' create --dry-run '*) cat "$STUB/planned" ;;
  *' create '*) [ ! -e "$STUB/push-fails" ] ;;
  *' inspect '*) cat "$STUB/inspected" ;;
  *) exit 64 ;;
esac
"""
CURL = """#!/usr/bin/env bash
echo "$*" >> "$STUB/curl-args"
cat >> "$STUB/curl-config"
case "$*" in
  *'https://ghcr.io/token?service=ghcr.io&scope=repository:example/warden:pull')
    cat "$STUB/token"
    ;;
  *'https://ghcr.io/v2/example/warden/manifests/1.2.3') cat "$STUB/current" ;;
  *) exit 64 ;;
esac
"""


class TagImageTest(unittest.TestCase):
    """The tag is set once, and never moved."""

    def setUp(self) -> None:
        """Make the stand-ins, with a registry that does not hold the tag yet."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.stub = Path(directory.name)
        (self.stub / "bin").mkdir()
        for name, content in (("docker", DOCKER), ("curl", CURL)):
            file = self.stub / "bin" / name
            file.write_text(content)
            file.chmod(0o755)
        self.answer("token", '{"token":"registry-token"}', 200)
        self.answer("current", '{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', 404)
        (self.stub / "planned").write_text(json.dumps(INDEX, indent=2) + "\n")
        (self.stub / "inspected").write_text(json.dumps({"digest": TAGGED}))

    def answer(self, name: str, body: str, status: int) -> None:
        """Set a registry answer: the body, then the status on its own line."""
        (self.stub / name).write_text(f"{body}\n{status}")

    def tag(self, *args: str) -> tuple[int, str, str]:
        """Run the script; return its status, output and errors."""
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/tag-image.sh"), *(args or (REF, AMD64, ARM64))],
            env={
                "PATH": f"{self.stub}/bin:{os.environ['PATH']}",
                "STUB": str(self.stub),
                "GITHUB_ACTOR": "releaser",
                "GH_TOKEN": SECRET,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode, result.stdout, result.stderr

    def created(self) -> bool:
        """Tell whether the tag was written."""
        calls = self.stub / "docker-calls"
        return calls.exists() and CREATE in calls.read_text().splitlines()

    def refuses(self, reason: str, *args: str) -> None:
        """Check that the run fails for this reason, prints no digest and tags nothing."""
        status, output, errors = self.tag(*args)
        self.assertNotEqual(status, 0)
        self.assertEqual(output, "")
        self.assertIn(reason, errors)
        self.assertFalse(self.created())

    def test_sets_a_tag_that_does_not_exist(self) -> None:
        """The first run tags the image and prints its digest."""
        self.assertEqual(self.tag(), (0, f"{TAGGED}\n", ""))
        self.assertTrue(self.created())

    def test_stops_when_the_tag_cannot_be_written(self) -> None:
        """A failed push prints no digest, so nothing is attested."""
        (self.stub / "push-fails").touch()
        status, output, _ = self.tag()
        self.assertNotEqual(status, 0)
        self.assertEqual(output, "")

    def test_leaves_a_tag_that_already_names_this_image(self) -> None:
        """A rerun of this job alone goes on, and writes nothing."""
        self.answer("current", json.dumps(dict(reversed(INDEX.items()))), 200)
        self.assertEqual(self.tag(), (0, f"{TAGGED}\n", f"{REF} already names this image\n"))
        self.assertFalse(self.created())

    def test_refuses_to_move_the_tag(self) -> None:
        """A rebuilt image never replaces the one a signed manifest may name."""
        self.answer("current", json.dumps({**INDEX, "manifests": [{"digest": TAGGED}]}), 200)
        self.refuses("already names another image")

    def test_refuses_when_the_registry_does_not_say(self) -> None:
        """Only a 404 means that there is no such tag."""
        for status in (0, 301, 401, 403, 429, 500):
            with self.subTest(status=status):
                self.answer("current", "{}", status)
                self.refuses("could not tell")
        self.answer("current", "not json", 200)
        self.refuses("could not tell")
        (self.stub / "current").unlink()
        self.refuses("could not tell")

    def test_refuses_without_a_registry_token(self) -> None:
        """A 404 to an unidentified caller could hide a tag."""
        for body, status in (("{}", 200), ("not json", 200), ("{}", 403), ("{}", 404)):
            with self.subTest(body=body, status=status):
                self.answer("token", body, status)
                self.refuses("could not tell")

    def test_refuses_when_the_image_cannot_be_planned(self) -> None:
        """Without the index to compare, a tag that exists stays as it is."""
        self.answer("current", json.dumps(INDEX), 200)
        for planned in ("", "not json"):
            with self.subTest(planned=planned):
                (self.stub / "planned").write_text(planned)
                self.refuses("could not tell")

    def test_refuses_malformed_arguments(self) -> None:
        """A digest a build did not record, or more than one tag, stops here."""
        self.refuses("did not record its image digest", REF, AMD64, "")
        self.refuses("did not record its image digest", REF, "sha256:abc", ARM64)
        self.refuses("not one image tag", f"{REF}\n{IMAGE}:latest", AMD64, ARM64)
        self.refuses("not one image tag", "", AMD64, ARM64)

    def test_refuses_an_image_without_a_digest(self) -> None:
        """What would be attested must be a digest."""
        (self.stub / "inspected").write_text("{}")
        status, output, errors = self.tag()
        self.assertNotEqual(status, 0)
        self.assertEqual(output, "")
        self.assertIn("unexpected digest", errors)

    def test_keeps_tokens_off_the_command_line(self) -> None:
        """Other processes can read arguments, so curl gets both tokens on its input."""
        self.tag()
        args = (self.stub / "curl-args").read_text()
        self.assertNotIn(SECRET, args)
        self.assertNotIn("registry-token", args)
        self.assertEqual(
            (self.stub / "curl-config").read_text().splitlines(),
            [f'user = "releaser:{SECRET}"', 'header = "Authorization: Bearer registry-token"'],
        )


if __name__ == "__main__":
    unittest.main()
