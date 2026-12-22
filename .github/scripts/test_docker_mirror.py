"""Tests for scripts/docker-mirror.sh, which points a runner's Docker daemon at a mirror.

They run the real script. `curl`, `sudo`, `systemctl` and `docker` are stand-ins: the mirror
answers with the status a test names, files in /etc/docker land in a temporary directory, and
the daemon's settings are those of the file at its last restart.
"""

import json
import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
MIRROR = "https://mirror.gcr.io"

CURL = """#!/usr/bin/env bash
case "$*" in *"--max-time "*) ;; *) exit 64 ;; esac
[ "${@: -1}" = https://mirror.gcr.io/v2/ ] || exit 64
status=$(cat "$STUB/mirror-status")
printf '%s' "$status"
[ "$status" != 000 ] || exit 28
"""
SUDO = """#!/usr/bin/env bash
exec "${@//\\/etc\\/docker/$STUB/etc}"
"""
SYSTEMCTL = """#!/usr/bin/env bash
[ "$*" = "restart docker" ] || exit 64
[ ! -e "$STUB/restart-fails" ] || exit 1
[ -e "$STUB/ignores-config" ] || cp "$STUB/etc/daemon.json" "$STUB/running.json"
"""
DOCKER = """#!/usr/bin/env bash
[ "$*" = "info --format {{json .RegistryConfig.Mirrors}}" ] || exit 64
jq -c '[.["registry-mirrors"][]? + "/"]' "$STUB/running.json"
"""


class DockerMirrorTest(unittest.TestCase):
    """The daemon uses the mirror and keeps its other settings, or the job fails."""

    def setUp(self) -> None:
        """Make the stand-ins, with a running daemon that has no configuration file."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.stub = Path(directory.name)
        (self.stub / "bin").mkdir()
        for name, content in (
            ("curl", CURL),
            ("sudo", SUDO),
            ("systemctl", SYSTEMCTL),
            ("docker", DOCKER),
        ):
            file = self.stub / "bin" / name
            file.write_text(content)
            file.chmod(0o755)
        (self.stub / "running.json").write_text("{}")
        # What a registry answers to someone with no token yet.
        (self.stub / "mirror-status").write_text("401")
        self.runner_temp = self.stub / "runner-temp"
        self.runner_temp.mkdir()
        self.builders = self.runner_temp / "buildkitd.toml"
        self.config = self.stub / "etc" / "daemon.json"

    def configure(self, content: str) -> None:
        """Give the daemon a configuration file."""
        self.config.parent.mkdir()
        self.config.write_text(content)

    def run_script(self, actions: str = "true") -> subprocess.CompletedProcess[str]:
        """Run the script, on a runner unless told otherwise."""
        return subprocess.run(
            ["bash", str(ROOT / "scripts/docker-mirror.sh")],
            env={
                "PATH": f"{self.stub}/bin:{os.environ['PATH']}",
                "STUB": str(self.stub),
                "GITHUB_ACTIONS": actions,
                "RUNNER_TEMP": str(self.runner_temp),
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def test_the_mirror_joins_the_settings_of_the_runner(self) -> None:
        """Nothing else in the file changes."""
        settings = {"exec-opts": ["native.cgroupdriver=cgroupfs"], "cgroup-parent": "/actions_job"}
        self.configure(json.dumps(settings))
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = settings | {"registry-mirrors": [MIRROR]}
        self.assertEqual(json.loads(self.config.read_text()), expected)
        self.assertIn(MIRROR, result.stdout)

    def test_a_runner_without_a_file_gets_one(self) -> None:
        """The directory may be missing too."""
        self.assertEqual(self.run_script().returncode, 0)
        self.assertEqual(json.loads(self.config.read_text()), {"registry-mirrors": [MIRROR]})

    def test_the_mirror_comes_first_and_once(self) -> None:
        """A second run changes nothing."""
        self.configure(json.dumps({"registry-mirrors": ["https://mirror.example.com", MIRROR]}))
        for _ in range(2):
            self.assertEqual(self.run_script().returncode, 0)
            self.assertEqual(
                json.loads(self.config.read_text())["registry-mirrors"],
                [MIRROR, "https://mirror.example.com"],
            )

    def test_an_unreadable_file_is_left_alone(self) -> None:
        """The runner's settings are not replaced by a guess."""
        for content in ("", "{not json"):
            with self.subTest(content=content):
                self.config.unlink(missing_ok=True)
                self.config.parent.mkdir(exist_ok=True)
                self.config.write_text(content)
                self.assertNotEqual(self.run_script().returncode, 0)
                self.assertEqual(self.config.read_text(), content)

    def test_a_daemon_that_does_not_take_the_mirror_fails_the_job(self) -> None:
        """Otherwise the pulls would go to Docker Hub with nothing saying so."""
        for failure in ("restart-fails", "ignores-config"):
            with self.subTest(failure=failure):
                (self.stub / failure).touch()
                self.assertNotEqual(self.run_script().returncode, 0)
                (self.stub / failure).unlink()

    def test_it_refuses_to_run_outside_a_runner(self) -> None:
        """It would change the Docker daemon of someone's machine."""
        self.assertEqual(self.run_script(actions="").returncode, 2)
        self.assertFalse(self.config.exists())

    def test_the_builders_get_the_same_mirror(self) -> None:
        """BuildKit takes a host name where Docker takes a URL."""
        self.assertEqual(self.run_script().returncode, 0)
        self.assertEqual(
            tomllib.loads(self.builders.read_text()),
            {"registry": {"docker.io": {"mirrors": [MIRROR.removeprefix("https://")]}}},
        )

    def test_a_mirror_that_does_not_answer_is_left_out(self) -> None:
        """The mirror only spares Docker Hub's limit, so its outage fails nothing."""
        settings = json.dumps({"cgroup-parent": "/actions_job"})
        self.configure(settings)
        for status in ("000", "404", "429", "503"):
            with self.subTest(status=status):
                (self.stub / "mirror-status").write_text(status)
                result = self.run_script()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"::warning::{MIRROR} did not answer", result.stdout)
                self.assertEqual(self.config.read_text(), settings)
                self.assertEqual((self.stub / "running.json").read_text(), "{}")
                self.assertEqual(tomllib.loads(self.builders.read_text()), {})


class BuildCargoDenyTest(unittest.TestCase):
    """CI builds cargo-deny's action at the commit that advisories.yml pins."""

    def test_it_builds_the_pinned_commit(self) -> None:
        """The pin is the one `uses:` line, which Dependabot updates."""
        workflow = (ROOT / ".github/workflows/advisories.yml").read_text()
        [pin] = re.findall(r"uses: EmbarkStudios/cargo-deny-action@([0-9a-f]{40}) ", workflow)
        with tempfile.TemporaryDirectory() as stub:
            docker = Path(stub) / "docker"
            docker.write_text('#!/usr/bin/env bash\necho "$*"\n')
            docker.chmod(0o755)
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/build-cargo-deny.sh")],
                env={"PATH": f"{stub}:{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        repository = "https://github.com/EmbarkStudios/cargo-deny-action.git"
        self.assertEqual(result.stdout, f"build -t warden-deny {repository}#{pin}\n")


if __name__ == "__main__":
    unittest.main()
