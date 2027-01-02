"""Tests for how the workflows run.

Which runs may cancel another, who tags the image, and where images are pulled from.
"""

import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / "workflows"
ROOT = WORKFLOWS.parent.parent
SCRIPTS = ROOT / "scripts"

# A top-level key and its indented block, the blank and comment lines inside it included.
BLOCK = r"^{}:[^\n]*\n((?:(?:[ #][^\n]*)?\n)*)"


def workflow_files(directory: Path = WORKFLOWS) -> list[Path]:
    """Return every workflow in the directory: GitHub reads both extensions.

    None at all is an error, or a test that loops over them would check nothing.
    """
    found = sorted(path for path in directory.iterdir() if path.suffix in {".yml", ".yaml"})
    if not found:
        raise FileNotFoundError(directory)
    return found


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
        # A job's own keys may follow its steps.
        keys = "\n".join([head, *re.findall(r"^    \S.*$", body, re.MULTILINE)])
        result[head.partition(":")[0]] = (keys, steps)
    return result


class WorkflowFilesTest(unittest.TestCase):
    """GitHub runs a .yaml workflow as it does a .yml one."""

    def test_both_extensions_are_checked(self) -> None:
        """A .yaml file is a workflow too, and nothing else is."""
        with tempfile.TemporaryDirectory() as directory:
            for name in ("b.yaml", "a.yml", "notes.md"):
                (Path(directory) / name).touch()
            found = [path.name for path in workflow_files(Path(directory))]
        self.assertEqual(found, ["a.yml", "b.yaml"])

    def test_no_workflow_is_an_error(self) -> None:
        """A test that loops over none would pass."""
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(FileNotFoundError):
            workflow_files(Path(directory))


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
        for path in workflow_files():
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
        self.assertLessEqual(
            {"ci", "dco", "dependency-review", "fuzz", "server-macos", "zizmor"}, checked
        )

    def test_a_release_run_is_in_no_group(self) -> None:
        """A release is never cancelled or queued, nor are the workflows it calls."""
        self.assertNotIn("concurrency:", (WORKFLOWS / "release.yml").read_text())
        self.assertNotIn("concurrency:", (WORKFLOWS / "build-archives.yml").read_text())

    def test_a_macos_failure_does_not_make_main_red(self) -> None:
        """A slow macOS runner is reported apart from main's CI, which merges wait for."""
        ci = (WORKFLOWS / "ci.yml").read_text()
        macos = (WORKFLOWS / "server-macos.yml").read_text()
        self.assertNotIn("server-macos", ci)
        self.assertNotIn("continue-on-error", macos)
        report = macos.split("\n  report-failure:\n")[1]
        reported = set(jobs(macos)) - {"changes", "report-failure"}
        needs = re.search(r"^    needs: \[(.+)\]$", report, re.MULTILINE)
        self.assertIsNotNone(needs)
        self.assertEqual(set(needs[1].split(", ")), reported)
        self.assertIn(
            "always() && (github.event_name == 'push' || github.event_name == 'schedule')\n"
            "      && github.ref == 'refs/heads/main'\n",
            report,
        )
        self.assertIn('title="macOS server tests failed on main"\n', report)

    def test_a_replaced_run_reports_nothing(self) -> None:
        """critical-path needs its jobs to succeed, and report-red-main needs main."""
        text = (WORKFLOWS / "ci.yml").read_text()
        critical = text.split("\n  critical-path:\n")[1].split("\n    steps:\n")[0]
        # A skipped tag lookup must not count as a failed or cancelled PR.
        self.assertRegex(
            critical,
            r"(?m)^    if: (?:>-\s+)?github\.event_name == 'pull_request'"
            r" && !cancelled\(\) && !failure\(\)$",
        )
        report = text.split("\n  report-red-main:\n")[1].split("\n    steps:\n")[0]
        self.assertIn(
            "always() && (github.event_name == 'push' || github.event_name == 'schedule')\n"
            "      && github.ref == 'refs/heads/main'\n",
            report,
        )


class MainCheckTest(unittest.TestCase):
    """A tag can reuse only the result of a successful push at that commit."""

    def test_only_the_exact_success_skips_duplicate_compilation(self) -> None:
        """Run the decision with a stand-in for the GitHub CLI."""
        _, steps = jobs((WORKFLOWS / "ci.yml").read_text())["main-ci"]
        command = steps[0].split("run: |\n", 1)[1]
        fake = """
        gh() {
            case " $* " in
                *" --workflow ci.yml --branch main --event push --commit abc "*) ;;
                *) return 2 ;;
            esac
            echo "$RESPONSE"
            return "$STATUS"
        }
        """
        for response, status, reuse in [
            ("abc success", "0", True),
            ("abc failure", "0", False),
            ("abc cancelled", "0", False),
            ("abc ", "0", False),
            ("def success", "0", False),
            ("", "0", False),
            ("abc success", "1", False),
        ]:
            with self.subTest(response=response, status=status), tempfile.TemporaryDirectory() as d:
                output = Path(d) / "output"
                output.touch()
                subprocess.run(
                    ["bash", "-eu", "-c", fake + command],
                    env={
                        "GITHUB_SHA": "abc",
                        "GITHUB_OUTPUT": str(output),
                        "RESPONSE": response,
                        "STATUS": status,
                    },
                    check=True,
                    capture_output=True,
                )
                self.assertEqual(output.read_text(), "checked=true\n" if reuse else "")

    def test_build_and_every_partition_are_required_without_verified_main(self) -> None:
        """A failed build skips the matrix. Neither failure nor a skip should pass."""
        _, steps = jobs((WORKFLOWS / "ci.yml").read_text())["test"]
        command = steps[0].split("run: |\n", 1)[1]
        for build, parts, reused, docs, passes in [
            ("success", "success", "false", "false", True),
            ("failure", "skipped", "false", "false", False),
            ("success", "skipped", "false", "false", False),
            ("success", "failure", "false", "false", False),
            ("success", "cancelled", "false", "false", False),
            ("skipped", "skipped", "true", "false", True),
            ("skipped", "skipped", "false", "true", True),
            ("skipped", "skipped", "false", "false", False),
        ]:
            with self.subTest(build=build, parts=parts, reused=reused, docs=docs):
                result = subprocess.run(
                    ["bash", "-eu", "-c", command],
                    env={
                        "BUILD": build,
                        "RESULT": parts,
                        "REUSED": reused,
                        "DOCS": docs,
                        "GITHUB_SHA": "abc",
                    },
                    check=False,
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, passes)

    def test_both_halves_of_lint_are_required_without_verified_main(self) -> None:
        """Prose alone skips the half that only compiles. Nothing else may skip one."""
        _, steps = jobs((WORKFLOWS / "ci.yml").read_text())["lint"]
        command = steps[0].split("run: |\n", 1)[1]
        for workspace, shipped, reused, docs, passes in [
            ("success", "success", "false", "false", True),
            ("failure", "success", "false", "false", False),
            ("cancelled", "success", "false", "false", False),
            ("skipped", "success", "false", "false", False),
            ("success", "failure", "false", "false", False),
            ("success", "cancelled", "false", "false", False),
            ("success", "skipped", "false", "false", False),
            ("success", "skipped", "false", "true", True),
            ("failure", "skipped", "false", "true", False),
            ("skipped", "skipped", "false", "true", False),
            ("skipped", "skipped", "true", "false", True),
            ("skipped", "skipped", "false", "false", False),
        ]:
            with self.subTest(workspace=workspace, shipped=shipped, reused=reused, docs=docs):
                result = subprocess.run(
                    ["bash", "-eu", "-c", command],
                    env={
                        "WORKSPACE": workspace,
                        "SHIPPED": shipped,
                        "REUSED": reused,
                        "DOCS": docs,
                        "GITHUB_SHA": "abc",
                    },
                    check=False,
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, passes)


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
PULL_COMMAND = (
    r"\bdocker(?:-compose\b| (?:compose|(?:(?:image|container|buildx) )?"
    r"(?:build|bake|create|pull|run))\b)"
)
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
# A runner pulls the image of a Docker action, a job's container or a service before the
# job's first step, so no step can set the mirror for it. Every action a workflow uses is
# listed, so that a new one is looked at: its action.yml says whether it is one.
ACTIONS_WITHOUT_IMAGES = frozenset(
    {
        "Swatinem/rust-cache",
        "actions/attest-build-provenance",
        "actions/cache/restore",
        "actions/cache/save",
        "actions/checkout",
        "actions/dependency-review-action",
        "actions/deploy-pages",
        "actions/download-artifact",
        "actions/upload-artifact",
        "actions/upload-pages-artifact",
        "dependabot/fetch-metadata",
        "docker/build-push-action",
        "docker/login-action",
        "docker/metadata-action",
        "docker/setup-buildx-action",
        "github/codeql-action/analyze",
        "github/codeql-action/init",
        "github/codeql-action/upload-sarif",
        "taiki-e/install-action",
    }
)
# The known exceptions, each with why the mirror does not matter to it.
ACTIONS_WITH_IMAGES = {
    "ossf/scorecard-action": "a Docker action whose image is on ghcr.io, not Docker Hub",
    "zizmorcore/zizmor-action": "runs its image from ghcr.io, not Docker Hub",
}
# A Docker action that only a job that never runs may name: it holds the pin.
PINNED_ONLY = "EmbarkStudios/cargo-deny-action"
DIGEST = r"@sha256:[0-9a-f]{64}"
# The options of `docker run`, `create` and `pull` that the workflows and scripts use.
FLAGS = frozenset({"--rm", "-i", "-t", "-d", "--privileged", "--quiet", "-q"})
VALUE_OPTIONS = frozenset(
    {"-e", "--env", "-v", "--volume", "--mount", "--tmpfs", "-w", "--workdir", "--name",
     "--platform", "--user", "-u", "--network", "--entrypoint"}
)  # fmt: skip


def commands(text: str) -> str:
    """Return the text without comment lines, with continued lines joined."""
    return re.sub(r"^\s*#.*$", "", text, flags=re.MULTILINE).replace("\\\n", " ")


def image_argument(arguments: str) -> str | None:
    """Return the image that `docker run`, `create` or `pull` names, if it can tell."""
    lexer = shlex.shlex(arguments, posix=True)
    lexer.whitespace_split = True
    while token := lexer.get_token():
        if token in VALUE_OPTIONS:
            lexer.get_token()
        elif token not in FLAGS and not (token.startswith("--") and "=" in token):
            return None if token.startswith("-") else token
    return None


def pinned(image: str, text: str) -> bool:
    """Whether an image is pinned by digest, itself or through the variable it names."""
    if not (variable := re.fullmatch(r"\$\{?(\w+)\}?", image)):
        return re.fullmatch(rf"[^$\s]+{DIGEST}", image) is not None
    name = variable[1]
    # A script may read the image from elsewhere, and refuse one without a digest.
    if re.search(rf"\[\[ ! \${name} =~ \^\S*@sha256:\[0-9a-f\]\{{64\}}\$ \]\]", text):
        return True
    values = re.findall(rf"^\s*{name}=(.*)$", text, re.MULTILINE)
    return bool(values) and all(re.fullmatch(rf"[^$\s]+{DIGEST}", value) for value in values)


def image_problems(text: str) -> list[str]:
    """Return what a workflow step or a script would pull without a digest."""
    code = commands(text)
    problems = []
    if re.search(r"\bdocker[- ]compose\b", code):
        problems.append("docker compose pulls images that nothing here checks")
    # A line can have several, so each one is looked at, up to the next.
    command = r"\bdocker (?:(?:image|container) )?(?:pull|run|create)\b"
    for found in re.finditer(rf"({command})(?=(.*))", code):
        own = re.split(command, found[2])[0]
        if (
            re.match(r"docker (?:container )?(?:run|create)$", found[1])
            and own.startswith(" --pull=never ")
            and len(re.findall(r"--pull\b", own)) == 1  # Docker takes the last one.
        ):
            continue  # Docker fails if the image is not there already.
        image = image_argument(found[2])
        if image is None or not pinned(image, code):
            problems.append(f"an image without a digest: {found[1]}{own.rstrip()}")
    for found in re.finditer(
        r"(?:^\s*(?:sbom|attests):|--(?:sbom|attest)\b)(.*)$", code, re.MULTILINE
    ):
        value = found[1].strip(" =")
        if value != "false" and not re.search(rf"generator=\S+{DIGEST}", value):
            problems.append(f"an attestation whose generator is not pinned: {found[0].strip()}")
    return problems


def dockerfile_problems(text: str) -> list[str]:
    """Return the outside images that a Dockerfile takes without a digest."""
    stages: set[str] = set()
    images = re.findall(r"^#\s*syntax\s*=\s*(\S+)", text, re.MULTILINE | re.IGNORECASE)
    for line in commands(text).splitlines():
        words = line.split()
        if words and words[0].upper() == "FROM":
            rest = [word for word in words[1:] if not word.startswith("--")]
            if rest[0] not in stages | {"scratch"}:
                images.append(rest[0])
            if len(rest) > 2:  # noqa: PLR2004
                stages.add(rest[2])
        else:
            images += [
                name for name in re.findall(r"[-,=]from=([^\s,]+)", line) if name not in stages
            ]
    return [image for image in images if not re.fullmatch(rf"[^$\s]+{DIGEST}", image)]


def early_pull_problems(keys: str, steps: list[str]) -> list[str]:
    """Return what a job would make its runner pull before any step, or cannot tell."""
    problems = [
        f"{key}: is pulled before any step"
        for key in re.findall(r"^    (container|services):", keys, re.MULTILINE)
    ]
    never_runs = re.search(r"^    if: false$", keys, re.MULTILINE) is not None
    for text in [keys, *steps]:
        for used in re.findall(r"^ *(?:- )?uses: *[\"']?([^\s\"'#]+)", text, re.MULTILINE):
            name = used.partition("@")[0]
            known = (
                name.startswith(("./", "$/"))
                or name in ACTIONS_WITHOUT_IMAGES
                or name in ACTIONS_WITH_IMAGES
                or (name == PINNED_ONLY and never_runs)
            )
            if not known:
                problems.append(f"{name}: not a known action without an image to pull")
    return problems


def mirror_problems(steps: list[str]) -> list[str]:
    """Return what keeps a job that pulls images from doing so through the mirror."""
    pulls = [i for i, step in enumerate(steps) if PULLS.search(commands(step))]
    mirror = [i for i, step in enumerate(steps) if "docker-mirror.sh" in step]
    if len(mirror) != 1:
        return ["one step runs scripts/docker-mirror.sh"]
    step = steps[mirror[0]]
    problems = []
    if pulls and mirror[0] >= pulls[0]:
        problems.append("the mirror comes before the first pull")
    if not re.search(r"^        run: scripts/docker-mirror\.sh$", step, re.MULTILINE):
        problems.append("the mirror step runs the script and nothing else")
    if "continue-on-error" in step:
        problems.append("the mirror step may not continue on error")
    conditions = set(re.findall(r"^        if: (.*)$", step, re.MULTILINE))
    if not conditions <= {"runner.os == 'Linux'"}:
        problems.append("the mirror step runs on every Linux runner")
    return problems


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
        for path in workflow_files():
            for name, (head, steps) in jobs(path.read_text()).items():
                if not any(PULLS.search(commands(step)) for step in steps):
                    continue
                if "\n    runs-on: macos-" in head:
                    continue
                checked.add(f"{path.stem}/{name}")
                with self.subTest(workflow=path.name, job=name):
                    self.assertEqual(mirror_problems(steps), [])
        self.assertLessEqual(
            {
                "advisories/advisories",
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

    def test_no_job_pulls_an_image_before_its_first_step(self) -> None:
        """Nothing can set the mirror that early."""
        for path in workflow_files():
            for name, (keys, steps) in jobs(path.read_text()).items():
                with self.subTest(workflow=path.name, job=name):
                    self.assertEqual(early_pull_problems(keys, steps), [])

    def test_every_image_is_pinned_by_digest(self) -> None:
        """A tag alone would let the mirror choose the image."""
        listed = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z", "*Dockerfile*"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split("\0")
        dockerfiles = [name for name in listed if name]
        self.assertIn("Dockerfile", dockerfiles)
        for name in dockerfiles:
            with self.subTest(file=name):
                self.assertEqual(dockerfile_problems((ROOT / name).read_text()), [])
        for script in sorted(PULLING_SCRIPTS):
            with self.subTest(script=script):
                self.assertEqual(image_problems((SCRIPTS / script).read_text()), [])
        for path in workflow_files():
            for name, (_, steps) in jobs(path.read_text()).items():
                with self.subTest(workflow=path.name, job=name):
                    self.assertEqual([p for step in steps for p in image_problems(step)], [])

    def test_every_builder_uses_the_mirror_and_the_same_pinned_buildkit(self) -> None:
        """A builder ignores the daemon's mirrors, and its default image is a moving tag."""
        images = []
        for path in workflow_files():
            for name, (_, steps) in jobs(path.read_text()).items():
                for step in steps:
                    if "uses: docker/setup-buildx-action@" not in step:
                        continue
                    with self.subTest(workflow=path.name, job=name):
                        self.assertRegex(
                            step,
                            r"\n          buildkitd-config: "
                            r"\$\{\{ runner\.temp \}\}/buildkitd\.toml(?:\n|$)",
                        )
                        image = self.BUILDKIT.search(step)
                        self.assertIsNotNone(image, "BuildKit is pinned by digest")
                        images.append(image[1])
        self.assertTrue(images)
        self.assertEqual(len(set(images)), 1, images)


class DockerChecksTest(unittest.TestCase):
    """The checks refuse what they are there to refuse."""

    PIN = "@sha256:" + "0" * 64
    MIRROR = "      - name: mirror\n        run: scripts/docker-mirror.sh"
    PULL = "      - run: scripts/test-systemd-unit-docker.sh binary"

    def test_images_without_a_digest(self) -> None:
        """In commands, and through variables."""
        for text in (
            "docker pull debian:13",
            "docker image pull debian:13",
            "run: docker run --rm -v a:/a debian:13 true",
            'image=debian:13\ndocker run -d "$image"',
            f'image=debian:13{self.PIN}\nimage=debian:13\ndocker create "$image"',
            'docker run "$image"',
            f"docker run --unheard-of x debian{self.PIN}",
            "docker compose up",
            "docker-compose pull",
            "          sbom: true",
            "          attests: type=sbom",
            "docker buildx build --sbom=true .",
            # Docker takes the last one.
            'docker run --pull=never --pull=always "$1"',
            'docker run --pull=never --rm --pull always "$1"',
            # Also after another on the same line.
            'docker run --pull=never "$1"; docker run debian:13',
            'docker run --pull=never "$1" || docker pull debian:13',
            f"docker pull debian:13{self.PIN} && docker create debian:13",
            "docker pull debian:13 && docker create --pull=never debian:13",
        ):
            with self.subTest(text=text):
                self.assertTrue(image_problems(text))

    def test_images_with_a_digest(self) -> None:
        """And what pulls nothing."""
        for text in (
            f"docker pull debian:13{self.PIN}",
            f'image=debian:13{self.PIN}\ndocker run --rm -e "A=$b" \\\n  "$image" bash',
            '[[ ! $b =~ ^rust:[a-z]+@sha256:[0-9a-f]{64}$ ]]\ndocker run "$b"',
            "# docker pull debian:13",
            'docker run --pull=never --rm "$1" --version',
            'docker run --pull=never "$1" | docker run --pull=never -i "$2"',
            f"docker pull debian:13{self.PIN} && docker run --pull=never debian:13",
            "          sbom: false",
            f"          sbom: generator=docker/scanner{self.PIN}",
        ):
            with self.subTest(text=text):
                self.assertEqual(image_problems(text), [])

    def test_dockerfiles(self) -> None:
        """A stage's name is not an outside image."""
        good = f"FROM rust{self.PIN} AS builder\nFROM builder\nCOPY --from=builder a b\n"
        self.assertEqual(dockerfile_problems(good), [])
        for line in (
            "FROM debian:13",
            "FROM --platform=linux/amd64 debian:13 AS x",
            "FROM $BASE",
            "COPY --from=nginx:1 a b",
            "RUN --mount=type=bind,from=alpine:3 true",
            "# syntax=docker/dockerfile:1",
        ):
            with self.subTest(line=line):
                self.assertTrue(dockerfile_problems(good + line if line[0] != "#" else line))

    def test_pulls_before_the_first_step(self) -> None:
        """A container, a service or a Docker action."""
        for keys, step in (
            ("    container: debian:13", ""),
            ("    services:", ""),
            ("", "      - uses: docker://alpine:3"),
            ("", f"      - uses: {PINNED_ONLY}@abc"),
            ("", "      - name: x\n        uses: someone/unheard-of@abc"),
            ("    uses: someone/workflows/.github/workflows/x.yml@abc", ""),
        ):
            with self.subTest(keys=keys, step=step):
                self.assertTrue(early_pull_problems(keys, [step]))
        pin = f"      - uses: {PINNED_ONLY}@abc"
        self.assertEqual(early_pull_problems("    if: false", [pin]), [])

    def test_a_mirror_step_that_may_not_do_its_work(self) -> None:
        """The run line is exact, and its failure fails the job."""
        self.assertEqual(mirror_problems([self.MIRROR, self.PULL]), [])
        for steps in (
            [self.PULL],
            [self.PULL, self.MIRROR],
            [self.MIRROR + " || true", self.PULL],
            [self.MIRROR + "\n        continue-on-error: true", self.PULL],
            [self.MIRROR + "\n        if: false", self.PULL],
        ):
            with self.subTest(steps=steps):
                self.assertTrue(mirror_problems(steps))
        for command in ("docker compose up", "docker image pull x", "docker buildx bake"):
            with self.subTest(command=command):
                self.assertTrue(mirror_problems([f"      - run: {command}", self.MIRROR]))


if __name__ == "__main__":
    unittest.main()
