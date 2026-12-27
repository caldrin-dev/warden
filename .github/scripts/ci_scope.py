"""Choose work for a PR merge tree. Unknown inputs always get the full suite."""

import sys

# Explicit because some Markdown is compiled into the CLI or read by tests.
PROSE = {
    "AGENTS.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "README.md",
    "SECURITY.md",
    "docs/1password-items.md",
    "docs/agent-usage.md",
    "docs/assurance-case.md",
    "docs/building.md",
    "docs/ci-budgets.md",
    "docs/demo.md",
    "docs/deployment-systemd.md",
    "docs/deployment.md",
    "docs/design-language.md",
    "docs/design.md",
    "docs/github-app.md",
    "docs/interfaces.md",
    "docs/local-backend.md",
    "docs/native-controller.md",
    "docs/notifications.md",
    "docs/proxy-operation.md",
    "docs/releasing.md",
    "docs/reproducing-builds.md",
    "docs/roadmap.md",
    "docs/security-assessment.md",
    "docs/ssh-targets.md",
    "docs/threat-model.md",
    "docs/trusted-devices.md",
    "docs/upgrading.md",
    "docs/verifying-releases.md",
}


def scope(changes: bytes) -> str:
    """Read the NUL-delimited paths of both sides of every rename."""
    paths = set(changes.decode("utf-8", "surrogateescape").split("\0")) - {""}
    if paths and paths <= PROSE:
        return "docs"
    if paths and all(
        path.startswith(("crates/broker/tests/it/", "crates/cli/tests/it/"))
        and path.endswith(".rs")
        for path in paths - PROSE
    ):
        return "tests"
    return "full"


if __name__ == "__main__":
    print(f"scope={scope(sys.stdin.buffer.read())}")
