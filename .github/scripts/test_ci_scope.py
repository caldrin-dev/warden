"""Check the scope selected from git diff --no-renames --name-only -z."""

import unittest

from ci_scope import scope


class ScopeTest(unittest.TestCase):
    """PR inputs that can and cannot omit work."""

    def test_only_known_prose_and_integration_tests_reduce_work(self) -> None:
        """A single unknown or compiled path must bring back all checks."""
        for changes, expected in [
            (b"README.md\0docs/design.md\0", "docs"),
            (b"CHANGELOG.md\0", "docs"),
            (b"README.md\0crates/cli/tests/it/a.rs\0", "tests"),
            (b"crates/broker/tests/it/nested/test.rs\0", "tests"),
            (b"crates/broker/src/lib.rs\0README.md\0", "full"),
            (b"docs/agent-instructions.md\0", "full"),
            (b"docs/agent-protocol.md\0", "full"),
            (b"docs/upgrading.md\0", "full"),  # warden-n1bw: compiled by service_role.rs
            (b"README.md\ndocs/design.md\0", "full"),
            (b"crates/cli/tests/it/a.rs\0Cargo.lock\0", "full"),
            (b"docs/unknown.md\0", "full"),
            (b"", "full"),
        ]:
            with self.subTest(changes=changes):
                self.assertEqual(scope(changes), expected)
