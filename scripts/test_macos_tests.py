"""Tests for macos_tests.py, and the check that the selection misses no obvious test."""

import json
import tempfile
import unittest
from pathlib import Path

import macos_tests

ENTRY = macos_tests.Entry
MANIFEST = '[package]\nname = "example"\n\n[[bin]]\nname = "tool"\npath = "src/main.rs"\n'
FILES = """\
use std::fs;

fn open() {
    let flags = if cfg!(target_os = "macos") { 1 } else { 2 };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens() {
        open();
    }
}
"""
SOCKETS = """\
#[cfg(target_os = "linux")]
#[tokio::test]
async fn only_on_linux() {
    run().await;
}

#[cfg(not(target_os = "macos"))]
#[test]
fn not_on_a_mac() {}

// Nothing here depends on target_os.
#[tokio::test(start_paused = true)]
async fn plain() {
    run().await;
}

mod inner {
    #[test]
    #[cfg(target_os = "macos")]
    fn only_on_a_mac() {
        run();
    }
}
"""


def data(tests: list, **other: object) -> str:
    """A data file with one entry."""
    entry = {"binary": "example", "tests": tests, "reason": "because", **other}
    return json.dumps({"selection": [entry], "branches_without_a_test_here": []})


def elsewhere(covering: str) -> macos_tests.Elsewhere:
    """The branch in `files.rs`, as one that `covering` tests."""
    return macos_tests.Elsewhere("crates/example/src/files.rs", "-", "example::it", [covering])


class SelectionTest(unittest.TestCase):
    """Patterns, and the filter made of them."""

    def test_the_filter_names_each_binary_once(self) -> None:
        """A module is its path and `::`; anything else is a whole name."""
        entries = [
            ENTRY("example", ["files::", "config::reads"], "modes"),
            ENTRY("example::it", ["relay::"], "sshd"),
            ENTRY("example", ["serve::(a|b)_.*"], "sockets"),
        ]
        self.assertEqual(
            macos_tests.filter_expression(entries),
            "(binary_id(=example) & test(/^(?:files::.*|config::reads|serve::(a|b)_.*)$/))"
            " | (binary_id(=example::it) & test(/^(?:relay::.*)$/))",
        )

    def test_a_package_has_its_own_binaries_only(self) -> None:
        """A name that begins like another package's is not that package."""
        entries = [ENTRY(name, ["a"], "-") for name in ("ex", "ex::it", "ex-cli::it")]
        self.assertEqual(macos_tests.of_package(entries, "ex"), entries[:2])
        self.assertEqual(macos_tests.of_package(entries, None), entries)
        with self.assertRaises(ValueError):
            macos_tests.of_package(entries, "e")

    def test_an_unusable_entry_is_refused(self) -> None:
        """Without a reason, without a test, or with what would end nextest's expression."""
        for bad in (
            data(["a"], reason=" "),
            data([]),
            data(["a/) | all() | test(/"]),
            data(["a(b|c)*"]),
        ):
            with self.subTest(bad), self.assertRaises(ValueError):
                macos_tests.read(bad)

    def test_a_pattern_that_matches_nothing_is_named(self) -> None:
        """Each pattern is checked on its own, against the whole names of its binary."""
        names = macos_tests.inventory(
            json.dumps(
                {
                    "rust-suites": {
                        "example": {"testcases": {"files::tests::reads": {}}},
                        "example::it": {"testcases": {"relay::runs": {}}},
                    }
                }
            )
        )
        entries = [
            ENTRY("example", ["files::", "files::tests::read", "relay::"], "-"),
            ENTRY("absent", ["files::"], "-"),
        ]
        self.assertEqual(
            macos_tests.unmatched(entries, names),
            [
                "example: nothing matches files::tests::read",
                "example: nothing matches relay::.*",
                "absent: nothing matches files::.*",
            ],
        )

    def test_an_alternative_that_matches_nothing_is_named(self) -> None:
        """The others of its group do not hide it, at any depth."""
        names = {"example": {"files::reads_a", "files::reads_b", "sockets::reads_a"}}
        for pattern, dead in (
            ("files::reads_(a|b)", []),
            ("files::(reads|writes)_.*", ["files::writes_.*"]),
            ("(files|sockets)::reads_(a|b)", ["sockets::reads_b"]),
            ("files::(reads_(a|c)|writes)", ["files::writes", "files::reads_c"]),
            ("files::reads_a|links::", ["links::.*"]),
        ):
            with self.subTest(pattern):
                self.assertCountEqual(
                    macos_tests.unmatched([ENTRY("example", [pattern], "-")], names),
                    [f"example: nothing matches {one}" for one in dead],
                )


class OmissionTest(unittest.TestCase):
    """The search for tests that should be selected."""

    def setUp(self) -> None:
        """Make a crate with a branch in a module, and one in a test."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name, text in (
            ("Cargo.toml", MANIFEST),
            ("src/main.rs", "mod files;\n"),
            ("src/files.rs", FILES),
            ("tests/it/main.rs", "mod sockets;\n"),
            ("tests/it/sockets.rs", SOCKETS),
        ):
            file = root / "crates/example" / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text, encoding="utf-8")
        self.sources = macos_tests.read_sources(root)

    def test_the_source_gives_the_names_that_nextest_has(self) -> None:
        """Binary, module and inline module, without the tests that a Mac does not have."""
        self.assertEqual(
            {(s.binary, t.name, t.branches) for s in self.sources for t in s.tests},
            {
                ("example::bin/tool", "files::tests::opens", False),
                ("example::it", "sockets::plain", False),
                ("example::it", "sockets::inner::only_on_a_mac", True),
            },
        )

    def test_a_branch_without_a_selected_test_is_found(self) -> None:
        """In the test itself, or in the module that the test is named after."""
        other = [ENTRY("example::it", ["sockets::plain"], "-")]
        self.assertEqual(
            macos_tests.omissions(other, [], self.sources),
            [
                "crates/example/tests/it/sockets.rs: sockets::inner::only_on_a_mac branches on "
                "the operating system and is not selected",
                "crates/example/src/files.rs: branches on the operating system and no test of "
                "its module is selected",
            ],
        )
        selected = [ENTRY("example::it", ["sockets::inner::"], "-")]
        listed = [elsewhere("sockets::inner::")]
        self.assertEqual(macos_tests.omissions(selected, listed, self.sources), [])

    def test_what_covers_a_branch_elsewhere_has_to_be_selected(self) -> None:
        """All of it: the excuse ends with the entry that it rests on."""
        selected = [ENTRY("example::it", ["sockets::inner::"], "-")]
        for covering, problem in (
            ("sockets::plain", "sockets::plain is to cover it and is not all selected"),
            ("sockets::", "sockets::.* is to cover it and is not all selected"),
            (
                "sockets::(inner::only_on_a_mac|plain)",
                "sockets::plain is to cover it and is not all selected",
            ),
            ("sockets::gone", "no test is sockets::gone, which is to cover it"),
            ("sockets::not_on_a_mac", "no test is sockets::not_on_a_mac, which is to cover it"),
        ):
            with self.subTest(covering):
                self.assertEqual(
                    macos_tests.omissions(selected, [elsewhere(covering)], self.sources),
                    [f"crates/example/src/files.rs: {problem}"],
                )

    def test_a_listed_branch_that_is_none_is_found(self) -> None:
        """So the list does not outlive what it excuses."""
        entries = [
            ENTRY("example::bin/tool", ["files::"], "-"),
            ENTRY("example::it", ["sockets::inner::"], "-"),
        ]
        listed = [elsewhere("sockets::inner::")]
        self.assertEqual(
            macos_tests.omissions(entries, listed, self.sources),
            [
                "crates/example/src/files.rs: listed as a branch without a selected test, "
                "and is none"
            ],
        )


class RepositoryTest(unittest.TestCase):
    """The selection of this repository, against its source."""

    def test_every_branch_has_a_selected_test_and_every_pattern_a_test(self) -> None:
        """What a pull request can check without building anything."""
        entries, elsewhere = macos_tests.read(macos_tests.DATA.read_text(encoding="utf-8"))
        sources = macos_tests.read_sources(macos_tests.ROOT)
        names: dict = {}
        for source in sources:
            names.setdefault(source.binary, set()).update(test.name for test in source.tests)
        self.assertEqual(macos_tests.unmatched(entries, names), [])
        self.assertEqual(macos_tests.omissions(entries, elsewhere, sources), [])


if __name__ == "__main__":
    unittest.main()
