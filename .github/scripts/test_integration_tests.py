"""Every file of integration tests is compiled.

Each crate links its tests as one binary, `tests/it/main.rs`, which names its files. Cargo says
nothing about a file that no `mod` names, and its tests would never run.
"""

import re
import unittest
from pathlib import Path

CRATES = Path(__file__).resolve().parent.parent.parent / "crates"
MODULE = re.compile(r"^\s*(?:pub(?:\([^)]*\))? )?mod (\w+);", re.MULTILINE)


def module_file(directory: Path, name: str) -> Path:
    """Return the file of the module `name` declared for `directory`."""
    flat = directory / f"{name}.rs"
    return flat if flat.exists() else directory / name / "mod.rs"


def compiled(file: Path) -> set[Path]:
    """Return `file` and the files of the modules it declares, all the way down."""
    directory = file.parent if file.name in ("main.rs", "mod.rs") else file.with_suffix("")
    files = {file}
    for name in MODULE.findall(file.read_text()):
        files |= compiled(module_file(directory, name))
    return files


class IntegrationTest(unittest.TestCase):
    """The files on disk are the files in the binary."""

    def test_every_file_is_in_the_binary(self) -> None:
        """A missing `mod` line is an error, not a test that never runs."""
        roots = sorted(CRATES.glob("*/tests/it/main.rs"))
        self.assertTrue(roots)
        for root in roots:
            with self.subTest(crate=root.parents[2].name):
                missing = set(root.parent.rglob("*.rs")) - compiled(root)
                self.assertEqual(missing, set(), "no `mod` line names these files")

    def test_no_test_binary_beside_it(self) -> None:
        """A file directly in `tests/` would be a second binary to link."""
        for crate in {root.parents[2] for root in CRATES.glob("*/tests/it/main.rs")}:
            with self.subTest(crate=crate.name):
                self.assertEqual(list((crate / "tests").glob("*.rs")), [])


if __name__ == "__main__":
    unittest.main()
