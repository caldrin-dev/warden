"""warden-odsd: the prose PR still needs a fresh Rust query run."""

import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from rust_database import restore

SHA = "a" * 40
METADATA = f"""---
primaryLanguage: rust
creationMetadata:
  sha: {SHA}
  cliVersion: 2.27.7
buildMode: none
overlayDatabase: false
overlayBaseDatabase: false
finalised: true
"""


class DatabaseTest(unittest.TestCase):
    """A miss must leave the current run's database ready for extraction."""

    def test_only_an_exact_finalized_database_can_replace_extraction(self) -> None:
        """Preserve current query settings even on a cache hit."""
        for metadata, usable in [
            (METADATA.replace(SHA, "b" * 40), False),
            (METADATA.replace("2.27.7", "2.27.6"), False),
            (METADATA.replace("true", "false"), False),
            (METADATA.replace("false", "true"), False),
            ("", False),
            (METADATA, True),
        ]:
            with self.subTest(metadata=metadata), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                db = root / "rust"
                db.mkdir()
                current = db / "codeql-database.yml"
                current.write_text("initialized")
                config = db / "working"
                config.mkdir()
                archive = root / "rust.zip"
                with ZipFile(archive, "w") as bundle:
                    bundle.writestr("rust/codeql-database.yml", metadata)
                    bundle.writestr("rust/db-rust/rust.dbscheme", "schema")
                    bundle.writestr("rust/src.zip", "source")
                self.assertEqual(restore(archive, db, SHA, "2.27.7"), usable)
                self.assertTrue(config.is_dir())
                self.assertEqual(current.read_text(), metadata if usable else "initialized")
                self.assertEqual((db / "db-rust/rust.dbscheme").exists(), usable)

    def test_unusable_download_leaves_extraction_enabled(self) -> None:
        """Reject broken databases and any previous run's queries or results."""
        schema = "rust/db-rust/rust.dbscheme"
        source = "rust/src.zip"
        for files in [
            [],
            [source],
            [schema],
            [source, schema, "rust/working/config"],
            [source, schema, "rust/results/previous.bqrs"],
            [source, schema, "rust/db-rust/../working/config"],
        ]:
            with self.subTest(files=files), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "rust.zip"
                if files:
                    with ZipFile(archive, "w") as bundle:
                        bundle.writestr("rust/codeql-database.yml", METADATA)
                        for name in files:
                            bundle.writestr(name, "fixture")
                else:
                    archive.write_bytes(b"truncated")
                self.assertFalse(restore(archive, root / "rust", SHA, "2.27.7"))
                self.assertFalse((root / "rust").exists())
