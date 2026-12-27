"""Reuse extraction from GitHub's main database for a prose-only PR.

The pinned Action recognizes a finalized database after init. Keep the current
run's query configuration and diff information. Never restore query results.
"""

import shutil
import sys
import tempfile
import zlib
from pathlib import Path
from zipfile import BadZipFile, ZipFile


def restore(archive: Path, db: Path, base: str, version: str) -> bool:
    """Stage the trusted GitHub bundle before changing the initialized database."""
    with tempfile.TemporaryDirectory(dir=db.parent) as tmp:
        staged = Path(tmp) / "rust"
        try:
            with ZipFile(archive) as bundle:
                # The service may publish a newer database during the download.
                # Match its own metadata, not just the API's earlier response.
                metadata = bundle.read("rust/codeql-database.yml").decode().splitlines()
                required = {
                    "primaryLanguage: rust",
                    f"  sha: {base}",
                    f"  cliVersion: {version}",
                    "buildMode: none",
                    "overlayDatabase: false",
                    "overlayBaseDatabase: false",
                    "finalised: true",
                }
                if not required.issubset(metadata):
                    return False
                for name in bundle.namelist():
                    if ".." in Path(name).parts or not (
                        name.startswith("rust/db-rust/")
                        or name
                        in {
                            "rust/.dbinfo",
                            "rust/baseline-info.json",
                            "rust/codeql-database.yml",
                            "rust/src.zip",
                        }
                    ):
                        return False
                    bundle.extract(name, tmp)
        except (BadZipFile, KeyError, UnicodeError, OSError, EOFError, zlib.error):
            return False
        if not (staged / "db-rust/rust.dbscheme").is_file() or not (staged / "src.zip").is_file():
            return False
        # A failure during installation must stop the job, never analyze a mix.
        shutil.copytree(staged, db, dirs_exist_ok=True)
        return True


if __name__ == "__main__":
    if restore(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]):
        print("Restored the exact main database. Running fresh Rust queries.")
    else:
        print("No compatible database. Extracting Rust from the PR.")
