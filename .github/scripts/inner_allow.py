"""Refuse an inner attribute that allows a lint: `#![allow(...)]`, also inside `cfg_attr`.

Clippy's `allow_attributes` refuses the outer form, `#[allow(...)]`, but not this one,
which silences a lint for a whole file or module. Use `#[expect]` with a reason.

Every Rust file that git tracks, or would, is read.

Exit status: 0 when nothing is found, 1 otherwise, also when there is no file to read.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# From the start of a line, so that a comment about it is not one. An attribute may
# span lines.
INNER_ALLOW = re.compile(r"^[ \t]*#!\s*\[[^\]]*?\ballow\s*\(", re.MULTILINE)


def found_in(text: str) -> list[int]:
    """Return the line on which each such attribute starts."""
    return [text.count("\n", 0, match.start()) + 1 for match in INNER_ALLOW.finditer(text)]


def main() -> int:
    """Check every Rust file."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.rs"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    files = [ROOT / name for name in listed.stdout.split("\0") if name]
    # A file deleted but not yet committed is still listed.
    files = [file for file in files if file.exists()]
    if not files:
        print("error: found no Rust file to check", file=sys.stderr)
        return 1
    status = 0
    for file in files:
        for line in found_in(file.read_text(encoding="utf-8")):
            where = f"{file.relative_to(ROOT)}:{line}"
            print(f"{where}: use #[expect] with a reason, not #![allow]", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
