"""Refuse an inner attribute that allows a lint: `#![allow(...)]`, also inside `cfg_attr`.

Clippy's `allow_attributes` refuses the outer form, `#[allow(...)]`, but not this one,
which silences a lint for a whole file or module. Use `#[expect]` with a reason. An inner
`warn` needs no check: the gate runs clippy with `-D warnings`, which denies it again.

Every Rust file that git tracks, or would, is read.

Exit status: 0 when nothing is found, 1 otherwise, also when there is no file to read.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# What can hold the text of an attribute, or a bracket, without being code: a line
# comment, the start of a block comment, a raw string, a string and a character. A
# lifetime has no closing quote, so it is no character.
NOT_CODE = re.compile(
    r"""//[^\n]*
    | /\*
    | \b(?:r|br|cr)(?P<hashes>\#*)".*?"(?P=hashes)
    | "(?:\\.|[^"\\])*"
    | '(?:\\.[^'\n]*|[^'\\\n])'""",
    re.DOTALL | re.VERBOSE,
)
COMMENT_EDGE = re.compile(r"/\*|\*/")
# Rust allows space, and so a comment, between any two of these.
INNER_ATTRIBUTE = re.compile(r"#\s*!\s*\[")
ALLOW = re.compile(r"\ballow\s*\(")


def comment_end(text: str, start: int) -> int:
    """Return where the block comment opened just before `start` ends: they nest."""
    depth = 1
    for edge in COMMENT_EDGE.finditer(text, start):
        depth += 1 if edge[0] == "/*" else -1
        if depth == 0:
            return edge.end()
    return len(text)


def code_only(text: str) -> str:
    """Return `text` with a space for each character of a comment or literal."""
    parts = []
    start = 0
    while found := NOT_CODE.search(text, start):
        end = comment_end(text, found.end()) if found[0] == "/*" else found.end()
        parts += [text[start : found.start()], re.sub(r"[^\n]", " ", text[found.start() : end])]
        start = end
    return "".join([*parts, text[start:]])


def attribute_end(code: str, start: int) -> int:
    """Return where the attribute whose bracket opened just before `start` ends."""
    depth = 1
    for bracket in re.compile(r"[\[\]]").finditer(code, start):
        depth += 1 if bracket[0] == "[" else -1
        if depth == 0:
            return bracket.end()
    return len(code)


def found_in(text: str) -> list[int]:
    """Return the line on which each such attribute starts."""
    code = code_only(text)
    return [
        code.count("\n", 0, match.start()) + 1
        for match in INNER_ATTRIBUTE.finditer(code)
        if ALLOW.search(code, match.end(), attribute_end(code, match.end()))
    ]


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
