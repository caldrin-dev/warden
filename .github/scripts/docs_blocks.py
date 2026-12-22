"""Check the pasteable blocks of README.md and docs/.

Two mistakes are refused:

- A fenced block, in any language, that holds a version other than the workspace's
  (Cargo.toml): an install command, image tag or attestation example that a release
  left behind.
- A `#` comment after a command in a shell block. Interactive zsh does not read it
  as a comment, so the pasted command fails or does something else. For the same
  reason, a comment on a line of its own may not hold an unpaired quote, which
  would swallow the lines after it. A block that starts with `#!` is a file.

Only the Markdown files directly in docs/ are read: docs/design/ and
docs/superpowers/ are design documents and plans, which keep the versions they were
written for. Versions in prose are not checked, so the notes about older releases
need nothing here. A block that has to name another version gets an entry in
EXAMPLES.

Exit status: 0 when nothing is found, 1 otherwise.
"""

import re
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]

# Version numbers that are not warden's: examples of releasing some other repository,
# and of naming a dependency. Each entry is the exact text, in a block of that file,
# that is left out of the check; the rest of its line is still checked. An entry
# that matches nothing is refused.
EXAMPLES: dict[str, tuple[str, ...]] = {
    "docs/agent-examples.md": (
        "deploy release v1.4.2",
        "deploy-app v1.4.2",
    ),
    "README.md": (
        "example-owner/example-repo v1.2.3",
        '--goal "Release 1.2.3"',
        "warden-1.2.3-SHA256SUMS",
        'version = "1.2.3"',
    ),
    "docs/agent-protocol.md": ('"tag":"v1.2.3"', "warden-1.2.3-SHA256SUMS"),
    "docs/agent-usage.md": (
        "example-owner/example-repo v1.2.3",
        '--goal "Release 1.2.3: the fixes merged since 1.2.2"',
        '--goal "Release 1.2.3"',
        "warden-1.2.3-SHA256SUMS",
        "tag v1.2.3 object",
        "published v1.2.3",
    ),
}

# Three numbers, not part of a longer dotted one such as an IPv4 address.
VERSION = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?!\.?\d)")
FENCE = re.compile(r"^[ >]*(`{3,}|~{3,}) *([^`]*?) *$")
SHELLS = {"sh", "bash", "shell", "zsh", "console", "shell-session"}
HEREDOC = re.compile(r"<<(-?)[ \t]*\\?(['\"]?)([A-Za-z_]\w*)\2")


class Block(NamedTuple):
    """A fenced block: its language and its lines with their numbers in the file."""

    language: str
    lines: list[tuple[int, str]]
    closed: bool


def blocks(text: str) -> Iterator[Block]:
    """Yield the fenced blocks of a Markdown document."""
    opening = ""
    language = ""
    lines: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        fence = FENCE.match(line)
        if not opening:
            if fence:
                opening, lines = fence[1], []
                language = re.split(r"[ ,]", fence[2].strip("{}. "))[0].lower()
        elif fence and not fence[2] and fence[1].startswith(opening):
            yield Block(language, lines, closed=True)
            opening = ""
        else:
            lines.append((number, line))
    if opening:
        yield Block(language, lines, closed=False)


def scan(line: str, quote: str) -> tuple[str, int | None, list[tuple[str, bool]]]:
    """Read one line of shell that starts inside `quote`, or outside any.

    Return the quote still open at its end, where its comment starts, and the
    here-documents it opens as (delimiter, whether leading tabs are ignored).
    """
    heredocs = []
    index = 0
    word_starts = not quote
    while index < len(line):
        char = line[index]
        if char == "\\" and quote != "'":
            index += 2
            word_starts = False
            continue
        starts, word_starts = word_starts, not quote and char in " \t;&|()"
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "#" and starts:
            return quote, index, heredocs
        elif line.startswith("<<<", index):
            index += 3
            continue
        elif found := HEREDOC.match(line, index):
            heredocs.append((found[3], found[1] == "-"))
            index = found.end()
            continue
        index += 1
    return quote, None, heredocs


def shell_problems(block: Block) -> Iterator[tuple[int, str]]:
    """Yield the line and the problem of each comment after a command."""
    quote = ""
    continued = False
    pending: list[tuple[str, bool]] = []
    script = bool(block.lines) and block.lines[0][1].lstrip().startswith("#!")
    for number, line in block.lines:
        if pending:
            delimiter, tabs = pending[0]
            # A block in a list is indented as a whole, its closing delimiter too.
            if (line.lstrip("\t") if tabs else line).strip() == delimiter:
                pending.pop(0)
            continue
        started_inside = bool(quote) or continued
        quote, comment, heredocs = scan(line, quote)
        pending.extend(heredocs)
        if comment is not None and (started_inside or line[:comment].strip()):
            yield number, "a comment after a command, which interactive zsh does not ignore"
        elif comment is not None and not script and any(line.count(mark) % 2 for mark in "'\"`"):
            yield number, "an unpaired quote in a comment, which interactive zsh opens"
        backslashes = len(line) - len(line.rstrip("\\"))
        continued = comment is None and backslashes % 2 == 1
    if quote or pending:
        number = block.lines[-1][0]
        yield number, "a shell block that ends inside a quote or a here-document"


def check(root: Path, examples: dict[str, tuple[str, ...]]) -> list[str]:
    """Return every problem found in the documents under `root`."""
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    workspace = manifest["workspace"]["package"]["version"]
    problems = []
    unused = {(name, text) for name, texts in examples.items() for text in texts}
    for path in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        name = path.relative_to(root).as_posix()
        for block in blocks(path.read_text()):
            if not block.closed:
                problems.append(f"{name}: a fenced block is never closed")
            for number, line in block.lines:
                rest = line
                for text in examples.get(name, ()):
                    if text in rest:
                        rest = rest.replace(text, "")
                        unused.discard((name, text))
                problems.extend(
                    f"{name}:{number}: names version {version}, "
                    f"but the workspace version is {workspace}"
                    for version in VERSION.findall(rest)
                    if version != workspace
                )
            if block.language in SHELLS:
                found = shell_problems(block)
                problems.extend(f"{name}:{number}: {what}" for number, what in found)
    problems.extend(
        f"{name}: the example {text!r} is in no block: remove it from EXAMPLES"
        for name, text in sorted(unused)
    )
    return problems


def main() -> int:
    """Check this checkout."""
    problems = check(ROOT, EXAMPLES)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        return 1
    print("ok: the documented blocks name the workspace version and paste cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
