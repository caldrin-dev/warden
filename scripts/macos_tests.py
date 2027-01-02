"""Select the tests that need macOS, which `macos-tests.json` beside this script lists.

    python3 -I scripts/macos_tests.py [--package NAME]
    python3 -I scripts/macos_tests.py [--package NAME] --check INVENTORY

The first form prints the selection as a filter expression for `cargo nextest run -E`.
The second reads what `cargo nextest list --message-format json` printed on a Mac and
fails for a pattern that matches none of its tests, also if only one of the alternatives
in its groups does not. `--package` leaves out the binaries of every other package, for
a run that builds one alone.

Each entry of the selection names a nextest binary, a list of patterns and the reason:
what macOS does differently there. A pattern is a regular expression for the whole name
of a test, or for the start of it if it ends with `::`, so a module is its path and `::`.
It is read by Python and by nextest, so it has to mean the same to both.

`omissions` looks for tests that should be in the selection and are not. It is a
heuristic: it sees only a branch on the operating system (`target_os`, `consts::OS`),
only in the test itself or in the module that the test is named after, and is content
with one selected test for a module. It cannot see a test that reaches such a branch
through another module, or that depends on the system without any branch. A module whose
branch is tested elsewhere is listed as a branch without a test, with the reason and the
patterns of the tests that cover it. All of those have to be in the selection.

Standard library only, Python 3.9 or later: a Mac's own Python has no TOML parser.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Set

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().with_name("macos-tests.json")

BRANCH = re.compile(r"\btarget_(?:os|vendor)\b|\bconsts::OS\b")
NOT_ON_A_MAC = re.compile(r'#\[cfg\((?:target_os = "linux"|not\(target_os = "macos"\))\)\]')
TEST = re.compile(r"#\[(?:\w+::)*test\b")
MODULE = re.compile(r"( *)(?:pub(?:\([^)]*\))? )?mod (\w+) \{$")
FUNCTION = re.compile(r"( *)(?:pub(?:\([^)]*\))? )?(?:const )?(?:async )?fn (\w+)")


class Entry(NamedTuple):
    """Tests of one binary that need macOS for one reason."""

    binary: str
    tests: List[str]
    reason: str


class Elsewhere(NamedTuple):
    """A source that branches, and the tests of another module that cover it."""

    source: str
    reason: str
    binary: str
    tests: List[str]


class Test(NamedTuple):
    """A test as the source has it."""

    name: str
    branches: bool


class Source(NamedTuple):
    """A Rust file: the binary its tests are in, its module there, and its tests."""

    path: str
    binary: str
    module: str
    branches: bool
    tests: List[Test]


def package(binary: str) -> str:
    """Return the package that a binary is of."""
    return binary.partition("::")[0]


def whole(pattern: str) -> str:
    """Return the expression for whole names that `pattern` stands for."""
    return f"{pattern}.*" if pattern.endswith("::") else pattern


def alternatives(pattern: str) -> List[str]:
    """Return an expression without groups for each way through the groups of `pattern`."""
    found: List[str] = []
    waiting = [whole(pattern)]
    while waiting:
        expression = waiting.pop(0)
        group = re.search(r"\(([^()]*)\)", expression)
        if group:
            before, after = expression[: group.start()], expression[group.end() :]
            waiting += [before + one + after for one in group[1].split("|")]
        else:
            found += expression.split("|")
    # What stands beside a group comes once for each way through that group.
    return list(dict.fromkeys(found))


def read(text: str) -> "tuple[List[Entry], List[Elsewhere]]":
    """Return the selection, and the sources whose branches are tested elsewhere."""
    data = json.loads(text)
    entries = [Entry(**entry) for entry in data["selection"]]
    elsewhere = [Elsewhere(**entry) for entry in data["branches_without_a_test_here"]]
    for entry in [*entries, *elsewhere]:
        if not entry.reason.strip() or not entry.tests:
            raise ValueError(f"an entry of {entry.binary} lacks its tests or its reason")
        for pattern in entry.tests:
            # A slash would end the expression in nextest's filter, and `alternatives`
            # cannot tell apart the turns of a group that repeats.
            if not re.fullmatch(r"[\w:.*()|]+", pattern, re.ASCII) or ")*" in pattern:
                raise ValueError(f"not a plain pattern: {pattern}")
            re.compile(whole(pattern))
    return entries, elsewhere


def of_package(entries: List[Entry], name: Optional[str]) -> List[Entry]:
    """Return the entries of the package `name`, or all of them without one."""
    found = [entry for entry in entries if name is None or package(entry.binary) == name]
    if not found:
        raise ValueError(f"no test of {name or 'any package'} is selected")
    return found


def expressions(entries: List[Entry]) -> Dict[str, str]:
    """Return one expression for each binary, which matches the names of its tests."""
    patterns: Dict[str, List[str]] = {}
    for entry in entries:
        patterns.setdefault(entry.binary, []).extend(map(whole, entry.tests))
    return {binary: f"^(?:{'|'.join(found)})$" for binary, found in patterns.items()}


def filter_expression(entries: List[Entry]) -> str:
    """Return the selection in nextest's filter language."""
    return " | ".join(
        f"(binary_id(={binary}) & test(/{expression}/))"
        for binary, expression in expressions(entries).items()
    )


def inventory(text: str) -> Dict[str, Set[str]]:
    """Return the names of the tests of each binary that nextest listed."""
    suites = json.loads(text)["rust-suites"]
    return {binary: set(suite["testcases"]) for binary, suite in suites.items()}


def unmatched(entries: List[Entry], names: Dict[str, Set[str]]) -> List[str]:
    """Return a line for each alternative of a pattern that matches no test."""
    return [
        f"{entry.binary}: nothing matches {one}"
        for entry in entries
        for pattern in entry.tests
        for one in alternatives(pattern)
        if not any(re.fullmatch(one, name) for name in names.get(entry.binary, ()))
    ]


def read_tests(text: str, module: str) -> List[Test]:
    """Return the tests in a file as rustfmt leaves it, where indentation shows each end."""
    tests: List[Test] = []
    modules: List["tuple[str, str]"] = []
    attributes: List[str] = []
    lines = text.split("\n")
    for at, line in enumerate(lines):
        if modules and line == modules[-1][0] + "}":
            modules.pop()
        opened = MODULE.match(line)
        function = FUNCTION.match(line)
        if opened:
            modules.append((opened[1], opened[2]))
        elif function and any(TEST.search(attribute) for attribute in attributes):
            end = next(
                (i for i in range(at, len(lines)) if lines[i] == function[1] + "}"), at
            )
            name = "::".join(filter(None, [module, *(name for _, name in modules), function[2]]))
            if not any(NOT_ON_A_MAC.search(attribute) for attribute in attributes):
                body = "\n".join([*attributes, *lines[at : end + 1]])
                tests.append(Test(name, BRANCH.search(body) is not None))
        if line.lstrip().startswith("#["):
            attributes.append(line)
        elif function or opened or not line.strip() or line.strip() == "}":
            attributes = []
    return tests


def read_sources(root: Path) -> List[Source]:
    """Return the Rust files of every crate that has tests in them or beside them."""
    sources = []
    for manifest in sorted(root.glob("crates/*/Cargo.toml")):
        crate = manifest.parent
        text = manifest.read_text(encoding="utf-8")
        name = re.search(r'^name = "([^"]+)"', text, re.MULTILINE)[1]
        program = re.search(r'^\[\[bin\]\]\nname = "([^"]+)"', text, re.MULTILINE)
        has_library = (crate / "src/lib.rs").exists()
        in_program = f"{name}::bin/{program[1] if program else name}"
        for file in sorted([*crate.glob("src/**/*.rs"), *crate.glob("tests/it/**/*.rs")]):
            parts = list(file.relative_to(crate).with_suffix("").parts)
            if parts[0] == "tests":
                binary, parts = f"{name}::it", parts[2:]
            else:
                binary, parts = name if has_library else in_program, parts[1:]
                if has_library and parts[0] == "main":
                    binary = in_program
            if parts[-1] in ("mod", "main", "lib"):
                parts.pop()
            module = "::".join(parts)
            lines = file.read_text(encoding="utf-8").split("\n")
            code = "\n".join("" if line.lstrip().startswith("//") else line for line in lines)
            sources.append(
                Source(
                    str(file.relative_to(root)),
                    binary,
                    module,
                    BRANCH.search(code) is not None,
                    read_tests(code, module),
                )
            )
    return sources


def omissions(
    entries: List[Entry], elsewhere: List[Elsewhere], sources: List[Source]
) -> List[str]:
    """Return a line for each test or module that branches and is not selected.

    So is one for what `elsewhere` says and is not so.
    """
    selected = expressions(entries)
    names: Dict[str, Set[str]] = {}
    for source in sources:
        names.setdefault(source.binary, set()).update(test.name for test in source.tests)

    def is_selected(binary: str, name: str) -> bool:
        return binary in selected and re.match(selected[binary], name) is not None

    found = [
        f"{source.path}: {test.name} branches on the operating system and is not selected"
        for source in sources
        for test in source.tests
        if test.branches and not is_selected(source.binary, test.name)
    ]
    uncovered = {
        source.path
        for source in sources
        if source.branches
        and not any(
            is_selected(source.binary, name)
            for name in names[source.binary]
            # The root of a crate has the tests directly in it.
            if name.startswith(f"{source.module}::" if source.module else "tests::")
        )
    }
    listed = {one.source for one in elsewhere}
    found += [
        f"{path}: branches on the operating system and no test of its module is selected"
        for path in sorted(uncovered - listed)
    ]
    found += [
        f"{path}: listed as a branch without a selected test, and is none"
        for path in sorted(listed - uncovered)
    ]
    for one in elsewhere:
        for pattern in (way for tests in one.tests for way in alternatives(tests)):
            covering = [n for n in names.get(one.binary, ()) if re.fullmatch(pattern, n)]
            if not covering:
                found.append(f"{one.source}: no test is {pattern}, which is to cover it")
            elif not all(is_selected(one.binary, name) for name in covering):
                found.append(f"{one.source}: {pattern} is to cover it and is not all selected")
    return found


def main() -> int:
    """Print the filter, or check the selection against an inventory."""
    parser = argparse.ArgumentParser(description="Select the tests that need macOS.")
    parser.add_argument("--package", help="only the binaries of this package")
    parser.add_argument("--check", type=Path, metavar="INVENTORY", help="nextest's JSON list")
    arguments = parser.parse_args()
    entries, _ = read(DATA.read_text(encoding="utf-8"))
    entries = of_package(entries, arguments.package)
    if arguments.check is None:
        print(filter_expression(entries))
        return 0
    names = inventory(arguments.check.read_text(encoding="utf-8"))
    problems = unmatched(entries, names)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    for binary, expression in expressions(entries).items():
        count = sum(re.match(expression, name) is not None for name in names[binary])
        print(f"{binary}: {count} of {len(names[binary])} tests need macOS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
