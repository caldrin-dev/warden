"""Tests for docs_blocks.py: what it refuses in a documented block and what it lets pass."""

import tempfile
import unittest
from pathlib import Path

import docs_blocks

VERSION = "4.5.6"


def fenced(body: str, language: str = "sh") -> str:
    """Return a fenced block."""
    return f"```{language}\n{body}\n```\n"


class CheckTest(unittest.TestCase):
    """The check, on a checkout made for each sample."""

    def setUp(self) -> None:
        """Make a checkout with a manifest and an empty docs directory."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{VERSION}"\n')
        (self.root / "docs/design").mkdir(parents=True)

    def check(
        self,
        text: str,
        examples: dict[str, tuple[str, ...]] | None = None,
        name: str = "README.md",
    ) -> list[str]:
        """Check one document."""
        (self.root / "README.md").write_text("")
        (self.root / name).write_text(text)
        return docs_blocks.check(self.root, examples or {})

    def test_refuses_another_version_in_any_block(self) -> None:
        """Install commands, image tags, archive names and indented blocks are all read."""
        samples = (
            fenced("version=4.5.5"),
            fenced("docker pull ghcr.io/caldrin-dev/warden:4.5.5"),
            fenced("    image: ghcr.io/caldrin-dev/warden:4.5.5@sha256:<digest>", "yaml"),
            fenced("sudo apt install ./warden_4.5.5_amd64.deb"),
            fenced("tar -xzf warden-4.5.5-x86_64-unknown-linux-gnu.tar.gz"),
            fenced("gh release download v4.5.5", ""),
            "1. A step:\n\n   ```sh\n   version=4.5.5\n   ```\n",
            "~~~~sh\nversion=4.5.5\n~~~~\n",
        )
        for text in samples:
            for name in ("README.md", "docs/guide.md"):
                with self.subTest(text=text, name=name):
                    problems = self.check(text, name=name)
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn("names version 4.5.5", problems[0])
                    (self.root / name).unlink()

    def test_refuses_an_unpaired_quote_in_a_comment(self) -> None:
        """Interactive zsh opens the quote and swallows the next lines."""
        text = "# don't stop\nwarden status"
        for language in ("sh", "Bash", "{.sh}", "sh,ignore", "console"):
            with self.subTest(language=language):
                problems = self.check(fenced(text, language))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("an unpaired quote in a comment", problems[0])
        self.assertEqual(self.check(fenced(f"#!/bin/sh\n{text}")), [])
        self.assertEqual(self.check(fenced("# a 'quoted' word\nwarden status")), [])

    def test_reads_a_block_inside_a_quotation(self) -> None:
        """The marks of a Markdown quotation do not hide a block."""
        problems = self.check("> ```sh\n> version=4.5.5\n> ```\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("names version 4.5.5", problems[0])

    def test_passes_what_is_not_a_stale_version(self) -> None:
        """The current version, addresses, prose and design documents."""
        text = "Binaries start after v0.8.1, in `ghcr.io/pecheriere/warden:0.8.1`.\n" + fenced(
            f"version={VERSION}\ncurl http://172.31.250.10:8080 v{VERSION}.tar.gz"
        )
        self.assertEqual(self.check(text), [])
        self.assertEqual(self.check(fenced("version=0.1.0"), name="docs/design/old.md"), [])

    def test_an_example_leaves_out_only_its_own_text_in_its_own_file(self) -> None:
        """Another version on the same line, or the same text elsewhere, is refused."""
        examples = {"README.md": ("example-repo v1.2.3",)}
        line = "warden release tag example-repo v1.2.3"
        self.assertEqual(self.check(fenced(line), examples), [])
        self.assertEqual(len(self.check(fenced(f"{line} # 4.5.5", "text"), examples)), 1)
        (self.root / "docs/guide.md").write_text(fenced(line))
        self.assertEqual(len(self.check(fenced(line), examples)), 1)

    def test_refuses_an_example_that_matches_nothing(self) -> None:
        """An exception does not outlive its text, and prose does not count as a use."""
        problems = self.check("v1.2.3\n", {"README.md": ("v1.2.3",)})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("remove it from EXAMPLES", problems[0])

    def test_refuses_a_comment_after_a_command(self) -> None:
        """Whatever comes before it, on the same or an earlier line."""
        samples = (
            "warden status # what is live",
            "warden status;# what is live",
            "echo 'a # b' # c",
            'echo "a\\"" # c',
            "docker compose run \\\n  --rm warden # once",
            "echo 'first\nlast' # c",
            "cat <<EOF > file # c\ntext\nEOF",
            "cat <<EOF\ntext\nEOF\nls # c",
        )
        for body in samples:
            for language in ("sh", "bash", "zsh", "shell"):
                with self.subTest(body=body, language=language):
                    problems = self.check(fenced(body, language))
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn("comment after a command", problems[0])

    def test_passes_a_hash_that_is_no_trailing_comment(self) -> None:
        """Comment lines, quotes, expansions, here-documents and other languages."""
        samples = (
            "# a comment line\n  # an indented one\nls",
            "echo 'a # b' \"c # d\" e\\ # f#g $# ${#x}",
            "echo 'first\n# inside the quote'",
            "cat <<'EOF'\nls # in the file\nEOF",
            "   cat <<-EOF\n\tls # in the file\n\tEOF",
            "grep x <<< 'y'",
        )
        for body in samples:
            with self.subTest(body=body):
                self.assertEqual(self.check(fenced(body)), [])
        self.assertEqual(self.check(fenced("key: value # why", "yaml")), [])

    def test_refuses_what_it_cannot_read_to_the_end(self) -> None:
        """An open fence, quote or here-document would hide what follows."""
        for text in ("```sh\nls\n", fenced("echo 'open"), fenced("cat <<EOF\ntext")):
            with self.subTest(text=text):
                self.assertEqual(len(self.check(text)), 1)


class CheckoutTest(unittest.TestCase):
    """The documents of this repository."""

    def test_the_documents_pass(self) -> None:
        """As the gate runs it."""
        self.assertEqual(docs_blocks.check(docs_blocks.ROOT, docs_blocks.EXAMPLES), [])


if __name__ == "__main__":
    unittest.main()
