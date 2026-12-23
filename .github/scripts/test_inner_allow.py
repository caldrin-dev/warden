"""Tests for inner_allow.py."""

import unittest

from inner_allow import found_in


class InnerAllowTest(unittest.TestCase):
    """What counts as an inner attribute that allows a lint."""

    def test_refused(self) -> None:
        """With or without a reason, in a module, under a condition or over several lines."""
        for text in (
            "#![allow(dead_code)]",
            '#![allow(dead_code, reason = "why")]',
            'mod m {\n    #![allow(dead_code, reason = "why")]\n}',
            '//! Docs.\n#![cfg_attr(test, allow(dead_code, reason = "why"))]',
            '\n#![cfg_attr(\n    test,\n    allow(dead_code, reason = "why")\n)]',
        ):
            with self.subTest(text=text):
                self.assertEqual(len(found_in(text)), 1)
        self.assertEqual(found_in("//! Docs.\n\n#![allow(dead_code)]\n"), [3])

    def test_refused_however_it_is_written(self) -> None:
        """Rust reads each of these as the attribute, and rustfmt keeps most of them."""
        for text in (
            "mod m { #![allow(dead_code)] }",
            "/* why */ #![allow(dead_code)]",
            "# ! [ allow (dead_code)]",
            "#/* a */!/* b */[allow/* c */(dead_code)]",
            "#![cfg_attr(\n    test, // see [1]\n    allow(dead_code)\n)]",
            '#![cfg_attr(feature = "a]", allow(dead_code))]',
            '#![cfg_attr(test, doc = r#"a "quoted" ]"#, allow(dead_code))]',
            "#![cfg_attr(test, x[1], allow(dead_code))]",
            "/* a /* nested */ comment */ #![allow(dead_code)]",
            "const Q: char = '\"'; mod m { #![allow(dead_code)] }",
            "const Q: char = '\\''; mod m { #![allow(dead_code)] }",
            "fn f<'a>(x: &'a str) {} mod m { #![allow(dead_code)] }",
            '#![doc = "a \\" ]"]\n#![allow(dead_code)]',
        ):
            with self.subTest(text=text):
                self.assertEqual(len(found_in(text)), 1)
        self.assertEqual(found_in('/* a\n */ const S: &str = "\n";\n#![allow(x)]'), [4])

    def test_accepted(self) -> None:
        """Clippy checks the outer form; `expect` and other attributes are fine."""
        for text in (
            '#[allow(dead_code, reason = "clippy refuses this one")]',
            '#![expect(dead_code, reason = "why")]',
            "#![deny(clippy::allow_attributes)]\nfn allow(x: u8) {}",
            "// Not `#![allow(dead_code)]`.",
            "/* Not\n#![allow(dead_code)]\n/* this */ #![allow(dead_code)] */",
            'const S: &str = "\n#![allow(dead_code)]";',
            'const S: &str = r#"\n"#![allow(dead_code)]"#;',
            '#![doc = "allow(dead_code)"]',
        ):
            with self.subTest(text=text):
                self.assertEqual(found_in(text), [])


if __name__ == "__main__":
    unittest.main()
