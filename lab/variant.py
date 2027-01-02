"""Replaces the test profile in Cargo.toml with that of a variant. Lab only."""
import re
import sys

def pkg(names, level):
    return "".join(f'[profile.test.package.{n}]\nopt-level = {level}\n' for n in names)

MAIN = ["curve25519-dalek", "crypto-bigint", "p256"]
ALL = lambda n: f'[profile.test.package."*"]\nopt-level = {n}\n'
V = {
    "main": pkg(MAIN, 2),
    "deps1": ALL(1) + pkg(MAIN, 2),
    "deps2": ALL(2),
    "pr793": "[profile.test]\nopt-level = 1\n" + ALL(2),
    "ws1": "[profile.test]\nopt-level = 1\n" + '[profile.test.build-override]\nopt-level = 0\n' + pkg(MAIN, 2),
    "awslc": pkg(MAIN + ["aws-lc-sys"], 2),
    "ws1deps1": "[profile.test]\nopt-level = 1\n" + pkg(MAIN, 2),
}
text = open("Cargo.toml").read()
start = text.index("# Test brokers and their clients sign")
end = text.index("# An integer overflow panics")
open("Cargo.toml", "w").write(text[:start] + V[sys.argv[1]] + "\n" + text[end:])
