# Fuzzing

This directory holds `cargo-fuzz` targets for the input an attacker reaches most
easily. It is its own workspace, so workspace builds and the image never
compile it, with the nightly pinned in `rust-toolchain.toml` and its own
`Cargo.lock`. The lints match the workspace's, `unsafe_code = "forbid"`
included.

Run the commands from the repository's root.

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
scripts/fuzz.sh 60 redaction
scripts/fuzz.sh 60
```

The number is the seconds each target runs. Without a target name, every target runs.

`.github/workflows/fuzz.yml` runs each target for 3 minutes, each in its own
job, every night and on pull requests that change the fuzzing setup. It takes
the targets from `fuzz/Cargo.toml`. It also runs `cargo fmt` and clippy on the
crate from `fuzz/`, which `--workspace` does not reach.

- A change to a requirement in the root `Cargo.toml` or to the workspace version
  needs `fuzz/Cargo.lock` updated too: `cargo update --workspace` in `fuzz/`.
  CI refuses a stale one. Keep the versions the root `Cargo.lock` has.
- A crash is treated as a possible vulnerability, because this repository is
  public: follow `SECURITY.md`. Do not put the input or its details in an
  issue, pull request or commit message until a fix is released. CI withholds
  the fuzzer's output for the same reason; it logs the target and seed.
- Fix it, then add the input to `fuzz/seeds/<target>`, the committed
  corpus: every run replays it. Add the input in or after the release of the
  fix. A local run keeps what it discovers in the ignored `fuzz/corpus`.
- A new target needs a `[[bin]]` entry in `fuzz/Cargo.toml` and a seed.
  Check a property where one exists, not only that nothing panics.
- Private steps reach the targets through `warden_broker::signed::fuzzing`,
  behind the `fuzzing` feature, which nothing that ships may enable.
