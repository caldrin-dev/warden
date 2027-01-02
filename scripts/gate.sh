#!/usr/bin/env bash
# Runs the checks a change must pass before it is pushed. The jobs of
# .github/workflows/ci.yml call this script for the same checks, so there is one
# list, here, and a check added to a group below runs in CI too. CI runs `dco` and
# `zizmor` in workflows of their own, and also what only its runners can do: the
# release binaries and the image. Coverage runs only on manual dispatch.
#
# Usage: scripts/gate.sh [--base <rev>] [<check or group>...]
#   With no check named, runs them all, and stops at the first that fails.
#   --base  what the change is compared with, for dco and crate-age. The default
#           is origin/main.
#
# Groups:
#   lint     lint-workspace lint-shipped
#   test     nextest doctest
# The two halves of lint, which CI runs in parallel jobs. Each clippy and
# doc check works through the whole workspace again, as none can use another's results:
#   lint-workspace  fmt fuzz-lock reqwest demo plugin-version docs-blocks sign-release
#                   inner-allow clippy
#   lint-shipped    clippy-shipped doc doc-private
# Other checks:
#   deny scripts crate-age dco zizmor
#   advisories  the part of deny that the nightly check runs; not run unless named
#
# WARDEN_DENY_IMAGE names an image built from cargo-deny-action, for `deny` and
# `advisories` to use in place of an installed cargo-deny. CI sets it.
#
# WARDEN_TEST_PART is the part of the tests that `nextest` runs, such as "slice:1/2". CI
# sets it, to split them over jobs. Without it, all of them run.
# CI sets WARDEN_TEST_ARCHIVE to a verified nextest archive from the same run.
# Extract into the checkout so compile-time CARGO_BIN_EXE paths still work.
#
# AGENTS.md ("Before you push") says which tools and test variables this needs.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  sed -n '2,/^set /s/^# \{0,1\}//p' scripts/gate.sh >&2
  exit 2
}

# The CI scripts need Python 3.12. macOS's own python3 is older, and uv, which
# zizmor needs anyway, can supply one.
python() {
  if python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 12))' 2> /dev/null; then
    python3 -I "$@"
  else
    uv run --quiet --no-project --python 3.13 python -I "$@"
  fi
}

run_cargo_deny() {
  local cargo_deny=(cargo deny)
  if [ -n "${WARDEN_DENY_IMAGE:-}" ]; then
    # The action's entrypoint takes a toolchain override and three optional
    # authentication inputs before the cargo-deny arguments.
    cargo_deny=(docker run --rm -v "$PWD:/github/workspace" -w /github/workspace
      "$WARDEN_DENY_IMAGE" '' '' '' '')
  fi
  "${cargo_deny[@]}" --log-level warn "$@"
}

run_deny() {
  local manifest
  for manifest in Cargo.toml fuzz/Cargo.toml; do
    run_cargo_deny --manifest-path "$manifest" --all-features check
  done
}

# Lints and tests .github/scripts, with ruff at its pinned hash, and tests the
# generator of the AWS catalog.
run_scripts() {
  lint_env=$(mktemp -d)
  python -m venv "$lint_env"
  "$lint_env/bin/pip" install --quiet --disable-pip-version-check --require-hashes \
    --only-binary :all: -r .github/requirements-lint.txt
  "$lint_env/bin/ruff" check .github/scripts
  "$lint_env/bin/ruff" format --check .github/scripts
  python -m unittest discover -s .github/scripts -p 'test_*.py'
  python -m unittest discover -s scripts -p test_aws_catalog.py
  python -m unittest discover -s scripts -p test_nextest_budget.py
  python -m unittest discover -s scripts -p test_macos_tests.py
}

run() {
  echo "==> $1"
  case "$1" in
    fmt) cargo fmt --check ;;
    # Refuses a stale fuzz/Cargo.lock.
    fuzz-lock) cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null ;;
    reqwest) scripts/check-no-reqwest-decompression.sh ;;
    demo) scripts/check-demo-not-shipped.sh ;;
    plugin-version) scripts/check-plugin-version.sh ;;
    docs-blocks) python .github/scripts/docs_blocks.py ;;
    sign-release) scripts/test-sign-release.sh ;;
    # Refuses the `#![allow]` that clippy's allow_attributes lets through.
    inner-allow) python .github/scripts/inner_allow.py ;;
    # CARGO_BUILD_WARNINGS makes cargo's own lints ([workspace.lints.cargo]) fail
    # too: `-D warnings` reaches only rustc's and clippy's.
    clippy) CARGO_BUILD_WARNINGS=deny cargo clippy --workspace --all-targets --all-features --locked -- -D warnings ;;
    # The code as it ships, without the test helpers' feature: `clippy` never compiles
    # what is there only without that feature, nor sees that only test helpers use an item.
    clippy-shipped) CARGO_BUILD_WARNINGS=deny cargo clippy --workspace --locked -- -D warnings ;;
    doc) RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked ;;
    # Links in the docs of private items, which `doc` does not read. `doc` stays, as only it
    # refuses a public item's link to a private one.
    doc-private) RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --document-private-items ;;
    # nextest runs the test binaries in parallel and lists every failure
    # (.config/nextest.toml: no fail-fast, no retries); it does not run doctests.
    nextest)
      [ -z "${WARDEN_TEST_PART:-}" ] || echo "WARDEN_TEST_PART: only $WARDEN_TEST_PART of the tests run"
      if [[ -n ${WARDEN_TEST_ARCHIVE:-} ]]; then
        tests=(--archive-file "$WARDEN_TEST_ARCHIVE" --extract-to "$PWD" --workspace-remap "$PWD")
      else
        tests=(--workspace --all-features --locked)
      fi
      bash scripts/postgres-test.sh cargo nextest run "${tests[@]}" \
        ${WARDEN_TEST_PART:+--partition "$WARDEN_TEST_PART"}
      ;;
    doctest) cargo test --doc --workspace --all-features --locked ;;
    deny) run_deny ;;
    advisories) run_cargo_deny --manifest-path Cargo.toml --all-features --locked check advisories ;;
    scripts) run_scripts ;;
    crate-age) python .github/scripts/crate_age.py --base "$base" ;;
    dco) python .github/scripts/dco.py pull-request --base "$base" --head HEAD ;;
    zizmor) uvx zizmor@1.31.1 . ;;
  esac
}

base=origin/main
if [ "${1:-}" = --base ]; then
  [ -n "${2:-}" ] || usage
  base=$2
  shift 2
fi
[ "$#" -gt 0 ] || set -- dco lint test deny scripts crate-age zizmor

# Every name is resolved before anything runs, so that a mistyped one is refused
# at once and never passes by running nothing.
checks=()
lint_workspace=(fmt fuzz-lock reqwest demo plugin-version docs-blocks sign-release inner-allow clippy)
lint_shipped=(clippy-shipped doc doc-private)
for name in "$@"; do
  case "$name" in
    lint) checks+=("${lint_workspace[@]}" "${lint_shipped[@]}") ;;
    lint-workspace) checks+=("${lint_workspace[@]}") ;;
    lint-shipped) checks+=("${lint_shipped[@]}") ;;
    test) checks+=(nextest doctest) ;;
    fmt | fuzz-lock | reqwest | demo | plugin-version | docs-blocks | sign-release | \
      inner-allow | clippy | clippy-shipped | doc | doc-private | nextest | doctest | deny | \
      advisories | scripts | crate-age | dco | zizmor) checks+=("$name") ;;
    *)
      echo "error: no such check: $name" >&2
      usage
      ;;
  esac
done

current=
lint_env=
finish() {
  local status=$?
  [ -z "$lint_env" ] || rm -rf "$lint_env"
  [ "$status" -eq 0 ] || echo "FAILED: $current" >&2
}
trap finish EXIT
for current in "${checks[@]}"; do
  run "$current"
done
echo "ok: ${checks[*]}"
