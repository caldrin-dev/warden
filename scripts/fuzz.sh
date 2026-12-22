#!/usr/bin/env bash
# Run fuzz targets for a fixed time each, on the toolchain fuzz/rust-toolchain.toml
# pins. Needs cargo-fuzz (see fuzz/AGENTS.md).
#
# Each target reads its committed inputs in fuzz/seeds/<target>, so every earlier
# crash is replayed first, and keeps what it discovers in the ignored
# fuzz/corpus/<target>. A crash leaves the input in fuzz/artifacts/<target>.
# --jobs runs that many processes at once, and fails on the same things as one.
#
# With --quiet the fuzzer's output is discarded: it holds the crashing input and a
# stack trace, which must not reach the public CI log before a fix (see
# SECURITY.md). Only the target, the result, the kind of failure and the random
# seed are printed; rerun with --seed and that seed to look for the crash.
#
# Usage: scripts/fuzz.sh [--quiet] [--seed N] [--jobs N] <seconds> [target ...]
#        (with no target, all of them)
set -euo pipefail

cd "$(dirname "$0")/../fuzz"

quiet=false
seed="${RANDOM}${RANDOM}"
jobs=1
while (($#)); do
  case "$1" in
    --quiet) quiet=true ;;
    --seed) seed="$2"; shift ;;
    --jobs) jobs="$2"; shift ;;
    *) break ;;
  esac
  shift
done
if (($# < 1)) || ! [[ "$1" =~ ^[1-9][0-9]*$ ]] || ! [[ "$seed" =~ ^[0-9]+$ ]] || ! [[ "$jobs" =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: scripts/fuzz.sh [--quiet] [--seed N] [--jobs N] <seconds> [target ...]" >&2
  exit 2
fi
seconds="$1"
shift

# The targets, or an error rather than a run of nothing.
if (($# > 0)); then
  targets=("$@")
else
  targets=()
  while IFS= read -r target; do
    targets+=("$target")
  done < <(cargo fuzz list)
  if ((${#targets[@]} == 0)); then
    echo "error: no fuzz targets found" >&2
    exit 1
  fi
fi

# Run a command, discarding its output under --quiet.
run() {
  if "$quiet"; then
    "$@" >/dev/null 2>&1
  else
    "$@"
  fi
}

marker="$(mktemp)"
trap 'rm -f "$marker"' EXIT

failed=0
for target in "${targets[@]}"; do
  mkdir -p "corpus/$target"
  # A slow input counts as a crash: it would be a denial of service.
  limits=("-seed=$seed" -timeout=20 -rss_limit_mb=2048)
  command=(cargo fuzz run --jobs "$jobs" "$target" "corpus/$target" "seeds/$target" --
    "-max_total_time=$seconds" "${limits[@]}")
  ok=true
  if ((jobs > 1)); then
    # More than one job is libFuzzer's fork mode, which skips an input that crashes
    # while it loads the corpus: replay the committed and kept inputs without it first.
    run cargo fuzz run "$target" "corpus/$target" "seeds/$target" -- -runs=0 "${limits[@]}" || ok=false
    # Fork mode ignores timeouts and out-of-memory unless told otherwise.
    command+=(-ignore_timeouts=0 -ignore_ooms=0)
  fi
  if "$ok"; then
    touch "$marker"
    run "${command[@]}" || ok=false
  fi
  # When the time is up, fork mode does not read the result of the jobs still
  # running, so look for an input one of them left. A slow unit is not a failure.
  if "$ok" && ((jobs > 1)); then
    left="$(find "artifacts/$target" -type f -newer "$marker" ! -name 'slow-unit-*')" || ok=false
    if [[ -n "$left" ]]; then
      ok=false
    fi
  fi
  if "$ok"; then
    if "$quiet"; then
      echo "$target: no crash in ${seconds}s (seed $seed)"
    fi
  else
    failed=1
    if "$quiet"; then
      # The kind (crash, oom, timeout, leak, slow) says nothing about the input. No
      # kind means the run failed without an input to blame: a tool failure.
      kinds="$(find "artifacts/$target" -type f -exec basename {} \; 2>/dev/null | cut -d- -f1 | sort -u | xargs || true)"
      echo "$target: FAILED (seed $seed, kind: ${kinds:-none}); the output is withheld, rerun it locally"
    else
      echo "$target: FAILED (seed $seed); an input to blame is in fuzz/artifacts/$target"
    fi
  fi
done
exit "$failed"
