#!/bin/bash
# Lab only: also notes when the test began and ended.
set -eu
PGHOST=$PGHOST/${NEXTEST_TEST_GLOBAL_SLOT:-0}
export PGHOST
if [ -n "${LAB_OUT:-}" ] && [ -n "${NEXTEST_TEST_GLOBAL_SLOT:-}" ]; then
    t0=$EPOCHREALTIME
    "$@" &
    pid=$!
    code=0; wait $pid || code=$?
    t1=$EPOCHREALTIME
    f=$LAB_OUT/cases-$NEXTEST_TEST_GLOBAL_SLOT
    printf 'CASE %s %s %s\n' "$pid" "$t0" "$t1" >> "$f"; times >> "$f"
    exit $code
fi
exec "$@"
