#!/bin/bash
# Runs one part of the tests from an archive and keeps the log and the CPU time. Lab only.
# usage: run.sh <archive> <name>
set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out" "$RUNNER_TEMP/times"
rm -rf target "$RUNNER_TEMP"/times/*
export LAB_TIMES=$RUNNER_TEMP/times WARDEN_TEST_ARCHIVE=$1
TIMEFORMAT="LAB $2 wall %R user %U sys %S"
{ time scripts/gate.sh nextest > "$out/$2.log" 2>&1; } 2>&1 | tail -1 | tee -a "$out/summary"
cat "$RUNNER_TEMP"/times/* > "$out/$2.times"
grep -E 'Summary|FAIL' "$out/$2.log" | sort -u | head
