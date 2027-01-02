set -u
grep -m1 'model name' /proc/cpuinfo
out=$RUNNER_TEMP/out; mkdir -p "$out"
F='binary(it) and package(warden-broker) and test(/^(native|aws|tailscale|signed)::/)'
export NEXTEST_TEST_THREADS=4
go() {
  bash scripts/postgres-test.sh cargo nextest run --no-fail-fast --archive-file "$RUNNER_TEMP/$1.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" -E "$F" > "$out/$1-$2.log" 2>&1
  echo "$1 $2 $(grep -E 'Summary' "$out/$1-$2.log")"; grep -E '^ +(FAIL|TIMEOUT)' "$out/$1-$2.log" | sort -u | head
}
for n in 1 2 3; do go base $n; go new $n; done
