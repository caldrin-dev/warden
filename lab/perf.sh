set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"
grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
run() { bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$1" 2>&1; }
all='test(/launcher::(endings|rules::endings|(git|push|ssh|services)::cut)::/)'
NEXTEST_TEST_THREADS=4 run "$all" > "$out/four.txt"; grep Summary "$out/four.txt"
export NEXTEST_TEST_THREADS=1
run "$all" > "$out/one.txt"; grep Summary "$out/one.txt"
for t in ends_a_git_fetch a_push_cut_while a_cut_fetch_never; do
  LAB_LOG=$out/sql-$t.log LAB_PG="-c log_min_duration_statement=0 -c log_connections=on -c log_line_prefix=%m,%p," run "test(/$t/)" > "$out/sql-$t.txt"
done
