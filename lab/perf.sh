set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"
grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
run() { bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$1" 2>&1; }
all='test(/launcher::(endings|rules::endings|(git|push|ssh|services)::cut)::/)'
NEXTEST_TEST_THREADS=4 run "$all" > "$out/four.txt"; grep Summary "$out/four.txt"
export NEXTEST_TEST_THREADS=1
run "$all" > "$out/one.txt"; grep Summary "$out/one.txt"
i=0
for t in ends_a_github_call ends_a_git_fetch ends_an_ssh_command a_command_cut_in_the_middle a_push_cut_before a_cut_fetch_never nothing_that_comes_later; do
  LAB_LOG=$out/sql-$t.log LAB_PG="-c log_min_duration_statement=0 -c log_connections=on -c log_line_prefix=%m,%p," run "test(/$t/)" > "$out/sql-$t.txt"
done
scripts/apt-install.sh linux-tools-azure linux-tools-common >/dev/null || sudo apt-get install -y linux-tools-azure >/dev/null
perf=$(sudo find /usr/lib -name perf -type f -perm -u+x | sort | tail -1); "$perf" --version
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
one() {
  sudo "$perf" record -a -e cpu-clock -F 1999 --call-graph fp -o "$RUNNER_TEMP/perf-$1" -- sleep 900 >/dev/null 2>&1 & sleep 2
  run "$2" > "$out/$1.txt"; tail -3 "$out/$1.txt"
  sudo pkill -INT -x perf; wait
  sudo "$perf" script --no-inline -i "$RUNNER_TEMP/perf-$1" -F comm,tid,ip,sym 2>"$out/$1.err" | python3 -I lab/fold.py > "$out/$1.folded"
  wc "$out/$1.folded"
}
one ends 'test(/everything_that_ends/)'
one cuts 'test(/launcher::(git|push|ssh)::cut::/)'
