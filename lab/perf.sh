set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"
lscpu | tee "$out/cpu.txt"; free -m; df -h /dev/shm
run() { bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast "$@" 2>&1; }
steps='test(/devices::lab::costs$/)'
group='test(/^launcher::(devices|rules|never_ask|asking|left|asks)::/) - test(/lab::|endings|::cut::/)'
for n in 1 2 4; do openssl speed -seconds 2 -multi $n ecdsap256 2>/dev/null | tail -1; done | tee "$out/speed.txt"
NEXTEST_TEST_THREADS=1 run --no-capture -E "$steps" > "$out/plain.txt"; grep 'LAB' "$out/plain.txt" | tail -12
NEXTEST_TEST_THREADS=1 LAB_SQL=1 LAB_PG='-c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track_planning=on' run --no-capture -E "$steps" > "$out/sql.txt"
tail -3 "$out/sql.txt"
for n in 1 2 3 4 1 4; do
  vmstat 1 > "$out/vmstat-$n.txt" & v=$!
  NEXTEST_TEST_THREADS=$n run -E "$group" >> "$out/threads-$n.txt"; grep Summary "$out/threads-$n.txt" | tail -1
  kill $v
done
scripts/apt-install.sh "linux-tools-$(uname -r)" linux-tools-common
sudo find / -xdev -name 'perf' \( -type f -o -type l \) 2>/dev/null
perf=$(command -v perf); perf --version
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
one() {
  sudo "$perf" record -a -e cpu-clock -F "$3" --call-graph fp -o "$RUNNER_TEMP/perf-$1" -- sleep 900 >/dev/null 2>&1 & sleep 2
  run --no-capture -E "$2" > "$out/$1.txt"; tail -3 "$out/$1.txt"
  sudo pkill -INT -x perf; wait
  sudo "$perf" script --no-inline -i "$RUNNER_TEMP/perf-$1" -F comm,tid,ip,sym 2>"$out/$1.err" | python3 -I lab/fold.py > "$out/$1.folded"
  wc "$out/$1.folded"; head -3 "$out/$1.err"
}
NEXTEST_TEST_THREADS=1 LAB_ROUNDS=8 one steps "$steps" 999
NEXTEST_TEST_THREADS=1 one group1 "$group" 499
# --no-capture runs one test at a time.
sudo "$perf" record -a -e cpu-clock -F 499 --call-graph fp -o "$RUNNER_TEMP/perf-g4" -- sleep 900 >/dev/null 2>&1 & sleep 2
NEXTEST_TEST_THREADS=4 run -E "$group" > "$out/group4.txt"; tail -2 "$out/group4.txt"
sudo pkill -INT -x perf; wait
sudo "$perf" script --no-inline -i "$RUNNER_TEMP/perf-g4" -F comm,tid,ip,sym 2>/dev/null | python3 -I lab/fold.py > "$out/group4.folded"
ls -l "$out"
