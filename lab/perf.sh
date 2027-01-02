set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"
grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
export NEXTEST_TEST_THREADS=1
run() { bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-capture -E "$1" 2>&1; }
steps='test(/devices::lab::costs$/)'
run "$steps" > "$out/plain.txt"; grep LAB "$out/plain.txt"
LAB_SQL=1 LAB_PG='-c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track_planning=on' run "$steps" > "$out/sql.txt"
tail -5 "$out/sql.txt"
scripts/apt-install.sh linux-tools-azure linux-tools-common || sudo apt-get install -y linux-tools-azure
perf=$(sudo find /usr/lib -name perf -type f -perm -u+x | sort | tail -1); "$perf" --version
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
one() {
  sudo "$perf" record -a -e cpu-clock -F 999 --call-graph fp -o "$RUNNER_TEMP/perf-$1" -- sleep 900 >/dev/null 2>&1 & sleep 2
  run "$2" > "$out/$1.txt"; tail -3 "$out/$1.txt"
  sudo pkill -INT -x perf; wait
  sudo "$perf" script --no-inline -i "$RUNNER_TEMP/perf-$1" -F comm,tid,ip,sym 2>"$out/$1.err" | python3 -I lab/fold.py > "$out/$1.folded"
  wc "$out/$1.folded"
}
LAB_ROUNDS=8 one steps "$steps"
one overlap 'test(/launcher::devices::overlap::/)'
one group 'test(/launcher::(devices|rules|never_ask|asking)::/) - test(/lab::|endings|::cut::/)'
