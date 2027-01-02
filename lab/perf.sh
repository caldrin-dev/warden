set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"
grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
run() { bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$1" 2>&1; }
all='test(/launcher::(endings|rules::endings|(git|push|ssh|services)::cut)::/)'
export NEXTEST_TEST_THREADS=4
for r in 1 2; do
for v in "8 50" "4 50" "3 50" "2 50" "3 20"; do
  set -- $v
  LAB_SESSIONS=$1 LAB_LOOK=$2 run "$all" > "$out/s$1-l$2-$r.txt"; echo "$v $(grep Summary "$out/s$1-l$2-$r.txt")"
done; done
export NEXTEST_TEST_THREADS=1 LAB_SESSIONS=3
run "$all" > "$out/one.txt"; grep Summary "$out/one.txt"
scripts/apt-install.sh linux-tools-azure linux-tools-common linux-perf >/dev/null || sudo apt-get install -y linux-tools-azure >/dev/null
dpkg -S perf 2>/dev/null | grep -E '/perf$' ; perf=$( (sudo find / -xdev -name perf -type f -perm -u+x 2>/dev/null; sudo find / -xdev -name 'perf_*' -type f -perm -u+x 2>/dev/null) | head -1); echo "perf at $perf"; "$perf" --version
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
