set -u
F='binary(it) and package(warden-broker) and test(/^(native|aws|tailscale|signed)::/)'
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1; mkdir -p "$LAB_OUT"; shift
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" > "$LAB_OUT/log" 2>&1
  grep Summary "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
}
export NEXTEST_TEST_THREADS=4
go plain -E "$F"
go again -E "$F"
sudo apt-get install -y -qq linux-tools-azure linux-tools-common > /dev/null
perf=$(sudo find /usr/lib /usr/bin -name perf -type f -size +500k | tail -1)
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
export LAB_PGOPTS="-c log_min_duration_statement=0 -c log_connections=on -c log_line_prefix='%n|%p|%d|%u|'"
sudo "$perf" record -a -g -k CLOCK_REALTIME -e cpu-clock -F 499 -o "$RUNNER_TEMP/perf.data" -- sleep 600 & sleep 1
go prof -E "$F"
sudo pkill -TERM -x perf; wait || true
sudo "$perf" script -i "$RUNNER_TEMP/perf.data" -F comm,pid,tid,time,ip,sym 2> "$RUNNER_TEMP/out/perf.err" | python3 -I lab/fold.py > "$RUNNER_TEMP/out/folded"
xz -T4 "$RUNNER_TEMP/out/folded"
xz -T4 "$RUNNER_TEMP"/out/prof/pg-*
grep -m1 'model name' /proc/cpuinfo
grep "PASS \[ *[0-9.]*s\]" "$RUNNER_TEMP/out/plain/log" | sort -t"[" -k2 -r | head -60
