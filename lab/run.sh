set -u
grep -m1 'model name' /proc/cpuinfo
out=$RUNNER_TEMP/out; mkdir -p "$out"
go() {
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" -E "$2" > "$out/$1.log" 2>&1
  grep -E 'Summary|FAIL' "$out/$1.log"
}
NEXTEST_TEST_THREADS=4 go plain 'binary(it) and package(warden-broker) and test(/^(native|aws|tailscale|signed)::/)'
grep "PASS \[ *[0-9.]*s\]" "$out/plain.log" | sed 's/.*PASS \[ *//' | sort -rn | head -70
sudo apt-get install -y -qq linux-tools-azure linux-tools-common > /dev/null
perf=$(sudo find /usr/lib /usr/bin -name perf -type f -size +500k | tail -1)
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
export NEXTEST_TEST_THREADS=1
n=0
while read -r t; do
  n=$((n+1))
  sudo "$perf" record -q -a -g -e cpu-clock -F 1999 -o "$RUNNER_TEMP/perf.data" -- sleep 600 & sleep 1
  go "c$n" "binary(it) and package(warden-broker) and test(=$t)"
  sudo pkill -TERM -x perf; wait || true
  sudo "$perf" script -i "$RUNNER_TEMP/perf.data" -F comm,pid,tid,time,ip,sym 2> /dev/null | python3 -I lab/fold.py > "$out/c$n.folded"
  echo "== $t $(grep -o 'PASS \[.*s\]' "$out/c$n.log" | head -1)"
  xz -T4 "$out/c$n.folded"
done < lab/cases.txt
