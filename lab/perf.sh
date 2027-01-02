set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu | grep 'Model name' | tee "$out/cpu.txt"
perf=$(sudo find /usr/lib -name perf -type f -perm -u+x | sort | tail -1); echo "$perf"
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
export NEXTEST_TEST_THREADS=1
cd mine
while read -r t; do
  n=${t##*::}; n=${n:0:40}
  sudo "$perf" record -a -e cpu-clock -F 1999 --call-graph fp -o "$RUNNER_TEMP/perf.data" -- sleep 600 >>"$out/perf.err" 2>&1 & sleep 1
  bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E "test(/$t\$/)" > "$out/$n.txt" 2>&1
  sudo pkill -TERM -x perf; wait; sudo ls -l "$RUNNER_TEMP/perf.data" >>"$out/perf.err" 2>&1
  grep -E 'PASS|FAIL' "$out/$n.txt" | head -2
  sudo "$perf" script -i "$RUNNER_TEMP/perf.data" -F comm,tid,ip,sym 2>>"$out/perf.err" | python3 -I ../lab/fold.py | grep -v '^[0-9]* swapper' > "$out/$n.folded"
  sudo rm -f "$RUNNER_TEMP/perf.data"
done < ../lab/cases.txt
cd ..; python3 lab/profile.py mine; cd mine
while read -r t; do
  n=${t##*::}; n=${n:0:40}
  PROFILE_OUT="$out/$n.pg.gz" bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E "test(/$t\$/)" > "$out/$n.sql.txt" 2>&1
done < ../lab/cases.txt
