set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu > "$out/cpu.txt"; grep 'Model name' "$out/cpu.txt"
sudo apt-get install -y linux-tools-common "linux-tools-$(uname -r)" >/dev/null 2>&1 || sudo apt-get install -y linux-tools-azure >/dev/null 2>&1
sudo sysctl -w kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 >/dev/null
perf --version
cd mine
cat > "$RUNNER_TEMP/db.sh" <<'S'
for i in 1 2 3; do for s in wal_log file_copy; do
 a=$(date +%s%N); psql -Xqc "CREATE DATABASE m_${s}_$i STRATEGY $s"; b=$(date +%s%N); echo "$s $(( (b-a)/1000 )) us"
done; done
psql -Xqc "CREATE TABLE fill AS SELECT i, repeat('x',200) t FROM generate_series(1,200000) i"
for i in 4 5 6; do for s in wal_log file_copy; do
 a=$(date +%s%N); psql -Xqc "CREATE DATABASE m_${s}_$i STRATEGY $s"; b=$(date +%s%N); echo "dirty $s $(( (b-a)/1000 )) us"
done; done
S
bash scripts/postgres-test.sh bash "$RUNNER_TEMP/db.sh" > "$out/db.txt" 2>&1; cat "$out/db.txt"
export NEXTEST_TEST_THREADS=1
for t in the_documented_repair_is_enough a_role_with_another_right_than_it_needs what_is_said_of_the_keys_fits nothing_is_lost_when_an_agent applying_0015_leaves a_right_on_the_stored_choice_from_another; do
  sudo perf record -F 2999 -a -g -o "$out/$t.data" -- sleep 100000 & p=$!
  sleep 1
  bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked -E "test($t)" > "$out/$t.txt" 2>&1
  sudo pkill -INT -x perf; wait $p
  grep -a PASS "$out/$t.txt"
  sudo perf report -i "$out/$t.data" --no-children -g none --sort comm,dso 2>/dev/null | grep -v '^#' | head -40 > "$out/$t.comm"
  sudo perf report -i "$out/$t.data" --no-children -g none --sort comm,sym 2>/dev/null | grep -v '^#' | head -150 > "$out/$t.sym"
  sudo perf report -i "$out/$t.data" --children -g none --sort comm,sym 2>/dev/null | grep -v '^#' | head -500 > "$out/$t.children"
  sudo rm -f "$out/$t.data"
done
