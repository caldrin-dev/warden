set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu > "$out/cpu.txt"; grep 'Model name' "$out/cpu.txt"
hang=$(paste -sd'|' lab/hang.txt)
group="test(/^launcher::/) - test(/lab::|endings|::cut::/) - test(/^($hang)\$/)"
busy() { awk '/^cpu /{print $2+$3+$4+$6+$7+$8}' /proc/stat; }
go() {
  local b=$(busy)
  bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$group" > "$out/$1.txt" 2>&1
  echo "$1 busy $(( $(busy) - b )) $(grep -a Summary "$out/$1.txt" | tail -1)" | tee -a "$out/busy.log"; }
H='-c plan_cache_mode=force_generic_plan -c autovacuum=off -c max_parallel_maintenance_workers=0 -c max_parallel_workers_per_gather=0'
r=0
for v in base s1 s2 s3 h s2h  s2h h s3 s2 s1 base; do
  r=$((r+1)); export LAB_PG=''; unset LAB_SESSIONS
  case $v in s?) export LAB_SESSIONS=${v#s};; s2h) export LAB_SESSIONS=2 LAB_PG=$H;; h) LAB_PG=$H;; esac
  go "$v-$((r>6?2:1))"
done
