set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu > "$out/cpu.txt"; grep 'Model name' "$out/cpu.txt"
group='test(/^launcher::/) - test(/lab::|endings|::cut::/)'
go() { # name threads
  bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$group" > "$out/$1.txt" 2>&1
  echo "$1 $(grep -a Summary "$out/$1.txt" | tail -1)"; }
G='-c plan_cache_mode=force_generic_plan'
H="$G -c autovacuum=off -c max_parallel_maintenance_workers=0 -c max_parallel_workers_per_gather=0"
M="$H -c wal_level=minimal -c max_wal_senders=0 -c full_page_writes=off"
for r in 1 2; do
  for v in base g h m s2 s1 three threeh; do
    [[ $r == 1 ]] || v=$(case $v in base) echo threeh;; g) echo three;; h) echo s1;; m) echo s2;; s2) echo m;; s1) echo h;; three) echo g;; threeh) echo base;; esac)
    export NEXTEST_TEST_THREADS=4 LAB_PG=''; unset LAB_SESSIONS
    case $v in g) LAB_PG=$G;; h) LAB_PG=$H;; m) LAB_PG=$M;; s2) export LAB_SESSIONS=2;; s1) export LAB_SESSIONS=1;; three) NEXTEST_TEST_THREADS=3;; threeh) NEXTEST_TEST_THREADS=3; LAB_PG=$H;; esac
    go "$v-$r"
  done
done
