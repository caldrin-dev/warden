# bench.sh <prepared dir> <work dir> <slots> <n per cell> <rounds> -- lines "label|function|settings" on stdin
# Each cell starts fresh copies, then each slot makes n schemas, one session each, as a test does.
set -uo pipefail
src=$1 w=$2 slots=$3 n=$4 rounds=$5; bindir=$(pg_config --bindir)
export PGDATABASE=postgres PGUSER=warden_test PGPORT=5432
mapfile -t cells
cell() {
  local l f o e; IFS='|' read -r l f o e <<<"${cells[$1]}"; local s p=()
  for ((s=0;s<slots;s++)); do rm -rf "$w/c$s"; cp -R "$src/data" "$w/c$s"; mkdir -p "$w/$s"
    env $e "$bindir/pg_ctl" -D "$w/c$s" -l "$w/log" -o "-k $w/$s -h '' -c max_connections=200 -c jit=off -c plan_cache_mode=force_generic_plan -c shared_buffers=32MB -c min_wal_size=32MB -c max_wal_size=256MB -c autovacuum=off $o" -w start >/dev/null || tail -3 "$w/log"; done
  for ((s=0;s<slots;s++)); do (
    for ((i=0;i<n;i++)); do printf "\\\\c\n\\\\timing on\nBEGIN;\nSELECT testkit_snapshot.$f('warden_'||replace(gen_random_uuid()::text,'-',''));\nCOMMIT;\n\\\\timing off\n"; done | "$bindir/psql" -Xqt -h "$w/$s" | awk '/^Time/{k=(k+1)%3; if(k==2)m=$2; if(k==0)print m, $2}' >"$w/out$s") & p+=($!); done
  wait "${p[@]}"
  local cpu=0 wal; wal=$("$bindir/psql" -XqAt -h "$w/0" -c "select pg_size_pretty(wal_bytes/$n)||' fpi '||wal_fpi/$n from pg_stat_wal")
  for ((s=0;s<slots;s++)); do "$bindir/pg_ctl" -D "$w/c$s" -m immediate -w stop >/dev/null; done
  cat "$w"/out[0-9]* | awk -v l="$l" -v n=$n -v s=$slots -v wal="$wal" '{k=(FNR-1)%n; m+=$1; c+=$2; t[NR]=$1; if(k<n/4)e+=$1; if(k>=n*3/4)z+=$1} END{printf "RESULT %-14s slots %d n %d make %.1f commit %.1f early %.1f late %.1f wal %s\n", l, s, NR, m/NR, c/NR, e/NR*4, z/NR*4, wal}'
  rm -f "$w"/out*
}
mkdir -p "$w"
for ((r=0;r<rounds;r++)); do
  if ((r%2)); then for ((c=${#cells[@]}-1;c>=0;c--)); do cell $c; done; else for ((c=0;c<${#cells[@]};c++)); do cell $c; done; fi
done
