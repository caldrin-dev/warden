#!/bin/bash
# After a run, inside postgres-test.sh's environment: CPU per kind of server process.
"$@"; code=$?
for f in "$PGHOST"/data*/postmaster.pid; do
  p=$(head -1 "$f")
  echo "SERVER $p reaped $(awk '{print $16/100, $17/100}' /proc/$p/stat) self $(awk '{print $14/100,$15/100}' /proc/$p/stat)"
  for c in $(cat /proc/$p/task/$p/children); do echo "  $(awk '{print $1/1e9}' /proc/$c/schedstat) $(tr '\0' ' ' < /proc/$c/cmdline)"; done
done >> "$LAB_OUT/servers"
d="$PGHOST/data"; du -sm "$PGHOST"/data* >> "$LAB_OUT/servers"
psql -h "$PGHOST/1" -XAtc "select relname,pg_size_pretty(pg_relation_size(oid)),(select autovacuum_count||' '||autoanalyze_count from pg_stat_all_tables t where t.relid=c.oid) from pg_class c where relnamespace=11 order by pg_relation_size(oid) desc limit 12" >> "$LAB_OUT/servers"
exit $code
