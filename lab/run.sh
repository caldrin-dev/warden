set -uo pipefail
lscpu | grep 'Model name'; psql --version; nproc
d=/dev/shm/w; mkdir -p $d; here=$PWD/lab
bash lab/prep.sh "$PWD" $d/src
b() { bash $here/bench.sh $d/src $d/run "$@"; }
echo "== A: statements"; printf 'base|base|\nkeys|keys|\ninline|inline|\n' | b 4 60 4
echo "== one slot"; printf 'base|base|\ninline|inline|\n' | b 1 60 2
echo "== B: settings"; b 4 60 2 <<'X'
inline|inline|
fpwoff|inline|-c full_page_writes=off
fsyncoff|inline|-c fsync=off
minimal|inline|-c wal_level=minimal -c max_wal_senders=0
minimal0|inline|-c wal_level=minimal -c max_wal_senders=0 -c wal_skip_threshold=0
sb128|inline|-c shared_buffers=128MB
nocounts|inline|-c track_counts=off
walbuf16|inline|-c wal_buffers=16MB
X
echo "== C: long run"; printf 'inline|inline|\nsb128|inline|-c shared_buffers=128MB\navon|inline|-c autovacuum=on\n' | b 4 400 1
echo "== perf"
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
perf=$(ls /usr/lib/linux-tools/*/perf /usr/lib/linux-tools-*/perf 2>/dev/null | head -1); [[ $perf ]] || perf=perf
for f in base inline; do
  ( sleep 4; exec sudo $perf record -q -e cpu-clock -F 999 -a -g -o /tmp/$f.data -- sleep 8 ) >/dev/null 2>&1 & p=$!
  printf "$f|$f|\n" | b 4 200 1; wait $p; sudo chmod a+r /tmp/$f.data
  echo "-- $f self"; $perf report -i /tmp/$f.data --comm postgres --no-children -g none --stdio 2>/dev/null | grep -v '^#' | grep . | head -45
  echo "-- $f children"; $perf report -i /tmp/$f.data --comm postgres --children -g none --stdio 2>/dev/null | grep -v '^#' | grep . | head -170
done
true
