set -uo pipefail
lscpu | grep 'Model name'; cat /sys/kernel/mm/transparent_hugepage/{enabled,shmem_enabled}
d=/dev/shm/w; mkdir -p $d; here=$PWD/lab; bindir=$(pg_config --bindir)
bash lab/prep.sh "$PWD" $d/src
cp -R $d/src $d/nosum; $bindir/pg_checksums --disable -D $d/nosum/data | tail -1
b() { bash $here/bench.sh $d/src $d/run "$@"; }
T="GLIBC_TUNABLES=glibc.malloc.hugetlb=1"
M="MALLOC_TRIM_THRESHOLD_=268435456 MALLOC_TOP_PAD_=8388608 MALLOC_MMAP_THRESHOLD_=67108864"
echo "== A"; b 4 60 3 <<X
base|base|
noset|noset|
near|near|
named|named|
thp|near||$T
thpM|near||$T $M
thptop|near||$T MALLOC_TOP_PAD_=4194304
X
echo "== nosum"; printf 'nosum|near|\n' | bash $here/bench.sh $d/nosum $d/run 4 60 2; printf 'near|near|\n' | b 4 60 2
echo "== sessions"
export PGDATABASE=postgres PGUSER=warden_test PGPORT=5432
ses() { l=$1; e=$2; shift 2; rm -rf $d/s; cp -R $d/src/data $d/s; mkdir -p $d/sock; env $e $bindir/pg_ctl -D $d/s -l /tmp/log -o "-k $d/sock -h '' -c shared_buffers=32MB -c jit=off $*" -w start >/dev/null
  echo "select count(*) from pg_class where relname='x'" >/tmp/q; echo "DO 'BEGIN END'" >/tmp/q2
  for q in q q2; do echo "SES $l $q $($bindir/pgbench -n -C -c 4 -j 4 -T 4 -f /tmp/$q -h $d/sock | grep 'latency average')"; done
  for v in near; do echo "TWICE $l $(for i in 1 2 3; do echo "select testkit_snapshot.$v('warden_'||replace(gen_random_uuid()::text,'-',''));"; done | psql -Xqt -h $d/sock -c '\timing on' -f - | awk '/^Time/{printf "%s ", $2}')"; done
  $bindir/pg_ctl -D $d/s -m fast -w stop >/dev/null; }
for r in 1 2; do ses plain ""; ses preload "" -c shared_preload_libraries=plpgsql; ses thp "$T"; ses thpM "$T $M"; sudo sysctl -qw vm.nr_hugepages=100; ses huge ""; ses all "$T $M" -c shared_preload_libraries=plpgsql; sudo sysctl -qw vm.nr_hugepages=0; done
echo "== perf"
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
perf=$(ls /usr/lib/linux-tools/*/perf /usr/lib/linux-tools-*/perf 2>/dev/null | head -1); perf=${perf:-perf}; $perf --version
( sleep 4; exec sudo $perf record -q -e cpu-clock -F 999 -a -g -o /tmp/p.data -- sleep 8 ) >/tmp/perr 2>&1 & p=$!
printf "near|near|\n" | b 4 200 1; wait $p; tail -3 /tmp/perr; sudo chmod a+r /tmp/p.data
$perf report -i /tmp/p.data --comm postgres --children -g none --stdio 2>/dev/null | grep -v '^#' | grep -v '0x0000' | grep . | sed -n 1,260p | awk '{print "PERF", $1, $2, $NF}'
$perf script -i /tmp/p.data --comm postgres -F ip,sym 2>/dev/null | awk '
  /^$/ { if (pf) { t++; c[u]++ } n++; pf=0; u=""; next } { s=$2 } s=="asm_exc_page_fault"{pf=1; next} pf && u=="" && s!="[unknown]" {u=s} 
  END { print "FAULT", t, "of", n; for (k in c) print "FAULT", c[k], k }' | sort -k2 -rn | head -25
true
