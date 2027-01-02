set -uo pipefail
lscpu | grep 'Model name'; psql --version; nproc; cat /sys/kernel/mm/transparent_hugepage/{enabled,shmem_enabled}; grep -i huge /proc/meminfo
d=/dev/shm/w; mkdir -p $d; here=$PWD/lab
bash lab/prep.sh "$PWD" $d/src
b() { bash $here/bench.sh $d/src $d/run "$@"; }
M="MALLOC_TRIM_THRESHOLD_=268435456 MALLOC_TOP_PAD_=8388608 MALLOC_MMAP_THRESHOLD_=67108864"
echo "== A"; b 4 60 4 <<X
base|base|
inline|inline|
noset|noset|
lean|lean|
malloc|noset||$M
thp|noset||$M GLIBC_TUNABLES=glibc.malloc.hugetlb=1
preload|noset|-c shared_preload_libraries=plpgsql
quiet|noset|-c track_counts=off -c track_activities=off -c bgwriter_lru_maxpages=0 -c io_method=sync
X
sudo sysctl -qw vm.nr_hugepages=200; echo "== huge"; printf 'huge|noset|\nhugeoff|noset|-c huge_pages=off\n' | b 4 60 2; sudo sysctl -qw vm.nr_hugepages=0
echo "== per statement"
bindir=$(pg_config --bindir); export PGHOST=$d/src PGDATABASE=postgres PGUSER=warden_test
$bindir/pg_ctl -D $d/src/data -l /tmp/log -o "-k $d/src -h ''" -w start >/dev/null
for v in base lean; do for i in 1 2 3; do { echo 'set check_function_bodies=off;'; sed "s/warden_a\{32\}/warden_$(printf '%032d' $i)/g" $d/src/$v.sql; } >/tmp/$v$i.sql; psql -Xqa -c '\timing on' -f /tmp/$v$i.sql | awk -v v=$v '
  /^(CREATE|ALTER|SELECT|INSERT)/ && !inb {k=$1" "$2; if($2=="UNIQUE")k="CREATE INDEX"; nk=0; st=$0} /FOREIGN KEY/ && k~/^ALTER/ {k="ALTER fk"} /(PRIMARY KEY|ADD CONSTRAINT.*UNIQUE)/ && k~/^ALTER/ {k="ALTER key"} /IDENTITY/ && k~/^ALTER/ {k="ALTER identity"}
  /^Time/{n[k]++; t[k]+=$2} END{for(k in n){printf "STMT %s %-18s n %d total %.1f mean %.2f\n", v,k,n[k],t[k],t[k]/n[k]; a+=t[k]} print "STMT", v, "all", a}'; done; done
$bindir/pg_ctl -D $d/src/data -m fast -w stop >/dev/null; unset PGHOST
echo "== perf"
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
perf=$(ls /usr/lib/linux-tools/*/perf /usr/lib/linux-tools-*/perf 2>/dev/null | head -1)
( sleep 4; exec sudo $perf record -q -e cpu-clock -F 999 -a -g -o /tmp/p.data -- sleep 8 ) >/dev/null 2>&1 & p=$!
printf "noset|noset|\n" | b 4 200 1; wait $p; sudo chmod a+r /tmp/p.data
$perf report -i /tmp/p.data --comm postgres --children -g none --stdio 2>/dev/null | grep -v '^#' | grep -v '0x0000' | grep . | sed -n 1,260p
echo "-- who faults"; $perf script -i /tmp/p.data --comm postgres -F ip,sym 2>/dev/null | awk '
  /^$/ { if (pf) { t++; c[u]++ } n++; pf=0; u=""; next } { s=$2 } s=="asm_exc_page_fault"{pf=1; next} pf && u=="" && s!="[unknown]" {u=s} 
  END { print t, "of", n; for (k in c) print c[k], k }' | sort -rn | head -40
true
