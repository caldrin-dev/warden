set -uo pipefail
lscpu | grep 'Model name'
d=/dev/shm/w; mkdir -p $d; here=$PWD/lab; bindir=$(pg_config --bindir)
bash lab/prep.sh "$PWD" $d/src >/dev/null 2>&1
b() { bash $here/bench.sh $d/src $d/run "$@"; }
T="GLIBC_TUNABLES=glibc.malloc.hugetlb=1"
b 4 60 4 <<X
base|base|
inline|inline|
thp|inline||$T
thp-trim|inline||$T MALLOC_TRIM_THRESHOLD_=268435456 MALLOC_TOP_PAD_=8388608
thp-trim-map|inline||$T MALLOC_TRIM_THRESHOLD_=268435456 MALLOC_TOP_PAD_=8388608 MALLOC_MMAP_THRESHOLD_=33554432
map|inline||MALLOC_TRIM_THRESHOLD_=268435456 MALLOC_TOP_PAD_=8388608 MALLOC_MMAP_THRESHOLD_=33554432
X
export PGDATABASE=postgres PGUSER=warden_test PGPORT=5432 PGHOST=$d/src
$bindir/pg_ctl -D $d/src/data -l /tmp/log -o "-k $d/src -h ''" -w start >/dev/null
for v in on off on off on off; do { echo 'create schema h; set search_path=h;'; echo "set check_function_bodies=$v;"; echo '\timing on'; tr '\n' ' ' <lab/helpers.sql; echo; echo '\timing off'; echo 'drop schema h cascade;'; } | psql -Xqt 2>/dev/null | awk -v v=$v '/^Time/{t+=$2} END{print "HELP", v, t}'; done
$bindir/pg_ctl -D $d/src/data -m fast -w stop >/dev/null
true
