set -eu
sudo sysctl -q kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 || true
which perf || sudo apt-get install -y -q linux-tools-common linux-tools-$(uname -r) >/dev/null 2>&1 || true
which perf || ls /usr/lib/linux-tools/*/perf || true
run() { label=$1; n=$2; shift 2; env "$@" LABEL="$label" bash lab/pg.sh python3 lab/exp.py $n; }
run alone 1 A=1
run four 4 A=1
run four-malloc 4 MALLOC_TOP_PAD_=67108864 MALLOC_MMAP_THRESHOLD_=67108864 MALLOC_TRIM_THRESHOLD_=268435456
run four-nolibc 4 LAB_PGOPTS="-c autovacuum=off -c track_counts=off -c track_activities=off"
run four-wal 4 LAB_PGOPTS="-c wal_buffers=16MB -c shared_buffers=128MB"
run perf 1 PERF=1
