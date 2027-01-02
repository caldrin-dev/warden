set -eu
sudo sysctl -q kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 || true
which perf || sudo apt-get install -y -q linux-tools-common linux-tools-$(uname -r) >/dev/null 2>&1 || true
which perf || ls /usr/lib/linux-tools/*/perf || true
run() { label=$1; n=$2; shift 2; env "$@" LABEL="$label" bash lab/pg.sh python3 lab/exp.py $n; }
run four 4 A=1
run alone-new 1 MODE=new
run four-new 4 MODE=new
run four-new-warm 4 MODE=warm
run four-new-hot 4 MODE=hot
run four-new-filecopy 4 MODE=new STRAT=file_copy
run four-new-sb128 4 MODE=new LAB_PGOPTS="-c shared_buffers=128MB"
