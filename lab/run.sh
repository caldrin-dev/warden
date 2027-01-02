set -u
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1 LAB_TMP=$2; mkdir -p "$LAB_OUT"
  (while :; do echo "$(date +%T.%N) $(head -1 /proc/pressure/io) $(head -1 /proc/pressure/memory) $(awk '/^Dirty|^MemAvail|^Writeback:/{printf "%s%s ",$1,$2}' /proc/meminfo) $(df -k --output=used /dev/shm | tail -1)"; sleep 0.5; done > "$LAB_OUT/pressure") & w=$!
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" --partition "slice:$PART/3" 2>&1 | while IFS= read -r l; do printf '%(%T)T %s\n' -1 "$l"; done > "$LAB_OUT/log"
  kill $w
  grep -E 'Summary|FAIL' "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
  grep -oE 'PASS \[ *[0-9.]+' "$LAB_OUT/log" | awk '{s+=$NF;if($NF>=1)a++;if($NF>=.5)b++}END{print s,a,b}' FS='[ []+'
}
nproc; lscpu | grep Model; df -h /dev/shm /tmp; mount | grep shm
go disk1 ""; go shm1 1; go shm2 1; go disk2 ""
