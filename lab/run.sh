set -u
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1 LAB_DISK=$2; shift 2; mkdir -p "$LAB_OUT"
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" 2>&1 | while IFS= read -r l; do printf '%(%T)T %s\n' -1 "$l"; done > "$LAB_OUT/log"
  grep -E 'Summary|FAIL' "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
}
nproc; lscpu | grep Model
go one "" --partition "slice:$PART/3"; go two "" --partition "slice:$PART/3"
(while :; do dd if=/dev/zero of="$RUNNER_TEMP/noise" bs=1M count=2000 2>/dev/null; sync "$RUNNER_TEMP/noise"; rm "$RUNNER_TEMP/noise"; done) & n=$!
F='test(/store::legacy/) + test(/^(standalone|missing_migrations|local_backend|database_unavailable)::/)'
go noise-disk 1 -E "$F"; go noise-shm "" -E "$F"; go noise-disk2 1 -E "$F"; go noise-shm2 "" -E "$F"
kill $n
