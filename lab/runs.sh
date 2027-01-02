sed -i 's/\[\[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run/[[ true == true/' scripts/postgres-test.sh
grep -c 'true == true' scripts/postgres-test.sh
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1 NEXTEST_TEST_THREADS=$2; mkdir -p "$LAB_OUT"; shift 2
  bash scripts/postgres-test.sh bash lab/server-cpu.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" > "$LAB_OUT/log" 2>&1
  grep Summary "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
  cat "$LAB_OUT"/marks-* > "$LAB_OUT/marks"; rm "$LAB_OUT"/marks-*
}
go alone 1 -E 'test(/^lab25::[sn]/)'
go four 4 -E 'test(/^lab25::[sn]/)'
go slice 4 --partition slice:3/3 -E 'not test(/^lab25::c/)'
grep -m1 'model name' /proc/cpuinfo > "$RUNNER_TEMP/out/cpu"
