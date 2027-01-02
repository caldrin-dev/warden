top=$PWD
go() { # label dir threads args
  cd "$top/$2"
  export LAB_OUT=$RUNNER_TEMP/out/$1 NEXTEST_TEST_THREADS=$3; mkdir -p "$LAB_OUT"; v=$2; shift 3
  wrap=(); [ $v = main ] || wrap=(bash lab/server-cpu.sh)
  bash scripts/postgres-test.sh "${wrap[@]}" cargo nextest run --archive-file "$RUNNER_TEMP/tests/tests-$v/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" > "$LAB_OUT/log" 2>&1
  grep Summary "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
  cat "$LAB_OUT"/marks-* > "$LAB_OUT/marks" 2>/dev/null; rm -f "$LAB_OUT"/marks-*
}
cp lab/scripts/postgres-slot.sh main/scripts/postgres-slot.sh
sed -i 's/\[\[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run/[[ true == true/' lab/scripts/postgres-test.sh main/scripts/postgres-test.sh
S=(--partition slice:3/3 -E 'not test(/^lab25::/)')
for n in 1 2; do
  go main$n main 4 "${S[@]}"
  go mine$n lab 4 "${S[@]}"
  LAB_SESSIONS=3 go three$n lab 4 "${S[@]}"
done
grep -m1 'model name' /proc/cpuinfo > "$RUNNER_TEMP/out/cpu"
