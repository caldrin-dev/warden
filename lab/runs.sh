top=$PWD
F='package(warden-broker) & test(launcher) - test(/endings::|::cut::/)'
go() { # label dir args
  cd "$top/$2"
  out=$RUNNER_TEMP/out; mkdir -p "$out"; l=$1 v=${A:-$2}; shift 2
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests/tests-$v/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" > "$out/$l.log" 2>&1
  echo "$l: $(grep Summary "$out/$l.log" || tail -20 "$out/$l.log")"
}
export NEXTEST_TEST_THREADS=4
go main1 main -E "$F"
go mine1 lab -E "$F"
A=prof go prof1 lab -E "$F"
A=prof go prof2 lab -E "$F"
go mine2 lab -E "$F"
go main2 main -E "$F"
LAB_PROBE=1 go probe lab --success-output immediate -E "$F"
grep -m1 'model name' /proc/cpuinfo | tee "$RUNNER_TEMP/out/cpu"
