top=$PWD
F='package(warden-broker) & test(launcher) - test(/endings::|::cut::/)'
go() { # label dir args
  cd "$top/$2"
  out=$RUNNER_TEMP/out; mkdir -p "$out"; l=$1 v=$2; shift 2
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests/tests-$v/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" > "$out/$l.log" 2>&1
  echo "$l: $(grep Summary "$out/$l.log" || tail -20 "$out/$l.log")"
}
export NEXTEST_TEST_THREADS=4
go main1 main -E "$F"
go warm1 lab -E "$F"
LAB_COLD=1 go cold1 lab -E "$F"
LAB_COLD=1 go cold2 lab -E "$F"
go warm2 lab -E "$F"
go main2 main -E "$F"
LAB_PROBE=1 go probe lab --success-output immediate -E "$F"
LAB_COLD=1 LAB_PROBE=1 go probecold lab --success-output immediate -E "$F"
M='test(a_check_that_refuses_a_spent_call_is_not_told_as_a_refused_login)'
go plain lab -E "$M"
LAB_MUTATE=old go mutold lab -E "$M"
LAB_MUTATE=new go mutnew lab -E "$M"
grep -m1 'model name' /proc/cpuinfo | tee "$RUNNER_TEMP/out/cpu"
