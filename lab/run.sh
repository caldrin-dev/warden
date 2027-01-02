set -u
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1 NEXTEST_TEST_THREADS=$2; mkdir -p "$LAB_OUT"; shift 2
  LAB_PGOPTS="-c log_min_duration_statement=0 -c log_connections=on -c log_disconnections=on -c log_line_prefix='%n|%p|%d|%u|'" bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" "$@" > "$LAB_OUT/log" 2>&1
  grep Summary "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
}
F='not test(/::stress::/) and (test(/^(standalone|service_role|catalog_extend|catalog_remove|audit_table|database_unavailable|doc_client)::/) or test(/^doctor::audit/))'
go four 4 -E "$F"
grep "PASS \[ *[0-9.]*s\]" $RUNNER_TEMP/out/four/log | sort -t"[" -k2 -r | head -45
for i in 1 2 3; do go stress$i 4 -E 'test(/::stress::/)'; done
go stress8 8 -E 'test(/::stress::/)'
go lease 4 -E 'binary(warden-broker) and test(/^(lease|standalone)::/)'
grep -h "PASS \[ *[0-9.]*s\]" $RUNNER_TEMP/out/lease/log | sort -t"[" -k2 -r | head -8
grep -h "FAIL \[" $RUNNER_TEMP/out/*/log | sort | uniq -c | head -40
