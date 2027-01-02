set -u
F='binary(it) and package(warden-broker) and test(/^(native|aws|tailscale|signed)::/)'
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1 LAB_SESSIONS=$2; mkdir -p "$LAB_OUT"
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/tests.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" -E "$F" > "$LAB_OUT/log" 2>&1
  grep Summary "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
  grep -E '^ +(FAIL|TIMEOUT)' "$LAB_OUT/log" | sort -u | head -20 | sed 's/^/LABFAIL /'
  python3 -I - "$1" "$LAB_OUT/log" <<'P'
import re,sys,statistics as s
v=sorted(float(m[1]) for m in re.finditer(r'PASS \[\s*([\d.]+)s\]',open(sys.argv[2]).read()))
print('LAB',sys.argv[1],len(v),'sum',round(sum(v)),'median',s.median(v),'>=.5',sum(x>=.5 for x in v),'>=1',sum(x>=1 for x in v),'max',v[-3:])
P
}
export NEXTEST_TEST_THREADS=4
go warm 8
go eight1 8
go four1 4
go three1 3
go two1 2
go two2 2
go three2 3
go four2 4
go eight2 8
