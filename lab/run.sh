set -u
F='binary(it) and package(warden-broker) and test(/^(native|aws|tailscale|signed)::/)'
go() {
  export LAB_OUT=$RUNNER_TEMP/out/$1 LAB_PGOPTS="$3"; mkdir -p "$LAB_OUT"
  bash scripts/postgres-test.sh cargo nextest run --archive-file "$RUNNER_TEMP/$2.tar.zst" --extract-to "$PWD" --extract-overwrite --workspace-remap "$PWD" -E "$F" > "$LAB_OUT/log" 2>&1
  grep Summary "$LAB_OUT/log" || tail -20 "$LAB_OUT/log"
  python3 -I - "$1" "$LAB_OUT/log" <<'P'
import re,sys,statistics as s
v=sorted(float(m[1]) for m in re.finditer(r'PASS \[\s*([\d.]+)s\]',open(sys.argv[2]).read()))
print('LAB',sys.argv[1],len(v),'sum',round(sum(v)),'median',s.median(v),'>=.5',sum(x>=.5 for x in v),'>=1',sum(x>=1 for x in v),'max',v[-3:])
P
}
export NEXTEST_TEST_THREADS=4
G="-c plan_cache_mode=force_generic_plan"; J="$G -c join_collapse_limit=1 -c from_collapse_limit=1"
go warm tests ""
go base1 tests ""
go generic1 tests "$G"
go joins1 tests "$J"
go quiet1 quiet ""
go both1 quiet "$G"
go both2 quiet "$G"
go quiet2 quiet ""
go joins2 tests "$J"
go generic2 tests "$G"
go base2 tests ""
grep -m1 'model name' /proc/cpuinfo
