set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
echo "base $(git -C base rev-parse --short HEAD) mine $(git -C mine rev-parse --short HEAD)" | tee "$out/sha.txt"
all='test(/launcher::(endings|rules::endings|(git|push|ssh|services)::cut|git::limits|ssh::limits)::/)'
export NEXTEST_TEST_THREADS=4; r=0
for v in base mine mine base base mine; do r=$((r+1))
  (cd $v && bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$all") > "$out/$r-$v.txt" 2>&1
  echo "$v $(grep -a Summary "$out/$r-$v.txt" | tail -1)"
done
grep -a -A25 'panicked at' "$out"/*mine.txt | head -150
