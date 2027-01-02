set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
echo "base $(git -C base rev-parse --short HEAD) mine $(git -C mine rev-parse --short HEAD)" | tee "$out/sha.txt"
for v in base mine; do (cd $v && cargo nextest run --workspace --all-features --locked --no-run 2>&1 | grep -E '^error|-->|Finished'); done
export NEXTEST_TEST_THREADS=4; r=0
mine='test(/^launcher::/) - test(/endings|(git|push|ssh)::cut::/) or test(/^relay::/) - test(/password/)'
for v in base mine mine base base mine; do r=$((r+1))
  (cd $v && bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$mine") > "$out/$r-$v.txt" 2>&1
  echo "$r $v $(grep -a Summary "$out/$r-$v.txt" | tail -1)"
done
