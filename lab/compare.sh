set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu > "$out/cpu.txt"; grep 'Model name' "$out/cpu.txt"
mainsha=$(git -C main rev-parse --short HEAD); echo "main $mainsha mine $(git -C mine rev-parse --short HEAD)" | tee "$out/sha.txt"
group="test(/^launcher::/) - test(/endings|::cut::/)"
busy() { awk '/^cpu /{print $2+$3+$4+$6+$7+$8}' /proc/stat; }
export NEXTEST_TEST_THREADS=4
r=0
for v in main mine huge huge mine main; do
  r=$((r+1)); n=$v-$((r>3?2:1)); b=$(busy)
  sudo sysctl -qw vm.nr_hugepages=$([[ $v == huge ]] && echo 200 || echo 0); w=${v/huge/mine}
  (cd $w && bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$group") > "$out/$n.txt" 2>&1
  echo "$n busy $(( $(busy) - b )) $(grep -a Summary "$out/$n.txt" | tail -1)" | tee -a "$out/busy.log"
done
