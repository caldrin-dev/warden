set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu > "$out/cpu.txt"; grep 'Model name' "$out/cpu.txt"
group="test(/standalone::|service_role::|missing_migrations::|server_commands::/)"
busy() { awk '/^cpu /{print $2+$3+$4+$6+$7+$8}' /proc/stat; }
export NEXTEST_TEST_THREADS=4
run() { (cd "$1" && bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked --no-fail-fast -E "$group") > "$out/$2.txt" 2>&1; }
if [[ $1 == profile ]]; then
  export PROFILE_OUT=$out/pg.gz; run mine profile; grep -a Summary "$out/profile.txt"; exit 0
fi
r=0
for v in main mine mine main; do
  r=$((r+1)); n=$v-$((r>2?2:1)); b=$(busy); run $v $n
  echo "$n busy $(( $(busy) - b )) $(grep -a Summary "$out/$n.txt" | tail -1)" | tee -a "$out/busy.log"
done
