set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu > "$out/cpu.txt"; grep 'Model name' "$out/cpu.txt"
sudo sysctl -w vm.nr_hugepages=200
group="test(/standalone::|service_role::|missing_migrations::|server_commands::/)"
export NEXTEST_TEST_THREADS=4
run() { (cd "$1" && bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked --no-fail-fast -E "$group") > "$out/$2.txt" 2>&1; grep -a Summary "$out/$2.txt"; }
run main main-1; run mine mine-1; run mine mine-2; run main main-2
grep -aE ' (FAIL|TIMEOUT|SIGABRT) ' "$out"/mine-*.txt | sort -u | head -40
