set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"
grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
export RUSTFLAGS='-C force-frame-pointers=yes -C symbol-mangling-version=v0'
cargo nextest run --workspace --all-features --locked --no-run
sudo apt-get install -y -qq linux-tools-azure linux-tools-common > /dev/null 2>&1
perf=$(sudo find /usr/lib /usr/bin -name perf -type f -size +500k | tail -1)
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
run() { bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$1" 2>&1; }
mine='test(/^launcher::/) - test(/endings|(git|push|ssh)::cut::/) or test(/^relay::/)'
NEXTEST_TEST_THREADS=4 run "$mine" > "$out/four.txt"; grep Summary "$out/four.txt"
export NEXTEST_TEST_THREADS=1
run "$mine" > "$out/one.txt"; grep Summary "$out/one.txt"
for t in a_scope_that_reaches running_commands_leave a_command_that_says large_transfers a_service_call_cut_in a_rule_that_is_stopped_once_it a_command_that_never_started a_revoke_of_the_answer a_command_does_not_start_after a_changed_destination_stops a_rule_stays_in_the_account all_apps_together_send the_rule_is_the_one_that_was a_stopped_rule_that_would_cover a_call_is_not_spent_once; do
  LAB_LOG=$out/sql-$t.log LAB_PG="-c log_min_duration_statement=0 -c log_connections=on -c log_line_prefix=%m,%p," run "test(/$t/)" > "$out/sql-$t.txt"
  LAB_PERF="$perf" LAB_DATA=$RUNNER_TEMP/perf.data run "test(/$t/)" > "$out/perf-$t.txt"
  "$perf" script -i "$RUNNER_TEMP/perf.data" -F comm,pid,tid,time,ip,sym 2> /dev/null > "$RUNNER_TEMP/s.txt"
  python3 -I lab/fold.py < "$RUNNER_TEMP/s.txt" > "$out/fold-$t.txt"
  rm -f "$RUNNER_TEMP/perf.data"
done
