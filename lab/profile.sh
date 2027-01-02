set -eu
grep -m1 'model name' /proc/cpuinfo
export RUSTFLAGS='-C force-frame-pointers=yes -C symbol-mangling-version=v0'
bash lab/build.sh base --config 'profile.test.package.warden-broker-proto.opt-level="s"'
sudo apt-get install -y -qq linux-tools-azure linux-tools-common > /dev/null 2>&1
perf=$(sudo find /usr/lib /usr/bin -name perf -type f -size +500k | tail -1)
sudo sysctl -qw kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0
t=operation::aws::tests::whole_catalog::every_operation_of_the_catalog_is_found_as_itself
"$perf" record -q -g -e cpu-clock -F 4999 -o "$RUNNER_TEMP/perf.data" -- "$RUNNER_TEMP/base" --exact $t
"$perf" script -i "$RUNNER_TEMP/perf.data" -F comm,pid,tid,time,ip,sym 2> /dev/null | python3 -I lab/tree.py
