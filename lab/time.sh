set -eu
grep -m1 'model name' /proc/cpuinfo; nproc
bash lab/build.sh base
bash lab/build.sh proto1 --config 'profile.test.package.warden-broker-proto.opt-level=1'
t=operation::aws::tests::whole_catalog::every_operation_of_the_catalog_is_found_as_itself
for v in base proto1; do nm -C "$RUNNER_TEMP/$v" | grep -c format_escaped_str || true; done
TIMEFORMAT='%R s wall %U s user'
for n in 1 2 3 4 5 6; do for v in base proto1; do
  echo -n "$v "; time "$RUNNER_TEMP/$v" --exact $t -q > /dev/null
done; done 2>&1
