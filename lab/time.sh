set -eu
grep -m1 'model name' /proc/cpuinfo
new=$1; old=$(git merge-base "$new" origin/main)
t=operation::aws::tests::whole_catalog::every_operation_of_the_catalog_is_found_as_itself
mkdir -p "$RUNNER_TEMP/lab"; cp lab/build.sh "$RUNNER_TEMP/lab/"
for v in old new; do git checkout -q "${!v}"; git log --oneline -1 | cat; bash "$RUNNER_TEMP/lab/build.sh" $v; done
bash "$RUNNER_TEMP/lab/build.sh" url2 --config 'profile.test.package.url.opt-level=2'
"$RUNNER_TEMP/new" operation::aws 2>&1 | tail -40
TIMEFORMAT='%R s wall %U s user'
echo ALONE; for n in 1 2 3 4 5; do for v in old new url2; do echo -n "$v "; time "$RUNNER_TEMP/$v" --exact $t -q > /dev/null; done; done 2>&1
echo 'WITH THREE BUSY CPUS'
for n in 1 2 3; do (while :; do :; done) & done
for n in 1 2 3 4 5; do for v in old new url2; do echo -n "$v "; time "$RUNNER_TEMP/$v" --exact $t -q > /dev/null; done; done 2>&1
kill $(jobs -p)
