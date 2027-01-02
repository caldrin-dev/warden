set -eu
grep -m1 'model name' /proc/cpuinfo
export RUSTFLAGS='-C symbol-mangling-version=v0'
proto='profile.test.package.warden-broker-proto.opt-level="s"'
SECONDS=0; bash lab/build.sh base; echo "$SECONDS s"
SECONDS=0; bash lab/build.sh protoS --config "$proto"; echo "$SECONDS s"
all=(--config "$proto"); for p in $(grep -B1 '^opt-level = 1' Cargo.toml | grep -oP 'profile.test.package.\K[^]]+'); do all+=(--config "profile.test.package.$p.opt-level=\"s\""); done
SECONDS=0; bash lab/build.sh allS "${all[@]}"; echo "$SECONDS s"
nm "$RUNNER_TEMP/protoS" | grep format_escaped_str_contents | cut -c20-
t=operation::aws::tests::whole_catalog::every_operation_of_the_catalog_is_found_as_itself
TIMEFORMAT='%R s wall %U s user'
for n in 1 2 3 4 5; do for v in base protoS allS; do
  echo -n "$v "; time "$RUNNER_TEMP/$v" --exact $t -q > /dev/null
done; done 2>&1
