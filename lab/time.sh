set -eu
grep -m1 'model name' /proc/cpuinfo
export RUSTFLAGS='-C symbol-mangling-version=v0'
who() { nm "$RUNNER_TEMP/$1" | grep -E 'serde_json.*(format_escaped_str_contents|13serialize_str)' | cut -c20- ; }
bash lab/build.sh base
echo "== base"; who base
bash lab/build.sh proto1 --config 'profile.test.package.warden-broker-proto.opt-level=1'
echo "== proto1"; who proto1
made=$(who base | grep format_escaped_str_contents | grep -i 'vec' | grep -oE '_[0-9]+[a-z_0-9]+$' | sed -E 's/^_[0-9]+_?//' | sort -u)
echo "made by: $made"
args=(); for c in $made; do
  [ "$c" = warden_broker ] && continue
  p=$(cargo metadata --locked --format-version 1 | jq -r --arg c "$c" '.packages[] | select((.name | gsub("-"; "_")) == $c) | .name' | head -1)
  args+=(--config "profile.test.package.$p.opt-level=1")
done
echo "${args[@]:-}"
bash lab/build.sh maker1 "${args[@]}"
echo "== maker1"; who maker1
bash lab/build.sh both1 "${args[@]}" --config 'profile.test.package.warden-broker-proto.opt-level=1'
t=operation::aws::tests::whole_catalog::every_operation_of_the_catalog_is_found_as_itself
TIMEFORMAT='%R s wall %U s user'
for n in 1 2 3 4 5; do for v in base proto1 maker1 both1; do
  echo -n "$v "; time "$RUNNER_TEMP/$v" --exact $t -q > /dev/null
done; done 2>&1
