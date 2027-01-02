# build.sh <name> <cargo args>: the library tests of the broker as $RUNNER_TEMP/<name>
name=$1; shift
bin=$(cargo test -p warden-broker --lib --all-features --locked --no-run --message-format json "$@" 2> "$RUNNER_TEMP/$name.log" | jq -r 'select(.reason == "compiler-artifact" and .target.name == "warden_broker" and .profile.test) | .executable' | tail -1)
[ -x "$bin" ] || { tail -40 "$RUNNER_TEMP/$name.log"; exit 1; }
cp "$bin" "$RUNNER_TEMP/$name"
echo "built $name"
