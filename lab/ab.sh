set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; grep -m1 'model name' /proc/cpuinfo | tee "$out/cpu.txt"
git checkout -q -- scripts
TIMEFORMAT="wall %R user %U sys %S"
build() { # variant
  cp "$RUNNER_TEMP/$1.toml" Cargo.toml
  export CARGO_TARGET_DIR=$PWD/target-$1
}
cp Cargo.toml "$RUNNER_TEMP/base.toml"
{ cat Cargo.toml; } | awk '/^# An integer overflow panics/ && !d { print "[profile.test.package.warden-broker]\nopt-level = 1\n"; d=1 } { print }' |
  awk '/^\[profile.test.package.ssh-encoding\]/ { print; getline; print "opt-level = 2"; next } { print }' > "$RUNNER_TEMP/opt.toml"
diff "$RUNNER_TEMP/base.toml" "$RUNNER_TEMP/opt.toml"
build base; cargo nextest run --workspace --all-features --locked --no-run 2>&1 | tail -1
cp -r target-base target-opt
for v in base opt; do
  build $v; [ $v = base ] && cargo clean -q -p warden-broker -p warden-broker-cli -p warden-broker-proto -p warden-agent-hook -p warden-demo
  echo "build $v"; { time cargo nextest run --workspace --all-features --locked --no-run 2>/dev/null; } 2>&1 | tee -a "$out/build.txt"
done
ls -l target-*/debug/deps/it-* | grep -v '\.d$' | tee "$out/size.txt"
export NEXTEST_TEST_THREADS=4; r=0
mine='test(/^launcher::/) - test(/endings|(git|push|ssh)::cut::/) or test(/^relay::/)'
for v in base opt opt base base opt; do r=$((r+1)); build $v
  f=$mine; [ $r -gt 4 ] && f='binary(it)'
  bash scripts/postgres-test.sh cargo nextest run --workspace --all-features --locked --no-fail-fast -E "$f" > "$out/$r-$v.txt" 2>&1
  echo "$r $v $(grep -a Summary "$out/$r-$v.txt" | tail -1) ge1 $(grep -aE 'PASS \[ +[1-9]' "$out/$r-$v.txt" | sort -u | wc -l)"
done
