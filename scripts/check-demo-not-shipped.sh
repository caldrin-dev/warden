#!/usr/bin/env bash
# Fail if the local demo (crates/demo) could reach a real deployment.
#
# warden-demo treats every local caller as the owner and serves plain HTTP, so
# it must stay out of every released binary and image. Each check reads
# what is actually resolved or built, and fails if what it inspects is missing,
# so that a renamed package or a rewritten Dockerfile cannot make it pass by
# matching nothing.
#
# Usage: scripts/check-demo-not-shipped.sh
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  echo "error: $*" >&2
  echo "The demo must not reach production; see docs/demo.md." >&2
  exit 1
}

# 1. What gets linked: neither shipped binary may depend on the demo, or on the
#    broker's testkit (soft passkey, fake backend), or have a testkit of its own by
#    default. Dev dependencies are left out because they are not linked into the binaries.
for package in warden-broker warden-broker-cli; do
  tree="$(cargo tree -p "$package" -e features,normal,build --target all --locked --prefix none)"
  grep -q "^$package v" <<<"$tree" || fail "$package not found in its own dependency graph"
  if grep -q '^warden-demo' <<<"$tree"; then
    fail "$package depends on warden-demo"
  fi
  if grep -q '^warden-broker feature "testkit"' <<<"$tree"; then
    fail "$package enables the broker's testkit feature"
  fi
  # That tree does not show which features the package itself is built with.
  features=(cargo tree -p "$package" -e "normal,build" --target all --locked --prefix none
    --depth 0 --format '{p} features={f}')
  built="$("${features[@]}" --features testkit)"
  grep -qE "^$package v.*[=,]testkit(,|$)" <<<"$built" \
    || fail "$package does not show its testkit feature where it has it"
  built="$("${features[@]}")"
  grep -q "^$package v.* features=" <<<"$built" || fail "the features of $package are not listed"
  if grep -qE '[=,]testkit(,|$)' <<<"$built"; then
    fail "$package is built with its testkit feature"
  fi
done

# The demo itself keeps real passkey checks: it never enables the testkit.
tree="$(cargo tree -p warden-demo -e features,normal,build --target all --locked --prefix none)"
grep -q '^warden-demo v' <<<"$tree" || fail "warden-demo not found in its own dependency graph"
if grep -q '^warden-broker feature "testkit"' <<<"$tree"; then
  fail "warden-demo enables the broker's testkit feature"
fi

# 2. The broker's own code and manifest never mention the demo, and the only
#    source of identity outside the testkit is Tailscale Serve.
if offending="$(grep -rIlw -e demo -e warden-demo crates/broker/src crates/broker/Cargo.toml)"; then
  fail "the broker mentions the demo: $offending"
fi
# Every line of code that names the trait or Tailscale's source, whatever its
# spelling or its file: a second implementation, an alias or another wiring adds or
# changes one. A legitimate change to these lines is made here as well.
identities="$(grep -rnwE --include='*.rs' 'IdentitySource|TailscaleServeIdentity' crates/broker/src \
  | grep -vE '^crates/broker/src/testkit(\.rs:|/)' \
  | sed -E 's/^[^:]*:[0-9]+:[[:space:]]*//' | grep -v '^//' | LC_ALL=C sort)"
expected_identities='identity: Arc::new(TailscaleServeIdentity),
impl IdentitySource for TailscaleServeIdentity {
pub identity: Arc<dyn IdentitySource>,
pub struct TailscaleServeIdentity;
pub trait IdentitySource: Send + Sync + '\''static {
use crate::identity::IdentitySource;
use warden_broker::identity::TailscaleServeIdentity;'
[ "$identities" = "$expected_identities" ] \
  || fail "the broker's identity sources or their use changed: $identities"

# 3. The Dockerfile builds only warden-server, and the image holds only that.
# Any cargo command at all, so that an alias such as `cargo b` cannot pass.
cargo_word='(^|[^[:alnum:]_/.-])cargo([^[:alnum:]_.-]|$)'
builds="$(grep -v '^ *#' Dockerfile | grep -E "$cargo_word" || true)"
[ -n "$builds" ] || fail "no cargo build found in the Dockerfile"
while IFS= read -r line; do
  case "$line" in
    # Anchored at the end, so that no feature, such as testkit, can follow.
    *" cargo build --release --locked -p warden-broker" | *" cargo build --release --locked -p warden-broker \\") ;;
    'RUN cargo clean --release -p warden-broker -p warden-broker-proto '*) ;;
    *) fail "the Dockerfile runs something else: $line" ;;
  esac
done <<<"$builds"
# Only the empty placeholder that lets Cargo load the workspace may name it.
demo_lines="$(grep -n 'crates/demo\|warden-demo\|warden_demo' Dockerfile || true)"
expected_demo_lines=3
if [ "$(grep -c . <<<"$demo_lines")" -ne "$expected_demo_lines" ] \
  || ! grep -q 'COPY crates/demo/Cargo.toml crates/demo/$' <<<"$demo_lines" \
  || ! grep -q 'RUN mkdir -p .* crates/demo/src \\$' <<<"$demo_lines" \
  || ! grep -q "echo 'fn main() {}' > crates/demo/src/main.rs" <<<"$demo_lines"; then
  fail "the Dockerfile uses the demo beyond its placeholder: $demo_lines"
fi
final_stage="$(awk '/^FROM /{stage=""} {stage=stage $0 "\n"} END{printf "%s", stage}' Dockerfile)"
copies="$(grep '^COPY' <<<"$final_stage")"
expected_copies='COPY --from=builder /out/warden-server /warden-server
COPY NOTICE /NOTICE
COPY --from=builder /out/root /'
[ "$copies" = "$expected_copies" ] \
  || fail "the image's final stage copies something unexpected: $copies"
grep -q '^ENTRYPOINT \["/warden-server"\]$' <<<"$final_stage" \
  || fail "the image's entrypoint is not warden-server"
# warden keeps no local files. Docker would give each container a writable volume for one.
if volumes="$(grep -niE '^[[:space:]]*(ONBUILD[[:space:]]+)?VOLUME([[:space:]]|$)' Dockerfile)"; then
  fail "the Dockerfile declares a volume: $volumes"
fi

# 4. The demo's sources never enter the build context of any image.
for path in crates/demo/src crates/demo/tests; do
  grep -qx "$path" .dockerignore || fail ".dockerignore does not exclude $path"
done

# 5. Only the CLI and server may be packaged. The script also checks the banner.
workflow=.github/workflows/release.yml
builder=.github/workflows/build-archives.yml
script=scripts/package-binary.sh
for file in "$workflow" "$builder" "$script"; do
  [ -f "$file" ] || fail "$file not found"
  if offending="$(grep -nE -e '--workspace|--all-features|cargo install' "$file")"; then
    fail "$file could build the demo into something else: $offending"
  fi
done
for file in "$workflow" "$builder"; do
  if offending="$(grep -v '^ *#' "$file" | grep -nE "$cargo_word|demo")"; then
    fail "$file must not build or attest a demo: $offending"
  fi
done
[ "$(grep -c "$script" "$builder")" -eq 1 ] \
  || fail "$builder must call $script once"
if grep -n "$script" "$workflow"; then
  fail "$workflow must build through $builder"
fi
builds="$(grep -E '^ *build_args=' "$script")"
expected_builds='    build_args=(-p warden-broker-cli)
    build_args=(-p warden-broker)'
[ "$builds" = "$expected_builds" ] \
  || fail "$script builds something unexpected: $builds"
commands="$(grep -v '^ *#' "$script" | grep -E "$cargo_word" || true)"
expected_commands="  cargo build --config \"build.build-dir='\$build_dir'\" \\
  cargo clean --config \"build.build-dir='\$build_dir'\" --release --target \"\$target\" -p warden-broker -p warden-broker-cli -p warden-broker-proto -p warden-agent-hook"
[ "$commands" = "$expected_commands" ] \
  || fail "$script runs cargo in an unexpected way: $commands"
# The packages hold the CLI alone.
if offending="$(grep -nE 'demo|warden-server' packaging/nfpm.yaml scripts/package-linux.sh | grep -v 'no demo\|the demo is never\|refuses a demo')"; then
  fail "the packages could hold something other than the CLI: $offending"
fi
# shellcheck disable=SC2016 # The literal text of the script's line, not an expansion.
grep -Fq 'check cli "$platform" "$archive"' scripts/package-linux.sh \
  || fail "scripts/package-linux.sh does not check that it was given the CLI's archive"
if grep -nE 'warden-demo|crates/demo' "$script" .github/scripts/collect_archives.py; then
  fail "release archives must exclude the demo"
elif [ "$?" -ne 1 ]; then
  fail "could not check the release archive definitions"
fi
grep -q "'WARDEN DEMO'" "$script" || fail "$script does not check binaries for the demo"

# 6. The demo cannot be published to a registry.
grep -qx 'publish = false' crates/demo/Cargo.toml || fail "warden-demo is publishable"

echo "ok: the demo stays out of released binaries, archives and images"
