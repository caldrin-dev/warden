set -euo pipefail
p=mine/crates/broker/src/proxy
mkdir -p $p/redact_old
cp main/crates/broker/src/proxy/redact.rs $p/redact_old.rs; cp main/crates/broker/src/proxy/redact/wide.rs $p/redact_old/
cp lab-repo/lab/equal.rs $p/equal.rs
sed -i 's/^fn spellings/pub(super) fn spellings/; s/^#!\[deny.*$//' $p/redact_old.rs
sed -i 's/^fn spelled/pub(super) fn spelled/; s/^type Spelled/pub(super) type Spelled/' $p/redact.rs
sed -i 's/^pub mod redact;/pub mod redact;\n#[cfg(test)] pub mod redact_old;\n#[cfg(test)] mod equal;/' $p/mod.rs
cd mine; export RUSTFLAGS="--cap-lints warn"
bash scripts/postgres-test.sh cargo nextest run -p warden-broker --lib --all-features --locked --no-capture -E 'test(/proxy::(equal|redact)::/)' 2>&1 | grep -v Compiling | tail -60
exit "${PIPESTATUS[0]}"
