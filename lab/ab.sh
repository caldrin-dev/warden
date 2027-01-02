set -uo pipefail
out=$RUNNER_TEMP/out; mkdir -p "$out"; lscpu | grep 'Model name' | tee "$out/cpu.txt"
export NEXTEST_TEST_THREADS=4
group='test(/^(catalog_extend|catalog_remove|relay_key|local_backend|doc_client|relay::flow|aws::answers|requests::ahead)::/) or test(/^(requests::history|proxy::redact)::/) or test(/rules::types::|deploy::cleanup/)'
run() { (cd "$1" && bash scripts/postgres-test.sh cargo nextest run -p warden-broker --all-features --locked --no-fail-fast -E "$group") > "$out/$2.txt" 2>&1; echo "$2 $(grep -a Summary "$out/$2.txt" | tail -1)"; }
n=0; for v in main mine mine main main mine; do n=$((n+1)); run $v $v-$n; done
