#!/usr/bin/env bash
# Run a test command against an empty PostgreSQL cluster with no TCP listener.
set -euo pipefail
umask 077
# On high-core Macs each extra nextest process competes for the same
# PostgreSQL catalog and filesystem. Respect explicit parallelism.
if [[ $OSTYPE == darwin* && -z ${NEXTEST_TEST_THREADS:-} ]] && (( $(sysctl -n hw.ncpu) > 8 )); then
    export NEXTEST_TEST_THREADS=8
fi
bindir=$(pg_config --bindir)
# Each test schema creates many small files. Keep this disposable cluster
# on the hosted Linux runner's tmpfs when it has room for data and WAL.
# Container runners often have only 64 MiB there. Keep the normal PostgreSQL
# settings and the disk-backed path on those runners and developer machines.
base=/tmp
if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && -w /dev/shm ]] &&
    df -Pk /dev/shm | awk 'NR == 2 { enough = $4 >= 6 * 1024 * 1024 } END { exit !enough }'; then
    base=/dev/shm
fi
root=$(mktemp -d "$base/warden-postgres.XXXXXXXX")
export PGHOST="$root" PGDATABASE=postgres PGUSER=warden_test PGPORT=5432
unset PGSERVICE PGSERVICEFILE PGHOSTADDR PGOPTIONS PGPASSWORD PGPASSFILE
cleanup() {
    if [[ -f "$root/data/postmaster.pid" ]]; then
        "$bindir/pg_ctl" -D "$root/data" -m fast -w stop >/dev/null || return 1
    fi
    rm -rf -- "$root"
}
trap cleanup EXIT
"$bindir/initdb" -D "$root/data" -U "$PGUSER" --auth-host=reject --auth-local=trust \
    -E UTF8 --no-locale >/dev/null
"$bindir/pg_ctl" -D "$root/data" -l "$root/log" \
    -o "-k $root -h '' -c max_connections=200" -w start >/dev/null
# The doctor fixture pins this metadata and serves a disposable key through wiremock.
"$bindir/psql" -Xq -v ON_ERROR_STOP=1 -f crates/broker/postgres/0002_catalog.sql \
    -c "INSERT INTO warden_catalog.entries VALUES ('ca1','vault0000000000000000000a1','warden:ssh-ca','warden-ssh-ca','{}');
        INSERT INTO warden_catalog.bindings VALUES ('ca1','private_key','private_key','CONCEALED');"
"$@"
