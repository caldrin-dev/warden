#!/usr/bin/env bash
# Run a test command against an empty PostgreSQL cluster with no TCP listener.
set -euo pipefail
umask 077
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
root=$(cd "$root" && pwd -P)
export PGHOST="$root" PGDATABASE=postgres PGUSER=warden_test PGPORT=5432
unset PGSERVICE PGSERVICEFILE PGHOSTADDR PGOPTIONS PGPASSWORD PGPASSFILE
data="$root/data"
cleanup() {
    if [[ -f "$data/postmaster.pid" ]]; then
        # This private cluster is discarded, never restarted. Skip the shutdown
        # checkpoint for thousands of test relations, still wait before removal.
        "$bindir/pg_ctl" -D "$data" -m immediate -w stop >/dev/null || return 1
    fi
    # The hosted macOS runner is thrown away with its disk, and unlinking the files of a
    # full run there takes minutes.
    if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == macOS ]]; then
        return 0
    fi
    if [[ $OSTYPE == darwin* && -d "$root/volume" ]]; then
        # Never recurse into a mounted filesystem, including after a failed attach.
        local volume_device root_device
        volume_device=$(stat -f %d "$root/volume") || return 1
        root_device=$(stat -f %d "$root") || return 1
        if [[ $volume_device != "$root_device" ]]; then
            /usr/sbin/diskutil eject "$root/volume" >/dev/null || return 1
        fi
        rmdir "$root/volume" || return 1
    fi
    rm -rf -- "$root"
}
# A test whose connection the server ended sees only a broken pipe: the reason is in the
# server's log, which goes with the cluster. Statements are left out.
show_ended_connections() {
    [[ -f "$root/log" ]] || return 0
    echo "Connections that PostgreSQL ended or refused, the last 100:" >&2
    grep -E ' (FATAL|PANIC): |terminated by signal' "$root/log" | tail -n 100 >&2 || true
}
trap '(( $? == 0 )) || show_ended_connections; cleanup || exit 1' EXIT
# A full run leaves hundreds of thousands of relations to unlink on macOS.
# Keep those files in one sparse image under our private directory. Package
# runs, the demo and older Macs use the regular temporary directory.
workspace=false
if [[ $OSTYPE == darwin* && ${1:-} == cargo && ${2:-} == nextest && " $* " == *" --workspace "* ]]; then
    workspace=true
    # As in CI, bound concurrent schema creation and audit commits. On a
    # loaded high-core Mac a worker per CPU can stall writes for seconds.
    if [[ -z ${NEXTEST_TEST_THREADS:-} ]] && (( $(sysctl -n hw.ncpu) > 10 )); then
        export NEXTEST_TEST_THREADS=10
    fi
fi
if [[ $workspace == true ]] && /usr/sbin/diskutil image create blank --help >/dev/null 2>&1; then
    mkdir "$root/volume"
    # About 5,100 tests use 11 GiB across their schemas and WAL. The sparse
    # image grows with actual use, so leave room for the full run and cleanup.
    if /usr/sbin/diskutil image create blank --size 16G --volumeName WardenTests "$root/tests.asif" >/dev/null &&
        /usr/sbin/diskutil image attach --nobrowse --mountPoint "$root/volume" "$root/tests.asif" >/dev/null; then
        data="$root/volume/data"
    else
        echo "Temporary image unavailable, using the regular test directory" >&2
    fi
fi
"$bindir/initdb" -D "$data" -U "$PGUSER" --auth-host=reject --auth-local=trust \
    -E UTF8 --no-locale >/dev/null
"$bindir/pg_ctl" -D "$data" -l "$root/log" \
    -o "-k $root -h '' -c max_connections=200 -c max_prepared_transactions=10" -w start >/dev/null
# The doctor fixture pins this metadata and serves a disposable key through wiremock.
"$bindir/psql" -Xq -v ON_ERROR_STOP=1 -f crates/broker/postgres/0002_catalog.sql \
    -f crates/broker/postgres/0013_federation_kinds.sql \
    -c "INSERT INTO warden_catalog.entries VALUES ('ca1','vault0000000000000000000a1','warden:ssh-ca','warden-ssh-ca','{}');
        INSERT INTO warden_catalog.bindings VALUES ('ca1','private_key','private_key','CONCEALED');"
"$@"
