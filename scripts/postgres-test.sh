#!/usr/bin/env bash
# Run a test command against an empty PostgreSQL cluster with no TCP listener.
# nextest gets one such cluster for each test that it runs at a time.
set -euo pipefail
umask 077
# A remote runner provisions this same fixture beside the tests. Hand off
# before probing local PostgreSQL, even when the queue is unavailable.
if [[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run && ${HOME:-} == /* ]]; then
    runner=$HOME/.config/warden/nextest-runner
    if [[ -e $runner || -L $runner ]]; then
        if [[ -L $runner || ! -f $runner || ! -O $runner || ! -x $runner ]]; then
            echo "Invalid nextest runner" >&2
            exit 1
        fi
        exec "$runner" "$@"
    fi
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
root=$(cd "$root" && pwd -P)
export PGHOST="$root" PGDATABASE=postgres PGUSER=warden_test PGPORT=5432
unset PGSERVICE PGSERVICEFILE PGHOSTADDR PGOPTIONS PGPASSWORD PGPASSFILE
data="$root/data"
cleanup() {
    local cluster failed=0
    for cluster in "$data" "$data".[0-9]*; do
        [[ -f "$cluster/postmaster.pid" ]] || continue
        # These private clusters are discarded, never restarted. Skip the shutdown
        # checkpoint for thousands of test relations, still wait before removal.
        "$bindir/pg_ctl" -D "$cluster" -m immediate -w stop >/dev/null || failed=1
    done
    # Never remove the files of a server that may still run.
    ((failed == 0)) || return 1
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
if [[ $OSTYPE == darwin* && ${1:-} == cargo && ${2:-} == nextest ]]; then
    [[ " $* " != *" --workspace "* ]] || workspace=true
    # As in CI, bound concurrent schema creation and audit commits. On a
    # loaded high-core Mac a worker per CPU can stall writes for seconds, and
    # macOS allows only 32 servers.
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
# Start the cluster in $1 with its socket in $2.
start_cluster() {
    "$bindir/pg_ctl" -D "$1" -l "$root/log" \
        -o "-k $2 -h '' -c max_connections=200 -c max_prepared_transactions=10 ${3:-}" \
        -w start >/dev/null
}
start_cluster "$data" "$root"
# The doctor fixture pins this metadata and serves a disposable key through wiremock.
"$bindir/psql" -Xq -v ON_ERROR_STOP=1 -f crates/broker/postgres/0002_catalog.sql \
    -f crates/broker/postgres/0013_federation_kinds.sql \
    -c "INSERT INTO warden_catalog.entries VALUES ('ca1','vault0000000000000000000a1','warden:ssh-ca','warden-ssh-ca','{}');
        INSERT INTO warden_catalog.bindings VALUES ('ca1','private_key','private_key','CONCEALED');"
# Apply the real migrations once, before any test can change the private cluster, in a
# database that no test uses itself: each test broker gets a copy of it. Copying the files of
# a database takes a fraction of the time of making its tables. Nothing is reused across runs.
ready=testkit_ready
dump_schema() {
    "$bindir/pg_dump" -d "$1" --no-owner --inserts --schema="$2" |
        sed -E '/^\\(un)?restrict [A-Za-z0-9]+$/d'
}

prepare_ready_database() {
    local seed clone file expected actual
    local db=("$bindir/psql" -XqAt -v ON_ERROR_STOP=1)
    local next=()
    # The random name occurs only as a schema, including in function search paths.
    seed=$("${db[@]}" -c "SELECT 'warden_' || replace(gen_random_uuid()::text, '-', '')")
    clone=$("${db[@]}" -c "SELECT 'warden_' || replace(gen_random_uuid()::text, '-', '')")
    [[ $seed =~ ^warden_[a-f0-9]{32}$ && $clone =~ ^warden_[a-f0-9]{32}$ ]]
    for file in crates/broker/postgres/[0-9][0-9][0-9][0-9]_*.sql; do
        case ${file##*/} in
            0001_state.sql|0002_catalog.sql|0024_cloudflare_catalog.sql) continue ;;
        esac
        next+=(-f "$file")
    done
    # It begins with the policy catalog that the tests share.
    "${db[@]}" -d template1 -c "CREATE DATABASE $ready TEMPLATE $PGDATABASE"
    # Match store::migrations::make_state up to its per-deployment inserts.
    awk -v name="$seed" '{gsub(/pg_catalog, warden, pg_temp/, "pg_catalog, " name ", pg_temp"); print}' \
        crates/broker/postgres/0001_state.sql |
        "${db[@]}" -d "$ready" -1 -c "CREATE SCHEMA $seed; SET LOCAL search_path = $seed, pg_catalog, pg_temp" \
            -f - "${next[@]}"
    # A copy is given the name of its own deployment. Apart from the schema itself, only the
    # functions that set a search path have it.
    printf '%s\n' "CREATE SCHEMA testkit_snapshot;
        REVOKE ALL ON SCHEMA testkit_snapshot FROM PUBLIC;
        CREATE FUNCTION testkit_snapshot.name_state(destination text) RETURNS void
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
        AS \$\$
        DECLARE
            named regprocedure;
        BEGIN
            IF destination IS NULL OR destination !~ '^warden_[a-f0-9]{32}$' THEN
                RAISE EXCEPTION 'invalid test schema';
            END IF;
            EXECUTE format('ALTER SCHEMA $seed RENAME TO %I', destination);
            FOR named IN SELECT oid FROM pg_proc
                WHERE pronamespace = destination::regnamespace AND proconfig IS NOT NULL
            LOOP
                EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, %I, pg_temp',
                    named, destination);
            END LOOP;
        END;
        \$\$;" | "${db[@]}" -d "$ready" -1 -f -
    # Compare the complete SQL of a copy, including grants, trigger paths, identity sequences
    # and initial rows. Refuse drift before running any test.
    "${db[@]}" -d template1 -c "CREATE DATABASE $clone TEMPLATE $ready"
    "${db[@]}" -d "$clone" -c "SELECT testkit_snapshot.name_state('$clone')"
    # A reference to the seed that stayed in the copy is visible.
    expected=$(dump_schema "$ready" "$seed" |
        awk -v original="$seed" -v name="$clone" '{gsub(original, name); print}')
    actual=$(dump_schema "$clone" "$clone")
    if [[ $expected != *"CREATE SCHEMA $clone;"* || $actual != "$expected" ]]; then
        echo "A copy of the prepared database differs from the migrated schema" >&2
        return 1
    fi
    "${db[@]}" -d template1 -c "DROP DATABASE $clone" -c "ALTER DATABASE $ready IS_TEMPLATE true"
}
unset TESTKIT_READY_DATABASE
if [[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run && -x "$bindir/pg_dump" ]]; then
    prepare_ready_database
    export TESTKIT_READY_DATABASE=$ready
fi

# Creating a schema takes several times longer while other tests create theirs on
# the same server: they wait for its lock table, and every session follows the
# catalog changes of all others. Tests that run at once therefore share no server.
# Each is a copy of the one prepared above, with the same settings.
start_cluster_per_slot() {
    local slots=${NEXTEST_TEST_THREADS:-} slot triple wal starting=()
    [[ $slots =~ ^[1-9][0-9]{0,2}$ ]] || slots=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)
    export NEXTEST_TEST_THREADS=$slots
    # Each server has one test, so a quarter of the default cache will do. All the logs
    # together may take what one server would keep by default.
    wal=$((1024 / slots))
    ((wal >= 64)) || wal=64
    "$bindir/pg_ctl" -D "$data" -w stop >/dev/null
    for ((slot = 1; slot < slots; slot++)); do
        cp -R "$data" "$data.$slot"
    done
    for ((slot = 0; slot < slots; slot++)); do
        mkdir "$root/$slot"
        {
            start_cluster "$data$( ((slot == 0)) || echo ".$slot")" "$root/$slot" \
                "-c shared_buffers=32MB -c min_wal_size=32MB -c max_wal_size=${wal}MB"
            # The first session of a database writes a cache of its catalog, which a start of
            # the server deletes. Copies have it if the prepared database does.
            [[ -z ${TESTKIT_READY_DATABASE:-} ]] ||
                "$bindir/psql" -Xq -h "$root/$slot" -d "$ready" -c "SELECT" >/dev/null
        } &
        starting+=($!)
    done
    for slot in "${starting[@]}"; do
        wait "$slot"
    done
    # nextest starts every test through this, which picks the server of its slot.
    triple=$(rustc -vV | awk '$1 == "host:" { print $2 }')
    [[ $triple =~ ^[a-z0-9_-]+$ ]]
    triple=$(tr 'a-z-' 'A-Z_' <<<"$triple")
    export "CARGO_TARGET_${triple}_RUNNER=$PWD/scripts/postgres-slot.sh"
}
if [[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run ]]; then
    start_cluster_per_slot
fi
"$@"
