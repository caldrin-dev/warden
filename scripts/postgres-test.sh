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
# Start the cluster in $1 with its socket in $2. Where PostgreSQL has a compiler, as on the hosted
# runner, it compiles a query that it expects to be costly. It knows nothing of tables that were
# just made, so it expects that of joins over a few rows, and can compile for over a second.
start_cluster() {
    "$bindir/pg_ctl" -D "$1" -l "$root/log" \
        -o "-k $2 -h '' -c max_connections=200 -c max_prepared_transactions=10 -c jit=off ${3:-}" \
        -w start >/dev/null
}
start_cluster "$data" "$root"
# The doctor fixture pins this metadata and serves a disposable key through wiremock.
"$bindir/psql" -Xq -v ON_ERROR_STOP=1 -f crates/broker/postgres/0002_catalog.sql \
    -f crates/broker/postgres/0013_federation_kinds.sql \
    -c "INSERT INTO warden_catalog.entries VALUES ('ca1','vault0000000000000000000a1','warden:ssh-ca','warden-ssh-ca','{}');
        INSERT INTO warden_catalog.bindings VALUES ('ca1','private_key','private_key','CONCEALED');"
# Build the final schema once, before any test can change the private cluster.
# The dump contains only this new schema. Nothing is reused across runs.
snapshot_dump() {
    "$bindir/pg_dump" --no-owner --inserts --schema="$1" |
        awk -v name="$1" '
            /^\\(un)?restrict [A-Za-z0-9]+$/ { next }
            /^\\/ { exit 1 }
            $0 == "CREATE SCHEMA " name ";" { found = 1 }
            !found || /^SET default_(tablespace|table_access_method) = / { next }
            { print }
            END { if (!found) exit 1 }
        '
}

prepare_snapshot() {
    local seed clone file ddl expected actual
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
    # Match store::migrations::make_state up to its per-deployment inserts.
    awk -v name="$seed" '{gsub(/pg_catalog, warden, pg_temp/, "pg_catalog, " name ", pg_temp"); print}' \
        crates/broker/postgres/0001_state.sql |
        "${db[@]}" -1 -c "CREATE SCHEMA $seed; SET LOCAL search_path = $seed, pg_catalog, pg_temp" \
            -f - "${next[@]}"
    ddl=$(snapshot_dump "$seed")
    # Use the dump only inside an invoker-rights function with a fixed search
    # path. As in pg_dump, defer checking function bodies until all exist.
    [[ $ddl != *"\$factory\$"* && $ddl != *"\$snapshot\$"* ]]
    printf '%s\n' "CREATE SCHEMA testkit_snapshot;
        REVOKE ALL ON SCHEMA testkit_snapshot FROM PUBLIC;
        CREATE FUNCTION testkit_snapshot.make_state(destination text) RETURNS void
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET check_function_bodies = off
        AS \$factory\$
        BEGIN
            IF destination IS NULL OR destination !~ '^warden_[a-f0-9]{32}$' THEN
                RAISE EXCEPTION 'invalid test schema';
            END IF;
            EXECUTE replace(\$snapshot\$$ddl\$snapshot\$, '$seed', destination);
        END;
        \$factory\$;" | "${db[@]}" -1 -f -
    # Compare the complete generated SQL, including grants, trigger paths,
    # identity sequences and initial rows. Refuse drift before running any test.
    "${db[@]}" -c "SELECT testkit_snapshot.make_state('$clone')"
    # Leave the clone untouched so a stale reference to the seed is visible.
    expected=$(printf '%s\n' "$ddl" |
        awk -v original="$seed" -v name="$clone" '{gsub(original, name); print}')
    actual=$(snapshot_dump "$clone")
    if [[ $actual != "$expected" ]]; then
        echo "The test snapshot differs from the migrated schema" >&2
        return 1
    fi
    "${db[@]}" -c "SET client_min_messages = warning; DROP SCHEMA $clone, $seed CASCADE"
}
# In memory, copying the files of a whole database takes a fifth of the time of creating the
# tables in one. On a disk it takes longer, as PostgreSQL then waits for each of the files to be
# written. So there, each test broker gets a copy of this database as its own.
ready=testkit_ready
prepare_ready_database() {
    local seed clone expected actual
    local db=("$bindir/psql" -XqAt -v ON_ERROR_STOP=1)
    seed=$("${db[@]}" -c "SELECT 'warden_' || replace(gen_random_uuid()::text, '-', '')")
    clone=$("${db[@]}" -c "SELECT 'warden_' || replace(gen_random_uuid()::text, '-', '')")
    [[ $seed =~ ^warden_[a-f0-9]{32}$ && $clone =~ ^warden_[a-f0-9]{32}$ ]]
    "${db[@]}" -d template1 -c "CREATE DATABASE $ready TEMPLATE $PGDATABASE"
    # A copy takes the name of its own deployment, which the functions that set a search path
    # have too.
    "${db[@]}" -d "$ready" -1 -c "SELECT testkit_snapshot.make_state('$seed')" -c "
        CREATE FUNCTION testkit_snapshot.name_state(destination text) RETURNS void
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
        AS \$\$
        DECLARE
            named regprocedure;
        BEGIN
            IF destination IS NULL OR destination !~ '^warden_[a-f0-9]{32}\$' THEN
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
        \$\$;" >/dev/null
    # As above: a copy has to have all that the prepared one has, and the name of the seed nowhere.
    "${db[@]}" -d template1 -c "CREATE DATABASE $clone TEMPLATE $ready"
    "${db[@]}" -d "$clone" -c "SELECT testkit_snapshot.name_state('$clone')" >/dev/null
    expected=$(PGDATABASE=$ready snapshot_dump "$seed" |
        awk -v original="$seed" -v name="$clone" '{gsub(original, name); print}')
    actual=$(PGDATABASE=$clone snapshot_dump "$clone")
    if [[ $actual != "$expected" ]]; then
        echo "A copy of the prepared database differs from it" >&2
        return 1
    fi
    # The schemas that were dropped above left the catalog half empty: copy less.
    "${db[@]}" -d "$ready" -c "VACUUM FULL pg_attribute, pg_attrdef, pg_class, pg_constraint,
        pg_depend, pg_index, pg_proc, pg_rewrite, pg_statistic, pg_trigger, pg_type"
    "${db[@]}" -d template1 -c "DROP DATABASE $clone"
}
unset TESTKIT_SCHEMA_SNAPSHOT TESTKIT_READY_DATABASE
if [[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run && -x "$bindir/pg_dump" ]]; then
    prepare_snapshot
    export TESTKIT_SCHEMA_SNAPSHOT=1
    if [[ $base == /dev/shm ]]; then
        prepare_ready_database
        export TESTKIT_READY_DATABASE=$ready
    fi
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
# On Linux each HTTP client reads every certificate that the system trusts when it is made, and
# parses it: some 140, twice. A test makes several clients, and so does each program that it
# starts. None of them reaches a public server, so the first certificate stands for all of them.
# scripts/postgres-slot.sh names the file for the tests alone: cargo may have to download.
trust_one_certificate() {
    local bundle
    for bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
        [[ -r $bundle ]] || continue
        awk '/BEGIN CERTIFICATE/ { found = 1 } found { print } /END CERTIFICATE/ { exit }' \
            "$bundle" >"$root/ca.pem"
        return
    done
}
if [[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run ]]; then
    start_cluster_per_slot
    [[ $OSTYPE != linux* ]] || trust_one_certificate
fi
"$@"
