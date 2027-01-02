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
in_memory=false
cleanup() {
    [[ -z ${LAB_LOG:-} ]] || cp "$root/log" "$LAB_LOG"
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
        if [[ $in_memory == true ]]; then
            sudo -n /sbin/umount "$root/volume" || return 1
        elif [[ $volume_device != "$root_device" ]]; then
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
# On macOS the servers wait for each other to make files, some 230 for a schema, and the longer
# the run the more: 125 ms for a schema at first and 400 ms after a few hundred on each server. In
# memory it is 65 to 100 ms throughout. That takes root, so only a virtual machine is asked, as a
# worker is one: nobody is to give a test root on a machine of their own. A password given earlier
# does not count, as it can run out before the filesystem is unmounted.
keep_in_memory() {
    [[ $(sysctl -n kern.hv_vmm_present 2>/dev/null) == 1 ]] && sudo -k -n true 2>/dev/null || return 1
    mkdir "$root/volume"
    # No filesystem in memory can be larger than half of it. Unless it is hidden from the Finder,
    # Spotlight follows every file there, which takes a whole processor.
    if ! sudo -n /sbin/mount_tmpfs -o nobrowse -s "$(($(sysctl -n hw.memsize) / 2))" "$root/volume"; then
        rmdir "$root/volume"
        return 1
    fi
    in_memory=true
    if ! sudo -n /usr/sbin/chown "$(id -u)" "$root/volume" || ! chmod 700 "$root/volume"; then
        exit 1
    fi
    data="$root/volume/data"
    # A full run makes several times as much as fits. Each test drops what the ones before it left.
    export TESTKIT_DROP_LEFT_SCHEMAS=1
}
unset TESTKIT_DROP_LEFT_SCHEMAS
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
    # /usr/bin/git stands for the one of the developer tools. The system looks that up once
    # after a start, which takes over half a second of whichever tests first run git.
    /usr/bin/env -i /usr/bin/git --version >/dev/null
fi
if [[ $OSTYPE == darwin* && ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run ]] && keep_in_memory; then
    :
elif [[ $workspace == true ]] && /usr/sbin/diskutil image create blank --help >/dev/null 2>&1; then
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
# By default it also plans a prepared statement anew for each of its first five uses, which takes
# longer than running it over a few rows. The tables of a test are too small and too short-lived
# to be vacuumed, or for workers to build an index of one.
# A session takes megabytes to make a schema, and gets them from the system page by page. Where
# the C library is glibc, this has it ask for large pages and keep what it has freed.
start_cluster() {
    GLIBC_TUNABLES=glibc.malloc.hugetlb=1 MALLOC_TRIM_THRESHOLD_=268435456 MALLOC_TOP_PAD_=8388608 \
        "$bindir/pg_ctl" -D "$1" -l "$root/log" \
        -o "-k $2 -h '' -c max_connections=200 -c max_prepared_transactions=10 -c jit=off \
            -c plan_cache_mode=force_generic_plan -c autovacuum=off \
            -c max_parallel_maintenance_workers=0 ${3:-} ${LAB_PG:-}" \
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

# pg_dump makes each table first, and adds its identity, its keys and its foreign keys one by one
# at the end. The server then looks the table up anew each time, and runs a query for each foreign
# key to check rows that are not there. Say it all in CREATE TABLE, a table after those it refers
# to, which takes a sixth less time. prepare_snapshot checks that the schema stays the same.
keys_inside_tables() {
    awk '
        function make(table,    i, other, body) {
            begun[table] = 1
            for (i = 1; i <= keys[table]; i++) {
                other = refers[table, i]
                if (other != "" && !(other in columns)) exit 1
                if (other != "" && !(other in begun)) make(other)
            }
            body = columns[table]
            for (i = 1; i <= keys[table]; i++) {
                other = refers[table, i]
                # Of tables that refer to each other, one has to wait for the other.
                if (other != "" && other != table && !(other in made))
                    late = late "ALTER TABLE ONLY " table " ADD " key[table, i] ";\n"
                else
                    body = body ",\n    " key[table, i]
            }
            print "CREATE TABLE " table " (\n" body "\n);"
            made[table] = 1
        }
        # The lines up to the end of the statement, in "rest".
        function read_rest() {
            rest = ""
            while ((getline) > 0) {
                if ($0 == ");") return
                rest = rest (rest == "" ? "" : "\n") $0
            }
            exit 1
        }
        /^CREATE TABLE [^ ]+ \($/ {
            order[++tables] = table = $3
            read_rest()
            columns[table] = rest
            next
        }
        /^ALTER TABLE ONLY [^ ]+$/ {
            table = $4
            if ((getline) <= 0 || !sub(/^    ADD /, "") || !sub(/;$/, "")) exit 1
            key[table, ++keys[table]] = $0
            if (match($0, / REFERENCES [^ (]+/))
                refers[table, keys[table]] = substr($0, RSTART + 12, RLENGTH - 12)
            next
        }
        /^ALTER TABLE [^ ]+ ALTER COLUMN [^ ]+ ADD GENERATED .*\($/ {
            table = $3
            column = "    " $6 " "
            identity = substr($0, index($0, " GENERATED "))
            read_rest()
            count = split(columns[table], line, "\n")
            columns[table] = ""
            found = 0
            for (i = 1; i <= count; i++) {
                if (index(line[i], column) == 1) {
                    found++
                    comma = sub(/,$/, "", line[i]) ? "," : ""
                    line[i] = line[i] identity "\n" rest "\n)" comma
                }
                columns[table] = columns[table] (i == 1 ? "" : "\n") line[i]
            }
            if (found != 1) exit 1
            next
        }
        # The functions come before the tables. Views, indexes and triggers need the tables.
        tables == 0 { print; next }
        { after = after $0 "\n" }
        END {
            for (i = 1; i <= tables; i++) if (!(order[i] in begun)) make(order[i])
            printf "%s%s", late, after
        }
    '
}

prepare_snapshot() {
    local seed clone file ddl made expected actual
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
    made=$(keys_inside_tables <<<"$ddl")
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
            EXECUTE replace(\$snapshot\$$made\$snapshot\$, '$seed', destination);
        END;
        \$factory\$;
        -- Which test made which schema, for the tests that drop what earlier ones left.
        CREATE TABLE testkit_snapshot.made (schema text PRIMARY KEY, attempt text NOT NULL);" |
        "${db[@]}" -1 -f -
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
unset TESTKIT_SCHEMA_SNAPSHOT
if [[ ${1:-} == cargo && ${2:-} == nextest && ${3:-} == run && -x "$bindir/pg_dump" ]]; then
    prepare_snapshot
    export TESTKIT_SCHEMA_SNAPSHOT=1
fi

# Creating a schema takes several times longer while other tests create theirs on
# the same server: they wait for its lock table, and every session follows the
# catalog changes of all others. Tests that run at once therefore share no server.
# Each is a copy of the one prepared above, with the same settings.
start_cluster_per_slot() {
    local slots=${NEXTEST_TEST_THREADS:-} slot triple wal vacuum= starting=()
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
    # What dropped schemas took in the catalog is used again only once it is vacuumed: without
    # that a full run would not fit in memory. More often than by default costs more than it gives.
    [[ $in_memory == false ]] || vacuum="-c autovacuum=on"
    for ((slot = 0; slot < slots; slot++)); do
        mkdir "$root/$slot"
        start_cluster "$data$( ((slot == 0)) || echo ".$slot")" "$root/$slot" \
            "-c shared_buffers=32MB -c min_wal_size=32MB -c max_wal_size=${wal}MB $vacuum" &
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
    # The tests keep their own files there too, each synced as it is stored: on the disk of a
    # hosted runner, which still writes what was unpacked before, that can take seconds.
    [[ $base != /dev/shm ]] || mkdir "$root/tmp"
    [[ $OSTYPE != linux* ]] || trust_one_certificate
fi
"$@"
