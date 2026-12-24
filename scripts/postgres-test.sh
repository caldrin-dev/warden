#!/usr/bin/env bash
# Run a test command against an empty PostgreSQL cluster with no TCP listener.
set -euo pipefail
umask 077
bindir=$(pg_config --bindir)
root=$(mktemp -d /tmp/warden-postgres.XXXXXXXX)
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
"$@"
