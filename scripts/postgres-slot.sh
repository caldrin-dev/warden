#!/bin/sh
# Runs a test on the PostgreSQL server of its nextest slot. scripts/postgres-test.sh
# starts one for each test that runs at a time, and has nextest use this.
set -eu
# No slot while nextest lists the tests.
PGHOST=$PGHOST/${NEXTEST_TEST_GLOBAL_SLOT:-0}
export PGHOST
if [ ! -d "$PGHOST" ]; then
    echo "No PostgreSQL server in $PGHOST: set NEXTEST_TEST_THREADS, not --test-threads" >&2
    exit 1
fi
if [ -n "${LAB_TIMES:-}" ] && [ -n "${NEXTEST_TEST_GLOBAL_SLOT:-}" ]; then
    exec /usr/bin/time -a -o "$LAB_TIMES/$NEXTEST_TEST_GLOBAL_SLOT" -f "%U %S %e %M %C" "$@"
fi
exec "$@"
