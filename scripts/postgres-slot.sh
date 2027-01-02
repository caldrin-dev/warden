#!/bin/sh
# Runs a test on the PostgreSQL server of its nextest slot. scripts/postgres-test.sh
# starts one for each test that runs at a time, and has nextest use this.
set -eu
# No slot while nextest lists the tests.
PGPORT=$((PGPORT + ${NEXTEST_TEST_GLOBAL_SLOT:-0}))
export PGPORT
if [ ! -S "$PGHOST/.s.PGSQL.$PGPORT" ]; then
    echo "No PostgreSQL server for test slot ${NEXTEST_TEST_GLOBAL_SLOT:-0}: set NEXTEST_TEST_THREADS, not --test-threads" >&2
    exit 1
fi
exec "$@"
