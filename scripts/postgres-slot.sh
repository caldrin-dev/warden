#!/bin/sh
# Runs a test on the PostgreSQL server of its nextest slot. scripts/postgres-test.sh
# starts one for each test that runs at a time, and has nextest use this.
set -eu
root=$PGHOST
# No slot while nextest lists the tests.
PGHOST=$root/${NEXTEST_TEST_GLOBAL_SLOT:-0}
export PGHOST
# What postgres-test.sh left of the certificates that the system trusts.
if [ -f "$root/ca.pem" ]; then
    SSL_CERT_FILE=$root/ca.pem
    export SSL_CERT_FILE
    unset SSL_CERT_DIR
fi
# Where postgres-test.sh wants the files of the tests, if not in the usual place.
if [ -d "$root/tmp" ]; then
    TMPDIR=$root/tmp
    export TMPDIR
fi
if [ ! -d "$PGHOST" ]; then
    echo "No PostgreSQL server in $PGHOST: set NEXTEST_TEST_THREADS, not --test-threads" >&2
    exit 1
fi
if [ -n "${LAB_PERF:-}" ] && [ -n "${NEXTEST_TEST_GLOBAL_SLOT:-}" ]; then
    exec "$LAB_PERF" record -q -a -g -e cpu-clock -F 1999 -o "$LAB_DATA" -- "$@"
fi
exec "$@"
