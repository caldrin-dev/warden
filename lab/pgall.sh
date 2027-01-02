export REPS=12
run() { LABEL=$1 NEXTEST_TEST_THREADS=$2 LAB_PGOPTS=${3:-} bash lab/pg.sh python3 lab/pgexp.py; }
run alone 1
run four 4
run four-nofsync 4 "-c fsync=off"
run four-minimal 4 "-c wal_level=minimal -c max_wal_senders=0"
run four-nofpw-noav 4 "-c full_page_writes=off -c autovacuum=off"
