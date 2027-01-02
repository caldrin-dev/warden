run() { LABEL=$1 NEXTEST_TEST_THREADS=$2 LAB_PGOPTS=${3:-} bash lab/pg.sh python3 lab/pgexp2.py; }
run alone 1
run four 4
run four-clone 4 "-c file_copy_method=clone"
run four-again 4
