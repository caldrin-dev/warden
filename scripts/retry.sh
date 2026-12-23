#!/usr/bin/env bash
# Runs a download with a time limit for each try, and tries it three times, so that a
# stalled or flaky server neither holds a job until its budget cancels it nor fails it
# at once. Only for downloads: never give it a command whose failure is the answer to
# a check. The command must be safe to run again after a failed or killed try.
#
# Usage: scripts/retry.sh <seconds for each try> <command> [<argument>...]
#   Exits with the status of the last try. WARDEN_RETRY_DELAY is the wait between
#   tries, 5 seconds unless set; the tests set it to 0. Without `timeout`, as on
#   older macOS, the tries have no time limit of their own.
set -uo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <seconds for each try> <command> [<argument>...]" >&2
  exit 2
fi
limit=$1
shift

bounded=()
if command -v timeout > /dev/null; then
  bounded=(timeout --kill-after=10 "$limit")
fi

for try in 1 2 3; do
  status=0
  # The long form: bash 3.2 calls an empty array unset.
  ${bounded[@]+"${bounded[@]}"} "$@" || status=$?
  [ "$status" -ne 0 ] || exit 0
  echo "retry.sh: try $try of 3 failed with status $status: $1 ${2:-}" >&2
  [ "$try" -eq 3 ] || sleep "${WARDEN_RETRY_DELAY:-5}"
done
exit "$status"
