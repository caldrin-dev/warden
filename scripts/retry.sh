#!/usr/bin/env bash
# Tries a download three times, so that a flaky server does not fail a job at once. In
# CI (GITHUB_ACTIONS=true) each try also has a time limit, so that a stalled server does
# not hold a job until its budget cancels it. Only for downloads: never give it a command
# whose failure is the answer to a check. The command must be safe to run again after a
# failed or killed try. For one that is not after a kill, a limit of 0 means none.
#
# Usage: scripts/retry.sh <seconds for each try in CI> <command> [<argument>...]
#   Exits with the status of the last try, or with 130 on SIGINT or SIGTERM, without
#   another try. WARDEN_RETRY_DELAY is the wait between tries, 5 seconds unless set; the
#   tests set it to 0. A container that runs this needs GITHUB_ACTIONS passed to it.
#
#   Outside CI a try has no time limit: a slow line takes as long as it needs, and the
#   command stays in the terminal's process group, where Ctrl-C reaches it.
set -uo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <seconds for each try in CI> <command> [<argument>...]" >&2
  exit 2
fi
limit=$1
shift

bounded=()
if [ "${GITHUB_ACTIONS:-}" = true ] && command -v timeout > /dev/null; then
  bounded=(timeout --kill-after=10 "$limit")
fi

# The `timeout` of the running try, if there is one.
pid=
# shellcheck disable=SC2329 # Run by the trap below, which shellcheck does not follow here.
stop() {
  if [ -n "$pid" ]; then
    kill -TERM "$pid" 2> /dev/null
    wait "$pid"
  fi
  exit 130
}
# Without this, a command that handles Ctrl-C and exits would be tried again, or taken
# to have succeeded.
trap stop INT TERM

for try in 1 2 3; do
  status=0
  if [ "${#bounded[@]}" -eq 0 ]; then
    "$@" || status=$?
  else
    # `timeout` puts itself and the command in a process group of their own, which a
    # signal to this script's group does not reach. Only a `wait` lets the trap run at
    # once and pass it on.
    "${bounded[@]}" "$@" <&0 &
    pid=$!
    wait "$pid" || status=$?
    pid=
  fi
  [ "$status" -ne 0 ] || exit 0
  echo "retry.sh: try $try of 3 failed with status $status: $1 ${2:-}" >&2
  [ "$try" -eq 3 ] || sleep "${WARDEN_RETRY_DELAY:-5}"
done
exit "$status"
