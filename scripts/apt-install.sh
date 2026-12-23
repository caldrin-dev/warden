#!/usr/bin/env bash
# Installs Debian packages on a CI runner, as root through sudo. The downloads are tried
# again and have a time limit in CI (scripts/retry.sh); the install itself runs once.
#
# Usage: scripts/apt-install.sh <package>...
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <package>..." >&2
  exit 2
fi
retry=$(cd "$(dirname "$0")" && pwd)/retry.sh

# retry.sh runs as root too: without that, `timeout` may not stop what sudo started.
download() {
  sudo GITHUB_ACTIONS="${GITHUB_ACTIONS:-}" bash "$retry" 60 \
    apt-get -qq -o Acquire::http::Timeout=20 "$@"
}
# Without --error-on, a failed update only warns and is not tried again. The runners also
# have package sources that no job here uses, so one that stays down does not end the job:
# the download below fails if the packages cannot be had.
download update --error-on=any || echo "apt-install.sh: some package lists were not refreshed" >&2
download install -y --download-only "$@"
sudo apt-get install -y --no-download "$@"
