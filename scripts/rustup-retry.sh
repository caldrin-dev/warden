#!/usr/bin/env bash
# Runs a rustup command that downloads, and tries it again if it fails.
#
# The time limit is rustup's own: it gives up on a download that stands still and undoes
# what it began. A rustup that is killed leaves half a toolchain, on which every later
# try fails, so retry.sh gets no limit.
#
# Usage: scripts/rustup-retry.sh <rustup argument>...
set -euo pipefail

export RUSTUP_DOWNLOAD_TIMEOUT=30
exec bash "$(dirname "$0")/retry.sh" 0 rustup "$@"
