#!/usr/bin/env bash
# Builds cargo-deny-action's image, as warden-deny, for CI's dependency checks. A runner
# builds a Docker action, and pulls its base image, before any step: built here instead,
# the pull goes through the mirror that scripts/docker-mirror.sh set, under the job's
# DOCKER_CONFIG.
#
# The commit is read from advisories.yml, from the `uses:` line that Dependabot updates,
# so that the pull requests' check and the nightly one cannot run different versions.
#
# Usage: scripts/build-cargo-deny.sh
set -euo pipefail

cd "$(dirname "$0")/.."

pin=$(sed -nE 's|^ *- uses: EmbarkStudios/cargo-deny-action@([^ ]*).*|\1|p' .github/workflows/advisories.yml)
if ! [[ $pin =~ ^[0-9a-f]{40}$ ]]; then
  echo "::error::advisories.yml does not pin cargo-deny-action to one commit"
  exit 1
fi
docker build -t warden-deny "https://github.com/EmbarkStudios/cargo-deny-action.git#$pin"
