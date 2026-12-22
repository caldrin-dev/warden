#!/usr/bin/env bash
# Makes a CI runner's Docker daemon pull Docker Hub images through Google's mirror,
# because Docker Hub limits unauthenticated pulls by address, and hosted runners share
# their addresses. Image references do not change, and Docker asks Docker Hub itself
# when the mirror fails or lacks an image. It fails if the daemon does not take the
# setting. A BuildKit builder needs .github/buildkitd.toml as well.
#
# The mirror is not trusted with what an image holds: CI pins every image by digest,
# which Docker checks, whoever serves it. .github/scripts/test_workflows.py checks that
# each job that pulls images runs this first.
#
# Usage: scripts/docker-mirror.sh
#   Only on a GitHub Actions Linux runner: it changes /etc/docker/daemon.json and
#   restarts Docker, which stops running containers.
set -euo pipefail

mirror=https://mirror.gcr.io
config=/etc/docker/daemon.json

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo "error: this changes the machine's Docker daemon, so it runs only in GitHub Actions" >&2
  exit 2
fi

current='{}'
if sudo test -e "$config"; then
  current=$(sudo cat "$config")
fi
# The runner image has settings of its own there, which stay.
merged=$(jq -e --arg mirror "$mirror" \
  '.["registry-mirrors"] = ([$mirror] + ((.["registry-mirrors"] // []) - [$mirror]))' <<< "$current")
sudo mkdir -p "$(dirname "$config")"
sudo tee "$config" <<< "$merged"

# Returns once the daemon says it is ready: its unit is of type notify.
sudo systemctl restart docker

# Docker reports each mirror with a slash at the end.
if ! docker info --format '{{json .RegistryConfig.Mirrors}}' \
  | jq -e --arg mirror "$mirror/" 'index($mirror) != null' > /dev/null; then
  echo "::error::Docker does not use $mirror after its restart"
  exit 1
fi
echo "Docker pulls Docker Hub images through $mirror"
