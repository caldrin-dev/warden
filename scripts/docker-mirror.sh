#!/usr/bin/env bash
# Makes a CI runner's Docker pull Docker Hub images through Google's mirror, because
# Docker Hub limits unauthenticated pulls by address, and hosted runners share their
# addresses. Image references do not change. Docker and BuildKit ask Docker Hub itself
# when a request to the mirror fails: an error answer, a missing image or a failed
# connection. A transfer that stalls is not such a failure, and lasts until the job's
# timeout. So the script first asks the mirror for its API, for at most 10 seconds, and
# leaves Docker Hub in place when it does not answer as a registry: the mirror only
# spares a limit, and a lasting outage of it must not stop a release. It fails if the
# daemon does not take the setting.
#
# A BuildKit builder does not use the daemon's mirrors. The script writes its
# configuration to $RUNNER_TEMP/buildkitd.toml, which the workflows give to
# docker/setup-buildx-action: .github/buildkitd.toml, or no setting when the mirror does
# not answer.
#
# The mirror is not trusted with what an image holds: every image is pinned by digest,
# which Docker checks, whoever serves it. .github/scripts/test_workflows.py checks the
# pins in this repository, and that each job that pulls images runs this first.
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

builders=${RUNNER_TEMP:?}/buildkitd.toml

# A registry answers 200, or 401 to someone with no token yet. curl reports 000 when it
# got no answer in time.
status=$(curl --silent --show-error --max-time 10 --output /dev/null \
  --write-out '%{http_code}' "$mirror/v2/" || true)
if [[ $status != 200 && $status != 401 ]]; then
  echo "# $mirror did not answer (status $status): BuildKit asks Docker Hub." > "$builders"
  echo "::warning::$mirror did not answer (status $status), so Docker Hub images come from Docker Hub"
  exit 0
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
cp "$(dirname "$0")/../.github/buildkitd.toml" "$builders"
echo "Docker pulls Docker Hub images through $mirror"
