#!/usr/bin/env bash
# Runs scripts/test-systemd-unit.sh in a throwaway privileged Debian 13 container, whose
# systemd enforces SocketBind*. Ubuntu's may not, and that script refuses a host where
# the rules do nothing. Needs only Docker, and changes nothing on this machine.
#
# A download that fails is tried again, with a time limit in CI (scripts/retry.sh).
#
# Usage: scripts/test-systemd-unit-docker.sh <warden-server binary for this architecture>
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <warden-server binary>" >&2
  exit 2
fi
binary=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
[ -x "$binary" ] || {
  echo "error: cannot run $binary" >&2
  exit 1
}
image=debian:13@sha256:2dc419c6d7fe3dad0a2f9fd469c34cc90b0f9ba642d8fde837fe3d7d34a0e7f1
name=warden-unit-test-$$

echo "This host's systemd, for the record:"
systemctl --version 2> /dev/null | head -n 2 || echo "none"

trap 'docker rm -f "$name" > /dev/null 2>&1 || true' EXIT
docker image inspect "$image" > /dev/null 2>&1 || scripts/retry.sh 60 docker pull --quiet "$image"

# On a host, systemd makes the root mount shared, and needs that to put a service's
# credentials in place. In a container it leaves the mounts as Docker made them, private,
# and the service finds no credentials, so they are made shared before it starts.
# shellcheck disable=SC2016 # Expanded by the container's shell, not this one.
docker run -d --name "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
  -e GITHUB_ACTIONS \
  -v "$PWD:/repo:ro" -v "$binary:/warden-server-under-test:ro" "$image" bash -euc '
    export DEBIAN_FRONTEND=noninteractive
    packages="systemd systemd-sysv dbus ca-certificates openssh-client openssl libbpf1 python3 postgresql libpq-dev"
    # Without --error-on, a failed update only warns.
    bash /repo/scripts/retry.sh 60 apt-get update -qq --error-on=any -o Acquire::http::Timeout=20
    bash /repo/scripts/retry.sh 75 apt-get install -y -qq --download-only \
      -o Acquire::http::Timeout=20 $packages
    apt-get install -y -qq --no-download $packages
    mount --make-rshared /
    exec /sbin/init' > /dev/null

# Waits on the condition, with a limit: installing the packages takes a while, and
# longer when downloads have to be tried again.
for _ in $(seq 1 480); do
  if docker exec "$name" sh -c 'readlink /proc/1/exe | grep -q systemd' 2> /dev/null; then
    booted=yes
    break
  fi
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || {
    docker logs "$name" 2>&1 | tail -n 20
    echo "error: the container stopped before systemd started" >&2
    exit 1
  }
  sleep 1
done
[ "${booted:-}" = yes ] || {
  docker logs "$name" 2>&1 | tail -n 20
  echo "error: systemd did not start in the container" >&2
  exit 1
}
# It reports degraded in a container, which is fine: only the wait matters here.
docker exec "$name" systemctl is-system-running --wait > /dev/null 2>&1 || true
docker exec "$name" systemctl --version | head -n 1
docker exec "$name" /repo/scripts/test-systemd-unit.sh --throwaway-host /warden-server-under-test
