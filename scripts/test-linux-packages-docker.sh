#!/usr/bin/env bash
# Installs the packages scripts/package-linux.sh made in clean containers, the way the
# docs say to, runs the installed `warden`, checks that the dependencies came along, and
# removes it again. Needs only Docker, and changes nothing on this machine. The packages
# must be for this machine's architecture. A download that fails is tried again, with a time
# limit in CI (scripts/retry.sh); the steps that install and check run once.
#
# Usage: scripts/test-linux-packages-docker.sh <linux-amd64|linux-arm64> <dir with packages>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <linux-amd64|linux-arm64> <dir with packages>" >&2
  exit 2
fi
case "$1" in
  linux-amd64) deb_arch=amd64 rpm_arch=x86_64 ;;
  linux-arm64) deb_arch=arm64 rpm_arch=aarch64 ;;
  *)
    echo "error: no packages for $1" >&2
    exit 2
    ;;
esac
packages=$(cd "$2" && pwd)
retry=$(cd "$(dirname "$0")" && pwd)/retry.sh
debian=debian:12@sha256:d74df7598108a173a621eda4d58a2adbf850b2d9a9d81bc2cca1a6c21174a880
fedora=fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5

docker image inspect "$debian" > /dev/null 2>&1 || "$retry" 60 docker pull --quiet "$debian"
docker image inspect "$fedora" > /dev/null 2>&1 || "$retry" 60 docker pull --quiet "$fedora"

# shellcheck disable=SC2016 # Expanded by the container's shell, not this one.
docker run --rm -e "ARCH=$deb_arch" -e GITHUB_ACTIONS -v "$packages:/packages:ro" -v "$retry:/retry.sh:ro" "$debian" bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  # Without --error-on, a failed update only warns.
  bash /retry.sh 60 apt-get update -qq --error-on=any -o Acquire::http::Timeout=20
  bash /retry.sh 75 apt-get install -y -qq --download-only -o Acquire::http::Timeout=20 \
    /packages/warden_*_"$ARCH".deb > /dev/null
  # The dependencies are cached now. Not --no-download: apt then fails on a local file.
  apt-get install -y -qq /packages/warden_*_"$ARCH".deb > /dev/null
  warden --version
  command -v ssh-add > /dev/null
  test -s /etc/ssl/certs/ca-certificates.crt
  if command -v warden-demo || command -v warden-server; then exit 1; fi
  apt-get remove -y -qq warden > /dev/null
  test ! -e /usr/bin/warden'
echo 'ok: the .deb installs, runs and removes on Debian 12'

# shellcheck disable=SC2016 # Expanded by the container's shell, not this one.
docker run --rm -e "ARCH=$rpm_arch" -e GITHUB_ACTIONS -v "$packages:/packages:ro" -v "$retry:/retry.sh:ro" "$fedora" bash -euc '
  # A mirror slower than minrate for timeout seconds is left for another one.
  bash /retry.sh 90 dnf install -y -q --downloadonly --setopt=timeout=20 --setopt=minrate=10k \
    /packages/warden-*."$ARCH".rpm > /dev/null
  dnf install -y -q --cacheonly /packages/warden-*."$ARCH".rpm > /dev/null
  warden --version
  command -v ssh-add > /dev/null
  test -s /etc/pki/tls/certs/ca-bundle.crt
  if command -v warden-demo || command -v warden-server; then exit 1; fi
  dnf remove -y -q warden > /dev/null
  test ! -e /usr/bin/warden'
echo 'ok: the .rpm installs, runs and removes on Fedora 43'
