#!/usr/bin/env bash
# Checks that anyone can pull warden's image, by asking the registry as someone with
# no account. GHCR makes a package private when it is first pushed to an account or
# organization, such as after a repository transfer, and a release whose image nobody
# can pull must not be signed. Only the package's owner can make it public, on its
# settings page on GitHub: this script changes nothing.
#
# Usage: scripts/check-image-public.sh
#
# Run it before asking for a release grant. scripts/sign-release.sh runs it again
# before it asks for a signature. It needs curl and jq, and uses no credentials.
set -euo pipefail

package=caldrin-dev/warden
settings=https://github.com/orgs/caldrin-dev/packages/container/warden/settings

fail() {
  echo "error: $*" >&2
  exit 1
}

# Prints the body of an answer whose status is 200, and stops on any other. -q
# ignores this machine's curl configuration, which could hold credentials.
# No --retry: curl would print the body of each attempt before the last one's.
ask() {
  local answer status
  answer=$(curl -q --silent --show-error --proto '=https' --max-time 30 \
    --write-out '\n%{http_code}' "$@") \
    || fail "could not tell whether ghcr.io/$package is public: ghcr.io did not answer"
  status=${answer##*$'\n'}
  case "$status" in
    200) printf '%s\n' "${answer%$'\n'*}" ;;
    401 | 403) fail "ghcr.io/$package cannot be pulled without an account: its owner must make it public at $settings" ;;
    *) fail "could not tell whether ghcr.io/$package is public: ghcr.io answered $status" ;;
  esac
}

granted=$(ask "https://ghcr.io/token?service=ghcr.io&scope=repository:$package:pull")
# This token is one anyone gets, not a secret.
token=$(jq -er '.token | strings' <<< "$granted" 2> /dev/null) \
  || fail "could not tell whether ghcr.io/$package is public: ghcr.io gave no anonymous token"
ask --header "Authorization: Bearer $token" "https://ghcr.io/v2/$package/tags/list?n=1" > /dev/null
echo "ghcr.io/$package is public"
