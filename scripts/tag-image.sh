#!/usr/bin/env bash
# Joins the two platforms' images into one under a release's tag, and prints its
# digest. It never moves a tag: the draft's signed manifest may already name the
# image the tag points to, and the release workflow's later jobs, which would remove
# that manifest, may never run. A tag that already names exactly this image is left
# as it is, so the job that tags the image can be rerun by itself. A rebuilt image
# differs, even from the same commit, because its provenance records the build.
#
# Usage: scripts/tag-image.sh ghcr.io/<owner>/<name>:<version> <amd64 digest> <arm64 digest>
#
# The release workflow runs it, logged in to the registry. It needs docker with buildx,
# curl, jq, and GITHUB_ACTOR and GH_TOKEN to ask the registry about the tag.
set -euo pipefail

fail() {
  echo "::error::$*" >&2
  exit 1
}

[ "$#" -eq 3 ] || fail "usage: $0 <image>:<version> <amd64 digest> <arm64 digest>"
ref=$1
[[ "$ref" =~ ^ghcr\.io/([a-z0-9._/-]+):([A-Za-z0-9_][A-Za-z0-9._-]*)$ ]] || fail "not one image tag: '$ref'"
package=${BASH_REMATCH[1]}
version=${BASH_REMATCH[2]}
sources=()
for digest in "$2" "$3"; do
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] \
    || fail "a platform's build did not record its image digest: '$digest'"
  sources+=("ghcr.io/$package@$digest")
done

# Prints the body of an answer, then its status on a line of its own. The first
# argument is curl configuration, on its input because arguments can be read by other
# processes. No --retry: curl would print the body of each attempt before the last one's.
ask() {
  local config=$1
  shift
  curl -q --silent --show-error --proto '=https' --max-time 30 \
    --write-out '\n%{http_code}' --config - "$@" <<< "$config" \
    || fail "could not tell whether $ref exists: ghcr.io did not answer"
}

granted=$(ask "user = \"$GITHUB_ACTOR:$GH_TOKEN\"" \
  "https://ghcr.io/token?service=ghcr.io&scope=repository:$package:pull")
token=
if [ "${granted##*$'\n'}" = 200 ]; then
  token=$(jq -er '.token | strings' <<< "${granted%$'\n'*}" 2> /dev/null) || token=
fi
[ -n "$token" ] || fail "could not tell whether $ref exists: ghcr.io gave no token"

current=$(ask "header = \"Authorization: Bearer $token\"" \
  --header 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  "https://ghcr.io/v2/$package/manifests/$version")
case "${current##*$'\n'}" in
  404) docker buildx imagetools create --tag "$ref" "${sources[@]}" >&2 ;;
  200)
    # Compared as JSON, with the keys sorted, so that only the content counts.
    existing=$(jq -eS . <<< "${current%$'\n'*}" 2> /dev/null) \
      || fail "could not tell which image $ref names"
    planned=$(docker buildx imagetools create --dry-run --tag "$ref" "${sources[@]}" | jq -eS . 2> /dev/null) \
      || fail "could not tell which image this run would tag as $ref"
    [ "$existing" = "$planned" ] \
      || fail "$ref already names another image, and a release's tag never moves. Rerunning cannot change that: AGENTS.md (Releases) says what to do"
    echo "$ref already names this image" >&2
    ;;
  *) fail "could not tell whether $ref exists: ghcr.io answered ${current##*$'\n'}" ;;
esac

digest=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' | jq -r .digest)
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "unexpected digest for $ref: '$digest'"
printf '%s\n' "$digest"
