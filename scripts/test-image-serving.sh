#!/usr/bin/env bash
# Runs a built warden image the way docs/deployment.md says to, with nothing it can write,
# and checks that it serves: a read-only root filesystem, no volume but its settings' and
# secrets' (read-only), no tmpfs, no shared memory, no capability, and the image's own user.
# crates/broker/tests/it/image.rs then makes requests, approves them with a software
# passkey, reads and revokes grants, restarts the container, and checks that the state is
# still there and that the audit log verifies. At the end the container has written nothing.
# What it could still write is the kernel's own: its files in /proc, and message queues.
#
# The state is in a throwaway PostgreSQL 17, reached over mutual TLS, with an owner role and
# a service role that has the grants docs/postgres.md documents, read from that file.
#
# It does not cover Tailscale Serve (the test sends its header), 1Password Connect (the
# secrets are local files), a real notifier (a stand-in answers 200), an SSH login with the
# certificate, or a relay session: the relay is only on.
#
# Usage: scripts/test-image-serving.sh <image>
#   For example, after `docker buildx build -t warden:dev --load .`:
#   scripts/test-image-serving.sh warden:dev
#
# Needs Docker 26 or later, cargo-nextest and a build of the broker's tests. It removes the
# containers, the network and the volume it makes. docs/building.md says why it is
# not in CI.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <image>" >&2
  exit 2
fi
image=$1
docker image inspect "$image" > /dev/null || fail "no such image here: build it first"
postgres=postgres:17-bookworm@sha256:b05ed042e6779f57c6a9b67eb475035c254a7ac8b6dfb1280491aa5bd83da3b8
name=warden-image-test-$$
database=$name-postgres
files=$name-files
scratch=$(mktemp -d)

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    docker logs --tail 20 "$name" >&2 || true
  fi
  docker rm -f -v "$name" "$database" > /dev/null 2>&1 || true
  docker network rm "$name" > /dev/null 2>&1 || true
  docker volume rm "$files" > /dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT

docker image inspect "$postgres" > /dev/null 2>&1 || scripts/retry.sh 60 docker pull --quiet "$postgres"
docker network create "$name" > /dev/null
docker volume create "$files" > /dev/null

# What every container of the image under test gets, here and below. Without `--ipc=none`,
# Docker gives a container a writable /dev/shm.
hardened=(--read-only --cap-drop=ALL --security-opt=no-new-privileges --ipc=none)

# 1. The files, each with the owner and mode that the documentation asks for: `warden` is
#    what the service sees, `owner` is the schema owner's identity, `postgres` the server's.
#    A key that `relay-key` prints also does for the certificate authority.
RELAY_KEY=$(docker run --pull=never --rm "${hardened[@]}" "$image" relay-key 2> /dev/null)
CA_KEY=$(docker run --pull=never --rm "${hardened[@]}" "$image" relay-key 2> "$scratch/ca")
export RELAY_KEY CA_KEY
ca_fingerprint=$(grep -oE 'SHA256:[A-Za-z0-9+/]{43}' "$scratch/ca") \
  || fail "relay-key printed no fingerprint"
# shellcheck disable=SC2016 # Expanded by the container's shell, not this one.
docker run --rm -e RELAY_KEY -e CA_KEY -v "$files:/files" "$postgres" bash -euc '
  umask 077
  cd /files
  mkdir ca warden warden/secrets warden/policy warden/tls owner postgres

  openssl req -new -x509 -nodes -newkey rsa:2048 -days 2 -subj /CN=test-ca \
    -addext basicConstraints=critical,CA:TRUE -keyout ca/ca.key -out ca/ca.pem 2> /dev/null
  issue() {
    openssl req -new -nodes -newkey rsa:2048 -subj "/CN=$1" -keyout "$2.key" 2> /dev/null \
      | openssl x509 -req -CA ca/ca.pem -CAkey ca/ca.key -CAcreateserial -days 2 \
        -extfile <(echo "subjectAltName=DNS:$1") -out "$2.pem" 2> /dev/null
  }
  issue postgres.example postgres/server
  issue run_warden warden/tls/client
  issue op_warden owner/client
  cp ca/ca.pem postgres/
  cp ca/ca.pem warden/tls/
  cp ca/ca.pem owner/
  printf "%s\n" "local all postgres trust" \
    "hostssl warden run_warden,op_warden all cert" > postgres/pg_hba.conf

  printf "%s\n" "$CA_KEY" > warden/secrets/ssh-ca
  printf "%s\n" "$RELAY_KEY" > warden/relay-host-key
  echo http://ntfy.example:8080/warden > warden/ntfy-url
  cat > warden/policy/policy.toml <<EOF
[ca]
private_key_file = "ssh-ca"

[targets.pi]
address = "192.0.2.10"
mode = "cert"
users = ["alice"]
host_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh0zJ+xlPfFH6uwtZmJ2O9GrkMxjqMwPQTsBVmbbBrE"]

[end_of_policy]
EOF

  # Files that warden only reads: root owns them where warden accepts that.
  chown -R postgres:postgres postgres
  chown -R 65532:65532 owner warden/secrets warden/tls
  chown 65532:65532 warden/ntfy-url
  chown root:65532 warden/relay-host-key
  chmod 0400 owner/* warden/secrets/* warden/tls/* warden/ntfy-url
  chmod 0440 warden/relay-host-key
  chmod 0500 owner warden/secrets warden/tls
  chmod 0644 warden/policy/policy.toml
  chmod 0755 warden warden/policy'
# The digest at the end of the policy, as docs/local-backend.md says to add it.
docker run --pull=never --rm --user=0 --mount "type=volume,src=$files,dst=/files" \
  "$image" seal-policy /files/warden/policy/policy.toml > /dev/null

# 2. The database, its two roles and, in the same container, the stand-in for the notifier.
docker run -d --name "$database" --network "$name" --network-alias=postgres.example \
  --network-alias=ntfy.example --tmpfs /var/lib/postgresql/data \
  --mount "type=volume,src=$files,dst=/tls,volume-subpath=postgres,readonly" \
  -e POSTGRES_HOST_AUTH_METHOD=trust -e "POSTGRES_INITDB_ARGS=--no-locale -E UTF8" \
  "$postgres" -c ssl=on -c ssl_cert_file=/tls/server.pem -c ssl_key_file=/tls/server.key \
  -c ssl_ca_file=/tls/ca.pem -c hba_file=/tls/pg_hba.conf > /dev/null

# Waits on a command, with a limit.
wait_for() {
  local what=$1
  shift
  for _ in $(seq 1 240); do
    if "$@" > /dev/null 2>&1; then
      return
    fi
    sleep 0.5
  done
  fail "$what"
}
sql() {
  docker exec -i "$database" psql -X -q -U postgres -v ON_ERROR_STOP=1 "$@" > /dev/null
}
# Over TCP: the server that sets the database up listens on its socket only.
wait_for "PostgreSQL did not start" docker exec "$database" pg_isready -q -h 127.0.0.1
sql << 'EOF'
CREATE ROLE op_warden LOGIN;
CREATE ROLE run_warden LOGIN;
CREATE DATABASE warden;
REVOKE ALL ON DATABASE warden FROM PUBLIC;
GRANT CONNECT ON DATABASE warden TO run_warden;
GRANT CONNECT, CREATE ON DATABASE warden TO op_warden;
EOF
# shellcheck disable=SC2016 # Perl's variables, not the shell's.
docker exec -d "$database" perl -MIO::Socket::INET -e '
  my $server = IO::Socket::INET->new(LocalPort => 8080, Listen => 9, ReuseAddr => 1) or die;
  while (my $client = $server->accept) {
    my $length = 0;
    while (<$client>) {
      $length = $1 if /^content-length:\s*(\d+)/i;
      last if /^\r?\n$/;
    }
    read($client, my $body, $length) if $length;
    print $client "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    close $client;
  }'

connection=(-e PGHOST=postgres.example -e PGDATABASE=warden -e PGSSLMODE=verify-full)
deployment=$(docker run --pull=never --rm "${hardened[@]}" --network "$name" \
  --mount "type=volume,src=$files,dst=/owner,volume-subpath=owner,readonly" \
  "${connection[@]}" -e PGUSER=op_warden -e PGSSLROOTCERT=/owner/ca.pem \
  -e PGSSLCERT=/owner/client.pem -e PGSSLKEY=/owner/client.key \
  "$image" init-database)
[[ $deployment =~ ^WARDEN_DEPLOYMENT=(warden_[0-9a-f]+):[0-9a-zA-Z-]+$ ]] \
  || fail "init-database did not print the deployment: $deployment"
schema=${BASH_REMATCH[1]}

# The documented grants, without those on the catalog, which local files do not use.
grants=$(awk '/^```/ { inside = 0 } /^GRANT USAGE ON SCHEMA warden TO run_warden;$/ { inside = 1 } inside' \
  docs/postgres.md | grep -v warden_catalog \
  | sed -e "s/ SCHEMA warden / SCHEMA $schema /" -e "s/ warden\./ $schema./g")
[ "$(grep -c "$schema" <<< "$grants")" -ge 10 ] || fail "no grants found in docs/postgres.md"
sql -d warden << EOF
REVOKE CREATE ON DATABASE warden FROM op_warden;
SET ROLE op_warden;
$grants
GRANT UPDATE (catalog) ON $schema.broker_identity TO run_warden;
EOF

# 3. The service.
docker run --pull=never -d --name "$name" --network "$name" "${hardened[@]}" \
  --publish=127.0.0.1::8080 --publish=127.0.0.1::8081 \
  --mount "type=volume,src=$files,dst=/run/warden,volume-subpath=warden,readonly" \
  "${connection[@]}" -e PGUSER=run_warden -e PGSSLROOTCERT=/run/warden/tls/ca.pem \
  -e PGSSLCERT=/run/warden/tls/client.pem -e PGSSLKEY=/run/warden/tls/client.key \
  -e "$deployment" \
  -e WARDEN_API_LISTEN=0.0.0.0:8080 -e WARDEN_APPROVAL_LISTEN=0.0.0.0:8081 \
  -e WARDEN_PUBLIC_URL=https://warden.test -e WARDEN_OWNER_LOGIN=owner@example.com \
  -e WARDEN_SECRET_BACKEND=local -e WARDEN_LOCAL_POLICY_FILE=/run/warden/policy/policy.toml \
  -e WARDEN_LOCAL_SECRETS_DIR=/run/warden/secrets \
  -e WARDEN_NOTIFY=ntfy -e WARDEN_NOTIFY_NTFY_URL_FILE=/run/warden/ntfy-url \
  -e WARDEN_ALLOW_PLAIN_HTTP=WARDEN_NOTIFY_NTFY_URL \
  -e WARDEN_RELAY_PUBLIC_ADDR=warden.test:2222 \
  -e WARDEN_RELAY_HOST_KEY_FILE=/run/warden/relay-host-key \
  "$image" > /dev/null
# An image that declares a volume gets a writable one, even with --read-only.
writable=$(docker inspect --format '{{range .Mounts}}{{if .RW}}{{.Destination}} {{end}}{{end}}' "$name")
[ -z "$writable" ] || fail "the image declares a volume, which Docker made writable: $writable"
user=$(docker inspect --format '{{.Config.User}}' "$name")
case "$user" in
  nonroot | 65532) ;;
  *) fail "the image runs as '$user', not as its own user" ;;
esac
wait_for "warden did not start" docker exec "$name" /warden-server healthcheck
echo "ok: the image starts with a read-only root and nothing else to write to"
# Documented for the first start only.
sql -d warden -c "SET ROLE op_warden" \
  -c "REVOKE UPDATE (catalog) ON $schema.broker_identity FROM run_warden"

# 4. The test, which must run: a filter that matches nothing makes nextest fail.
WARDEN_TEST_CONTAINER=$name WARDEN_TEST_CA_FINGERPRINT=$ca_fingerprint \
  cargo nextest run -p warden-broker --all-features --locked --run-ignored only \
  -E 'test(/^image::/)'
echo "ok: it serves, and keeps its state and a log that verifies over a restart"

# 5. Nothing was written. Docker itself makes the directory that the mount goes on.
changed=$(docker diff "$name")
[ "$changed" = $'C /run\nA /run/warden' ] || fail "the container's files changed:"$'\n'"$changed"
echo "ok: the container wrote nothing"
