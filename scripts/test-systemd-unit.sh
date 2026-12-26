#!/usr/bin/env bash
# Runs warden-server under deploy/systemd/warden.service, with its bind and sandbox
# rules enforced, and checks that it can start, resolve a name and make a TLS call,
# that the unit allows no other bind, and that warden reads its secrets from systemd's
# credentials. A unit that looks right can still stop a binary working: musl's resolver
# binds its UDP socket to port 0, which SocketBindDeny=any refuses unless the unit
# allows it.
#
# It uses the local backend, except for the credentials, where a stand-in for Connect
# and ntfy on loopback accepts only the secrets that systemd was given. The unit's own
# address rules are widened to reach one public host. It does not cover a real
# Connect, Tailscale or an approval.
#
# Usage: sudo scripts/test-systemd-unit.sh --throwaway-host <warden-server binary>
# scripts/test-systemd-unit-docker.sh runs it in a container, which is usually what you
# want, and is what CI does.
#
# It creates a user and writes under /etc, /usr/local and /var/lib, so it refuses to
# run without that flag. It needs root, a running systemd with BPF_FRAMEWORK, libbpf,
# python3, openssl, PostgreSQL 16+ and ssh-keygen. systemd loads libbpf once: after installing it, run
# `systemctl daemon-reexec`. Without enforcement this fails rather than pass by testing
# nothing.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

if [ "$#" -ne 2 ] || [ "$1" != --throwaway-host ]; then
  echo "usage: $0 --throwaway-host <warden-server binary>" >&2
  exit 2
fi
binary=$2
[ "$(id -u)" -eq 0 ] || fail "this needs root"
[ -x "$binary" ] || fail "cannot run $binary"
unit=deploy/systemd/warden.service
results=/run/warden-unit-test
# A name on the public internet, resolved through /etc/resolv.conf. Any HTTP status
# shows that the name resolved and TLS worked. The doctor's test message goes nowhere.
notify_url=https://github.com/warden-unit-test

id warden > /dev/null 2>&1 \
  || useradd --system --user-group --home-dir /nonexistent --no-create-home \
    --shell /usr/sbin/nologin warden
install -d -m 0755 /usr/local/lib/warden /etc/warden
install -m 0755 "$binary" /usr/local/lib/warden/warden-server-test
ln -sfn /usr/local/lib/warden/warden-server-test /usr/local/bin/warden-server
install -d -m 0755 "$results"
# The unit disallows Unix sockets. Use a throwaway mutual TLS server on
# loopback so the real unit keeps its address-family restrictions.
pg=$(pg_config --bindir)
cluster=$results/pg
install -d -m 0700 -o postgres -g postgres "$cluster"
runuser -u postgres -- "$pg/initdb" -D "$cluster/data" --no-locale -E UTF8 \
  --auth-host=reject --auth-local=peer > /dev/null
(
  umask 077
  cd "$cluster"
  openssl req -new -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=test-ca \
    -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.pem
  openssl req -new -nodes -newkey rsa:2048 -subj /CN=warden -keyout test.key -out test.csr
  printf 'subjectAltName=IP:127.0.0.1\n' > extensions
  openssl x509 -req -in test.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -extfile extensions -days 1 -out test.pem
  install -m 0644 ca.pem test.pem /etc/warden/
  install -m 0600 -o warden test.key /etc/warden/test.key
  chown postgres ca.pem test.pem test.key
  printf 'local all all peer\nhostssl all warden 127.0.0.1/32 cert\n' > data/pg_hba.conf
)
runuser -u postgres -- "$pg/pg_ctl" -D "$cluster/data" -l "$cluster/log" \
  -o "-k $cluster -h 127.0.0.1 -p 15432 -c ssl=on -c ssl_cert_file=$cluster/test.pem -c ssl_key_file=$cluster/test.key -c ssl_ca_file=$cluster/ca.pem" -w start
stop_database() {
  runuser -u postgres -- "$pg/pg_ctl" -D "$cluster/data" -m fast -w stop
}
trap stop_database EXIT
runuser -u postgres -- "$pg/psql" -X -h "$cluster" -p 15432 -v ON_ERROR_STOP=1 \
  -c 'CREATE ROLE warden LOGIN' -c 'CREATE DATABASE warden OWNER warden'
printf '%s\n' PGHOST=127.0.0.1 PGPORT=15432 PGUSER=warden PGDATABASE=warden \
  PGSSLROOTCERT=/etc/warden/ca.pem PGSSLCERT=/etc/warden/test.pem \
  PGSSLKEY=/etc/warden/test.key PGSSLMODE=verify-full > /etc/warden/postgres.conf
set -a
# shellcheck source=/dev/null
. /etc/warden/postgres.conf
set +a
cat > /etc/warden/warden.conf <<EOF
WARDEN_PUBLIC_URL=https://warden.example.ts.net
WARDEN_OWNER_LOGIN=owner@example.com
WARDEN_NOTIFY=ntfy
WARDEN_NOTIFY_NTFY_URL=$notify_url
EOF
install -d -o warden -g warden -m 0700 /var/lib/warden/secrets
cat /etc/warden/postgres.conf >> /etc/warden/warden.conf
# It prints the WARDEN_DEPLOYMENT line.
runuser -u warden -- /usr/local/bin/warden-server init-database >> /etc/warden/warden.conf
if [ ! -e /var/lib/warden/secrets/ssh-ca ]; then
  ssh-keygen -q -t ed25519 -N '' -f /var/lib/warden/secrets/ssh-ca
  rm /var/lib/warden/secrets/ssh-ca.pub
  chown warden:warden /var/lib/warden/secrets/ssh-ca
  chmod 0600 /var/lib/warden/secrets/ssh-ca
fi
printf '[ca]\nprivate_key_file = "ssh-ca"\n\n[end_of_policy]\n' > /etc/warden/policy.draft
/usr/local/bin/warden-server seal-policy --from /etc/warden/policy.draft /etc/warden/policy.toml > /dev/null
chmod 0644 /etc/warden/policy.toml

# No Connect, so not its credential either.
local_backend='LoadCredential=
Environment=WARDEN_OP_CONNECT_TOKEN_FILE=
Environment=WARDEN_SECRET_BACKEND=local
Environment=WARDEN_LOCAL_POLICY_FILE=/etc/warden/policy.toml
Environment=WARDEN_LOCAL_SECRETS_DIR=/var/lib/warden/secrets'

# Installs the repository's unit under a name, changing only what is passed.
install_unit() {
  local name=$1 command=$2 type=$3 extra=$4
  sed -e "s|^ExecStart=.*|ExecStart=$command|" -e 's/^Restart=.*/Restart=no/' \
    -e "s/^Type=exec/Type=$type/" "$unit" > "/etc/systemd/system/$name.service"
  install -d "/etc/systemd/system/$name.service.d"
  cat > "/etc/systemd/system/$name.service.d/test.conf" <<EOF
[Service]
IPAddressAllow=any
StandardOutput=truncate:$results/$name.out
StandardError=inherit
$extra
EOF
  systemctl daemon-reload
}

# 1. The unit's bind rules are enforced, and allow only what they should. Python
#    needs its own directories executable, and this changes nothing else.
cat > /etc/warden/bind-probe.py <<'PROBE'
import socket

for name, kind, port in (
    ("udp", socket.SOCK_DGRAM, 0),
    ("udp", socket.SOCK_DGRAM, 53),
    ("udp", socket.SOCK_DGRAM, 8080),
    ("tcp", socket.SOCK_STREAM, 0),
    ("tcp", socket.SOCK_STREAM, 9000),
    ("tcp", socket.SOCK_STREAM, 8080),
    ("tcp", socket.SOCK_STREAM, 8081),
):
    with socket.socket(socket.AF_INET, kind) as probe:
        try:
            probe.bind(("127.0.0.1", port))
            print(f"{name}:{port} allowed", flush=True)
        except PermissionError:
            print(f"{name}:{port} refused", flush=True)
PROBE
chmod 0644 /etc/warden/bind-probe.py
install_unit warden-test-probe "/usr/bin/python3 /etc/warden/bind-probe.py" oneshot \
  "$local_backend
ExecPaths=-/usr/bin -/bin
MemoryDenyWriteExecute=no"
systemctl start warden-test-probe.service || fail "the bind probe did not run"
expected='udp:0 allowed
udp:53 refused
udp:8080 refused
tcp:0 refused
tcp:9000 refused
tcp:8080 allowed
tcp:8081 allowed'
found=$(cat "$results/warden-test-probe.out")
if grep -Fxq 'tcp:9000 allowed' <<< "$found"; then
  fail "SocketBindDeny is not enforced here, so this tests nothing: check BPF_FRAMEWORK and libbpf, and run systemctl daemon-reexec"
fi
[ "$found" = "$expected" ] || fail "the unit's bind rules are not as expected:"$'\n'"$found"
echo 'ok: the unit allows only its two ports and an ephemeral UDP socket'

# 2. warden starts under the unit as it is, and answers.
install_unit warden-test '/usr/local/bin/warden-server serve' exec "$local_backend"
trap 'systemctl stop warden-test.service; stop_database' EXIT
systemctl start warden-test.service
set -a
# shellcheck source=/dev/null
. /etc/warden/warden.conf
set +a
wait_until_healthy() {
  local service=$1
  for _ in $(seq 1 120); do
    if runuser -u warden -- /usr/local/bin/warden-server healthcheck > /dev/null 2>&1; then
      return
    fi
    systemctl is-active --quiet "$service" \
      || fail "warden-server stopped: $(tail -n 5 "$results/${service%.service}.out")"
    sleep 0.5
  done
  fail "warden-server did not answer its health check"
}
wait_until_healthy warden-test.service
echo 'ok: warden-server starts under the unit and answers'

# 3. Under the same rules, it resolves a name and makes a TLS call. Doctor exits
#    non-zero on this host for reasons of its own, so only this line counts.
install_unit warden-test-doctor '/usr/local/bin/warden-server doctor --send-test-notification' oneshot "$local_backend"
systemctl start warden-test-doctor.service || true
line=$(grep -E '(^|[[:space:]])notify\.ntfy[[:space:]]' "$results/warden-test-doctor.out" || true)
[ -n "$line" ] || fail "doctor did not report the notifier: $(cat "$results/warden-test-doctor.out")"
case "$line" in
  *'returned HTTP'* | pass*) ;;
  *) fail "warden-server could not resolve a name and reach it under the unit: $line" ;;
esac
echo 'ok: warden-server resolves a name and makes a TLS call under the unit'

# 4. With the unit's own LoadCredential, and one from a drop-in as the guide adds a
#    notifier's, warden starts from the files systemd makes, and doctor, run as the guide
#    says, reads the same ones. systemd may show them as root's, mode 0440, with an ACL
#    for the service's user, so a check of the mode alone could refuse them. The stand-in
#    accepts nothing but the two secrets, so a pass shows that they were read whole.
systemctl stop warden-test.service
install -d -m 0700 /etc/warden/credentials
token=$(openssl rand -hex 24)
topic=$(openssl rand -hex 24)
(
  umask 077
  printf '%s\n' "$token" > /etc/warden/credentials/op-connect-token
  printf 'http://127.0.0.1:18080/%s\n' "$topic" > /etc/warden/credentials/ntfy-url
  /usr/local/bin/warden-server relay-key > /etc/warden/credentials/relay-host-key
)
cat > /etc/warden/credential.conf <<'EOF'
WARDEN_PUBLIC_URL=https://warden.example.ts.net
WARDEN_OWNER_LOGIN=owner@example.com
WARDEN_OP_CONNECT_URL=http://127.0.0.1:18080
WARDEN_NOTIFY=ntfy
WARDEN_RELAY_PUBLIC_ADDR=warden.example.ts.net:2222
EOF
cat /etc/warden/postgres.conf >> /etc/warden/credential.conf
cat > /etc/warden/stand-in.py <<'STAND_IN'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

CREDENTIALS = Path("/etc/warden/credentials")
TOKEN = (CREDENTIALS / "op-connect-token").read_text().strip()
TOPIC = urlsplit((CREDENTIALS / "ntfy-url").read_text().strip()).path


class StandIn(BaseHTTPRequestHandler):
    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers["Authorization"] != f"Bearer {TOKEN}":
            self.answer(401, {})
        elif urlsplit(self.path).path == "/v1/vaults":
            self.answer(200, [{"id": "vault1", "name": "Warden"}])
        elif urlsplit(self.path).path == "/v1/vaults/vault1/items":
            self.answer(200, [{"id": "item1", "title": "example", "tags": ["warden:api-secret"]}])
        elif urlsplit(self.path).path == "/v1/vaults/vault1/items/item1":
            self.answer(200, {
                "id": "item1", "title": "example", "tags": ["warden:api-secret"],
                "vault": {"id": "vault1"}, "version": 3,
                "urls": [{"href": "https://api.example.com"}],
                "fields": [
                    {"id": "field1", "type": "CONCEALED", "label": "credential", "value": "synthetic-credential-value"},
                    {"id": "field2", "type": "STRING", "label": "methods", "value": "POST"},
                ],
            })
        else:
            self.answer(200, [])

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.answer(200 if self.path == TOPIC else 404, {})

    def log_message(self, *_):
        pass


server = HTTPServer(("127.0.0.1", 18080), StandIn)
print("listening", flush=True)
server.serve_forever()
STAND_IN
coproc STAND_IN { exec python3 -I /etc/warden/stand-in.py; }
stand_in=$STAND_IN_PID
trap 'systemctl stop warden-test-credential.service; kill "$stand_in"; stop_database' EXIT
read -r _ <&"${STAND_IN[0]}" || fail "the stand-in for Connect and ntfy did not start"

runuser -u warden -- /usr/local/bin/warden-server init-database >> /etc/warden/credential.conf
catalog=$(
  set -a
  # shellcheck source=/dev/null
  . /etc/warden/credential.conf
  # The relay's key is in a credential that only the service gets.
  unset WARDEN_NOTIFY_NTFY_URL WARDEN_RELAY_PUBLIC_ADDR
  WARDEN_OP_CONNECT_TOKEN_FILE=/etc/warden/credentials/op-connect-token
  WARDEN_NOTIFY_NTFY_URL_FILE=/etc/warden/credentials/ntfy-url
  /usr/local/bin/warden-server stage-catalog --commit
)
revision=$(awk '$1 == "revision" {print $2}' <<< "$catalog")
[[ "$revision" =~ ^[a-f0-9]{64}$ ]] || fail "missing catalog revision"
printf 'WARDEN_CATALOG_REVISION=%s\n' "$revision" >> /etc/warden/credential.conf
install_unit warden-test-credential '/usr/local/bin/warden-server serve' exec \
  'EnvironmentFile=
EnvironmentFile=/etc/warden/credential.conf
LoadCredential=ntfy-url:/etc/warden/credentials/ntfy-url
Environment=WARDEN_NOTIFY_NTFY_URL_FILE=%d/ntfy-url
LoadCredential=relay-host-key:/etc/warden/credentials/relay-host-key
Environment=WARDEN_RELAY_HOST_KEY_FILE=%d/relay-host-key
SocketBindAllow=tcp:2222'
systemctl start warden-test-credential.service
wait_until_healthy warden-test-credential.service
credentials=/run/credentials/warden-test-credential.service
echo "systemd's credentials, for the record:"
stat -c '%A %U:%G %n' "$credentials"/*
# Doctor exits non-zero because no passkey is enrolled, so only the lines below count.
# shellcheck disable=SC2016 # Expanded by the inner shell, not this one.
report=$(runuser -u warden -- env -i sh -c 'umask 077; set -a; . /etc/warden/credential.conf
  WARDEN_OP_CONNECT_TOKEN_FILE=$1/op-connect-token
  WARDEN_NOTIFY_NTFY_URL_FILE=$1/ntfy-url
  WARDEN_RELAY_HOST_KEY_FILE=$1/relay-host-key
  exec /usr/local/bin/warden-server doctor --send-test-notification' \
  warden-doctor "$credentials" 2>&1) || true
for secret in "$token" "$topic" 'PRIVATE KEY'; do
  if grep -Fq "$secret" <<< "$report" \
    || grep -Fq "$secret" "$results/warden-test-credential.out"; then
    fail "warden-server printed a secret it read from a credential"
  fi
done
for check in config connect.token connect.vault notify.ntfy relay.host-key; do
  grep -Eq "^pass[[:space:]]+${check//./\\.}[[:space:]]" <<< "$report" \
    || fail "doctor did not pass $check with systemd's credentials:"$'\n'"$report"
done
echo "ok: warden-server and doctor read their secrets from systemd's credentials"
