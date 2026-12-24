# Deploying warden

This guide is the recommended way to run warden: what to set up, in which
order, and why each step matters for safety.

Requirements:

- **A Linux host dedicated to warden** (see
  [who can reach the listeners](#who-can-reach-the-listeners)), with
  Tailscale installed, and MagicDNS and HTTPS certificates enabled for the
  tailnet.
- **Docker Engine 28 or later and Docker Compose 2.33 or later.** This is a
  security requirement, not only a feature one. Before Engine 28, another
  machine on the LAN that adds a route to a container network through the
  host can reach a container's ports even when they are not published. That
  would let it reach warden's listeners and forge the owner's identity
  header. Engine 28 blocks such direct access, and the Compose file below
  also uses `gw_priority`, which needs Engine 28 and Compose 2.33. Check
  with `docker version` and `docker compose version`.
- A 1Password account that can create Connect servers.
- A phone that can hold a passkey, on the tailnet.

warden's guarantees depend on its surroundings as much as on its code. The
[threat model](threat-model.md#deployment-assumptions) lists the assumptions;
this guide is how to meet them.

[Running warden without Docker](deployment-systemd.md) describes a systemd
service instead. It gives up part of the isolation below and has not been
tested on a clean host, so this guide stays the recommended way.

Contents:

1. [The recommended layout](#1-the-recommended-layout)
2. [Tailscale](#2-tailscale)
3. [1Password](#3-1password)
4. [1Password Connect, hardened](#4-1password-connect-hardened)
5. [Run warden](#5-run-warden)
6. [Network rules](#6-network-rules)
7. [Notifications](#7-notifications)
8. [First start](#8-first-start)
9. [Backups and upgrades](#9-backups-and-upgrades)
10. [The sidecar layout, for relay targets](#10-the-sidecar-layout-for-relay-targets)
11. [Checklist](#11-checklist)

The examples use these placeholder names. Replace them with your own.

| Placeholder | Meaning |
|-------------|---------|
| `example.ts.net` | Your tailnet's DNS name. |
| `tag:warden-host` | The tag of the host that runs warden. |
| `svc:warden`, `svc:warden-api` | The Tailscale Services for the approval UI and the agent API. |
| `owner@example.com` | The owner's Tailscale login. |
| `owner-phone` | The owner's phone, as a tailnet device. |
| `agent-machine` | The machine an agent runs on. |
| `build-agent` | An agent's name in warden. |
| `web-01`, `switch-01` | SSH targets (certificate and relay). |
| `home-api` | An API secret. |
| `<account>.1password.com` | Your 1Password account's sign-in address. |

## 1. The recommended layout

```
owner-phone ──── tailnet ───▶ svc:warden      (443) ─┐
                                                      │  Tailscale Serve
agent-machine ── tailnet ───▶ svc:warden-api  (443) ─┤  on tag:warden-host
                                                      ▼
                              ┌─ network "front" ──────────────────┐
                              │  warden  :8081 approval UI         │
                              │          :8080 agent API           │
                              └──────────────────┬─────────────────┘
                                                 │ network "connect"
                              ┌──────────────────┴─────────────────┐
                              │  connect-api ◀─▶ connect-sync      │──▶ 1Password
                              └────────────────────────────────────┘
```

- **Tailscale Services** publish warden on the tailnet, one name per
  endpoint, on port 443. Nothing is published on the LAN or the internet.
- **The approval UI is reachable from the owner's phone only.** The agent
  API is reachable from the agent machines only.
- **warden and Connect each run hardened**: non-root, no capabilities, a
  read-only root filesystem, and no published ports.
- **Connect sits on its own network.** It can reach 1Password, and warden
  can reach it, but it can never reach warden's listeners.

Why the last point matters: warden trusts the `Tailscale-User-Login` header
that Tailscale Serve adds. Anything that can open a connection to a warden
listener directly can forge that header. So the only things that may reach
the listeners are Tailscale Serve and, if you use one, a reverse proxy that
Serve targets. Such a proxy must pass on the one header Serve set: a request
that carries it more than once is refused as if it had none.

This layout does not support SSH relay targets yet: they need
[the sidecar layout](#10-the-sidecar-layout-for-relay-targets).

### Who can reach the listeners

In this layout the host's Tailscale Serve connects to warden's address on
the `front` network. **Every other process on the host can connect to that
address too, and so can every container with host networking.** Any of them
can send a forged `Tailscale-User-Login` with the owner's login. A forged
login cannot approve anything (that needs the passkey), but it can read
`/pending`, `/grants` and `/history` (every goal, agent and target), revoke
grants, deny any pending request, replace approval links so that the one in a
notification stops working, and use a stolen bearer agent key.

So in this layout **the whole host is inside the trust boundary**, not only
its root. Contain it:

- **Dedicate the host to warden** (and its Connect), with no untrusted local
  users and no other services that run untrusted code.
- **Run no container with host networking** (`network_mode: host`) on it.
- **Bind the listeners to warden's address on a network no other service
  shares** (`front` below holds warden alone), never to `0.0.0.0`, and
  publish no port.
- **Put a gateway in front of warden** if you want a second check: a
  reverse proxy on `front` that Serve targets instead of warden, which
  requires a Tailscale app capability per endpoint (see
  [app capabilities](#publish-the-services)). A local process can forge a
  capability header to the gateway as easily as a login to warden, so
  this helps only together with the next point.
- **Optionally, refuse local connections that do not come from
    tailscaled.** tailscaled runs as root, so a rule like the following
    rejects every other user's connections to the listeners (add the
    gateway's ports if you run one):

    ```sh
    iptables -I OUTPUT -d 172.31.250.0/24 -p tcp -m multiport --dports 8080,8081 \
      -m owner ! --uid-owner 0 -j REJECT
    ```

    It does not stop root, which is the root of trust anyway, and that
    includes **a host-network container whose process runs as root (uid 0)**:
    the rule lets it through. That is one more reason to run no host-network
    container. Like any iptables rule, it is lost at reboot: load it with the
    egress rules, from the boot-time unit in
    [Lock warden's egress](#lock-wardens-egress).

The [sidecar layout](#10-the-sidecar-layout-for-relay-targets) avoids this:
there, warden shares a network namespace with its own Tailscale node only,
and nothing on the host reaches its loopback listeners.

## 2. Tailscale

### Why Tailscale

- **Tailnet only.** warden is never exposed to the internet. No ports are
  opened on your router or firewall.
- **Identity.** Tailscale Serve authenticates every peer and tells warden
  who it is (`Tailscale-User-Login`). The approval UI accepts only the
  owner's login.
- **Per-device access.** The tailnet policy decides which device can reach
  which endpoint. That is how the approval UI is kept off the agent's
  machine.

Tailscale is a hard requirement: warden has no other way to identify the
owner.

### Recommended: Tailscale Services

A [Tailscale Service][svc] (`svc:<name>`) is a name on your tailnet with its
own MagicDNS name (`<name>.example.ts.net`), its own virtual IP and a
Tailscale certificate on port 443. warden uses two:

| Service | Serves | Reachable from |
|---------|--------|----------------|
| `svc:warden` | The approval UI (`WARDEN_PUBLIC_URL`) | The owner's phone only |
| `svc:warden-api` | The agent API | The agent machines only |

Each endpoint gets its own name, so the WebAuthn relying party (the approval
Service's name) belongs to warden alone. The following was tested on
Tailscale 1.104.

[svc]: https://tailscale.com/kb/1552/tailscale-services

#### The tailnet policy

Only a device with a **tag** identity can host Services. Tag the host that
runs warden (`tag:warden-host`), and keep the phone and the agent machines
as they are. Tagging a device removes it from its user: give it the access
it needs through grants.

The policy needs four pieces, plus tests. In HuJSON:

```jsonc
{
  // Name the devices by their tailnet IP, as shown in the admin console.
  "hosts": {
    "owner-phone":   "<tailnet IP of the owner's phone>",
    "agent-machine": "<tailnet IP of the agent machine>",
  },

  // 1. Who may apply the host's tag.
  "tagOwners": {
    "tag:warden-host": ["autogroup:admin"],
  },

  // 2. Let the tagged host serve the two Services without a manual
  //    approval in the admin console.
  "autoApprovers": {
    "services": {
      "svc:warden":     ["tag:warden-host"],
      "svc:warden-api": ["tag:warden-host"],
    },
  },

  "grants": [
    // 3. Network access: the approval UI to the owner's phone only...
    {
      "src": ["owner-phone"],
      "dst": ["svc:warden"],
      "ip":  ["tcp:443"],
    },
    // ...and the agent API to the agent machines only.
    {
      "src": ["agent-machine"],
      "dst": ["svc:warden-api"],
      "ip":  ["tcp:443"],
    },
  ],

  // 4. Tests: the policy is refused if one fails.
  "tests": [
    {
      "src":    "owner-phone",
      "accept": ["svc:warden:443"],
      "deny":   ["svc:warden-api:443"],
    },
    {
      "src":    "agent-machine",
      "accept": ["svc:warden-api:443"],
      "deny":   ["svc:warden:443"],
    },
  ],
}
```

Merge these into your existing policy. **Remove or narrow the default
allow-all grant** (`"src": ["*"], "dst": ["*"], "ip": ["*"]`): with it, the
agent machine can reach `svc:warden` and the deny tests fail. The tests are
the important part: they make sure no later edit lets the agent machine
reach the approval UI.

**Never grant the approval UI to an agent machine.** An agent can be
prompt-injected. If it could open the approval page, it could put an
approval prompt in front of the owner on a machine it controls (or use a
passkey synced to that machine). warden checks that the caller is the owner;
only the tailnet policy can check that the caller is the owner's *phone*.

A device without a grant to a Service cannot even resolve its name, so the
agent machine does not see `warden.example.ts.net` at all.

#### Publish the Services

Define each Service once in the admin console (**Services**), then publish
it on the host. The targets are warden's listeners on the `front` network
(see [Run warden](#5-run-warden)):

```sh
tailscale serve --service=svc:warden     --https=443 --bg http://172.31.250.10:8081
tailscale serve --service=svc:warden-api --https=443 --bg http://172.31.250.10:8080
```

Then set `WARDEN_PUBLIC_URL=https://warden.example.ts.net` on warden, and
give agents `https://warden-api.example.ts.net` as the server URL.

Behaviour to know:

- **Headers.** Serve forwards `Tailscale-User-Login` to warden for user
  devices (a tagged device has no user login, so none is sent). Serve
  removes any `Tailscale-*` identity header that a client sends itself.
- **App capabilities.** The commands above do not forward capabilities.
    [Trusted devices](trusted-devices.md) require an explicit capability on
    the API listener. Keep its backend reachable only from trusted Serve.
    A direct connection could impersonate an enrolled device. If you put a reverse proxy in front of
    warden that checks a capability (for example one that refuses requests
    without `example.com/cap/warden-approve`), add
    `--accept-app-caps=example.com/cap/warden-approve` to the `serve`
    command, and grant the capability **to the host, not to the Service**:

    ```jsonc
    {
      "src": ["owner-phone"],
      "dst": ["tag:warden-host"],
      "app": {"example.com/cap/warden-approve": [{}]},
    },
    ```

    A capability granted with `dst: svc:<name>` is never forwarded. Serve
    strips any `Tailscale-App-Capabilities` header a client sends.
- **`tailscale serve get-config`** omits `AcceptAppCaps`
  (`tailscale serve status --json` shows it). Set up a Service that needs
  capabilities with the commands above, not with `set-config`.
- **The relying party is the Service name.** Moving an existing deployment
  to other names changes it: enroll the passkeys again, and have agents run
  `warden login` again with the new API URL (a bearer key can be reused).

#### Never use Funnel

Never publish either Service with Tailscale Funnel. Funnel puts a name on
the public internet. warden refuses every request to either listener that
came through Funnel (`401`), and the approval UI also needs the owner's login,
which a Funnel request never carries. Do not rely on those refusals: keep Funnel
off.

- In the tailnet policy, give no `nodeAttrs` entry with the `funnel`
  attribute to `tag:warden-host` (or to `tag:warden` in the sidecar layout).
  Without it, the node cannot enable Funnel at all.
- On the host, `tailscale funnel status` must list nothing.

### Alternative: a dedicated sidecar node

A Tailscale container can instead be a dedicated tailnet node for warden.
warden shares its network namespace, so its listeners stay on loopback and
nothing but that node's Serve can reach them, not even other processes on
the host. It is also, for now, the only layout that supports SSH relay
targets. [Section 10](#10-the-sidecar-layout-for-relay-targets) is the full
recipe.

### The SSH relay endpoint

Relay targets (see [SSH targets](ssh-targets.md#relay-targets)) need a third
endpoint: warden's SSH relay, a raw TCP listener (`WARDEN_RELAY_LISTEN`,
default `127.0.0.1:2222`). Serve adds no identity to a TCP stream, and every
peer appears to come from the same address, so the relay authenticates the
agent by its approved key, and the tailnet policy is the only network-level
control. Grant the relay port to the agent machines only.

**Publishing the relay through Tailscale Services has not been tested.** Use
[the sidecar layout](#10-the-sidecar-layout-for-relay-targets), which
publishes it as a Serve TCP forward, if you have relay targets.

## 3. 1Password

[Local files](local-backend.md) can replace this section and the next, at a real
cost: a compromised host gets every secret. 1Password stays the recommendation.

Warden reads policy from [PostgreSQL](postgres.md) and credentials through
[1Password Connect][connect]. The legacy item examples below are for import.
Configure a private PostgreSQL socket mount, database role and pinned
catalog revision in every broker job before starting the service.

[connect]: https://developer.1password.com/docs/connect/

1. **Create a dedicated vault**, named `Warden` (or set `WARDEN_OP_VAULT`).
    Put nothing in it but warden's items. Everything in this vault is
    something warden may hand out on approval.

    ```sh
    op vault create Warden
    ```

2. **Create a Connect server with access to that vault only.** The command
    writes `1password-credentials.json` to the current directory: run it in
    a private directory (or a RAM disk), move the file to the host, and
    delete the local copy.

    ```sh
    op connect server create warden-connect --vaults Warden
    ```

3. **Issue a read-only token for that vault.** `,r` makes it read-only.
    warden never writes to 1Password.

    ```sh
    op connect token create warden-read --server warden-connect --vault Warden,r \
      | ssh root@<warden host> \
          'umask 077; sed "s/^/WARDEN_OP_CONNECT_TOKEN=/" >> /srv/warden/warden.env'
    ```

    The token is printed once. The command above writes it straight into
    warden's environment file on the host (mode 0600, in the directory
    prepared in [section 4](#4-1password-connect-hardened); create that
    first), so it is never on a command line or in your terminal's
    scrollback. Use any account on the host that can write the file without
    a password prompt (a prompt would read the token). Otherwise run the
    command alone, paste the token into the file with an editor, and clear
    the terminal.
    **Never reuse a token or a Connect server that serves other vaults or
    other applications**: a token that can read more than the `Warden`
    vault turns a warden compromise into a compromise of those secrets too.

4. **Create the SSH CA key.** It must be an unencrypted Ed25519 key in an
    SSH Key item tagged `warden:ssh-ca` (exactly one such item):

    ```sh
    op item create --vault Warden --category "SSH Key" \
      --title warden-ssh-ca --tags warden:ssh-ca --ssh-generate-key ed25519
    ```

    Its public key goes on every certificate target
    ([SSH targets](ssh-targets.md)). Get it from the item's `public key`
    field:

    ```sh
    op read "op://Warden/warden-ssh-ca/public key" > warden_ca.pub
    ssh-keygen -lf warden_ca.pub
    ```

    Note the fingerprint that the second command prints.

5. **Add one item per target and per API secret.** The tags, titles and
   field labels are exact; [1Password item conventions](1password-items.md)
   is the reference.

6. **Optional: create a commit signing key**, for
    [signing commits](threat-model.md#commit-signing). Its own key, used for nothing
    else (warden refuses the SSH CA key and any release signing key here), in an SSH Key item tagged `warden:commit-signing` (exactly one such item):

    ```sh
    op item create --vault Warden --category "SSH Key" \
      --title warden-commit-signing --tags warden:commit-signing --ssh-generate-key ed25519
    op read "op://Warden/warden-commit-signing/public key"
    ```

    Register the public key as a signing key on the account that commits: the owner's,
    or a machine account's. Commits then show as verified under that account, which is
    accurate only as far as it goes: warden signed them for an agent, and nobody reviewed
    them by that. Moving off a signing key on an agent's machine:

    1. Do the above, get a grant with `warden request signing` and run `warden setup git`
        on each agent machine, and check that a commit verifies.
    2. Delete the on-disk key and its copies on other devices, after checking that nothing
        else uses it.
    3. A key that also signs releases needs a replacement listed in `docs/release-signers`
        first. Keep the old public key listed, so that earlier tags still verify.

7. **Optional: add a GitHub App**, for [GitHub tokens for agents](github-app.md). Create
   one App per account. Put each owner login, App id, installation id and private key in its own
   item tagged `warden:github-app` ([the fields](1password-items.md#github-app)). `warden-server
   doctor` checks that it loads. A token is a credential the agent holds for an hour, and
   revoking does not recall it, so read
   [what that means](threat-model.md#github-tokens) first.

## 4. 1Password Connect, hardened

Connect runs as two containers, `connect-api` (which warden calls) and
`connect-sync` (which talks to 1Password). The defaults of the official
images run as root with a writable root filesystem. The settings below
remove that. Each was tested with the Connect 1.8 images.

- **Run as a dedicated, unused uid** (not the image's default, which may
  collide with a uid on the host).
- **Give that uid a passwd entry.** Connect refuses to use a data directory
  when its uid has no entry in `/etc/passwd` ("can't safely access … because
  it's not owned by the current user"), even when the directory is owned by
  that uid. Mount a small `passwd` and `group` file read-only over the
  image's.
- **Point `OP_SESSION` and `XDG_DATA_HOME` at explicit paths.** `OP_SESSION`
  is the credentials file; Connect keeps its data in
  `$XDG_DATA_HOME/.op/data`. With a read-only root filesystem the defaults
  are not writable.
- **Read-only root filesystem**, with a `tmpfs` on `/tmp`.
- **Drop all capabilities** and set `no-new-privileges`.
- **Set the bus explicitly.** `connect-api` and `connect-sync` find each
  other by broadcast, which needs `NET_BROADCAST`. With all capabilities
  dropped, that discovery fails, so set `OP_BUS_PORT` (the container's own
  bus port) and `OP_BUS_PEERS` (the other container's address and bus port)
  on both, with fixed addresses.
- **Its own network.** Connect's network holds Connect and warden, and
  nothing else. warden's listeners are not on it (see
  [Run warden](#5-run-warden)), so Connect can never reach them.
- **No published ports.** Only warden talks to `connect-api`.

Prepare the files on the host (`64001` is an example of an unused uid):

```sh
install -d -m 0750 /srv/warden
cd /srv/warden
install -d -o 64001 -g 64001 -m 0700 connect-data
install -o 64001 -g 64001 -m 0400 /path/to/1password-credentials.json .
printf '%s\n' 'root:x:0:0:root:/root:/sbin/nologin' \
  'op-connect:x:64001:64001:1Password Connect:/nonexistent:/sbin/nologin' > connect-passwd
printf '%s\n' 'root:x:0:' 'op-connect:x:64001:' > connect-group
chmod 0644 connect-passwd connect-group
```

The Compose services (part of the file in [Run warden](#5-run-warden)):

```yaml
  connect-api:
    image: 1password/connect-api:<version>@sha256:<digest>
    restart: unless-stopped
    user: "64001:64001"
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      OP_SESSION: /op-creds/1password-credentials.json
      XDG_DATA_HOME: /op-data
      OP_BUS_PORT: "11220"
      OP_BUS_PEERS: "172.31.251.12:11221"
    volumes:
      - ./connect-passwd:/etc/passwd:ro
      - ./connect-group:/etc/group:ro
      - ./1password-credentials.json:/op-creds/1password-credentials.json:ro
      - ./connect-data:/op-data
    networks:
      connect:
        ipv4_address: 172.31.251.11

  connect-sync:
    image: 1password/connect-sync:<version>@sha256:<digest>
    restart: unless-stopped
    user: "64001:64001"
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      OP_SESSION: /op-creds/1password-credentials.json
      XDG_DATA_HOME: /op-data
      OP_BUS_PORT: "11221"
      OP_BUS_PEERS: "172.31.251.11:11220"
    volumes:
      - ./connect-passwd:/etc/passwd:ro
      - ./connect-group:/etc/group:ro
      - ./1password-credentials.json:/op-creds/1password-credentials.json:ro
      - ./connect-data:/op-data
    networks:
      connect:
        ipv4_address: 172.31.251.12
```

Pin both images by digest, and upgrade them together. After the first start,
`docker compose logs connect-api connect-sync` should show the two finding
each other over the bus and the first sync completing.

**Lock Connect's egress to 1Password.** Connect only needs HTTPS to your
account's 1Password servers. The hosts observed so far are
`<account>.1password.com` and `b5n.1password.com`; **observe and verify
yours** before you rely on that list. An IP firewall cannot pin a name, so
use an egress proxy that checks the TLS server name (SNI), or a DNS
allowlist. When you observe the traffic through a proxy or relay, note that
many log a connection only when it closes: also list the connections that
are open (`ss -tnp`, `conntrack -L`) before you trust an observed list.

## 5. Run warden

The image is published for `linux/amd64` and `linux/arm64` as
`ghcr.io/caldrin-dev/warden:<version>`, with a build provenance attestation.
Images through 0.22.0 remain under `ghcr.io/pecheriere/warden`. Use the
original publisher when verifying those images.
Verify it, and pin the digest you verified:

```sh
gh attestation verify oci://ghcr.io/caldrin-dev/warden:0.30.0 --owner caldrin-dev
docker buildx imagetools inspect ghcr.io/caldrin-dev/warden:0.30.0
```

The second command prints the digest.

Releases after v0.8.1 also list the digest in a manifest the maintainer signs:
see [Verifying a release](verifying-releases.md).

You can also build it from this repository:
`docker buildx build -t warden:dev --load .`.

The image runs as uid 65532, has no shell, and writes only to `/data`, which it
ships with mode 0700 and owned by that user. What `/data` is at runtime depends
on how it is mounted:

- **A new named or anonymous volume** takes the owner and mode from the image.
- **A bind mount** keeps the owner and mode of the host's directory. If the
  directory does not exist, Docker creates it owned by root, and warden cannot
  start: create it first, as [the steps below](#the-compose-file) do.

warden keeps its files private to its user, whichever you use, and corrects
`/data` itself at start when it holds nothing but warden's files.
[The data directory](configuration.md#the-data-directory) has the rules. Tools that
read these files must run as warden's user or as root. Run doctor inside the
container: Docker Desktop's file sharing can show a bind-mounted directory with one
mode on the host and another in the container, and the container's is what warden
sees.

### Networks

warden joins two networks:

- **`front`**: warden alone (and a reverse proxy, if you use one). Its
  listeners bind to warden's fixed address on this network, and the host's
  Tailscale Serve proxies to that address. No port is published.
- **`connect`**: warden and Connect. warden reaches `connect-api` here.
  warden's listeners are not bound on this network.

Docker does not route between two bridge networks, so Connect cannot reach
`front`. (A container that can add routes or craft packets could still
send to warden's `front` address through warden's `connect` interface;
dropping `NET_ADMIN` and `NET_RAW`, as `cap_drop: [ALL]` does, prevents
that.)

### The Compose file

`/srv/warden/compose.yaml`, with the two Connect services from the previous
section:

```yaml
name: warden

services:
  warden:
    image: ghcr.io/caldrin-dev/warden:0.30.0@sha256:<digest>
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    # On shutdown warden finishes requests, notifications and calls under way for up to
    # 10 s, then needs up to 4 s more to write its audit log and exit.
    stop_grace_period: 15s
    environment:
      PGHOST: /run/postgresql
      PGDATABASE: warden
      PGUSER: warden_runtime
      WARDEN_CATALOG_REVISION: "<approved digest>"
      WARDEN_DB_PATH: /data/warden.marker
      WARDEN_AUDIT_PATH: /data/audit.jsonl
      WARDEN_AUDIENCE_PATH: /data/audience
      WARDEN_API_LISTEN: 172.31.250.10:8080
      WARDEN_APPROVAL_LISTEN: 172.31.250.10:8081
      WARDEN_PUBLIC_URL: https://warden.example.ts.net
      WARDEN_OWNER_LOGIN: owner@example.com
      WARDEN_OP_CONNECT_URL: http://172.31.251.11:8080
      WARDEN_OP_VAULT: Warden
      WARDEN_NOTIFY: homeassistant,ntfy
    # WARDEN_OP_CONNECT_TOKEN and the WARDEN_NOTIFY_* settings (mode 0600).
    env_file: ./warden.env
    volumes:
      - ./data:/data
      - /run/warden-postgresql:/run/postgresql:ro
    networks:
      front:
        ipv4_address: 172.31.250.10
        gw_priority: 100   # leave by "front" (Engine 28, Compose 2.33 or later)
      connect:
        ipv4_address: 172.31.251.10
    healthcheck:
      test: ["CMD", "/warden-server", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3

  # connect-api and connect-sync: see section 4.

networks:
  front:
    driver_opts:
      com.docker.network.bridge.name: br-warden
    ipam:
      config: [{subnet: 172.31.250.0/24}]
  connect:
    driver_opts:
      com.docker.network.bridge.name: br-warden-op
    ipam:
      config: [{subnet: 172.31.251.0/24}]
```

The addresses are examples: pick subnets that are free on your host.

**1. Prepare the data directory:**

```sh
cd /srv/warden
install -d -o 65532 -g 65532 -m 0700 data
```

**2. Complete `warden.env`**, which holds the secrets. It already has the
Connect token from [section 3](#3-1password); add the notification settings
from your secret manager, and keep the file mode 0600, owned by root:

```sh
WARDEN_OP_CONNECT_TOKEN=<written there in section 3>
WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL=https://ha.example.com/api/webhook/<id>
WARDEN_NOTIFY_NTFY_URL=https://ntfy.example.com/warden-<random>
```

Plain `http` in these URLs and in `WARDEN_OP_CONNECT_URL` is accepted only
[to a local or private host](configuration.md#plain-http); warden refuses to start
on any other.

Every variable is described in [Configuration](configuration.md).

About secrets on disk: Connect needs its credentials file on disk anyway,
so a root-only environment file next to it adds no new kind of exposure.
But anyone in the `docker` group can read the container's environment
(`docker inspect`), including the Connect token and the webhook URL: treat
`docker` group membership on this host as root.

**3. Start the stack:**

```sh
cd /srv/warden
docker compose config -q && docker compose up -d
```

The image has no `HEALTHCHECK` of its own (it has no shell): the Compose
file runs `/warden-server healthcheck`, which requests `/healthz` on
`WARDEN_API_LISTEN` and exits 0 when healthy.

### Relay targets

This layout leaves `WARDEN_RELAY_PUBLIC_ADDR` unset, so requests for relay
targets are refused. For relay targets, use
[the sidecar layout](#10-the-sidecar-layout-for-relay-targets).

## 6. Network rules

| Component | Inbound | Outbound |
|-----------|---------|----------|
| warden | Only from Tailscale Serve (or the reverse proxy Serve targets), to the listeners on `front`. | `connect-api`; the notification endpoints (Home Assistant, ntfy); the origins of your API secrets; the addresses of your relay targets; `api.github.com` on 443 if you set up [GitHub tokens](github-app.md), and with it `uploads.github.com` on 443 if you set up [releases](github-app.md#the-release-app). Nothing else. |
| connect-api | From warden, on `connect`; from `connect-sync` on its bus port. | `connect-sync` (the bus); your 1Password servers on 443. |
| connect-sync | From `connect-api` on its bus port. | `connect-api` (the bus); your 1Password servers on 443. |

- **No published ports**, on any of the three containers (`docker port
  <container>` prints nothing).
- **No listener on `0.0.0.0`.** Bind warden's listeners to its `front`
  address (or to loopback in the sidecar layout).
- **No other host-local access.** Nothing else on the host may connect to
  the listeners (see
  [who can reach the listeners](#who-can-reach-the-listeners)).
- **Certificate targets need no warden egress.** The agent connects to
  them directly with its certificate.

### Lock warden's egress

`front` is an ordinary bridge with the default route, so out of the box
warden can reach anything. Limit it with rules in Docker's `DOCKER-USER`
chain for the `br-warden` bridge, which sees every connection warden opens
to the outside (its traffic to Connect stays on `br-warden-op` and is not
affected). warden calls its upstreams directly and does not use an HTTP
proxy, so filter by address:

`/usr/local/sbin/warden-firewall`, mode 0755. It can be run again at any
time: it empties and refills its own chain, and adds each jump only once.
It also holds the local-access rule of
[Who can reach the listeners](#who-can-reach-the-listeners), if you use it.

```sh
#!/bin/sh
set -eu

# Docker keeps an existing DOCKER-USER chain, so create it before Docker
# starts if it does not exist yet.
iptables -N DOCKER-USER 2>/dev/null || true

# warden's egress: only what it needs.
iptables -N WARDEN-EGRESS 2>/dev/null || iptables -F WARDEN-EGRESS
iptables -A WARDEN-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A WARDEN-EGRESS -p tcp -d <home assistant address> --dport 443 -j RETURN
iptables -A WARDEN-EGRESS -p tcp -d <ntfy server address> --dport 443 -j RETURN
iptables -A WARDEN-EGRESS -p tcp -d <API secret origin address> --dport 443 -j RETURN
iptables -A WARDEN-EGRESS -p tcp -d <relay target address> --dport 22 -j RETURN
# Only with GitHub tokens: one line per range of api.github.com (below).
iptables -A WARDEN-EGRESS -p tcp -d <api.github.com range> --dport 443 -j RETURN
iptables -A WARDEN-EGRESS -j REJECT
iptables -C DOCKER-USER -i br-warden -j WARDEN-EGRESS 2>/dev/null \
  || iptables -I DOCKER-USER -i br-warden -j WARDEN-EGRESS

# Optional: only root (tailscaled) may connect to the listeners.
iptables -C OUTPUT -d 172.31.250.0/24 -p tcp -m multiport --dports 8080,8081 \
    -m owner ! --uid-owner 0 -j REJECT 2>/dev/null \
  || iptables -I OUTPUT -d 172.31.250.0/24 -p tcp -m multiport --dports 8080,8081 \
    -m owner ! --uid-owner 0 -j REJECT
```

Load it at boot **before Docker starts any container**, and make Docker
depend on it, so that a failure keeps the containers down rather than
running them with open egress.
`/etc/systemd/system/warden-firewall.service`:

```ini
[Unit]
Description=warden firewall rules
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/warden-firewall

[Install]
WantedBy=multi-user.target
RequiredBy=docker.service
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now warden-firewall.service
```

`RequiredBy=docker.service` makes `docker.service` require this unit when
it is enabled: if the rules fail to load, Docker does not start. Run the
script again (or `systemctl restart warden-firewall`) after you edit it.

- One line per notification endpoint, API secret origin and relay target,
  with the port it uses, and for [GitHub tokens](github-app.md) one per range
  that GitHub publishes for its API (the `api` list of
  `https://api.github.com/meta`). Without them every mint fails with
  `503` "GitHub could not issue a token", and the broker logs "GitHub could not
  be reached". GitHub changes those ranges. warden's GitHub client uses no
  HTTP proxy, so the alternative is a transparent relay that passes TLS
  through and allows `api.github.com` by its server name (SNI).
  [Releases](github-app.md#the-release-app) also need `uploads.github.com`, where the broker
  attaches the manifest to the draft release. Allow its addresses too (resolve them, or
  use the relay by name). Without them the manifest step fails with `409` "GitHub could
  not complete the step, and the step is used". Name resolution needs no rule: Docker's embedded
  DNS resolver answers inside the container and queries upstream from the
  host.
- An address rule pins an IP, not a name. If an origin's addresses change
  (a CDN, for example), allow its published ranges, or reach it through a
  fixed address.
- The Compose networks are IPv4 only. If you enable IPv6 on them, add the
  same rules with `ip6tables`.
- **Tailnet addresses are not covered.** tailscaled installs its own
  `ts-forward` chain in `FORWARD`, which accepts traffic leaving through
  `tailscale0`, and it may come before Docker's jump to `DOCKER-USER`
  (check the order with `iptables -L FORWARD -v --line-numbers` and
  `iptables -L ts-forward -v`). So warden's connections to tailnet
  addresses (for example Home Assistant over the tailnet) may bypass
  `WARDEN-EGRESS`. There, the tailnet policy is the control: give
  `tag:warden-host` outgoing grants only to the notifier and API hosts it
  needs, and nothing else.
- Lock Connect's egress as described in
  [section 4](#4-1password-connect-hardened).

### Check the rules

From throwaway containers in the same network namespaces (warden's image
has no shell or HTTP client). Both commands must fail: the first shows that
warden's listeners are not reachable from Connect's network, the second that warden
cannot reach an address you did not allow.

```sh
docker run --rm --network warden_connect curlimages/curl:<version> \
  -sS -m 5 http://172.31.250.10:8080/healthz
docker run --rm --network container:warden-warden-1 curlimages/curl:<version> \
  -sS -m 5 -o /dev/null https://www.example.org/
```

And from **another machine on the LAN**, with a route to the container
network through the warden host (this must fail; it succeeds on Docker
Engine versions before 28):

```sh
sudo ip route add 172.31.250.0/24 via <warden host LAN address>
curl -sS -m 5 http://172.31.250.10:8080/healthz
sudo ip route del 172.31.250.0/24
```

## 7. Notifications

warden notifies the owner of each request through the channels listed in
`WARDEN_NOTIFY`, in order, falling back to the next on failure. A common
setup is a Home Assistant webhook automation with ntfy as the fallback.

If warden reaches Home Assistant over the tailnet, do **not** use
`local_only: true` on the webhook trigger: Home Assistant does not count a
tailnet address as local and refuses the call. The webhook id is then the
secret, so make it long and random. Details and the automation are in
[Notifications](notifications.md).

## 8. First start

Optional [native controllers](native-controller.md) need the owner login
from private Serve ingress on the agent listener. Keep that listener
unreachable directly. Provision the controller credential separately from
any enrolled agent. Leave the controller unconfigured until its launcher,
repository IDs, restricted target accounts and shutdown paths are verified.

Run these on the warden host, in `/srv/warden`.

Check the setup at any step with
[`warden-server doctor`](configuration.md#checking-a-setup). It changes nothing,
and says what to fix and what it could not check, such as Funnel:

```sh
docker compose exec warden /warden-server doctor
docker compose exec warden /warden-server doctor --send-test-notification
docker compose exec warden /warden-server doctor --check-github
```

With `--send-test-notification`, it also sends a test message through every
channel, to the owner's phone. With `--check-github`, it also asks GitHub whether
it accepts the Apps and whether the release repositories are set up. It only reads
there.

It exits 1 when a check failed, and otherwise 0. Exit 0 does not mean
everything was checked: do the items its summary lists by hand. With `--strict`
those items make it exit 7. On an agent machine,
[`warden doctor`](configuration.md#checking-an-agent-machine) does the same.

1. **Enroll the owner's passkey**, on the phone:

    ```sh
    cd /srv/warden
    docker compose exec warden /warden-server enroll
    ```

    It prints a one-time code (valid for 10 minutes, single use) and the URL
    of the enrollment page, `https://warden.example.ts.net/enroll`. Open it on
    the phone, enter the code and create the passkey. You can enroll more
    than one; list and remove them with `warden-server passkey list` and
    `warden-server passkey remove <id>`.

2. **Set up each SSH target**, as described in [SSH targets](ssh-targets.md).

3. **Enroll each agent**, as described in [Agent usage](agent-usage.md). For a
    key-signed agent, paste the public key line (the content of its `.pub` file)
    that the agent machine's user sent you:

    ```sh
    docker compose exec warden /warden-server agent add build-agent \
      --server https://warden-api.example.ts.net \
      --public-key 'ssh-ed25519 AAAA… build-agent'
    ```

    Or enroll a bearer-key agent; the key is printed once:

    ```sh
    docker compose exec warden /warden-server agent add build-agent \
      --server https://warden-api.example.ts.net
    ```

    Each prints what to run on the agent's machine. Then give the agent
    [its instructions](agent-instructions.md).

4. **Make a test request** from the agent machine, choose its duration and approve it on the phone,
    and check the audit log:

    ```sh
    docker compose exec warden /warden-server audit verify
    ```

## 9. Backups and upgrades

### What to back up

Everything warden keeps is in `/data` (`./data` on the host):

| File | Holds | If lost |
|------|-------|---------|
| PostgreSQL and deployment marker | Broker state and credential catalog | Restore with the matching volume and approved revision. |
| `audit.jsonl` | The hash-chained audit log | The history is gone. |
| `audience` | The broker's audience id | Key-signed agents must log in again with the new one. |
| `relay_host_ed25519` | The relay's SSH host key | Agents see a new relay host key (they get it with each grant). |

Stop the broker and administrative writers. Copy the volume and make a
consistent PostgreSQL backup in private storage before restarting.

```sh
docker compose stop warden
pg_dump --format=custom --file=/backup/warden.pg
rsync -a --delete ./data/ /backup/warden-data/
docker compose start warden
```

warden usually stops within a few seconds. It lets requests in flight,
notifications being sent and calls whose agent has left finish for up to 10 s in
all (a controller's operation is dropped once the controller has left). It then
takes up to 2 s to write the refusals it had only counted and any audit entry
under way, closes the database (12.5 s after the stop began at the latest), and gives up
to 2 s to a system call that is stuck, such as the lookup of a name. Keep the 15 s
of `stop_grace_period`: a shorter one can cut this. Also ship the audit log somewhere the warden host cannot modify:
the hash chain detects edits, but whoever can rewrite the whole file can
rewrite the chain too.

The Connect data directory (`connect-data`) is a cache that Connect
rebuilds; the credentials file can be reissued with
`op connect server create`. Back up neither with warden's data.

### Archive the audit log

warden never rotates `audit.jsonl`, and refuses a log that was moved,
emptied or cut, also after a restart, so **keep `logrotate` and similar tools away from
it**, `copytruncate` included. To start a new file, stop warden first, and check the log
once nothing adds to it any more:

```sh
docker compose stop warden
docker compose run --rm warden audit verify
sudo mv ./data/audit.jsonl /backup/audit-2026-01-31.jsonl
docker compose run --rm warden audit accept
docker compose run --rm warden audit accept --last-entry <number>
docker compose start warden
```

Note the number of entries that `audit verify` prints. The first `audit accept` shows the
last entry and changes nothing. The number is the one `audit verify` counted: if it is
not, stop and find out why. One case is normal: after a crash between the write to the
log and the write to the database, the log is one entry ahead. Then put the file back,
start and stop warden once, which brings them level, and begin again.

`audit accept` creates the new file, whose chain starts again at entry 1. That entry,
`audit_log_accepted`, holds the number and hash of the archive's last entry. Keep the
archives somewhere the warden host cannot modify.

Mount the data directory into the container, as this guide does, not `audit.jsonl` on its
own: a file mounted alone stays in the container when the host moves or replaces it. The
server then notices a file that was deleted or replaced, but not one that was only renamed.

### If the audit log was cut or replaced

The database keeps the number and hash of the last entry in the log. The server and the
`warden-server` commands that write to the log check, when they open it and before each
entry they add, that it holds that entry. A running server also checks that the file at
`WARDEN_AUDIT_PATH` is still the one it opened.
If not, it adds nothing. No request can be created or approved, and no proxied call or
relay session can start; [revoking still works](threat-model.md#what-the-audit-log-can-miss),
also with `warden-server agent revoke`, and its entries wait in the database. The grants
page then warns that entries are not in the log. The server's log has
an error, `the audit log does not follow the last entry known here`, with the reason and
that entry's number in `last_entry`. A server that is restarted does not start, and says
which entry is missing.

warden sends you a notification when this begins, within about 15 s, and once a day while it
lasts, also from a server that does not start. `warden-server doctor` fails `audit.log` and says
why. If the server does not start, run it with `docker compose run --rm warden doctor`.

A running server rereads only the last entry it knows and what follows it. An earlier entry
that was edited in place is found at the next start, or by `warden-server audit verify` or
`warden-server doctor`, which read the whole log. Run one of them from time to time.

**Do not run `audit accept` to clear it** before you know what happened: it gives up what
is missing. Instead:

1. Save the server's log, which has every entry it wrote, and a copy of the file as it is
   now. If the file was moved, save that one too.
2. Find what changed it: a rotation tool, a restored backup, a person. If you just went back to an
   older version of warden and the reason is a line that `is malformed`, that version cannot read
   what the later one wrote: restore the log
   [from the same backup as the database](upgrading.md#audit-entries). If nothing explains
   it, treat the host as compromised: whoever can write this file can also read warden's
   database.
3. Stop warden and put the whole log back: the file that was moved, or the copy that was
    shipped off the host. A restored copy must belong to warden's user, 65532 in the image,
    and be private to it:

    ```sh
    sudo chown 65532:65532 ./data/audit.jsonl
    sudo chmod 0600 ./data/audit.jsonl
    ```

4. `docker compose run --rm warden audit verify` must pass: it checks the chain and that the
   log holds the last entry the database knows.
5. Start warden. It writes the entries that waited in the database, with a note that they
   are late.

If no whole copy is left, keep these together, off the host: the damaged file, the server's
log, the number in `last_entry` and the date. The server's log is then the only place that
has the missing entries. Then move the damaged file away and accept a new log, as in
[Archive the audit log](#archive-the-audit-log).

### If the audit log cannot be written

A full disk, a disk that no longer answers, a file that another program keeps locked, or
wrong permissions stop the same things as a log that was cut, but say nothing of what the log
holds. warden notifies you once this has lasted 5 minutes, and once a day while it lasts. A
server that does not start because of it does the same, counting from its first failed start,
so something must restart it, as `restart: unless-stopped` does. warden finds a full disk
only when it has something to write.

1. Read the server's log, which has the reason, and run `warden-server doctor`.
2. Repair the cause: free some space, stop the program that holds the lock, or give the file
   back to warden's user with mode 0600.
3. Restart warden. After a failed write it adds nothing until then. It repairs an entry that
   was cut short by the failure, records that, and writes the entries that waited in the
   database.

If the database cannot be written either, a server that does not start cannot remember since when
the trouble lasts, or that it told you. It then stays up, for 5 minutes until it tells you and up
to an hour after that, so that its own exits do not notify you each time. Its log says so. It
tries the log again every 15 s and starts by itself once the log opens and the database can be
written too, so repair both; you need not restart it. If you do stop it, that takes effect at
once.

A server that waits for its log serves nothing, and answers no health check. `docker ps` shows
the container as running and then unhealthy, and systemd shows the service as `active`, although
warden has not started. Docker and systemd leave it alone. A tool that restarts whatever fails
its health check cuts the wait short, and each start can then notify you again: have it wait
longer than an hour, or only alert you.

### If the database cannot be opened

A full disk, a damaged file, a file that another program keeps locked or wrong permissions can keep
warden from opening its database. It then does not start and nothing works, revoking included. It
stays up and tries again every 15 s, notifies you once this has lasted 5 minutes and once a day
while it lasts, and starts by itself once the database opens. Its own exits would otherwise make
each restart notify you again. As with a server that waits for its log, `docker ps` shows the
container as running and then unhealthy.

With a volume that is not mounted or a wrong `WARDEN_DB_PATH`, warden waits in this way if it
cannot write to the database's directory, or if that directory is missing and is not also that of
the audience file. **If the directory is there and warden can write to it, a start creates a new,
empty database in it and serves**, without your agents, passkeys and grants. Then stop warden,
mount the volume or correct the path, and start it.

1. Read the server's log, which has the reason.
2. Repair the cause: free some space, stop the program that holds the lock, mount the volume, correct
   the path, or give the file back to warden's user with mode 0600, with those next to it whose names
   end in `-wal` and `-shm`.
3. If the log says `file is not a database` or `database disk image is malformed`, stop warden, keep
   a copy of `/data` and [restore a backup](#restoring-an-older-backup). Do not put a file in place
   while warden is up: it could open one that is only half copied.

Only the first try of a start creates a database. If the file is missing or empty later, warden waits
for it, and the log says `there is no database at`. **Do not restart warden then unless you want a new,
empty database**, without your agents, passkeys and grants. No other `warden-server` command creates
one: those that list or change agents, delegates or passkeys, `enroll` and `audit accept` fail with
`there is no database at`. On a first installation whose disk was full, restart warden once there is
room.

These end the server at once, without a notification, because waiting does not help:

- a database that a later version of warden has migrated: the log says so. Run that version, or
  [restore the whole data directory](#restoring-an-older-backup) from the backup made before the
  upgrade;
- a database that cannot be migrated: the log says `applying database migrations`;
- a `WARDEN_DB_PATH` that is a symbolic link, a directory or anything else that is not a file;
- a directory that others can write to or that belongs to someone else, and a missing directory if it
  is also that of the audience file, as `/data` is by default. warden checks this before each try.
  A warning about the data directory that does not stop it is logged once, and again only when it
  changes.

### If the server says the database was damaged

Before it serves anyone, the server checks that what every live grant and every pending request
allows is stored as JSON. If one is not, it does not start, and the error names that grant or
request: `what grant <id> allows is not JSON`. Only warden writes these, so the disk, or
something else that can write the database, changed it, and more of it can be wrong.

1. Stop warden and keep a copy of `/data` as it is now. If nothing explains the damage, treat
   the host as compromised.
2. Restore the database and the audit log [from a backup](#restoring-an-older-backup). A
   restored database can hold a grant that you have since revoked: check **Access**.
3. Without a backup, end what the damaged entry belongs to: the error gives the command,
   `docker compose run --rm warden agent revoke <agent>`. It ends everything that agent holds,
   and the agent must be enrolled again. If the error gives no command, the agent's name is
   damaged too, and only a backup helps.
4. Start warden. It names the next damaged entry, if there is one.

It does not start with an automatic approval rule that cannot be read either: `automatic approval
rule <id> cannot be read`. The same steps apply. Once its agent is revoked, the rule no longer stops
the start, and you can remove it under **Automatic approvals**.

While the server runs, **Access**, **Pending**, **Automatic approvals** and **History** show an
entry that cannot be read as **Unreadable**, with its id if that can be read, and the server's log
names it too. You can revoke such a grant, deny such a request and remove such a rule there. If
the id of a grant or request is damaged as well, the page says how else to end it. While a rule or
the list of agents cannot be read, **Automatic approvals** lets you pause and remove rules but not
add or change them. The approval page of a request can still add one with **Always approve**.

An agent's own lists leave out an entry that cannot be read, and give an error if none can be.
While a live grant of an agent cannot be read, that agent gets no GitHub token, commit signature or
release step, and you cannot approve one of these for it. Revoke the grant on **Access** to end
that. You can still deny its requests, on **Pending** or on their approval pages. Other agents are
not affected. With a
[GitHub permission file](github-app.md#file-managed-approvals), a rule that cannot be read stops the
GitHub tokens of every agent until you remove it.

### Restoring an older backup

Restore the database and the audit log from the same backup. A database older than the log
is accepted, because the log still holds the entry it knows. A log older than the database
is refused, as above. So is the current log if the database is from before the log was last
archived. `audit accept` then names the last entry known when that backup was made: check
that the archive holds an entry with that number and hash, then accept it.

### Upgrades

For [file-managed GitHub approvals](github-app.md#file-managed-approvals),
bind a dedicated directory read-only into the container, for example
`./rules:/etc/warden/rules:ro`. Set `WARDEN_GITHUB_RULES_FILE` to
`/etc/warden/rules/github.toml`. Keep the directory operator-owned and
readable by the broker user. Mounting the directory lets atomic file
replacements reach the running container.

Keep `WARDEN_GITHUB_REQUEST_ALL` unset to retain existing agent App limits.
Set it to `1` only when agents may ask for all read and write levels held
by the App and installation, including new ones. Admin requires an
explicit item extra. Review the [installation rule risks](github-app.md#installation-rules)
before authorizing any broad rule. The picker uses the same
`api.github.com` destination for its public references. Allow room for
a 2 MiB permission matrix and a 32 MiB schema. Incomplete public data
limits which levels the broker can verify.

Back up and restore automatic approval rules together with the broker database.
After a restore, review **Access** before reconnecting agents. An older
backup can restore rules the owner has since removed.
After migrating an existing database to migration 0014, the owner can set rules
from the approval listener using the enrolled passkey. See
[Automatic approvals](github-app.md#automatic-approvals).

Schema migrations run at the first start of a new version and are
**one-way**: an older warden cannot open a database that a newer one has
migrated. So for every upgrade:

1. Read the [changelog](../CHANGELOG.md) for breaking changes and upgrade
   notes.
2. Verify the new image's attestation and note its digest:

    ```sh
    gh attestation verify oci://ghcr.io/caldrin-dev/warden:<version> --owner caldrin-dev
    ```

3. Stop warden, back up `/data` to a directory of its own, and leave warden stopped. A routine
   backup into the same directory would replace the data that the old version can read:

    ```sh
    docker compose stop warden
    sudo install -d -m 0700 /backup/warden-before-<new version>
    sudo rsync -a --delete ./data/ /backup/warden-before-<new version>/
    ```

4. Pin the new digest in `compose.yaml`, run the new version's doctor with
   `docker compose run --rm warden doctor`, and then run `docker compose up -d`.
   The listener checks fail while warden is stopped.
   [Upgrading](upgrading.md#1password-items-and-signing-keys) says what else to read.
5. To roll back, stop warden, copy the current `audit.jsonl` somewhere else, restore the whole of
   `/data`, pin the previous image and run `docker compose up -d`. Never start the previous image on
   a migrated database. `--delete` also removes the newer files that are not in the backup:

    ```sh
    sudo rsync -a --delete /backup/warden-before-<new version>/ ./data/
    ```

Do not let an automatic image updater upgrade warden: it would migrate the
database without a backup.

Upgrade the broker before the agents' `warden` CLIs when a release says so.

## 10. The sidecar layout, for relay targets

In this layout a Tailscale container is a dedicated tailnet node for warden
(here named `warden`, tagged `tag:warden`). warden runs in that container's
network namespace, so its listeners stay on loopback: only that node's
Serve can reach them, not other processes on the host. It publishes the
approval UI, the agent API and the SSH relay as three ports of the node.
Everything else in this guide (1Password, Connect, backups) is the same.

The Tailscale container settings below (`TS_*`) follow Tailscale's
documentation for its container image. This Compose file has not been run
end to end in exactly this form: check `tailscale serve status` and a test
request after the first start.

### The tailnet policy

```jsonc
{
  "hosts": {
    "owner-phone":   "<tailnet IP of the owner's phone>",
    "agent-machine": "<tailnet IP of the agent machine>",
  },
  "tagOwners": {
    "tag:warden": ["autogroup:admin"],
  },
  "grants": [
    // The approval UI (443) to the owner's phone only.
    {"src": ["owner-phone"],   "dst": ["tag:warden"], "ip": ["tcp:443"]},
    // The agent API (8443) and the SSH relay (2222) to the agent machines.
    {"src": ["agent-machine"], "dst": ["tag:warden"], "ip": ["tcp:8443", "tcp:2222"]},
  ],
  "tests": [
    {"src": "owner-phone",   "accept": ["tag:warden:443"],
                             "deny":   ["tag:warden:8443", "tag:warden:2222"]},
    {"src": "agent-machine", "accept": ["tag:warden:8443", "tag:warden:2222"],
                             "deny":   ["tag:warden:443"]},
  ],
}
```

As with Services: remove or narrow the default allow-all grant, and give
`tag:warden` no `funnel` node attribute. MagicDNS and HTTPS certificates
must be enabled for the tailnet.

### The auth key

In the admin console, generate an auth key that is **tagged** `tag:warden`,
**pre-approved**, **not reusable** and **not ephemeral** (the node keeps its
identity in its state directory). Write it to `/srv/warden/ts-authkey`, mode
0600.

Keep the file, the `secrets` entry and `TS_AUTHKEY` in place after the
first login. With `TS_AUTH_ONCE: "true"`, the container logs in with the
key only when its state directory holds no identity yet; on later starts it
reuses the stored identity and does not use the key. Removing the file
while `TS_AUTHKEY` still points at it may stop the container from starting.
The key is single-use and then spent, so leaving it on disk gives nothing
away. (`TS_AUTHKEY: file:…` reads the key from that path, as `tailscale up
--auth-key=file:…` does.) This follows Tailscale's container documentation
and has not been tested with warden.

### Serve configuration

`/srv/warden/serve.json`, applied by the container at every start, so the
configuration survives restarts. `${TS_CERT_DOMAIN}` is replaced with the
node's name (`warden.example.ts.net`):

```json
{
  "TCP": {
    "443":  {"HTTPS": true},
    "8443": {"HTTPS": true},
    "2222": {"TCPForward": "127.0.0.1:2222"}
  },
  "Web": {
    "${TS_CERT_DOMAIN}:443":  {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8081"}}},
    "${TS_CERT_DOMAIN}:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8080"}}}
  }
}
```

### The Compose file

The Connect services of [section 4](#4-1password-connect-hardened) stay as
they are. warden and the sidecar become:

```yaml
name: warden

services:
  tailscale:
    image: tailscale/tailscale:<version>@sha256:<digest>
    restart: unless-stopped
    hostname: warden
    environment:
      TS_AUTHKEY: file:/run/secrets/ts-authkey
      TS_AUTH_ONCE: "true"
      TS_EXTRA_ARGS: --advertise-tags=tag:warden
      TS_STATE_DIR: /var/lib/tailscale
      TS_SERVE_CONFIG: /config/serve.json
      TS_USERSPACE: "true"
    secrets: [ts-authkey]
    volumes:
      - ./tailscale-state:/var/lib/tailscale
      - ./serve.json:/config/serve.json:ro
    networks:
      front:
        ipv4_address: 172.31.250.10
        gw_priority: 100
      connect:
        ipv4_address: 172.31.251.10

  warden:
    image: ghcr.io/caldrin-dev/warden:0.30.0@sha256:<digest>
    restart: unless-stopped
    # warden's network is the sidecar's: no networks of its own, and the
    # listeners stay on their loopback defaults (127.0.0.1:8080, :8081,
    # and the relay on :2222).
    network_mode: service:tailscale
    depends_on: [tailscale]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    stop_grace_period: 15s
    environment:
      PGHOST: /run/postgresql
      PGDATABASE: warden
      PGUSER: warden_runtime
      WARDEN_CATALOG_REVISION: "<approved digest>"
      WARDEN_DB_PATH: /data/warden.marker
      WARDEN_AUDIT_PATH: /data/audit.jsonl
      WARDEN_AUDIENCE_PATH: /data/audience
      WARDEN_PUBLIC_URL: https://warden.example.ts.net
      WARDEN_OWNER_LOGIN: owner@example.com
      WARDEN_OP_CONNECT_URL: http://172.31.251.11:8080
      WARDEN_OP_VAULT: Warden
      WARDEN_NOTIFY: homeassistant,ntfy
      WARDEN_RELAY_PUBLIC_ADDR: warden.example.ts.net:2222
      WARDEN_RELAY_HOST_KEY_PATH: /data/relay_host_ed25519
    env_file: ./warden.env
    volumes:
      - ./data:/data
      - /run/warden-postgresql:/run/postgresql:ro
    healthcheck:
      test: ["CMD", "/warden-server", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3

  # connect-api and connect-sync: see section 4.

secrets:
  ts-authkey:
    file: ./ts-authkey

networks:
  front:
    driver_opts:
      com.docker.network.bridge.name: br-warden
    ipam:
      config: [{subnet: 172.31.250.0/24}]
  connect:
    driver_opts:
      com.docker.network.bridge.name: br-warden-op
    ipam:
      config: [{subnet: 172.31.251.0/24}]
```

Prepare and start:

```sh
cd /srv/warden
install -d -m 0700 tailscale-state
install -d -o 65532 -g 65532 -m 0700 data
docker compose config -q && docker compose up -d
docker compose exec tailscale tailscale serve status
```

The status lists the three ports. Then:

- `WARDEN_PUBLIC_URL` is `https://warden.example.ts.net` (the approval UI
  on 443), agents log in with `https://warden.example.ts.net:8443`, and the
  relay is at `warden.example.ts.net:2222`, which every relay grant tells
  the agent.
- The relay's host key is created on first use at
  `/data/relay_host_ed25519` and must stay on the data volume, so that it
  does not change between restarts. Agents receive it pinned in each grant.
- Each relay target needs its item in the vault (`mode` `relay`, its pinned
  `host_keys` and one credential): see
  [SSH targets](ssh-targets.md#relay-targets).
- In userspace mode (`TS_USERSPACE: "true"`, which needs no capabilities
  or `/dev/net/tun`), warden's own connections leave through `front`, not
  through the tailnet. If warden must reach a notifier, an API origin or a
  relay target **over the tailnet**, run the sidecar in kernel mode
  instead (`TS_USERSPACE: "false"`, with `cap_add: [NET_ADMIN]` and
  `devices: [/dev/net/tun]`).
- The egress rules of [section 6](#lock-wardens-egress) apply to
  `br-warden` here too, but that bridge now also carries the sidecar's own
  Tailscale traffic (to Tailscale's coordination and relay servers, and to
  peers directly over UDP). Allow that traffic, or the node goes offline;
  the rules can no longer tell warden's connections from tailscaled's.
- Further hardening of the Tailscale container (a read-only root
  filesystem, dropped capabilities) has not been tested with this setup.

## 11. Checklist

- [ ] Docker Engine is 28 or later and Compose 2.33 or later.
- [ ] The host is tagged `tag:warden-host` (or the sidecar `tag:warden`);
      the tailnet policy has the grants and the tests above, the default
      allow-all grant is removed or narrowed, and the tests pass.
- [ ] The approval UI is granted to the owner's phone only, never to an
      agent machine.
- [ ] Funnel is off: no `funnel` node attribute for warden's tag, and
      `tailscale funnel status` lists nothing.
- [ ] The host runs nothing untrusted and no container with host networking
      (Services layout).
- [ ] The `Warden` vault holds only warden's items; the Connect server and
      its token cover that vault only, and the token is read-only.
- [ ] Connect runs as a dedicated uid with a passwd entry, a read-only root
      filesystem, no capabilities, and an explicit bus.
- [ ] Connect is on its own network and cannot reach warden's listeners.
- [ ] Connect's egress is limited to your 1Password servers; warden's to
      Connect, the notifiers, the API origins and the relay targets.
- [ ] No container publishes a port; no listener binds to `0.0.0.0`; a LAN
      machine with a route to the container network cannot reach warden.
- [ ] The image is pinned by a digest whose attestation you verified.
- [ ] `/data` is backed up with warden stopped, and before every upgrade.
- [ ] The audit log is shipped somewhere the host cannot modify.
