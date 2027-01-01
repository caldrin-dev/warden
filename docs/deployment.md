# Deploying warden

For Cloudflare, allow outbound HTTPS from the broker to `api.cloudflare.com` and, for S3, the enrolled account's `r2.cloudflarestorage.com` subdomain. See [Cloudflare](cloudflare.md).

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

- **Blocking requests.** On a reverse proxy in front of the API, allow
  305 seconds for the upstream response on `POST /v1/launch/use`,
  `POST /v1/launch/cloudflare/use`, `POST /v1/launch/cloudflare/stream`
  and `POST /v1/launch/use/{operation}` only.
  Allow 7 MiB request envelopes on `POST /v1/launch/cloudflare/create` and
  `POST /v1/launch/cloudflare/use` for Cloudflare uploads.
  On the stream route alone allow 5,369,757,700 bytes (5 GiB plus 1 MiB
  and four framing bytes). Disable request buffering on that route.
  This covers the five-minute operation limit and leaves room for the
  [launcher deadline](agent-protocol.md#launcher-operations). Preserve
  the normal authentication checks and disable automatic retries: an
  approval is worth one use, so a second request is refused and hides
  what became of the first.
- **Git fetches and pushes of trusted apps.** The answer of `POST
  /v1/launch/use/{operation}` can be [a stream of
  git](launchers.md#fetching-with-git), so a reverse proxy in front of the
  API also needs, for that path:
  - **HTTP/1.1 to warden.** In HTTP/1.1 a cut answer lacks its last chunk.
    In HTTP/1.0 it looks like a whole one, so warden refuses both over
    it with `505` `http_version`. Some proxies use HTTP/1.0 unless told
    otherwise.
  - **No buffering of the response.** A proxy that collects the answer first
    takes the bytes in the place of the app: warden then counts as handed
    over what the app never got, and the app waits for all of it.
  - **A cut answer passed on as an abort.** When warden ends either before
    its last byte, the proxy has to break off its own answer too. A proxy
    that completes it hands the app part of an answer as a whole one.
  - **A request body of up to 16 MiB.**
  - **The 305 seconds also as the longest silence.** Warden holds back up to
    about 128 KiB of the answer to search it for its token, so the signs of
    life that git sends while it prepares an answer do not reach the proxy.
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

With a pinned catalog, remove an entry before you archive or delete its item, or the broker does not start
the next time: see [Removing from a pinned catalog](postgres.md#removing-from-a-pinned-catalog).

### Publish the issuer's files

Only for a service that trusts [warden's own issuer](1password-items.md#issuer). It
verifies what warden signs with two public files, at the issuer's URL:
`/.well-known/openid-configuration` and `/.well-known/jwks.json`. They hold no secret.
warden writes and checks them, and has no right to publish them.

**Whoever can change these files can pose as warden** to every service that trusts the issuer: they
add a key of their own and sign with it. That holds for the web host, its deploy pipeline and
the domain's DNS. So use a static host with nothing else on it, let nobody have standing write
access, no agent above all, and publish by hand.

1. With the issuer in the approved catalog, write the files. For a catalog that is pinned already,
   first [add the item to it](postgres.md#adding-to-a-pinned-catalog) with `stage-catalog --extend`, which
   keeps your grants and rules.

    ```sh
    warden-server issuer files <dir>
    ```

    In a container, `<dir>` must be a mounted directory that uid 65532 can write.
2. Publish the directory at the issuer's URL, which the command prints. Both files must be
   served over HTTPS with a publicly trusted certificate, as `application/json`, without a redirect
   or a login. Both are in `.well-known`, a dot directory, which some hosts and upload tools skip
   unless told otherwise.
3. Let warden reach that host on port 443, if you [lock its egress](#lock-wardens-egress), and run
   `warden-server doctor`. Its check `issuer.files` compares what is published with the item. Run it
   again from time to time: it also fails if someone added a key.

**To replace the key** without a gap:

1. Make a new RSA key, take its public half with
   `openssl rsa -in <new-key.pem> -pubout -out <new-public-key.pem>`, and write the files with it
   beside the current key: `warden-server issuer files <dir> --also <new-public-key.pem>`. In a
   container, mount that file too. Publish the files. Services may keep the old file for a while,
   often a day, so wait that long.
2. Replace the value of `jwt_key` in the item. warden signs with it from the next pass on. Run
   `warden-server doctor` at once, before any restart: a key that warden refuses stops the whole
   broker at its next start.
3. Write the files again, without `--also`, and publish them: the old key is no longer listed.

From step 1 until the files of step 3 are published, `issuer.files` fails, as two keys are listed.
After that it passes again.

If the key may have leaked, do not wait: replace it in the item, and publish the files with the new key alone
at once. Calls fail until each service reads the new file, and a service that keeps the old file
accepts the old key until then. Remove its trust in the issuer if that is too long.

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
gh attestation verify oci://ghcr.io/caldrin-dev/warden:0.47.1 --owner caldrin-dev
docker buildx imagetools inspect ghcr.io/caldrin-dev/warden:0.47.1
```

The second command prints the digest.

Releases after v0.8.1 also list the digest in a manifest the maintainer signs:
see [Verifying a release](verifying-releases.md).

You can also build it from this repository:
`docker buildx build -t warden:dev --load .`.

The image runs as uid 65532 and has no shell. The server writes no file: its state is in
PostgreSQL, so keep the root filesystem read-only and give it no data volume. Only
[`stage-catalog --export FILE`](postgres.md#catalog) writes one, for which you mount a directory. The image
declares none, and holds no file or directory that its user could write, not even `/tmp`.
The files warden reads, such as secrets, must be readable by that user.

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
    image: ghcr.io/caldrin-dev/warden:0.47.1@sha256:<digest>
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
      WARDEN_DEPLOYMENT: "<printed by init-database>"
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

**1. Create the database**, its roles and its grants as [the PostgreSQL
guide](postgres.md#isolation-and-provisioning) says. Its `init-database` step prints a
`WARDEN_DEPLOYMENT` line: put that value and the approved catalog digest in the Compose file.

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
| warden | Only from Tailscale Serve (or the reverse proxy Serve targets), to the listeners on `front`. | `connect-api`; the notification endpoints (Home Assistant, ntfy); the origins of your API secrets; the addresses of your relay targets; `api.github.com` on 443 if you set up [GitHub tokens](github-app.md), and with it `uploads.github.com` on 443 if you set up [releases](github-app.md#the-release-app); `api.tailscale.com` on 443 if you set up a [Tailscale target](1password-items.md#tailscale-target); if you set up an [AWS target](1password-items.md#aws-target), `sts.<region>.amazonaws.com` and the hosts of the services it calls, `<service>.<region>.amazonaws.com`, on 443, in the target's regions. Nothing else. |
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
# Only with an issuer: the host of its public files, which doctor reads.
iptables -A WARDEN-EGRESS -p tcp -d <issuer host address> --dport 443 -j RETURN
# Only with a Tailscale target: the addresses of api.tailscale.com.
iptables -A WARDEN-EGRESS -p tcp -d <api.tailscale.com address> --dport 443 -j RETURN
# Only with an AWS target: one line per range of STS and of its services, in its regions (below).
iptables -A WARDEN-EGRESS -p tcp -d <AWS range> --dport 443 -j RETURN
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
- For an [AWS target](aws.md), warden calls `sts.<region>.amazonaws.com` to log in and
  `<service>.<region>.amazonaws.com` for an operation. Their addresses change. AWS publishes its ranges by
  region in `https://ip-ranges.amazonaws.com/ip-ranges.json`, which also cover hosts of other AWS customers. A
  relay that allows these hosts by name is tighter.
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

| What | Holds | If lost |
|------|-------|---------|
| PostgreSQL, both schemas | Requests, grants, agents, passkeys, the audience, the credential catalog and the audit log | Everything is set up again, and the history is gone. |
| `WARDEN_DEPLOYMENT` | Which deployment the database holds. Not secret. | Its two halves are the state schema's name and `deployment` in that schema's `broker_identity`. |
| `WARDEN_CATALOG_REVISION` | The digest that you approved. Keep it away from the database: it shows a changed catalog. | Verify and approve the catalog again. |
| The relay's host key, in your secret store | The relay's identity | Make a new one. Agents must ask for relay access again. |
| The [receipt key](configuration.md#the-receipt-key), in your secret store, if you set one | What [approver devices](approver-devices.md) trust warden by | Make a new one. Then remove every approver device and enroll it again. |

One `pg_dump` holds state and history as they were at one moment, so warden can keep running.
Before an upgrade, stop the broker and administrative writers first, so that nothing is newer
than the backup. Use a role that can read both schemas, and private storage:

```sh
docker compose stop warden
pg_dump --format=custom --file=/backup/warden.pg
docker compose start warden
```

Before an upgrade, leave out the last line, which starts the old broker again. The backup holds goals, verifiers and history, and whoever can start a broker on a copy of it
gets the access it recorded, revoked since or not. Protect it like the database.

warden usually stops within a few seconds. It lets requests in flight,
notifications being sent and calls whose agent has left finish for up to 10 s in
all (a controller's operation is dropped once the controller has left). It then
takes up to 2 s to write the refusals it had only counted and any audit entry
under way, closes the database (12.5 s after the stop began at the latest), and gives up
to 2 s to a system call that is stuck, such as the lookup of a name. Keep the 15 s
of `stop_grace_period`: a shorter one can cut this. Also ship the audit log somewhere the warden host cannot modify:
the hash chain detects edits, but whoever can rewrite the whole table can
rewrite the chain too.

The Connect data directory (`connect-data`) is a cache that Connect
rebuilds; the credentials file can be reissued with
`op connect server create`. Back up neither with warden's data.

### Archive the audit log

The log is the PostgreSQL table `audit_entries`. warden never rotates or trims it. The
service role can only read it and add to it. To keep a copy off the host, export it:

```sh
docker compose exec -T warden /warden-server audit export > audit-2026-01-31.jsonl
docker compose exec warden /warden-server audit verify
```

The export verifies the chain as it writes. If it fails, the file is not the whole log.
`warden-server audit verify --from FILE` checks a copy without a database. Its last entry
and hash should match what `audit verify` printed at the time. Keep the copies somewhere
the warden host cannot modify.

### If the audit log was cut or replaced

The database keeps the number and hash of the last entry in `audit_head`. Before each
entry, the server and the `warden-server` commands check that the log ends with it. A
running server also checks this every 15 s. It verifies the whole chain when it starts and
once a day. `audit verify` and `doctor` also verify the whole chain.

A log that fails these checks is refused and takes no entry. The server still starts and
runs. No request can be created or approved, and no proxied call or relay session can
start. [Revoking still works](threat-model.md#what-the-audit-log-can-miss), also with
`warden-server agent revoke`, and its entries wait in the database. The grants page warns
that entries are not in the log. The server's log has the reason.

warden sends you a notification when this begins, and once a day while it lasts.
`warden-server doctor` fails `audit.log` and says why. An earlier entry that was edited in
place is found by the daily check, at a restart, or by `audit verify` or `doctor`.

**Do not run `audit accept` to clear it** before you know what happened: it gives up what
is missing. Instead:

1. Save the server's log, which has every entry it wrote. Back up the database as it is
   now, with `pg_dump`.
2. Find what changed it: a partial restore, a person, a script. If you went back to an
   older version of warden and the reason is a line that `is malformed`, that version
   cannot read what the later one wrote: restore the matching
   [database backup](upgrading.md#audit-entries). If nothing explains it, treat the
   database as compromised.
3. Find a whole copy of the log that holds the entry in `audit_head`: a file written by
   `audit export`, or one exported from a PostgreSQL backup restored elsewhere. Before you
   change the table, run `warden-server audit verify --from FILE` on it: it must pass, and
   the last entry it prints must have the number and hash in `audit_head`. An import
   refuses any other copy. Then stop warden. As the schema owner, empty the
   `audit_entries` table and run `warden-server audit import FILE`.
4. `docker compose run --rm warden audit verify` must pass.
5. Start warden. It writes the entries that waited in the database, with a note that they
   are late.

If no whole copy is left, keep the database backup, the server's log and the date together,
off the host. Then accept a new log, with warden stopped and the schema owner's database
settings, not the service role's:

```sh
docker compose stop warden
docker compose run --rm -e PGUSER=<schema owner> warden audit accept
docker compose run --rm -e PGUSER=<schema owner> warden audit accept --last-entry <number>
docker compose start warden
```

Mount whatever credential the owner role needs for these two commands. The first one
changes nothing and shows the number. The second copies the damaged rows to
`audit_entries_archive_<unix time>`, empties the log and starts a new one. Its first
entry, `audit_log_accepted`, names the old last entry and its hash.

### If the audit log cannot be written

A database that is down or slow, a full disk on the database server, another writer that
holds the write lock, a missing migration or grant, or `fsync` turned off stop the same
things as a refused log. They say nothing of what the log holds. A wrong server clock also
stops every entry. warden notifies you once this has lasted 5 minutes, and once a day
while it lasts.

1. Read the server's log, which has the reason, and run `warden-server doctor`. What had
   already happened when its entry failed, such as the end of a relay session, is in the
   server's log in full.
2. Repair the cause. For a missing table or grant, see
   [the audit table](postgres.md#audit-log).
3. A running server goes on by itself once the log can be written again, and writes the
   entries that waited in the database. It looks every 15 s, by adding an entry in a
   transaction that it always rolls back, and doctor then passes. Such an entry does not
   show that a full disk has room again or that a commit works. After one of these, the
   trouble counts as over once the next real entry is written.

A server that cannot read the log when it starts does not exit. It tries again every 15 s,
starts by itself once the log opens, and notifies you after 5 minutes and then daily.

A server that waits for its log serves nothing, and answers no health check. `docker ps`
shows the container as running and then unhealthy, and systemd shows the service as
`active`, although warden has not started. Docker and systemd leave it alone. A tool that
restarts whatever fails its health check cuts the wait short: have it wait longer than an
hour, or only alert you.

### After a database failover

**Make sure that the old primary is fenced**: stopped, or cut off from every broker. The lock
that keeps a second broker out is in the database. A broker that still reaches the old primary
keeps its lock there, and another one can start on the new primary. Both then act, with no time
limit, and what you end on one stays live on the other.

1. Before you rely on automatic failover, find out whether your database service or cluster
   manager stops or isolates the old primary **before** it promotes another. A name or an address
   that moves to the new primary is not enough: a connection that is open stays with the old one.
2. If it does not, or you cannot tell, stop warden before you promote. Stop the old primary
   yourself, and keep it from starting again as a primary.
3. After a failover, stop every broker, and check the old primary: it is down, or
   `SELECT pg_is_in_recovery()` on it gives `t`, which means that it takes no writes. Then start
   one broker.
4. If the new primary may lack the last commits of the old one, treat it as
   [an older backup](#restoring-an-older-backup).

A broker whose connection is cut needs no such care: it ends within about 4 s, and the next one
waits 5 s before it serves. A machine that is paused together with its clock is the exception, as
in some pauses, snapshots and moves of a virtual machine. Once it goes on, its broker can act for
up to about 4 s beside one that was started meanwhile. Stop warden before you pause its machine,
or start no other broker until that machine has gone on and its broker has ended, or it is
switched off.

So is a server whose log output is stalled so far that nothing in it runs. It cannot notice
that it lost its database session until its output is read again, and can then still act
before it ends. Stop it before you start another broker in its place.

### What restarts warden

Run warden under a supervisor that starts it again when it exits with an error: the Compose
file has `restart: unless-stopped`, and the systemd unit has `Restart=on-failure`. warden
relies on it. It exits with status 1 when it loses the database session that makes it the
only broker of the deployment, after about 4 s. It also does when a request, an approval, the
periodic sweep or the writing of waiting audit entries has made no progress for about 10
minutes, as when one connection to the database died without an error. The server's
log then says `no progress for 600 s` and what was `stuck`. Before it exits, the server tries
for 3 s at most to write the audit entries and refusal counts that it holds in memory. If that
comes back, look at the network between warden and PostgreSQL, and for a synchronous standby
that does not answer: PostgreSQL sets no limit on a commit that waits for one.

A lock or a slow statement in the database is an error instead: PostgreSQL ends a statement of
the server after 30 s and its wait for a lock after 10 s, and what needed it fails. The
`warden-server` commands have no such limits.

The start is not watched. If a connection dies without an error before the start is over, the
server stays up and serves nothing, and only a restart helps.

### If the database cannot be opened

Keep traffic closed. Check the PostgreSQL primary, role, client certificate,
CA bundle, network route and `WARDEN_DEPLOYMENT`. The server refuses a database
that holds another deployment. Find out which one of the two is wrong.
Never run `init-database` to repair it: that makes a new, empty deployment.
Restore the [matching backup](#restoring-an-older-backup) if needed.
Require a successful health check before admitting clients.

### If the server says the database was damaged

Before it serves anyone, the server checks that what every live grant and every pending request
allows is stored as JSON. If one is not, it does not start, and the error names that grant or
request: `what grant <id> allows is not JSON`. Only warden writes these, so the disk, or
something else that can write the database, changed it, and more of it can be wrong.

1. Stop warden and keep a `pg_dump` of the database as it is now. If nothing explains the
   damage, treat the database as compromised.
2. Restore the database, which includes the audit log, [from a backup](#restoring-an-older-backup). A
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

**The audit log goes back with the database, and warden cannot tell.** The restored chain
verifies, and nothing reports the entries that are missing from it. Grants, rules, agents and
passkeys that you ended since the backup are live again, and spent uses can be spent again.

1. Stop warden and close traffic. If the current database can still be read, run
   `warden-server audit export` and keep the file: it has what happened since the backup.
   Otherwise use the server's log or your last export.
2. Restore the broker database, and the `WARDEN_CATALOG_REVISION` that belongs to it, while
   isolated from clients. Never roll back an entire shared cluster for one app. Make sure that
   no broker still runs against the old copy: the lock that stops a second broker is in the
   database, so it does not see one on another copy.
3. Run `warden-server audit verify`. Compare the restored log with the file of step 1, and end
   again what was ended since: grants, rules, agents and passkeys. Reconcile approvals, keys
   and external effects.
4. Verify the credential bindings, then restore service.

### Staging a replacement

Only use this for an image change with the same state version, schema, audience and pinned
Connect catalog. Follow any stopped upgrade instructions first. Keep independent access to
the scheduler and a known working job specification. Verify that both allocations can run
at once, including database session limits and support for concurrent Connect instances.

1. Use a single replica and one manually promoted canary. Disable automatic rollback.
   Run `warden-server serve --activation-file /secrets/activation` on the new allocation.
   Have the scheduler atomically replace this private file with the role of **this allocation**.
   For example in Nomad, render the service tags for the matching allocation ID with
   `nomadService` and `change_mode = "noop"`. Use one canary tag `staging` and one normal
   tag `active`, each on its own line. An empty file waits for initial registration.
   Missing files, unknown roles and loss of registration during staging stop startup.
2. Keep the API listener on loopback. While staging, only `GET /standby` answers successfully,
   after read-only checks of the deployment, migrations, catalog pin, audit chain and Connect.
   A failed check or a result aged 60 seconds gives HTTP 503. Keep traffic away until
   `/healthz` succeeds. Never use standby readiness to advertise the broker to clients.
3. Wait for sustained readiness. If it fails, cancel the deployment and verify the original
   broker. Schedule a quiet period and drain launches before promotion. In-flight work can
   be interrupted. Promote the exact deployment. The scheduler stops the previous allocation
   and changes the role. The replacement closes its standby listener, waits up to 25 seconds
   for the PostgreSQL session lock, observes the usual five-second safety interval, checks
   the active role again and runs normal startup. Allow for a gap in service.
4. Check the new allocation, both client routes, `warden-server doctor`, audit verification
   and `warden status` independently. A scheduler can report success before activation.
   On failure, use independent scheduler access to restore the previously verified job
   only if its image remains compatible. Never force the lock free.

### Upgrades

Stop the broker for migration 0029 and give the service role read access to the new limits table.
Follow [Upgrading from 0.46.0](upgrading.md#upgrading-from-0460), including the backup and rollback instructions.

0.46.0 needs the migrations 0027 and 0028, applied while the broker is stopped, and the broker
upgraded before the CLIs: follow [Upgrading from 0.45.0](upgrading.md#upgrading-from-0450), which also has the way back.

0.45.0 needs the migrations 0025 and 0026, applied while the broker is stopped: follow
[Upgrading from 0.44.0](upgrading.md#upgrading-from-0440), which also has the way back.

0.44.0 has no migration. Follow [Upgrading from 0.43.0](upgrading.md#upgrading-from-0430), which also
has the way back.

0.43.0 needs migrations 0023 and 0024 with the broker stopped. Follow
[Upgrading from 0.42.0](upgrading.md#upgrading-from-0420) or
[Upgrading from 0.41.0](upgrading.md#upgrading-from-0410), which also has the way back.

From 0.40.0, [review launcher permissions](upgrading.md#upgrading-from-0400)
before starting 0.41.0. Both use state version 13.

0.40.0 needs migration 0021, applied while the broker is stopped: follow
[Upgrading from 0.39.0](upgrading.md#upgrading-from-0390), which also has the way back.

0.39.0 needs migrations 0012 to 0020, applied while the broker is stopped: follow
[Upgrading from 0.38.0](upgrading.md#upgrading-from-0380), which also has the way back.

0.38.0 needs migration 0011, applied while the broker is stopped: follow
[Upgrading from 0.37.0](upgrading.md#upgrading-from-0370), which also has the way back.

0.37.0 needs migration 0010, applied while the broker is stopped: follow
[Upgrading from 0.36.0](upgrading.md#upgrading-from-0360), which also has the way back.

0.36.0 moves the audit log, the audience and the deployment marker into PostgreSQL and the
settings. It needs an
[offline upgrade](upgrading.md#the-audit-log-moves-to-postgresql).

For [0.35.0](upgrading.md#upgrading-to-0350), upgrade the broker and CLI
together before enabling device launches. A 0.34.0 database needs no
changes. When upgrading from [0.33.x](upgrading.md#upgrading-to-0340),
stop the broker and apply PostgreSQL migrations 0003 through 0007 and
their grants before starting the new binary. Follow the
[operation](postgres.md#proxy-operation-records)
and [launcher](postgres.md#trusted-launchers) instructions in order.
Launcher enrollment is optional.

For [file-managed GitHub approvals](github-app.md#file-managed-approvals),
bind a dedicated directory read-only into the container, for example
`./rules:/etc/warden/rules:ro`. Set `WARDEN_GITHUB_RULES_FILE` to
`/etc/warden/rules/github.toml`. Keep the directory operator-owned and
readable by the broker user. Mounting the directory lets atomic file
replacements reach the running container.

Agents may ask for whatever the App and its installation hold, unless the
App's item sets [`extra_permissions`](github-app.md#permissions). Review the [installation rule risks](github-app.md#installation-rules)
before authorizing any broad rule. The picker uses the same
`api.github.com` destination for its public references. Allow room for
a 2 MiB permission matrix and a 32 MiB schema. Incomplete public data
limits which levels the broker can verify.

Back up and restore automatic approval rules together with the broker database.
After a restore, review **Access** before reconnecting agents. An older
backup can restore rules the owner has since removed.
When upgrading from SQLite, complete the [offline migration](postgres.md) before
starting the new image. Automatic updates cannot perform this transition.

1. Read the [changelog](../CHANGELOG.md) and verify the new digest.

    ```sh
    gh attestation verify oci://ghcr.io/caldrin-dev/warden:<version> --owner caldrin-dev
    ```

2. Close traffic and stop all writers. Preserve the entire old SQLite volume
   including WAL files or take the [complete PostgreSQL backup](#what-to-back-up).
   Follow the migration procedure, including offline checks under the runtime role.
3. Pin the image and approved revision in Compose. Start one broker, run
   `docker compose exec warden /warden-server doctor` and verify health before opening traffic.
4. Return to the original SQLite installation only before the first normal
   PostgreSQL start. After that point, use [PostgreSQL recovery](#restoring-an-older-backup).
   Restoring only the volume can revive access or lose audit evidence.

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
    image: ghcr.io/caldrin-dev/warden:0.47.1@sha256:<digest>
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
      WARDEN_DEPLOYMENT: "<printed by init-database>"
      WARDEN_PUBLIC_URL: https://warden.example.ts.net
      WARDEN_OWNER_LOGIN: owner@example.com
      WARDEN_OP_CONNECT_URL: http://172.31.251.11:8080
      WARDEN_OP_VAULT: Warden
      WARDEN_NOTIFY: homeassistant,ntfy
      WARDEN_RELAY_PUBLIC_ADDR: warden.example.ts.net:2222
      WARDEN_RELAY_HOST_KEY_FILE: /run/secrets/relay_host_ed25519
    env_file: ./warden.env
    secrets: [relay_host_ed25519]
    volumes:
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
  # Compose keeps the owner and mode of this file: root:65532, mode 0440.
  relay_host_ed25519:
    file: ./relay_host_ed25519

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

Make the relay's key, only once. **If an earlier version ran the relay, do not make one**:
[use its key](upgrading.md#the-audit-log-moves-to-postgresql), or the grants that are pinned to it
end. These lines keep a key file that exists, and write none if no key could be made:

```sh
cd /srv/warden
( key=relay_host_ed25519
  if sudo test -e "$key"; then echo "$key exists: keep it" >&2; exit 1; fi
  new=$(docker run --rm ghcr.io/caldrin-dev/warden:<version>@sha256:<digest> relay-key) &&
    [ -n "$new" ] &&
    printf '%s\n' "$new" | sudo install -o root -g 65532 -m 0440 /dev/stdin "$key.new" &&
    sudo mv -n "$key.new" "$key" )
```

Prepare and start:

```sh
cd /srv/warden
install -d -m 0700 tailscale-state
docker compose config -q && docker compose up -d
docker compose exec tailscale tailscale serve status
```

The status lists the three ports. Then:

- `WARDEN_PUBLIC_URL` is `https://warden.example.ts.net` (the approval UI
  on 443), agents log in with `https://warden.example.ts.net:8443`, and the
  relay is at `warden.example.ts.net:2222`, which every relay grant tells
  the agent.
- `relay-key` prints the key's fingerprint, and `warden-server doctor` shows the one in
  use. Agents receive the public key pinned in each grant.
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

### Giving warden the relay's host key

`WARDEN_RELAY_HOST_KEY_FILE` names a file that belongs to root or to warden's user, with mode
0400, or 0440 when warden reads it through its group. warden refuses one that
[others can read or its group can write](configuration.md#the-relays-host-key), and several
schedulers make such a file by default. The path may be a symbolic link: the rules are for the
file it leads to. The image's user and group are 65532. If an earlier version ran the relay,
[use its key](upgrading.md#the-audit-log-moves-to-postgresql).

- **Compose:** as above. A secret from a file keeps the owner and mode of the file on the host.
- **Nomad:** a template is `0644` unless you set `perms`, and belongs to the agent's user
  unless you set `uid`. With the key in a Nomad variable:

    ```hcl
    template {
      destination = "secrets/relay_host_ed25519"
      perms       = "0400"
      uid         = 65532
      gid         = 65532
      data        = "{{ with nomadVar \"nomad/jobs/warden\" }}{{ .relay_host_key }}{{ end }}"
    }
    env {
      WARDEN_RELAY_HOST_KEY_FILE = "/secrets/relay_host_ed25519"
    }
    ```

- **Kubernetes:** set `defaultMode: 0440` on the secret volume and `fsGroup: 65532` on the pod.
  Name the key by its usual path, such as `/run/secrets/relay/relay_host_ed25519`.
- **systemd:** `LoadCredential=relay-host-key:/etc/warden/credentials/relay-host-key` and
  `Environment=WARDEN_RELAY_HOST_KEY_FILE=%d/relay-host-key`. The
  [systemd guide](deployment-systemd.md) does not cover the rest of a relay.

The Nomad and Kubernetes forms have not been tested.

The same forms and file rules apply to the [receipt key](configuration.md#the-receipt-key), with
`WARDEN_RECEIPT_KEY_FILE` and a file of its own.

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
- [ ] PostgreSQL, `WARDEN_DEPLOYMENT` and the approved revision are backed up, before an upgrade
      with all writers stopped.
- [ ] The audit log is exported to somewhere neither the host nor the database's
      administrators can modify.
