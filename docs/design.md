# warden — design

This document records the intent and design of warden. It describes the full
v1 design. The current release (0.49.0) implements the SSH certificate mode
(§8.1), the SSH relay mode (§8.2) and the HTTP proxy mode (§8.3), and also signs
commits through the broker, which the
[threat model](threat-model.md#commit-signing) describes. It also mints
GitHub tokens for agents, an hour at a time, the one access where an agent holds a
credential. See [GitHub tokens](threat-model.md#github-tokens).
[Native controllers](native-controller.md) can instead ask the broker to
perform one approved operation with the credential held at the broker. The
[macOS launcher](agent-usage.md#standalone-launcher) can run ordinary Nomad
tools under owner approval without a controller. It also runs the stock [AWS
CLI](aws.md), with no AWS key: for an approved call, the broker signs a pass
with warden's own issuer, which AWS exchanges for a 15-minute credential that
stays in the broker and serves that call only. A session policy allows only
the actions of the operation, on anything that the role reaches. If warden
cannot tell the actions, only the role limits the call, and the approval page
says so. warden cannot revoke such a credential: AWS ends it after its 15
minutes. Where the implementation deviates from this design, the [threat
model](threat-model.md) says how and why. The [assurance
case](assurance-case.md) points at the code for each security property, and
[External interfaces](interfaces.md) lists everything warden accepts and
calls.

## 1. Intent

An AI coding agent running on an operator's workstation regularly needs
privileged access to diagnose or operate self-hosted infrastructure: SSH into
servers and appliances, and calls to the HTTP APIs of the services that run
there. Handing the agent standing credentials is unsafe, and approving each
access through a prompt on the workstation only works when the operator is
sitting at it. When the operator is away, the agent is stuck.

warden is a small, self-hosted **approval broker**. The agent asks for access
with a stated goal; the owner gets a notification on their phone that shows
*why* (the goal) and *exactly what* is being granted; the owner approves with
a passkey, or on an enrolled [approver device](approver-devices.md), for a time
window; the agent then gets the access **without ever
holding a long-lived credential for the target or API**. It holds only its own
identity key, which can ask for access and use active grants but cannot approve
anything.

It is an open-source project, so it must be clean, generic in its interfaces,
and secure by construction.

## 2. Goals

1. The agent can request, and the owner can approve remotely (phone, off-LAN
    over Tailscale), three kinds of access:
    - **SSH (certificate mode)** to hosts that trust warden's SSH CA.
    - **SSH (relay mode)** to hosts that cannot trust a CA (Dropbear,
        password-only, vendor-managed appliances such as switches, firewalls and
        access points); warden terminates the agent's SSH session and opens the
        onward session itself.
    - **HTTP API calls with an injected secret** (proxy mode).
2. One approval covers a **goal for a time window**, not each command.
3. The agent never receives a reusable secret: SSH uses ephemeral keys and
   short-lived certificates; relay and proxy credentials never leave the
   broker. Its own identity key (§9) is the one thing it keeps, with one
   exception: a GitHub token, which the agent holds for an hour and which
   neither revoking nor expiry of the grant recalls
   ([threat model](threat-model.md#github-tokens)).
4. Every request, decision and grant, and every use that passes through warden,
   is recorded in an audit log. Certificate logins go straight to the target, so
   only the target's `sshd` logs them.
5. The approval is bound to the exact request and window (a passkey assertion, or the signature of an approver device,
   checked against state the server keeps for that request and window; see
   [Approval binding](threat-model.md#approval-binding)), and only the owner's
   devices can reach the approval page (Tailscale).

## 3. Non-goals (v1)

- Standing credentials. Optional [automatic approvals](github-app.md#automatic-approvals)
  issue ordinary expiring grants under a rule the owner reviewed with a passkey.
  The owner chooses how long each lasts. A changed destination stops the rule until the
  owner reviews the new one.
- Multiple approvers, quorum, teams, RBAC.
- Keystroke/session recording for SSH (session start/end and bytes only).
- Revocation of already-issued certificates on target hosts (KRL
  distribution). Short windows limit new logins; revoke stops new issuance
  and kills relay sessions. A login already open on a certificate target outlives
  both, as `sshd` checks a certificate only when it authenticates.
- Secret managers other than 1Password (the other backend is
  [local files](local-backend.md), which is weaker), and notifiers other than the
  built-in Home Assistant Companion and ntfy channels. The interfaces must make
  adding them easy; implementations are not in v1.
- A generic MCP server. v1 ships a CLI; an MCP front-end can come later.
- Replacing the owner's existing break-glass access. Whatever local path the
  owner already uses at their workstation keeps working and remains the
  fallback when warden is down. warden adds a remote path; it does not remove
  the local one.
- Transparent interception (`HTTPS_PROXY` MITM with a custom root CA).

## 4. Anti-goals (failure even if it "works")

- The agent can obtain a secret value by any path the design permits
  (echoing, redirecting it to another host, or smuggling it into a URL,
  header or body).
- An approval can be forged, replayed, widened (longer window, other host,
  other secret) or applied to a different request than the one displayed.
- A notification channel (Home Assistant, ntfy, push providers) sees secret
  values or can approve anything.
- Private keys or secrets written to disk on the workstation.
- warden itself becomes the easiest way into the network: anything exposed
  beyond the tailnet, anything running as root, broad egress.
- Silent failure: the agent must always get an explicit denied / expired /
  error result.

## 5. Actors and trust

A [native controller](native-controller.md) can also act as a limited
approver. Its operations are independent of ordinary agent grants. The
broker consumes one immutable request before dispatch and retains the
authority to stop delivery. The controller must supervise the local caller
and close an obsolete generation even after a crash.

| Actor | Trust |
|---|---|
| Owner (phone, workstation) | Root of trust. Holds the passkey and any approver device. Edits 1Password. |
| Operator (whoever runs the host; usually the owner) | Root of trust, with the warden host: can read everything warden holds. |
| Agent (an automated agent on the workstation or an agent host) | Semi-trusted: well-intentioned but may be prompt-injected. Bounded by goal, window, targets and destination rules. |
| warden server | Trusted; holds a **read-only** 1Password Connect token, and reads the SSH CA key at each approval. Compromise = compromise of everything it brokers; hardened accordingly. |
| 1Password Connect | Trusted secret backend; reachable only from warden. |
| Notifiers (Home Assistant Companion, ntfy) | Untrusted doorbells: receive goal text, a stated session label and a link to the approval page only. |
| Tailscale | Transport and network-level identity; the tailnet policy is the outer access control. |
| SSH targets, API origins | Reached only as approved. warden trusts a target only once it proves a pinned host key, and an origin only through verified TLS. Their answers are untrusted. |

Who does what, and through which interface:

| Actor | Action | Through |
|---|---|---|
| Agent | Ask for access; follow, withdraw or end it; use a grant | Agent API, SSH relay, or `ssh` straight to a certificate target; `warden` wraps them |
| Agent's operator | Set an agent up and check it | `warden login`, `warden doctor` |
| Owner | Approve (passkey), deny, revoke, read grants and history | Approval UI |
| Owner | Approve an ordinary request on an enrolled [approver device](approver-devices.md) | A trusted app, on the agent API |
| Owner | Enroll a passkey, with a code from the operator | Approval UI |
| Owner | Decide targets, secrets, where they may go; hold the CA key | 1Password vault |
| Operator | Configure and run the broker; check it | Environment or files; `warden-server serve`, `doctor`, `healthcheck` |
| Operator | Manage agents and passkeys; verify the audit log | `warden-server agent`, `enroll`, `passkey`, `audit verify` |
| Broker | Read policy and secrets; notify; sign certificates; make calls and sessions; record everything | Connect, notifiers, API origins, relay targets, audit log |
| Notifiers | Pass a notification to the phone | Their own push services |

## 6. Architecture

```
workstation                           server (container)                           targets
───────────                           ──────────────────                           ───────
warden CLI ── HTTPS (tailnet) ───────▶ warden server ── Connect API ──▶ 1Password Connect
  │  ephemeral key in ssh-agent         │  approval web UI (passkey)
  │                                     │  notifier ──▶ Home Assistant Companion / ntfy ──▶ phone
  ├── ssh (cert mode) ───────────────────────────────────────────────────────▶ hosts that trust the CA
  └── ssh (relay mode) ──── tailnet ──▶ warden SSH relay ── ssh (key/password) ──▶ appliances
                                        warden HTTP proxy ── HTTPS ──▶ service APIs
phone ── HTTPS (tailnet) ─────────────▶ approval page
```

Components, all in one Rust workspace:

- **`warden-server`** (one binary, run as a container or a
  [systemd service](deployment-systemd.md)): request API, approval web UI, SSH
  CA, SSH relay, HTTP injecting proxy, notifier dispatch, audit log, and the
  operator's commands, among them `doctor`, which checks a setup and says what
  to fix.
- **`warden` CLI** (workstation or agent host): submits requests, waits for the
  decision, manages the ephemeral SSH key and certificate in an ssh-agent, wraps
  `ssh` and proxied HTTP calls, and checks its own setup with `warden doctor`.
- **`warden-demo`** ([local demo](demo.md)): the broker's code with the Tailscale
  identity, 1Password and notifiers replaced, for trying the flow on one machine.
  Not secure for real use, never on a registry and never in the image, which
  `scripts/check-demo-not-shipped.sh` enforces in CI. Build the demo from source.
- A shared crate for the protocol types and request signing.

Backends/notifiers are traits (`SecretBackend`, `Notifier`) with the v1
implementations `OnePasswordConnect`, `HaWebhook`, `Ntfy`, and
`LocalBackend` for setups without 1Password. Notifier
channels form a compile-time registry (`ChannelKind`); the operator lists the
enabled ones in priority order in `WARDEN_NOTIFY`.

## 7. Request lifecycle

1. **Request.** The CLI sends
   `{goal, kind, target, principal/secret, requested_duration}`. The server
   validates it against policy (target exists, mode/user/secret allowed,
   duration is 1 minute through 365 days) and rejects invalid requests immediately with a
   clear error.
2. **Pending.** Stored with a random request id and a single-use approval
   token. One pending request per (agent, target) for SSH and per (agent, secret,
   resolved scope) for an API at a time; duplicates return the existing pending
   id. Nothing else limits how many requests an agent makes. Pending requests
   expire after `WARDEN_REQUEST_PENDING_SECS`, **30 min** by default. One that a client
   waited for with a long poll is cancelled 2 min after the last such wait ended, so
   that the owner does not approve what nobody waits for
   ([details](configuration.md#how-long-a-request-waits)).
3. **Notify.** Doorbell via the first configured channel (for example Home
   Assistant Companion); if it does not accept within a short timeout (≈5 s)
   or errors, the same doorbell goes through the next channel in the
   `WARDEN_NOTIFY` order (for example ntfy). Content: goal (truncated), target
   summary, link to `/approve/<token>`. Never secret values. Before this, a new
   request is held to the agent's
   [request limits](configuration.md#request-limits); one over them is refused
   with a 429, is not stored and does not ring.
4. **Review.** The approval page (HTTPS on the tailnet name) shows goal, kind,
   target, user/secret, destination rules, requested duration, and a duration
   picker initialized to that request, with presets for 15 minutes, 1 day and 30 days
   and an editable duration.
   The Pending page lists every pending request, for a notification that was
   dismissed or missed. Deny works from the list. Approve… there gives the request
   a new approval token, replacing the stored hash so that only one link is valid,
   and opens this same page on it (audited as `approval_link_replaced`).
5. **Approve / deny.** Approve = WebAuthn assertion for a ceremony the server
   began for this request **and the chosen duration**. The challenge is the
   WebAuthn library's own; the binding is the state the server keeps for the
   ceremony ([Approval binding](threat-model.md#approval-binding)). The server
   verifies the assertion, the binding, the token's single use and that the
   requester identity (see §9) is the owner. Deny needs no passkey.
   For a GitHub token the owner can first leave out repositories or permissions,
   and for an API request HTTP methods, on a page of its own (`/approve/{token}/choose`). The choice says what to keep,
   never what to remove, so a missing item is not granted. The server applies
   it to the stored request, works out again what the approval ends, and writes the
   approval page of what is left. The request itself never changes: `trimmed_approvals`
   holds what was granted and left out, and each use compares the grant with it
   ([details](threat-model.md#github-tokens)). For an API grant, each proxied call checks
   that the methods granted and left out are together what was asked, with the same path.
   The requesting agent can instead **cancel** its own pending request
   (`POST /v1/requests/{id}/cancel`, `warden request cancel <id>`, or Ctrl-C
   in the waiting CLI): the request becomes `cancelled`, audited as
   `request_cancelled`, and its approval page says "Cancelled by the agent."
   and cannot be approved. One that the broker ends because it hears nobody wait for it, or
   because its launcher says that the tool hung up, is `cancelled` too, and its page and
   the history say "Caller timeout". The column `ended_by` of `requests` has the cause of
   every end without an approval, and the API gives it as `ended`. An end that the broker
   makes for a caller timeout, a launch, a restart or a nonce that another call of a launcher
   used is audited as `request_ended`, with `by`. Another agent's or an unknown request is a 404, a
   request that is no longer pending (decided, cancelled or past its expiry) a
   409.
6. **Grant.** A grant record with `not_before/not_after` is created. The CLI,
    which long-polls (or polls) the request, receives the outcome:
    - cert: the signed SSH certificate for the CLI's ephemeral public key;
    - relay: the relay's address and host key (the agent logs in with the
        approved ephemeral key);
    - proxy: a grant id usable for proxied calls until expiry.
7. **Use.** Every use warden takes part in (SSH cert issuance, relay session
   start/end, proxied call: method, URL, status, bytes) is audited against the
   grant. The logins made with a certificate are not: warden is not on that path. For relay
   sessions and proxied calls the entry comes first, and without it nothing
   happens. A certificate's entry is committed with its approval: if either
   cannot be written, no certificate is issued.
8. **End.** Expiry or revoke (button on the page; also listed on an index of
   active grants). Revoke kills relay sessions and invalidates proxy grants
   immediately; issued certificates stay valid until their (short) expiry.
   A GitHub token grant also ends once its agent has left it unused for 14 days, or 3 with a
   sensitive permission. The database counts the seconds that the server ran, not wall time,
   so neither a stopped server nor a jump of the clock makes a grant look unused. The sweep
   checks every 5 minutes, and a token call that the grant covers starts its count again
   ([details](github-app.md#grants-that-nobody-uses)).

The CLI always gets a terminal state: `approved`, `denied`, `expired`,
`cancelled`, `revoked`, or `error` with a message.

## 8. Access modes

### 8.1 SSH certificate mode

- The CLI generates an **ephemeral Ed25519 key in memory**, adds it to an
  ssh-agent with a lifetime equal to the window (`ssh-add -t` semantics), and
  never writes it to disk.
- The window limits new logins only. `sshd` checks a certificate when it
  authenticates, so a session already open continues after the window, and warden
  cannot see or end it. Relay sessions (§8.2) and API calls (§8.3) do end with the
  window.
- warden signs the public key: principal = `warden:<target>:<user>`; targets
  map it via AuthorizedPrincipalsFile or a cert-authority principals= option
  (so an approval is valid only on the approved target), validity
  = approved window (backdated 60 s for clock skew), key id =
  `warden:<agent>:<grant id>`, a random serial, no critical options, and
  the single extension `permit-pty` (no agent, port or X11 forwarding).
- Targets trust the CA either via `TrustedUserCAKeys` plus an
  `AuthorizedPrincipalsFile` listing `warden:<target>:<user>` for each allowed
  user, or via a `cert-authority,principals="warden:<target>:<user>"` line in
  `authorized_keys` (for hosts that only read `authorized_keys`, such as the
  Home Assistant SSH add-on; a host that accepts neither uses relay mode).
- The CLI provides `warden ssh <target> [cmd]` which uses the grant's agent
  and the target's address/user.
- **One certificate per grant** (decision): the ephemeral public key is part
  of the request and of its fingerprint, and the approval is bound to the
  request, so the certificate is for that exact key. The grant cannot mint further certificates; the grant id is
  not a bearer credential for issuance. The CLI keeps the key alive for the
  window in a dedicated per-grant ssh-agent process (lifetime = window,
  socket under a 0700 directory), which later `warden ssh` calls reuse. If
  the key is lost, a new request is needed.

### 8.2 SSH relay mode

For targets that cannot trust a CA. The agent connects to warden's SSH relay
(a `russh` server); warden opens the onward session to the target itself, with
a credential that never leaves the broker. The request flow, approval and CLI
commands are those of §8.1: `warden request ssh <target>` and
`warden ssh <target>` hide the difference between the modes.

**Agent authentication.** No certificate is issued. The agent logs in with the
ephemeral Ed25519 key whose public half is part of the request and of the
fingerprint the owner approved, so the approval is bound to that exact key
(an equivalent binding to a relay certificate, without a second principal
namespace). The user name is the **target name**; the Unix account on the
target is the one that was approved. Only public-key login exists (no
password, no keyboard-interactive), with 3 attempts and 10 s to log in. A
login is accepted iff an active grant (not revoked, before its end) exists for
that target whose bound key equals the offered key; an unknown target, an
unapproved key and an inactive grant are refused identically. The lookup of
that grant is bounded to 1.5 s, like every grant query (below), not only by
the 10 s login: an attempt whose lookup does not answer in time is refused
the same way, and audited with the connection's other refused attempts
(`relay_login_refused`). A public key can
be bound to one live request or grant at a time, across all agents (a second
request with it is a 409), so another agent cannot use a key it merely
learned, and every relay session is attributed to the agent that was
approved.

**Onward connection.** warden reads the target item once when the session
starts (policy and credential in one read) and re-checks that the mode is
still `relay`, that the approved user is still allowed, and that the
destination is still the one the owner approved: the grant stores the digest
of the target's address, port and pinned host keys taken at approval, and a
session whose target no longer matches it is refused (audited as `target
policy changed`) before any onward connection is made. A rotated credential
alone does not change the destination. It connects with a 10 s
timeout per step and verifies the target's **pinned host key**: the item's
`host_keys` are required (no trust on first use) and key exchange negotiates
only the algorithms of the pinned keys, so an unpinned algorithm cannot be
offered. Ed25519, RSA and ECDSA host keys verify (appliances commonly have
RSA or ECDSA host keys); for RSA, `rsa-sha2-256/512` is negotiated and SHA-1
never is, and a signature with another algorithm than the negotiated one is
refused. Any other key aborts with a fixed message. warden logs in as the
approved user with the item's credential: an Ed25519 private key or a password
(exactly one; see [1password-items.md](1password-items.md)). The credential is
read and validated whenever the target item is read (at request, at approval
and at session start) but used only at session start, where it is held
zeroized and dropped right after the onward login. It is never logged,
returned or audited. No forwarding of any kind is requested.

**Session policy.** One session channel per connection. Allowed: `pty-req`,
`env` (only `LANG`, `LC_*` and `TERM`, at most 16 variables, values of at most
256 bytes), `window-change`, `signal`, then `shell` or `exec`. Refused with a
message on the session's stderr: port forwarding (local and remote), agent
forwarding, X11 and subsystems (sftp included). Before the session starts, at
most 32 messages or 64 KiB of input are accepted; past that the connection is
hung up. A connection that starts no session within 30 s is hung up, as is
one whose session is over and that the agent does not leave within the stall
timeout (60 s): when the session ends, the end of its output, its exit status
and its close may still be on their way to the agent, or waiting there for
its reader, and the agent leaves once it has taken them. A connection holds
its place in the session limits from login until it is gone. A refused
start reaches OpenSSH as a session that exited 255 with a message on stderr
(a failed request would make the client drop the message); the audit trail
holds the precise reason.

**Limits.** At most 4 concurrent sessions per grant and 16 overall
(`WARDEN_RELAY_MAX_SESSIONS`, 1 to 1024). Before login, at most 10 connections
overall and 5 per source address. Behind Tailscale Serve every peer arrives
from `127.0.0.1`, so the per-address limit acts as a global limit of 5
connections logging in at once. Connections that end without a login are also
paced: 100 at once and then 5 a second per address, 200 at once and then 10 a
second overall. Beyond that a new connection waits for its turn, in order,
before the SSH library reads from it, and its 10 s to log in start then. It is
not refused, because one client in a loop would otherwise take every turn from
the agents that share its address. At most 20 connections per address and 40
overall wait at once, counted apart from those logging in, so clients in a
loop do not hold the login places. With those numbers the longest wait is
about 4 s. At its turn a connection takes a login place, or is refused if none
is free. A login gives its turn back.

**Flow control.** warden pulls data out of both SSH connections continuously
and holds it in byte-bounded queues (2 MiB towards the target, 8 MiB towards
the agent), so memory per session is bounded. The SSH library offers no
reader-driven back-pressure, so liveness is enforced by two watchdogs instead
of by blocking: a wedge watchdog ends a session whose two directions are both
held up with nothing delivered for 2 s (the two connections are waiting on
each other), and a stall watchdog ends a session in which one direction has
held data for 60 s without delivering any of it (its receiver does not read).
Both measure only while data is held, so an idle session is not affected. The
session ends with the audited reason `flow control: both directions held up`
(wedge), or `flow control: output to the agent not drained` or `flow control:
input to the target not drained` (stall).

The relay reads each agent's connection ahead of the SSH library, so that
an agent that disconnects is seen even while the library is held up by a
target that does not read its input. What is read ahead is bounded: the
bytes it counts are capped at 4 KiB while the connection waits for its turn,
64 KiB until the agent has logged in and
4 MiB after (each chunk counts for at least 128 bytes, covering its
bookkeeping), so its heap use stays within a small constant factor of that,
plus a read buffer of at most 16 KiB and at most one partly read 16 KiB chunk per
connection; memory is freed as the library reads it. These bounds are per
session: with its two queues a session counts for at most 4 + 2 + 8 =
14 MiB, so the total scales with `WARDEN_RELAY_MAX_SESSIONS` (224 MiB at the
default of 16 sessions, 64 MiB of it read-ahead). 4 MiB is twice the
2 MiB window the agent is granted, so it holds the channel data an agent can
send once the library stops granting window, in normally sized packets, and
the agent's close is reached. An agent that sends many tiny packets while
the session is held up can fill the budget before its window; then, as
without the read-ahead, the 60 s stall watchdog ends the session (nothing
deadlocks). Once an agent has left and its input has been
held for 2 s with nothing delivered, the session ends with the reason
`client closed`, its slot freed; the input still held is dropped, as nobody
is left to see its effect. An agent's TCP half-close (sent only by unusual
`ProxyCommand`s such as `nc -N`) counts as the agent leaving: a session
whose target then pauses reading for more than 2 s ends with `client
closed`. Messages outside the channel have no window: an
agent that keeps sending them (no client does) only fills the read-ahead,
and its session is ended by the stall watchdog, as before.

**Teardown.** A running session ends when its grant or agent is revoked, when its
grant is no longer found in the database (which counts as revoked), when
the grant's window ends, after 15 minutes with no bytes in either direction,
when a flow-control watchdog fires, or when the relay shuts down. A revocation
that goes through the broker reaches the session at once, and expiry is
enforced from memory on a check every second, so the session is told to end
within about 1 s; it then has at most 1 s to close before both connections
are cut hard. A revocation made by another process (the server CLI) is found
by the check of live grants every second, each query bounded to 1.5 s: with a
healthy database the session ends within about 5 to 6 s in the worst case.
When the database cannot be read, the relay fails closed (below), which ends
the session within about 10 to 11 s. Each started session records exactly one
`relay_session_ended` event. Its reason is `revoked` (or `expired`) whenever
the revocation (or the end of the window) reached the session before its
teardown completed, even if the session also ended otherwise at the same
time (the command exited, say); the bytes moved and the exit status are
recorded as they were.

**Fail closed.** The grant check is a database query bounded to 1.5 s. If no
query has succeeded for 10 s, every relayed session ends (reason `grant state
unavailable`) and no session starts until a query succeeds; a refused start is
audited as `relay_session_refused`. A target item that cannot be read at
session start refuses the session too. Session setup is bounded and never
holds up teardown: the grant lookup at session start is bounded to 1.5 s
(`grant lookup failed`) and the target item read to 10 s (`target lookup
failed`), and a stop, revocation or expiry during setup refuses the session
at once. A setup that fails or is stopped always cuts its connection to the
target. A session is either refused (one `relay_session_refused`) or
started and ended (one `relay_session_started`, one
`relay_session_ended`).

**Audit.** `relay_session_started` (grant, target, user, and for `exec` the
command truncated to 200 characters) is written before any byte reaches the
target; if it cannot be written the session does not start.
`relay_session_ended` carries the reason, the bytes moved in each direction
and the exit status. `relay_session_refused` records a start refused after a
successful login (the grant or the policy changed, or a limit on sessions was reached), and `relay_login_refused`
a connection that tried to log in and was turned away. Neither holds key
material. Both are limited per minute: refused sessions to 30 per grant, refused
logins to 5 per address (per /64 network for IPv6) and 10 overall; the rest are counted in
`relay_sessions_refused_held` and `relay_logins_refused_held`, one entry a minute.
Past its daily limit of sessions (1000 by default) a grant's new sessions are
refused until 00:00 UTC. A session is counted once it passed the checks, just before
`relay_session_started` is written, and is not given back if it then does not open.

**Configuration.** `WARDEN_RELAY_PUBLIC_ADDR` (`host:port`, required for relay
targets; when unset, requests for relay targets are refused) is the address
agents connect to; `WARDEN_RELAY_LISTEN` (default `127.0.0.1:2222`) is the
local listener; `WARDEN_RELAY_HOST_KEY_FILE` (required for the relay) names the
relay's Ed25519 host key, a secret that the operator provides and warden only
reads. `warden-server relay-key` prints a new one. A symbolic link to the file is
followed. The file that is opened must be a regular file owned by the broker user
or root, not writable by its group and not accessible to others, and hold an
unencrypted OpenSSH Ed25519 key; anything else stops the server at startup.
Its public half is returned in every relay grant, and the CLI pins it (and
only it) for the relay. The relay address is public information.

### 8.3 HTTP proxy mode (secret injection)

The agent never receives the secret. It asks warden to make an HTTPS call
and warden returns the answer. `warden http <secret> <METHOD> <url> [-H …]
[-d …]` is the CLI form, and `POST /v1/grants/{id}/http` is the route behind
it. The body is `{method, url, headers, body_b64}`. The grant must belong to
the calling agent, be unrevoked and unexpired, and be of kind `api`.

**The scope of a request.** The item is the ceiling; a request can only
narrow it. `Access::Api` carries two optional fields, `methods` and
`path_prefix`. Without `methods`, the grant is **read-only**: the item's
methods intersected with `GET` and `HEAD`, and a request is refused if that is
empty (`secret <name> allows no read-only method; ask for methods
explicitly`). An item without `methods` allows any method but `CONNECT` and
`TRACE`, and a request that names none on it gets `GET`. With `methods` (1 to 8 uppercase tokens, no duplicates, never
`CONNECT` or `TRACE`), every entry must be one the item allows, or the request
is refused (`secret <name> does not allow <METHOD>`); nothing is dropped
silently. A requested `path_prefix` follows the item field's syntax rules and
must lie under the item's prefix on a segment boundary, or the request is
refused (`secret <name>: path prefix must be under <item prefix>`); absent, it
is the item's. The broker resolves the scope when the request is created
(a refused request is never notified) and again at approval, and stores it in
the grant. On every call it checks the item's policy narrowed to the stored
grant, so all the rules below apply to that narrower scope; the agent never
supplies the scope at call time. The dedupe key of a request includes its
resolved scope, so a pending read-only request never absorbs a write request.
An agent may hold several grants for one secret, for example a long read-only
one and a short write one.

**The header comes from the policy.** There are no placeholders and the agent
places nothing: warden builds the header itself from the item's `header` name
and `format` (default `Authorization: Bearer {{secret}}`), and sets it after
the agent's headers. The secret is read from 1Password at call time, held in
wiped memory and never logged or audited.

**Checks before anything is sent.** The request must satisfy the policy as it
stands now (see "Changes during approval and use" below):

- *Origin:* scheme `https`, host and port equal to the item's website,
  exactly. Userinfo and fragments are refused. The URL must be printable ASCII
  with no spaces.
- *Path:* under `path_prefix` (the narrower of the item's and the grant's),
  matched on a segment boundary (`/api` covers `/api` and `/api/x`, not
  `/apiary`; a prefix ending in `/` covers what is below it). The path is
  inspected as sent, before URL normalisation, and refused if it has `.` or
  `..` segments, `//`, `;`, `\`, or the encodings `%2e`, `%2f`, `%5c`, `%3b`,
  `%25` (any case), a `%` not followed by two hex digits, and escapes that
  decode to an ASCII control character or not to UTF-8 (overlong forms included). A path the URL parser would rewrite
  is refused too, so the path that was checked is the path that is sent. The
  query string is not restricted.
- *Method:* one the item allows now (one of its `methods`, or any if it has
  none) and one of the methods of the grant. `CONNECT` and `TRACE` are always refused, even
  if listed.
- *Request headers:* the agent may not set hop-by-hop or framing headers
  (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `TE`, `Trailer`, `Upgrade`, `Proxy-*`), the header that carries the secret,
  `Accept-Encoding`, `Range`, `If-Range`, `Request-Range`, `A-IM` (they could make the answer carry the
  secret compressed or in fragments), `Accept-Charset` and any `charset` but
  `utf-8` (also `utf8`, `us-ascii`) in `Accept` or `Content-Type` (another encoding of it), the method and URL override headers
  (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`,
  `X-Original-URL`, `X-Rewrite-URL`) or the forwarding and host-override
  headers (`Forwarded`, `Via`, `X-Forwarded-Host`, `-For`, `-Proto`, `-Port`,
  `-Server`, `-Prefix`, `-Uri`, `-Path`, ..., `X-Real-IP`, `X-Host`, `X-Original-*`,
  `X-Rewrite-*`, `X-Envoy-*`, `X-Override-*`) or the client-address headers
  (`X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `*-Client-IP`). Names are
  compared with every character but letters and digits read as `-`, so
  `X_Forwarded_Host` is `X-Forwarded-Host`. Names and values with CR, LF or NUL
  are refused.
- *Body:* at most 1 MiB once decoded (the route accepts 2 MiB of JSON).

A refusal is a 400 whose message names the rule, never the secret.

**The outbound call.** warden sends `Accept-Encoding: identity` and refuses a
response with any other `Content-Encoding` or a `Transfer-Encoding` other than
`chunked` or `identity` (502), because redaction cannot see inside compressed
data. A partial answer is refused (502) too, as a secret could be split between two of
them: status 206 or 226, an `IM` header, a `Content-Type` of
`multipart/byteranges` or `multipart/x-byteranges`, or a `Content-Range`, unless each one
names a unit other than `bytes` (`id a..b`) or has PostgREST's form without a unit
(`0-14/*`, `*/0`): some APIs page with those on ordinary answers. Status 206 is refused
whatever the unit, because nothing makes a unit the proxy does not know end between two
values, and a range without a unit can be one of bytes. It also refuses (502) a response whose `Content-Type` declares a charset
redaction cannot read: anything but UTF-8, a list of charsets that write ASCII as
ASCII bytes, UTF-16 and UTF-32. Names are compared without punctuation. A response
that declares none passes, and so does an empty charset, `none`, `null` or
`undefined`. Redirects are **not followed** (a redirect to another origin would carry
the header); the 3xx is returned to the agent. No outbound proxy is used and
nothing is retried. Limits: request body 1 MiB, response body 1 MiB
(`WARDEN_PROXY_MAX_RESPONSE_BYTES`, at most 64 MiB), 30 s for the whole call,
10 s to connect. At most 4 calls per agent and 16 overall may be in flight at
once (`WARDEN_PROXY_MAX_CALLS_PER_AGENT`, 1 to 64, and
`WARDEN_PROXY_MAX_CALLS`, 1 to 256, never below the per-agent limit; the
broker refuses to start otherwise). A call over either limit is refused with a
429 (`too many concurrent calls`) before anything is sent upstream, and
audited as a `proxy_call` with no status. A call holds its slot until the
upstream call has finished, even if the agent hangs up, and always gives it
back. Over the response limit the agent gets a 502 and nothing partial.
Upstream trouble is a 502 or 504 with a fixed message that never quotes
upstream text. A secret that cannot be written into a header, or an HTTP
client that cannot be built, is a 500.

**A call that may have taken effect.** The HTTP client reports when TCP and TLS are up,
just before the request is written. Every failure after that point, a 500 of the
broker's own included, says that the call may have taken effect, to the agent and in the
audit entry's outcome. No failure before it does: there was no connection to send the
request on. The failure itself cannot tell, as a time limit can pass on either side. The
broker errs towards saying it: a connection that breaks before the request is written
counts as sent. A task that died says it too, as nobody knows how far it had come. The
method makes no difference, because the broker cannot know what a request does.

**TLS.** Strict verification with hostname checking always on, and no leaf
pinning. By default the system roots are used. If the item has `ca_pem`,
**only** those CA certificates are trusted (they replace the default roots,
they are not added to them), for private-CA targets. A fresh client is built
for each call, so no trust decision is shared between secrets.

**Redaction.** In the response headers (values) and body, warden replaces with
`[REDACTED]` every occurrence of the secret and of the full injected header
value, in these forms: raw; base64 (standard and URL-safe, padded and
unpadded), including base64 inside a larger base64 blob at any of the three
byte alignments; and, per character, the percent-encoded form (either hex
case), `+` for a space, JSON `\/`, `\"`, `\\` and `\u00hh`, and HTML `&amp;`,
`&quot;`, `&lt;`, `&gt;`, `&apos;`, `&#NN;` and `&#xHH;`, mixed freely within
one occurrence. Data with NUL bytes is also read as UTF-16 and UTF-32, in either
byte order and from any offset, whatever charset the response declares, and every
form above is replaced there too. Percent-encoded UTF-16 and UTF-32 bytes of the
values themselves are matched as well; base64 of such bytes is not, and neither is
an occurrence written half in one of these charsets and half in another or in plain
bytes, or one converted to these charsets twice. The marker is always ASCII, so wide
text after one can be unreadable. Overlapping matches merge into one marker. A header whose name
contains the secret is dropped (the name cannot be redacted into a valid one)
and counted; names are matched ASCII-case-insensitively, because the HTTP
stack lowercases them. Hop-by-hop response headers and `Content-Length` are
dropped. The number of redactions is audited and returned. Boundary residual:
for a secret embedded in a larger base64 blob, the one base64 character on
each side that mixes secret bits with neighbouring bytes is not matched, so at
most 4 bits of the secret per side can survive; a base64 run shorter than 8
characters is not matched on its own. Redaction is defence in depth against
services that echo input. The destination rules are the real control.

**Changes during approval and use.** The approval binds a digest of the
destination: origin, path prefix, header name, value format, pinned CA and the
set of methods. The digest is the item's, not the narrowed scope's, so it
still detects item edits: if the owner removes a method from the item after
approval, calls are refused as below. One edit leaves the digest as it was: an
item without `methods` digests as one that lists only `GET`. So the approval also
resolves the request's scope against the item as it is, and each call checks the
grant's methods against what the item allows now. If the item changes between the request
and the approval, the approval is refused with a 409 and the owner reloads and
reviews. The approval page shows the value format with the secret as `…` (for
example `Bearer …`) and whether a CA is pinned. At call time warden re-reads
the item once and takes both the policy and the secret value from that single
read, so an item edited in between can never pair the old destination with a
new credential. If the digest no longer matches (including the format and the
CA), or the secret is gone or invalid, the call is a 409
(`policy changed; request access again`) and the agent must request again. A
grant that is revoked or expires while a call is in flight yields a 409
(`grant revoked during the call` or `grant expired during the call`), and the
call stops. If it was still connecting, nothing was sent, and the message is that of a
call refused at the start (`grant revoked` or `grant expired`). The window and the secret value are not part of the digest.

**Ending a call in flight.** Each call holds a slot among the calls in flight,
as a relay session holds its registration. Revoking a grant or an agent commits
first, then tells the slots of that grant or agent, which only sets a value and
wakes the call: a revocation never waits for an upstream or for a call to end.
The call races the upstream request against that signal, and whichever loses is
dropped. Dropping the request closes its connection (each call has a client of
its own) and whatever had arrived of the response, wherever it had got to,
unread. A revocation made by another process (`warden-server agent revoke`), and
the end of the window, reach no slot, so while a call is out it also checks its
grant every second, each check bounded to 1.5 s, as the relay does for sessions.
If no check succeeds for 10 s, the call ends with a 503 (`grant state unavailable
during the call`). A call that finishes first is checked once more after
redaction, and its response is discarded if the grant has ended. Stopping a call
cannot undo what the upstream has already done with it.

**Budget.** Each API grant may send 10000 calls per UTC day
(`WARDEN_PROXY_MAX_CALLS_PER_DAY`), counted in the database after `proxy::check` passes
and just before `proxy_call_started` is written. Past it the call is a 429 until
00:00 UTC, with a `proxy_call_limit_reached` entry and one notification a day per grant
(`proxy_call_limit_notified`). Calls refused by the checks before that point use none of
it. A call counted and then not sent (its start could not be recorded, its grant ended
meanwhile, the API could not be reached) is not given back: the limit bounds the entries
in the log, and this call may have written them.

**Audit.** `proxy_call_started` is written **before** the request is sent; if
it cannot be written, the call is refused and nothing is sent. `proxy_call` is
written after the call ends, whatever the outcome. An entry the log does not take waits in the
database. If the database does not take it either, the agent gets a 500 and no response.
It records: grant, method, origin and path
(never the query string, which may carry the agent's own data), status,
response size, redaction count and outcome. For a call that failed, was refused its
answer or was stopped, status and size are as far as the answer had come. If the broker stopped the call, the
entry also has `aborted` (`revoked`, `expired` or `grant_state_unavailable`), and it is written like a
revocation's entry: stored in the database first, so the log can neither delay the
agent's answer nor lose it. The secret never appears. The call
runs on its own task, so an agent that disconnects can neither stop it halfway
nor keep it out of the log.

A call refused before it starts (by `proxy::check` or the budget) has no
`proxy_call_started`, and its `proxy_call` entry goes through a limiter: 30 a minute
per agent, the rest counted in one `proxy_calls_refused_held` entry per agent per
minute. A call that did start always writes its result directly.

- **Request/response HTTPS only in v1** (decision). WebSocket and streaming
  APIs are out of scope for v1; diagnostics that need them go through SSH.
- **Strict TLS verification, no leaf pinning** (decision): API targets are
  expected to present certificates whose names match, either publicly trusted
  or issued by a private CA pinned in the item. Hostname checking is never
  disabled.

## 9. Approval authentication

- The web UI is served by warden over HTTPS on its tailnet name (Tailscale
  Serve terminates TLS with the ts.net certificate). The WebAuthn RP ID is
  that name: the dedicated node's name, or the approval Tailscale Service's
  (`WARDEN_PUBLIC_URL`). Changing it invalidates enrolled passkeys.
- **Passkey** (`webauthn-rs`): one-time enrollment via a code printed by
  `warden-server enroll` (CLI inside the container), valid 10 min, single use.
  Multiple passkeys may be enrolled (for example a phone and a synced
  passkey); listing and removal via the same server CLI. Making a code is not
  audited; enrolling a passkey with it is.
- **Phone-only approval** (decision): the approval UI port is granted in the
  tailnet policy to the owner's phone only, never to the workstation the agent
  runs on. The agent may have browser tools there, and synced passkeys may
  exist there; a prompt-injected agent must not be able to put an approval
  prompt in front of the owner on the machine it controls. The tailnet policy
  should have tests asserting that the workstation is denied on that port.
- **Tailscale identity** as a second check: the approval endpoints accept only
  requests carrying the owner's `Tailscale-User-Login` (set by Serve).
- Approval tokens: ≥128-bit random, single use, tied to one request, expire
  with the request, and stop working when the owner replaces them from the
  Pending page.

Request submission and proxy/relay use are restricted by the tailnet policy to
the devices the agents run on. An API call that needs a caller is authenticated
as an agent, as a delegate on the delegate routes, or, on `/v1/apps/self` and `/v1/approver/*`, as a
[trusted app](trusted-apps.md#calling-warden), which signs as an agent with a
signing key does. An agent is authenticated in one of two ways:

- **Signed requests** (protocol `warden-request-v1`, the full client side in
  [agent-protocol.md](agent-protocol.md)): the agent signs each call with an
  SSH key (Ed25519 or ECDSA P-256, which hardware such as the Secure Enclave
  or a TPM can hold behind an `ssh-agent`) whose public half the owner
  enrolled with `warden-server agent add <name> --public-key '<line>'`. The
  SSHSIG covers the broker's audience, the agent, method, request target,
  timestamp, a single-use nonce and the body's SHA-256. The broker checks the
  headers (any other `Warden-*` name is reserved and refused), that the key in
  the signature is enrolled and its agent not revoked, the
  clock (±60 s), the body (within the route's size limit, 413, and within
  a time that scales with that limit, the larger of 10 s and the limit at
  128 KiB/s: 10 s for 16 KiB, 16 s for the 2 MiB of a proxied call; 408),
  the signature and that the key is the named agent's, and then the nonce, in that
  order; it records a nonce only once the signature
  verified, keeps it 10 minutes and sweeps it with the request sweeper. A
  key in hardware cannot be copied off the agent's machine, a key in a file can,
  and a captured request cannot be replayed. **Key-signed agents do not need the owner's
  `Tailscale-User-Login`** (tagged devices have none): who may reach the API
  is decided by the tailnet policy (see the threat model).
- **Agent keys** (bearer, legacy): one per agent (e.g. `laptop`), created
  with `warden-server agent add <name>`, 256-bit random, shown once on stdout
  (what to run on the agent's machine goes to stderr, without the key), stored
  server-side only as a hash, sent as `Authorization: Bearer` on every API
  call, and accepted only together with the owner's Serve identity header.
  A request carrying both a bearer key and `Warden-*` headers is refused. The
  agent is allowed to know its key: it can request access and use the agent's
  grants, never approve. See the threat model for what a copied key can do.
- **Never through Funnel.** Both listeners are for tailnet peers only. Every
  route, `/healthz` and `/v1/info` included, refuses with
  401 a request carrying `Tailscale-Funnel-Request` (set by Serve on
  requests from the public internet through Tailscale Funnel), before any
  credential or body is looked at.
- The agent name is recorded on requests, grants and audit events, and shown
  on the approval page ("requested by `laptop`").
- One kind of request is not an agent's: a [call of a trusted
  app](proxy-operation.md#the-call-of-a-trusted-app) with the role `launcher`.
  The broker stores, lists and names it, and the owner can approve or deny it;
  the broker sends an approved one once. No
  agent sees it, and the field `agent` of its `request_created` audit entry is
  the app's name, beside the app's ID in `app_id`.
- Grants are bound to the requesting agent; another agent cannot use them.
  A relay grant is bound to the agent that requested it, and the relay logs
  the grant id with every session.
- `warden-server agent list|revoke <name>`: revoke disables the key
  immediately, cancels its pending requests, ends its grants and kills its
  relay sessions.
- For a bearer key on macOS, the CLI reads the key from the Keychain (not a
  config file); a signing key in hardware leaves nothing on the machine that can
  be copied.

The approval page, the notification (Home Assistant and ntfy) and the
`request_created` audit summary say whether an API request can modify
anything. The page shows **Read-only**, or **Can modify:** followed by the
non-read-only methods (for example `Can modify: POST, PUT`; a method warden does
not know comes last, called unknown), styled as a
warning, together with the methods and the path prefix of the narrowed scope.
The notification and the audit summary show `api github (read-only)` or `api
github (CAN MODIFY: POST, PUT)`.

### Active grants and live activity

The Access page lists saved rules independently of live grants. A rule can
issue access even when no grants are active, so the page keeps polling while
empty. Removing a rule requires confirmation and revokes its grants. During
confirmation the page defers live updates to keep the dialog in place.

The page lists a card per active grant with its Revoke button,
and under each what the grant is doing right now, from the relay's live
sessions and the proxy's calls in flight: for a relay grant each open session
(start time, bytes to and from the target, idle time), for an API grant each call in
flight (method and path, start time), under a live indicator ("2 sessions
open", "1 call in flight"). Idle time is the time since bytes were last read from
either side, the same quiet time the relay's idle timeout counts. The session's
250 ms watchdog notes it from the counters it already reads, by the broker's clock,
so the path that carries the bytes pays nothing for it; SSH keepalives and window
changes do not count. `/grants/live` sends seconds rather than a time, so a viewer's
wrong clock does not change what is shown, and a poll that changes only the idle
time rewrites only that text, so a selection in the card survives. A certificate grant shows when its one
certificate was issued (at approval) and when it expires, and says that certificate
logins are not visible to warden, so this does not show whether it was used: the
logins go straight to the target. The page
renders this server-side; `warden.js` refreshes it every 5 s from `GET
/grants/live` (owner only, `Cache-Control: no-store`) while the page is
visible, with at most one request in flight, and stops polling on a 401
or 403. A failed request keeps what is shown. A grant missing from the answer
(revoked or expired) loses its card, so ended activity is never shown as live;
keyboard focus inside a removed card moves to the Revoke button of the nearest
card that stays, after it, else before it, else to the heading. A grant in the
answer without a card (approved since the page loaded) reloads the page,
unless a revoke is in progress, and only once for a given set of grants
(remembered in session storage), so a reload cannot loop. The script builds
the area with DOM text nodes only, never HTML from the answer.

While the server's clock cannot be read as a date, the Access, Pending, History and
Automatic approvals pages open with a warning that says so and what still works. Access
then lists every grant not revoked, those that end last first and 100 at most, with
the date each was set to end instead of the time left, and Pending every request not
decided, with Deny only. Rules can
be paused or removed, but not added, changed or enabled. `/grants/live` and `/pending/live` carry `clock_wrong` while
it is wrong: when that no longer matches the page, Access reloads and Pending takes its `main` from the
server, with the buttons resting for a moment as for a new card. What was revoked or
decided meanwhile has no time of its own, and History says "while the server's clock
was wrong", also after the repair.

A record that cannot be read, such as a damaged one or an old grant of a kind no longer known, does
not hide the others on these pages. It is listed as unreadable, with only the id, agent and end
that are still valid, and logged without what is stored. A grant has Revoke alone, a request Deny
and a rule Remove. A grant or request without a valid id has no button: the card names
`warden-server agent revoke`, or a backup if the agent is damaged too. For a call of a trusted app it names
`warden-server app remove` if the call was approved, and says that a waiting one ends when it expires. A rule without one can only
be restored from a backup, or ended by revoking its agent. While a rule or the list of agents
cannot be read, Automatic approvals says so and only pauses and removes rules; **Always approve**
on the approval page of a request can still add one.

What gives access takes nothing from a record that cannot be read, and refuses at most the agent it
belongs to. While a live grant of an agent cannot be read, whatever kind it was, that agent gets no
GitHub token, commit signature or release step, and neither a rule nor the owner can approve one of
these for it: a grant passed over could be the one to use, or the one to replace. The approval page
of a GitHub token request then names the grant and has Deny alone, and revoking the grant on Access
ends that. Checks that look at the grants of every agent
pass over such a record and log it or leave it to those pages: a relay login by its key, the keys
that are bound, the notices before a grant ends and the expiry of requests. The exception is a rule
that cannot be read while warden follows a GitHub permission file: it cannot be compared with the
file, so no agent gets a GitHub token until the owner removes it.

A call is listed with the method and path its `proxy_call` audit entry
records, from one sanitization: the path never carries userinfo, query string
or fragment, and is `invalid` when the URL does not parse or is longer than
512 bytes with its origin, so the agent cannot put an unbounded string on the
owner's page. Revoking an API grant refuses its new calls and stops those in
flight; they are no longer listed once the grant has ended. Times are
rendered as UTC and shown in the viewer's local time by the script.

### Pending requests and live refresh

The Pending page lists a card per pending request. `warden.js` refreshes it every 5 s
from `GET /pending/live` (owner only, `Cache-Control: no-store`), under the same rules
as the grants page: while the page is visible, one request at a time, stopping on a
401 or 403, and keeping what is shown if a request fails. That route reads the
database only, so it changes nothing and costs the secret backend nothing. The page names
the requests it shows (`shown`), and the answer says how each of those that no longer wait
ended, as History does. The card says so in place of its buttons, in a live region, and the
"in N min" of each card follows the answer and the clock.

An open approval page asks the same route about its one request, and reads nothing else of the
answer. When the request ended, it says how where Approve and Deny were, and leaves what was
asked as it is: a page never changes what it asks the owner to approve. It takes back a passkey
prompt that is open, and an approval that is already on its way is refused by the server with
the same words. An answer of the owner that is on its way is waited for first, as it may be what
ended the request.

A refresh must not change what a tap lands on, as Deny has no confirmation (nor does
the one on the approval page). So a card that ends keeps its place and size, with its
buttons disabled, and is removed only while the page is hidden or when no live card is
left, where the server's empty state replaces `main` with the poll after the one that said
how the last request ended. A request without a card is
fetched from `/pending` itself, so all markup comes from the server, and goes at the
end, with its buttons disabled for its first second. Messages are overlaid at the
bottom and take the taps on them, and a tap or the Escape key dismisses one. A plain
"Denied." fades after 8 s; a warning stays. When one goes, the buttons it may have
covered are disabled for a second too. No refresh scrolls, and one moves focus only
when it replaces all of `main`, as when the server's clock goes wrong: back to the same
details or the same Deny, else to the title. The list says
so when polling or a refresh fails, or polling has stopped. The empty state polls as well, and what a denial said
survives onto it. Without script, the page is what the server rendered. No refresh ever
replaces a token: only pressing Approve… does.

### Screenshots

The unit test `every_page_renders_self_contained` renders every approval page
with fixture data and fails on inline styles, external origins, images or any
script and stylesheet other than `/static/warden.js` and `/static/warden.css`.
`scripts/screenshot-pages.sh <out-dir>` runs it with `WARDEN_RENDER_PAGES_DIR`
set, serves the pages on `127.0.0.1` and captures each at 320x568, 390x844,
466x678, 678x466, 626x890, 890x626 and 1280x800, light and dark, with
Playwright's Chromium headless shell (via uv). Screenshots are captured at viewport height (what
is on screen without scrolling), and those of a launcher's rule also after a press, such as with
Details or a confirmation open (`<page>+<state>-…`). They land in `<out-dir>/warden-pages/shots`
(the script deletes and recreates only that subdirectory); keep `<out-dir>`
outside the repository, as screenshots are never committed.

`scripts/playwright-run.sh scripts/check-grants-live.py <out-dir>` checks the live refresh of the
grants and pending pages the same way: it serves their fixtures with mocked
answers and asserts, in Playwright's Chromium headless shell on virtual time, that a 401 or 403
stops polling, that a grant missing from the answer loses its card, that a
request missing from it is marked in place, that a grant with no card reloads
the page exactly once, that a new request appears without a reload, also from
the empty state, that no live update moves a card, that the list says when it
stops updating, that the time left follows the answer, that polling posts
nothing, and that what a denial said stays on screen when the last card goes.
`scripts/playwright-run.sh scripts/check-devices.py <out-dir>/warden-pages` does so for enrolling and
removing an approver device, on the pages that the first script rendered.

## 10. Credential policy

The [PostgreSQL catalog](postgres.md) holds policy, including destinations,
allowed operations, host pins, visibility and credential bindings. The operator
approves its digest outside the database. Startup checks the deployment, its
audience and the revision, then validates the catalog with Connect. An edit requires
a stopped broker and a fresh startup. Agents and approvers cannot edit policy.

Only the migration tool discovers legacy items. Doctor also lists the vault's titles and
tags, to report an AWS access key that is no longer used. Serving resolves credential
slots by exact vault, item and field identifiers, checks type and state, and
reads the bound values at use. Replacing an item requires a new binding.
The file backend keeps its sealed local policy.

## 11. Audit log

- An append-only table in PostgreSQL, one JSON line per request / decision /
  grant / use / revoke / error, each carrying the previous entry's hash
  (tamper-evident chain).
- `warden-server audit export` writes it as JSON lines, to keep somewhere
  neither the server nor the database's administrators can modify (never secret
  values; goals are owner-visible free text).
- The approval UI has a read-only history view.
- `warden-server audit verify` checks the chain. The server's commands append
  while the server runs, under the database's write lock, so there is one
  chain. Opening the log verifies all of it in one snapshot without that lock,
  one entry at a time. The number and hash of the last entry are stored in the
  transaction that adds it. Each append checks that the log ends with that
  entry, and refuses to add to one that was cut, changed or replaced, also
  after a restart. `warden-server audit accept` takes another log on the
  owner's word.

## 12. State

PostgreSQL stores all broker tables, the audit log included. An advisory lock
serializes writer transactions, and a dedicated session lock prevents a second
serving broker on the same database. PostgreSQL can release that lock before an
earlier broker notices, so a broker that takes it waits 5 s and checks it again
before it serves. `WARDEN_DEPLOYMENT` names the schema and the id that every
connection checks, and the audience is in the same schema. warden writes no local
file, so a backup of the database holds the whole state. The secrets, the relay's
host key among them, come from the scheduler.

## 13. Deployment model

- warden runs as a container (multi-arch, distroless base), published as
  `ghcr.io/caldrin-dev/warden` with a build provenance attestation or built
  from this repository, as a non-root user with all capabilities dropped, a
  read-only root filesystem and no data volume. A
  [systemd service](deployment-systemd.md) is the alternative for hosts that
  should not run warden in a container, with less isolation.
- **Two supported ways to publish** the listeners: a dedicated node (below)
  or Tailscale Services (after it; the recommended one, see
  [deployment.md](deployment.md)). Both keep the rule that only Serve may
  reach the listeners.
- **Dedicated tailnet node** (decision): a Tailscale sidecar container shares
  its network namespace with warden only, so (a) the WebAuthn RP ID/origin is
  not shared with other services and (b) no other container can reach warden
  to forge `Tailscale-User-Login`. Both listeners stay on loopback inside that
  namespace. warden's outbound tailnet traffic also goes through this node,
  so tailnet grants are written for its tag.
- Exposure only via that node's Tailscale Serve, on **separate ports**: API
  (HTTPS), approval UI (HTTPS), SSH relay (TCP). The tailnet policy grants
  each port to its own set of devices (see §9): the approval UI to the owner's
  phone only, the API and relay to the workstation the agent runs on. Nothing
  is published on the LAN. The relay listener stays on loopback
  (`WARDEN_RELAY_LISTEN`) and is published as a Tailscale Serve **TCP**
  forward; `WARDEN_RELAY_PUBLIC_ADDR` is its tailnet address and port. Serve
  does not add identity to a raw TCP stream and every peer appears as
  `127.0.0.1`, so the relay authenticates the agent itself (by key) and the
  tailnet policy is the only network-level restriction on who reaches it.
- **Tailscale Services** (tested on Tailscale 1.104): a tagged
  host that already runs Tailscale publishes each endpoint as its own Service
  (`svc:warden` for the approval UI, `svc:warden-api` for the agent API) with
  `tailscale serve --service=svc:<name> --https=443`. Each Service has its own
  MagicDNS name, virtual IP and certificate on port 443, so the RP ID and
  origin belong to warden alone without a dedicated node. Network access is a
  grant with `dst: svc:<name>` and `ip: ["tcp:443"]`; a device without one
  cannot resolve the name, so the agent's machine cannot see the approval
  Service. `Tailscale-User-Login` reaches the backend as with plain Serve, but
  `Tailscale-App-Capabilities` only when the capability grant targets the
  host (`tag:` or its IP alias), not the `svc:` name; Serve strips a
  client-supplied value. The listeners must be reachable only from the host's
  Serve (or a reverse proxy it targets). The trade-off against the sidecar:
  the host's other local processes and containers are in the trust boundary
  unless isolated, where the sidecar keeps the namespace to warden alone. The
  relay is a raw TCP forward and is not covered here.
- **Tailscale is a hard requirement in v1** (decision). Caller identity sits
  behind an internal trait so other identity sources (mTLS, OIDC) can be
  added later, but only the Tailscale implementation ships.
- 1Password Connect runs on a network of its own that only warden joins, so
  it cannot reach warden's listeners, with a read-only token scoped to the
  `Warden` vault.
- Egress is limited to what warden needs: Connect, the notifiers, the
  origins of the API secrets and the relay targets.
- Secrets for warden itself (Connect token, notifier URLs and tokens) are
  passed from a secret manager, or in files named by `*_FILE` variables
  ([Secrets in files](configuration.md#secrets-in-files)), never written into the
  image or a repository.
- `warden-server doctor` checks all this from inside, as far as it can. It reports
  what it cannot see, such as the tailnet policy, as not checked and never as
  passed.

## 14. CLI and agent integration

- `warden login …`, `warden doctor`,
  `warden request ssh <target> --user <u> --for 30m --goal "…"`,
  `warden request api <secret> [--methods GET,POST] [--path /prefix] --for
  30m --goal "…"`, `warden request cancel <id>`, `warden status`,
  `warden ssh …`, `warden http …`, `warden revoke <grant>`. The full list is in
  [Configuration](configuration.md#cli-commands).
- `warden http <secret> <METHOD> <url> [-H 'Name: value']… [-d <body> | --data-file <path|->] [-i] [--fail]`
  calls an API through the `api` grant for the secret that covers the method
  and the path (the one that stays valid longest, if several do). The response
  body goes to stdout unchanged, and with `-i` the status line and headers go
  to stderr. The CLI records an `api` grant locally (secret name, origin,
  grant id, end time, methods and path prefix; never a secret; an older
  record without methods reads as `GET` and `/`) and exits 5 when no active
  grant covers the call, with a hint naming `warden request api --methods`.
  `--fail` exits 22 on an upstream status of 400 or more, as `curl --fail`
  does, and still writes the body. The CLI refuses non-https URLs and bodies
  over 1 MiB before sending.
- Relay targets need no different commands: `warden request ssh` and
  `warden ssh` work as for certificate targets. The grant tells the CLI to
  connect to the relay's address and log in as the target name, with the
  relay's host key pinned and the same per-grant `ssh-agent` holding the key
  (no certificate). The CLI records the route in the local `grant.json`;
  records without one are direct.
- Requests block (with progress on stderr) until a terminal state; exit codes
  distinguish approved / denied / expired / cancelled / error; Ctrl-C cancels
  the pending request and exits 130.
- A short usage doc ([agent-usage.md](agent-usage.md)) tells the agent to
  request with a precise goal and the narrowest scope.
- CLI config: server URL, agent name and, for a key-signed agent, the
  signing key's public half, its `ssh-agent` socket and the pinned audience;
  no secrets in the config file.

## 15. Quality bar

- Rust stable, edition 2024, `#![forbid(unsafe_code)]` in all crates,
  `clippy::pedantic` + `-D warnings`, `rustfmt` check, `cargo-deny`
  (licenses, advisories via RustSec, bans, sources) in CI. Any `#[allow]`
  carries a justification comment.
- Tests: unit tests for policy matching (origin matching edge cases, header
  placement, redirect handling, redaction encodings), approval binding
  (tampered duration/request rejected, replayed token rejected), certificate
  contents; integration tests with a fake Connect, fake notifiers, and a real
  OpenSSH server for cert and relay modes.
- License: MIT OR Apache-2.0.
- Naming: repo `warden`; crates.io packages `warden-broker` (server),
  `warden-broker-cli` (CLI), internal crates prefixed `warden-broker-`
  (`warden` and `warden-cli` are taken). Binaries: `warden` (CLI),
  `warden-server` (server).

## 16. Left to the implementation

- Crate layout, HTTP framework (axum), async runtime (tokio), templating for
  the approval UI (server-rendered, minimal JS beyond WebAuthn).
- Exact 1Password field names and the CLI's ssh-agent strategy, within the
  constraints above.
- Polling vs. long-poll vs. SSE for the CLI wait.
