# warden agent protocol

Cloudflare launch registration supplies `cloudflare_account` alongside the fixed origin. The provider carries `account`. Actions carry `method`, `path`, `account` and `group`. Only the broker handles real credentials. See [Cloudflare](cloudflare.md).

The PostgreSQL migration changes server storage only. Credential item and
field identifiers stay on the broker. Existing audience IDs must be preserved.

**Protocol version warden-request-v1**

The [native controller protocol](native-controller.md#wire-protocol) uses
the same listener under `/v1/delegate`, with a distinct identity and
one-use request records. Agent authentication and grants do not work there.

The [standalone launcher](agent-usage.md#standalone-launcher) needs
[broker policy](postgres.md#trusted-launchers) binding an existing
trusted device or signing key to a project, repository and target.
Its calls use authenticated HTTPS `POST`: see [the launch routes](#launch-routes). The
launcher never sends a bearer token of the agent, follows redirects or retries a dispatch.

All IDs are 32 lower-case hexadecimal characters. The standalone launcher
creates fresh session and generation IDs. `operation_b64` is the canonical
[operation](proxy-operation.md) in standard padded base64. Only
`approved` enables use. Poll on `pending`. Stop on `expired`, `denied`,
`cancelled`, `revoked`, `uncertain`, `completed` or an unknown status.
A lost response can mean the provider has already acted.

The bounded HTTP request has `transport` equal to `http`, a `method`,
an origin-form `path_and_query`, `headers` and `body_b64`. Headers in
both directions are arrays of pairs with a lower-case name and base64
value. Methods are limited to 32 bytes. An absent `accept` becomes
`*/*` before approval. An explicit value, including an empty one, is
preserved. The launcher sorts request headers by name, preserving the order
of repeated values. For example, `a:1, b:2, a:3` binds as
`a:1, a:3, accept:*/*, b:2`. The launcher removes a tool's
`Accept-Encoding` only for simple lists of `gzip` or `identity`. It
refuses other encodings and quality weights before requesting approval.
Use standard padded base64 for all binary data. The launcher
refuses unexpected fields and bounds responses to 2 MiB of JSON.
Provider bodies are limited to 1 MiB. Close the generation on exit,
failure or interruption. Expiry remains mandatory if close cannot arrive.

This document is the complete client side of the warden agent API: enough
to write a client in any language, on any machine, without reading warden's
code. The `warden` CLI is one such client; everything it does is described
here.

An *agent* is a program (or a person at a terminal) that asks the owner for
short-lived access and then uses it. The *broker* (`warden-server`) receives
the request, notifies the owner, who approves or denies it on their phone with
a passkey, and then issues the access: an SSH certificate, a session through
its SSH relay, or HTTPS calls it makes on the agent's behalf with a secret
the agent never sees.

Key-signed agents authenticate every API call by **signing it with an SSH key** whose
public half the owner enrolled on the broker (the *signing key*). The key
can live in hardware (a TPM, a YubiKey) behind an `ssh-agent`, so that it
cannot be copied off the agent's machine (a key in a file can), and a captured
request cannot be replayed. Older agents authenticate with a bearer key instead (see
[Bearer keys](#bearer-keys-legacy)); a new client should sign.

Contents:

1. [Prerequisites](#1-prerequisites)
2. [Enrollment](#2-enrollment)
3. [Signing requests](#3-signing-requests)
4. [Test vectors](#4-test-vectors)
5. [API conventions](#5-api-conventions)
6. [Endpoints](#6-endpoints)
7. [Using a grant](#7-using-a-grant)
8. [A worked client in POSIX shell](#8-a-worked-client-in-posix-shell)
9. [Where to keep the signing key](#9-where-to-keep-the-signing-key)
10. [Security notes](#10-security-notes)

## Controller channel

An enrolled macOS controller starts `warden launch --managed` directly.
Create a private Unix stream socket pair and pass one end as Warden's
standard input. Close the local duplicate. Within five seconds, write a
four-byte big-endian unsigned length and that many bytes of UTF-8 JSON,
at most 2 MiB. Supply exactly one frame. For example,

```json
{"session":"11111111111111111111111111111111","generation":"22222222222222222222222222222222","project":"33333333333333333333333333333333"}
```

The controller derives all three distinct IDs from its verified launch
and trusted configuration. The project must match the Warden enrollment.
An optional `operation` field contains the same bounded request object
as `/v1/launch/create` for approval before tool startup. A managed launch
refuses a separate `--operation` file.

Warden verifies the socket peer's UID and parent PID, checks the parent
executable path and registers a fresh command generation. The signed
session ID is the first 16 bytes of SHA-256, encoded as lower-case hex,
over ASCII `warden.controller.v1`, one NUL byte, then the ASCII project,
session and generation IDs in that order. This groups commands under one
controller generation while keeping their approvals independent.

Keep the other socket end open and silent until Warden exits. Close it
immediately if the caller disconnects, loses its scope or ends its launch.
EOF, further data or a socket error interrupts the command. Warden still
attempts to close the broker generation. Reconcile uncertain outcomes
before requesting another operation.

## Trusted device authentication

A [device client](trusted-devices.md) sends exactly one
`Authorization: WardenDevice build-agent` header with its public agent name,
no `Warden-*` headers and no identity headers. Serve must supply one
`Tailscale-App-Capabilities` header with one matching entry,
`{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}`.
The broker checks active enrolment on every request. This mode uses the
same routes without SSH signatures. Only the trusted proxy may reach the
backend. Device GET approvals may return `automatic` with an existing
request ID on reuse. For these grants the proxy restricts the advertised
path prefix to the exact path with no query, extra headers or body.

## 1. Prerequisites

The broker is reachable only over a Tailscale tailnet. An agent machine
needs:

- **Tailnet membership.** The machine runs Tailscale and is a node of the
  owner's tailnet. It may be a user's device or a tagged device (for example
  a server tagged as an agent host); signed requests work from both.
- **Access to the broker's API.** The broker's API is published with
  Tailscale Serve over HTTPS at the root of its own origin: the broker
  node's tailnet name, for example `https://warden.example.ts.net`, or a
  Tailscale Service of its own, for example
  `https://warden-api.example.ts.net`. The tailnet
  policy must allow the agent machine to reach that port. When the deployment
  puts a gateway in front of the broker that admits callers by a Tailscale
  application capability, the tailnet policy must also grant that capability
  to the agent machine (or its tag). The owner sets both up; ask them.
- **Access to the relay**, only if some targets are reached through the
  broker's SSH relay: the relay's TCP port (a Tailscale Serve TCP forward on
  the same node, announced in each relay grant) must be allowed for the agent
  machine too.
- **Never the approval UI.** The approval pages live on another port (or
  another Tailscale Service) that the tailnet policy grants to the owner's
  phone only. An agent machine must
  not be able to reach it, so that a compromised agent can never put an
  approval prompt in front of the owner.
- **A clock within 60 seconds of the broker's** (use NTP), because signed
  requests carry a timestamp.
- **OpenSSH 8.9 or later** for `ssh-keygen -Y sign` and for using grants,
  or an SSHSIG implementation in your language.

Use the broker's URL exactly as given, with nothing after the host: the API
paths below are at the root. No proxy between the agent and the broker may
rewrite the path or query, since both are signed.

Never set the `Tailscale-User-Login` header (or any `Tailscale-*` header)
yourself. Tailscale Serve sets it, for user devices only, after
authenticating the machine.

Never expose the API through Tailscale Funnel: it is for tailnet peers only.
Serve marks requests that came through Funnel with the
`Tailscale-Funnel-Request` header, and the broker refuses every such request,
on every path (`/healthz` and `/v1/info` included), with
`401 {"error":"unauthorized"}`, whatever credentials it carries.

## 2. Enrollment

### Key types

The signing key must be one of:

| Key type | Typical source |
|----------|----------------|
| `ssh-ed25519` | a key file, or an `ssh-agent` holding one |
| `ecdsa-sha2-nistp256` | TPM (`ssh-tpm-agent`), YubiKey PIV |

The broker refuses at enrollment RSA keys, ECDSA keys on other curves,
security keys (`sk-ssh-ed25519@openssh.com`,
`sk-ecdsa-sha2-nistp256@openssh.com`: they need a touch for every signature,
and every API call is signed) and certificates. A P-256 key's point must be in
uncompressed form, the one OpenSSH writes, so that each key has one
fingerprint. See
[section 9](#9-where-to-keep-the-signing-key) for how to create a key.

### Registering the key

Give the owner the public key line (the content of the `.pub` file, for
example `ecdsa-sha2-nistp256 AAAAE2VjZHNh… build-bot@host`) and an agent
name of 1 to 32 characters matching `^[a-z0-9][a-z0-9-]{0,31}$`. The owner
runs, on the broker:

```sh
warden-server agent add <name> --public-key '<public key line>'
```

This creates a key-signed agent; no bearer key is printed, and nothing
secret changes hands. It prints the matching `warden login` command, for those
using the CLI. An existing bearer-key agent is switched with
`warden-server agent set-key <name> '<public key line>'`: its bearer key stops
working at once. `warden-server agent list` shows each agent's kind of
authentication and its key's fingerprint
(`SHA256:…`, the same as `ssh-keygen -lf <key>.pub`); compare it with yours.
`warden-server agent revoke <name>` disables the agent, cancels its pending
requests, ends its grants and kills its relay sessions.

A key belongs to one agent: enrolling a key that another agent has is
refused, and a revoked agent keeps its key, so a revoked agent's key can
never be enrolled again, under any name. After a revocation, make a new key.

### Pinning the audience

Every broker has an **audience**: a random identifier of 32 lowercase hex
characters, created once and never changed. Signatures name it, so a request
signed for one broker is refused by every other broker, even one where the
same key is enrolled. Fetch it once, when you set the client up:

```sh
curl -sS https://warden.example.ts.net/v1/info
```

```json
{"protocols":["warden-request-v1"],"audience":"40ad20029e94984d193159667b296d8a"}
```

Store the audience in the client's configuration with the broker URL, the
agent name and the public key (none of these is secret), and use the stored
value from then on. Check that `protocols` contains `warden-request-v1`.
If `/v1/info` later reports another audience, stop and ask the owner: you are
talking to another broker, or the broker's data was reset. Then make one
signed call, such as `GET /v1/grants`, to confirm the enrollment works.

## 3. Signing requests

Every call to the API except `GET /healthz` and `GET /v1/info` is signed.

### Headers

| Header | Value |
|--------|-------|
| `Warden-Agent` | The agent name. |
| `Warden-Timestamp` | The current time in Unix seconds, plain decimal: digits only, no sign, no leading zero, no fraction. |
| `Warden-Nonce` | 16 fresh random bytes as 32 lowercase hex characters, from a cryptographic random source. New for every request. |
| `Warden-Signature` | The SSHSIG signature of the canonical message (below), as standard base64 (with `=` padding) of the binary signature blob, on one line. This is the armored output of `ssh-keygen -Y sign` without the `-----BEGIN SSH SIGNATURE-----` and `-----END SSH SIGNATURE-----` lines, its lines joined with no separator. |

Send each of the four headers exactly once, with one value. Do not send an
`Authorization` header with them. See [Rules](#rules) for what is refused.

### The canonical message

The signature covers this text, UTF-8, exactly eight lines, each ended by a
single `\n` (LF, also after the last line), with no other whitespace, no
spaces around the colons and no trailing spaces:

```text
warden-request-v1
audience:<audience>
agent:<agent name>
method:<METHOD>
target:<path and query exactly as sent on the request line>
timestamp:<Warden-Timestamp>
nonce:<Warden-Nonce>
body-sha256:<lowercase hex SHA-256 of the exact body bytes; of the empty string when there is no body>
```

- `audience` is the pinned audience; `agent`, `timestamp` and `nonce` are the
  header values, character for character.
- `method` is the HTTP method as sent, uppercase for every endpoint here
  (`GET`, `POST`).
- `target` is the request target in origin form: the path, and `?` and the
  query if there is one, byte for byte as on the HTTP request line. It is
  what you put after the host in the URL, for example `/v1/grants` or
  `/v1/requests/0b8f4c1e9d2a47f3a5c6e7d8f9a0b1c2?wait=30`. It starts with `/`,
  is visible ASCII (no spaces, no non-ASCII: percent-encode them), has no
  `#` fragment and is at most 8192 bytes. The broker rebuilds the message
  from the request-target it receives, so sign exactly what you send, and
  do not let the HTTP library normalise the path or re-encode the query after
  you signed it. Send targets in a form no intermediary has a reason to
  change: no empty query (a bare trailing `?`), no percent-encoding of
  characters that need none (`%41` for `A`, `%2D` for `-`), and uppercase hex
  digits in the percent-encodings you do need (`%2F`, not `%2f`). An
  intermediary that normalises the target would make the signature fail.
- `body-sha256` is the SHA-256 of the bytes of the request body exactly as
  sent (after any encoding, before any transfer framing). A request without a
  body (every `GET`, and the bodiless `POST`s) uses the hash of the empty
  string, `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

### Making the signature

Sign the canonical message as an SSHSIG ([OpenSSH
`PROTOCOL.sshsig`](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig))
with:

- namespace **`warden-request-v1`**;
- hash algorithm **`sha512`** (the `ssh-keygen` default; the broker also
  accepts `sha256`);
- the enrolled key.

With OpenSSH and a key in an `ssh-agent`:

```sh
ssh-keygen -Y sign -n warden-request-v1 -f signing-key.pub < message > message.sig
```

Given the public key file with `-f`, `ssh-keygen` asks the agent at
`SSH_AUTH_SOCK` to sign; given the private key file, it signs itself.
If the agent does not hold the key, `ssh-keygen` silently falls back to a
private key file of the same name without `.pub` next to it, if one exists.
For a key that must never be on disk, keep no private key file beside the
`.pub`, and check that `ssh-add -L` lists the key before relying on the agent.
With no file argument it reads the message from standard input and writes
the armored signature to standard output. Turn the armored signature into
the header value with `sed '1d;$d' message.sig | tr -d '\n'`.

### The SSHSIG format

For a client that implements SSHSIG itself, or talks to an `ssh-agent`
socket directly, here is the layout from `PROTOCOL.sshsig`. `string` is a
`uint32` big-endian length followed by that many bytes, as everywhere in the
SSH protocol ([RFC 4251](https://www.rfc-editor.org/rfc/rfc4251#section-5)).

The key signs this preimage, not the message itself:

```text
byte[6]   "SSHSIG"
string    namespace          "warden-request-v1"
string    reserved           empty
string    hash_algorithm     "sha512" (or "sha256")
string    H(message)         the raw 64-byte SHA-512 (or 32-byte SHA-256)
                             digest of the canonical message, not hex
```

The signature blob, which `Warden-Signature` carries in base64, is:

```text
byte[6]   "SSHSIG"
uint32    version            1
string    publickey          the signing key in SSH wire format (the
                             base64 field of the .pub line, decoded)
string    namespace          "warden-request-v1"
string    reserved           empty
string    hash_algorithm     "sha512" (or "sha256")
string    signature          the SSH signature of the preimage: string
                             algorithm name, then string signature data
                             (Ed25519: the 64-byte signature; ECDSA P-256:
                             mpint r and mpint s, signed over SHA-256 of the
                             preimage as ecdsa-sha2-nistp256 specifies)
```

The blob must be exactly this encoding, with every length correct and nothing
extra; `ssh-keygen` and `ssh-agent` produce it.

Through an `ssh-agent`, send `SSH_AGENTC_SIGN_REQUEST` (message 13) with the
key blob, the preimage as the data and flags 0; the
`SSH_AGENT_SIGN_RESPONSE` (message 14) carries the `signature` field above,
ready to put in the blob.

### Rules

- **One request, one nonce.** Every HTTP request gets a fresh nonce and a
  fresh timestamp, and is signed anew. This includes each long poll and each
  retry: a request is never resent with an old signature, since the broker
  refuses a nonce it has already seen.
- **Clock skew.** The broker refuses a timestamp more than 60 seconds away
  from its own clock, in either direction.
- **Header form.** Each `Warden-*` header appears once, with one value.
    A request is refused with 401 if:
    - any `Warden-*` header comes together with an `Authorization` header;
    - a `Warden-*` header is repeated or carries several values;
    - `Warden-Signature` is longer than 4096 characters (it is refused before
        it is decoded; real signatures are under 400);
    - it carries any other `Warden-*` header: other `Warden-*` header names
        are reserved and refused.
- **Errors.** An authentication failure is a 401. Branch on the status
  only. The body is `{"error":"unauthorized"}` for a signature failure,
  but it may say something else for other failures (for example
  `{"error":"agent revoked"}`). The precise reason is in the broker's log.
  Check your clock, your audience and the bytes you signed against what you
  sent.

### What the broker checks

In this order, stopping at the first failure. Every failure is a 401,
except a busy broker or one whose own clock is unusable (503), an oversized body
(413), a body too slow to arrive (408) and a database failure on the broker's side (500):

1. The four `Warden-*` headers are present, each once, and well formed;
   `Warden-Signature` is at most 4096 characters; no other `Warden-*` header
   and no `Authorization` header is present.
2. The public key in the signature is registered to an agent that is not
   revoked, or to a [trusted app](trusted-apps.md#calling-warden) that is not
   removed. In the steps below, such an app counts as the agent. Whether the
   name in `Warden-Agent` exists is not looked at here.
3. The timestamp is within 60 seconds of the broker's clock.
4. The body is read, if the broker has room for it now (503 if not, see
   [section 5](#5-api-conventions)), within the endpoint's size limit and
   within the time allowed for that limit ([section 5](#5-api-conventions): 10 seconds, or
   16 for `POST /v1/grants/{id}/http`). A larger body is refused with 413,
   and a body still incomplete when the time is up with 408, at this step,
   before the signature is checked.
5. The signature verifies: namespace `warden-request-v1`, hash `sha512` or
   `sha256`, made by exactly that registered key, over the canonical
   message rebuilt from the request as received; and `Warden-Agent` names the
   agent the key is registered to.
6. The pair (agent, nonce) has not been seen before. It is remembered for 10
   minutes, which covers the whole 60-second window on either side. Only a
   request whose signature verified is remembered.

Signed agents do not need the owner's `Tailscale-User-Login`: tagged devices
have none. Who may reach the broker at all is decided by the tailnet policy
(section 1).

### Bearer keys (legacy)

Agents enrolled with `warden-server agent add <name>` (no `--public-key`)
authenticate with `Authorization: Bearer wdn_…` instead of the `Warden-*`
headers. Such calls must also come from a device of the owner (Serve's
`Tailscale-User-Login` must be the owner's login), or they are refused with
`403 {"error":"forbidden"}`; a missing, unknown or revoked key is
`401 {"error":"unauthorized"}`. A bearer key can be replayed by whoever
copies it, so new clients should sign.

## 4. Test vectors

These vectors are generated with the throwaway Ed25519 key in
[`crates/proto/tests/fixtures/throwaway-test-only-signing-ed25519.key`](../crates/proto/tests/fixtures/throwaway-test-only-signing-ed25519.key)
(a test key that protects nothing; never enroll it), whose public key is:

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFtEYSaZPFM5lYU6qb0mU18GImVC77EbHBHD9eXvkSjX warden throwaway test vector key, not a secret
```

The same values are in
[`crates/proto/tests/fixtures/signing-v1.json`](../crates/proto/tests/fixtures/signing-v1.json),
and warden's tests check that this document, that file and the code agree.
Ed25519 signatures are deterministic, so signing a vector's message with
that key (namespace `warden-request-v1`, hash `sha512`) must reproduce its
signature exactly. ECDSA signatures are randomised, so the
[P-256 vector](#vector-3-ecdsa-p-256-verify-only) can only be verified, and
for ECDSA you check that your signatures verify.

### Vector 1: create a request (`POST` with a body)

Inputs:

| Field | Value |
|-------|-------|
| audience | `40ad20029e94984d193159667b296d8a` |
| `Warden-Agent` | `build-bot` |
| method | `POST` |
| target | `/v1/requests` |
| `Warden-Timestamp` | `1793091600` |
| `Warden-Nonce` | `ee517b64804ef8916b8386eeaa436de0` |

Body (no trailing newline):

```json
{"goal":"list open pull requests to triage issue 42","access":{"kind":"api","secret":"github"},"window":"15m"}
```

SHA-256 of the body:
`7b4d5ced01700c9d1f327ea0468eb7f7415f721be9174d9b1787fac19f97e3bc`

Canonical message (every line ends with `\n`):

```text
warden-request-v1
audience:40ad20029e94984d193159667b296d8a
agent:build-bot
method:POST
target:/v1/requests
timestamp:1793091600
nonce:ee517b64804ef8916b8386eeaa436de0
body-sha256:7b4d5ced01700c9d1f327ea0468eb7f7415f721be9174d9b1787fac19f97e3bc
```

SHA-256 of the canonical message (all 8 lines, final `\n` included):
`4ae35bb0a07a66df1cb95810a28ef919bdba8c7eefe55f8ec8080a8576944620`

`Warden-Signature`:

```text
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgW0RhJpk8UzmVhTqpvSZTXwYiZULvsRscEcP15e+RKNcAAAARd2FyZGVuLXJlcXVlc3QtdjEAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVkMjU1MTkAAABAlPvk/zRidR1rxdes/qGezl9WbfbZEwmU+4JPvdcjBCat/6nB0FMHMxOYHx6pi/cl/inmt+L63OYj+2lDb5wGDg==
```

### Vector 2: long-poll a request (`GET` with a query, no body)

Inputs:

| Field | Value |
|-------|-------|
| audience | `40ad20029e94984d193159667b296d8a` |
| `Warden-Agent` | `build-bot` |
| method | `GET` |
| target | `/v1/requests/0b8f4c1e9d2a47f3a5c6e7d8f9a0b1c2?wait=30` |
| `Warden-Timestamp` | `1793091600` |
| `Warden-Nonce` | `4a445d4dbb87ff887c7ee560e015dadb` |

No body. SHA-256 of the (empty) body:
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`

Canonical message:

```text
warden-request-v1
audience:40ad20029e94984d193159667b296d8a
agent:build-bot
method:GET
target:/v1/requests/0b8f4c1e9d2a47f3a5c6e7d8f9a0b1c2?wait=30
timestamp:1793091600
nonce:4a445d4dbb87ff887c7ee560e015dadb
body-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

SHA-256 of the canonical message:
`2303c5f701c4085cc29ed3c7e0978bc5a4b20c71152bdd69eecb1151c50a2568`

`Warden-Signature`:

```text
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgW0RhJpk8UzmVhTqpvSZTXwYiZULvsRscEcP15e+RKNcAAAARd2FyZGVuLXJlcXVlc3QtdjEAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVkMjU1MTkAAABA9sQPlnSUAsLdic8E6k3x17XCbv3vxLsAG+ogblqBwrMwBZElIqCAqPO2vVopQyofr2hakmLDYOGHFNMbg9mzCw==
```

### Vector 3: ECDSA P-256 (verify only)

A signature over the canonical message of vector 1, made with a throwaway
P-256 key (namespace `warden-request-v1`, hash `sha512`). The private key was
discarded: this vector checks that a verifier handles
`ecdsa-sha2-nistp256` signatures, as Secure Enclave, TPM and PIV keys
produce.

Public key:

```text
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBC+QqOP9eVCRD+mZKR9M9swQ1UATTw3+lcxT1Yj8H0huXEBHMc58PIqZfCWeiPzLR8jnMD8GKW77zKgpJ5a91W0= warden throwaway P-256 test vector key, not a secret
```

`Warden-Signature`:

```text
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAEEEL5Co4/15UJEP6ZkpH0z2zBDVQBNPDf6VzFPViPwfSG5cQEcxznw8ipl8JZ6I/MtHyOcwPwYpbvvMqCknlr3VbQAAABF3YXJkZW4tcmVxdWVzdC12MQAAAAAAAAAGc2hhNTEyAAAAYwAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASAAAACBwZSOEMIbCLLtADjA5B/WhOpW48NiXwO6oh9ebjlOQUgAAACBRM0a5nkMa/v6ei0rMK6xbkRVE96JqAYC5i/XAXhwj9Q==
```

### Checking an implementation with OpenSSH

```sh
printf 'warden-request-v1\naudience:40ad20029e94984d193159667b296d8a\nagent:build-bot\nmethod:GET\ntarget:/v1/requests/0b8f4c1e9d2a47f3a5c6e7d8f9a0b1c2?wait=30\ntimestamp:1793091600\nnonce:4a445d4dbb87ff887c7ee560e015dadb\nbody-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n' > message
openssl dgst -sha256 -r message
```

The hash is `2303c5f7…50a2568`. Then re-armor a `Warden-Signature` value
(`$SIG`) and verify it against the key:

```sh
{ echo '-----BEGIN SSH SIGNATURE-----'; printf '%s' "$SIG" | fold -w 70; echo
  echo '-----END SSH SIGNATURE-----'; } > message.sig
echo 'build-bot ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFtEYSaZPFM5lYU6qb0mU18GImVC77EbHBHD9eXvkSjX' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I build-bot -n warden-request-v1 -s message.sig < message
```

For vector 3, write vector 1's message to `message` the same way and put
the P-256 public key in `allowed_signers`.

An SSHSIG blob carries the signer's public key, so a verifier must check
that it is the expected key, as `-Y verify` with an allowed-signers file does
(`-Y check-novalidate` does not).

## 5. API conventions

- **Base URL.** All paths are relative to the broker's root, for example
  `https://warden.example.ts.net/v1/grants`. HTTPS only (Tailscale Serve
  terminates TLS with the node's `ts.net` certificate).
- **Pinned server key.** A client can be given the SHA-256 of the DER
  `SubjectPublicKeyInfo` of the server's key, as 64 lowercase hex characters
  (`warden login --server-key`). It then accepts a server with exactly that key,
  over TLS 1.3: it checks the handshake's signature against the certificate's
  key, and neither the certificate's name, dates nor issuer. It refuses the
  connection otherwise, without falling back to public authorities.
- **JSON.** Request and response bodies are JSON (UTF-8). Send
  `Content-Type: application/json` with every JSON body; without it the
  broker answers 415. Unknown fields in a request body are ignored.
- **Size limits.** A request body is at most 16 KiB, except on
  `POST /v1/grants/{id}/http` and `POST /v1/commit-signing/sign`, which accept
  2 MiB, and `POST /v1/release/manifest`, which accepts 128 KiB (a manifest of
  at most 64 KiB, as base64 in JSON). Over the limit is 413
  `{"error":"request body rejected"}`. This is checked before the signature
  is verified, so an oversized request signed with an enrolled key gets a 413,
  not a 401. With a key that is not enrolled, or whose agent is revoked, it
  gets a 401.
- **Time limit.** The body of a signed request must arrive within a time
  that scales with the endpoint's size limit: the larger of 10 seconds and
  the limit at 128 KiB per second, counted from when the broker starts
  reading it. That is 10 seconds for the 16 KiB and 128 KiB endpoints and 16
  seconds for the two 2 MiB ones. A body still incomplete then is
  `408 {"error":"request body timed out"}`, also before the signature is
  checked. Send the body at once: sign it buffered, not streamed slowly.
- **Load limits.** The broker reads at most 32 MiB of signed request bodies
  at once before their signatures are checked, over all callers, and at most
  8 MiB of them sent with one agent's key. It also reads at most 32 bodies at
  once with one agent's key before their signatures are checked. A body is
  counted at its `Content-Length`, or at the endpoint's size limit without
  one; a request with no body is not counted. A body that does not fit, or
  one more than that number, is
  `503 {"error":"broker busy; try again"}` before it is read: retry after a
  moment. Each listener also caps its open connections (256 for the agent
  API, 64 for the approval UI) and closes any connection beyond that without
  an answer, which reaches the agent through Tailscale Serve as a 502. Request
  headers must arrive within 120 seconds of the broker starting to wait for
  them, which also closes a keep-alive connection idle that long. Connections
  are HTTP/1.1. The two caps do not add up for many agents: 16 agents each with
  16 status long-polls waiting fill the agent API's 256 connections, and further
  connections are closed until some end.
- **Identifiers.** Request and grant ids are 32 lowercase hex characters.
  A malformed id in a path is `400 {"error":"invalid id"}`.
- **Times** are Unix seconds (integers).
- **Errors** have the body `{"error":"<message>"}`. Messages are for people
  and for logs; branch on the status code, except where a message is given
  below as fixed. Treat a message as untrusted text: strip control
  characters before printing it.
- **Common statuses** for every signed endpoint: 401 (authentication
  failed, or the agent is revoked; branch on the status, as the body varies,
  see [Rules](#rules)), 408 (body too slow), 413 (body over the limit), 500 `{"error":"internal error"}`, 503 (the broker's secret
  backend is unavailable: `{"error":"secret backend unavailable"}`; a
  short contention, `{"error":"request slot contended; retry"}`; too
  many bodies being read, `{"error":"broker busy; try again"}`; or the broker's
  own clock is unusable, with a message that says so: only the owner can repair
  that, so do not retry at once). An unknown
  path is `404 {"error":"not found"}`.
- **Retrying.** 5xx statuses and transport errors may be retried with
  backoff (the CLI starts at 1 s and doubles up to 15 s), each attempt signed
  anew. A 4xx is final: do not retry it unchanged.
- **A change that may have been made.** If the database does not confirm a change,
  the broker cannot tell whether it was made. It answers 503 with a message that
  begins `the database did not confirm the change, so it may have been made`, often
  followed by where to look, such as `warden status` or, for a launcher, the call that
  shows it. Do not retry such a call before you have looked: it can make the same
  change a second time.
- Responses carry `Cache-Control: no-store`. Redirects are never used; do
  not follow one.

## 6. Endpoints

| Method and path | Purpose |
|-----------------|---------|
| `GET /healthz` | Liveness, unauthenticated. |
| `GET /v1/info` | Protocols and audience, unauthenticated. |
| `/v1/launch/*` | The launches of `warden launch` and of trusted apps: see [the launch routes](#launch-routes). |
| `POST /v1/requests[?partial=1]` | Ask for access. |
| `GET /v1/requests` | The agent's own pending requests. |
| `GET /v1/requests/{id}[?wait=N]` | A request's state; long poll. |
| `POST /v1/requests/{id}/cancel` | Withdraw a pending request. |
| `GET /v1/apps/self` | Only for a [trusted app](trusted-apps.md#calling-warden): its name and the roles it holds now. |
| `/v1/approver/*` | Only for a trusted app that is an approval screen: [enrolling approver devices](approver-devices.md#enrolling), [what they show of a request](approver-devices.md#getting-a-statement), [the decisions that they sign](approver-devices.md#sending-a-decision) and [denying](approver-devices.md#denying). |
| `GET /v1/grants` | The agent's live grants. |
| `POST /v1/permissions/check` | What the agent is allowed now, without asking. |
| `POST /v1/permissions/request[?partial=1]` | Ask for several permissions at once. |
| `GET /v1/offers` | What the agent may request: targets, API secrets, GitHub, commit signing, releases, tailnets. |
| `GET /v1/offers/repository/{owner}/{name}` | Whether GitHub tokens, commit signing and releases work for one repository. |
| `POST /v1/grants/{id}/revoke` | End a grant. |
| `POST /v1/grants/{id}/http` | Make an HTTPS call with an `api` grant. |
| `GET /v1/commit-signing/key` | The public half of the broker's commit signing key. |
| `POST /v1/commit-signing/sign` | Have a commit signed, under the agent's active commit signing grant. |
| `POST /v1/github-token` | Mint a GitHub App installation token under the least privileged ordinary grant covering the repository and permissions. |
| `POST /v1/github-read-token` | Read pull requests and checks, optionally issues, using an exact scheduled rule. |

### Launch routes

Two kinds of launch use these routes: that of an agent, by [`warden launch`](#trusted-launcher-registration), and that
of a [trusted app](#launches-of-a-trusted-app). Each has a credential of its own, that of an agent from launch protocol 3
on, which its calls show as `Authorization: WardenLaunch wdl_…`. The broker knows from its own record whose launch a
credential is of. A dash means that the route refuses that kind of launch.

| Route | An agent's launch | An app's launch |
|---|---|---|
| `POST /v1/launch/register` | By the agent. `protocol`, `session`, `generation`, `project`, `repository`, `target`, `goal`. 200 with `origin`, the exclusive Unix deadline `end_before` and, from protocol 3 on, `credential` | By the app, [signing](#3-signing-requests) as itself. [Its own fields](#launches-of-a-trusted-app). 200 with `credential` |
| `POST /v1/launch/renew` | By the credential. `{}`. 200 `{"end_before":…}` | The same |
| `POST /v1/launch/close` | By the credential or by the agent, with every launch protocol. `generation`. 204 | The same, by the credential or by the app signing as itself |
| `POST /v1/launch/create` | `generation`, `request`. 200 with `operation_b64`, `status` | By the credential. [What `describe` answered](#describing-a-call), or [a git fetch](launchers.md#fetching-with-git) or [push](launchers.md#pushing-with-git), [a call to a service](launchers.md#calling-a-service), [a command over SSH](launchers.md#running-a-command-over-ssh) or [a commit to sign](launchers.md#signing-a-commit), with `generation` and `nonce`. 200 with [what became of it](launchers.md#asking-for-a-call) |
| `POST /v1/launch/status` | `operation_b64`. 200 with the same `operation_b64` and updated `status` | By the credential. `{"generation":"…","operation":"…","wait":30}`, `wait` optional. 200 with [where the call stands](launchers.md#watching-and-withdrawing-a-call), after a change or `wait` seconds |
| `POST /v1/launch/cancel` | As for `status` | By the credential. As for `status`. The same, once the call is withdrawn |
| `POST /v1/launch/abandon` | `operation_b64`. 200 as for `status`: its caller stopped waiting | By the credential. As for `cancel`: [its command stopped waiting](launchers.md#when-the-command-stops-waiting) |
| `POST /v1/launch/deploy` | `generation`, `plan`, `run`, `cleanup`, optional `logs`. 200 with the plan's `operation_b64`, `status` | - |
| `POST /v1/launch/use` | `operation_b64`, `request`. 200 with the filtered provider `status`, `headers`, `body_b64` | - |
| `POST /v1/launch/cloudflare/{create,use}` | As `create` and `use`, for [larger uploads](#launcher-operations) | - |
| `GET /v1/launch/stream/{digest}` | [A stream](#launcher-streams), over WebSocket | - |
| `POST /v1/launch/describe` | - | By the credential. [A call](#describing-a-call). 200 with its description |
| `POST /v1/launch/use/{operation}` | - | By the credential. The exact bytes of the approved call, as `application/octet-stream`, at most 2 MiB, or 16 MiB for a git fetch or push and 256 KiB for a commit. 200 with the `status` of GitHub or of the service, `headers`, `body_b64` and `redactions`, for a command over SSH with its exit code as `status`, `stdout_b64` and `stderr_b64`, for a commit with its `signature`, the ID of the signed `commit` and the `public_key`, or, for a git fetch or push, [git's answer as a stream](launchers.md#fetching-with-git), for which the request has to be HTTP/1.1 or later |
| `POST /v1/launch/check` | - | By the app, signing as itself. [`project`, `repository`, `calls`](launchers.md#calls-that-never-ask-you), and `session`, optional. At most 64 KiB. 200 with a list, one entry for each call |
| `GET /v1/launch/rules`, `GET /v1/launch/requests` | - | By the app, signing as itself. [Its own rules and requests](launchers.md#reading-rules-and-requests-back) |
| `POST /v1/launch/rules/{id}/{pause,remove}` | - | By the app, signing as itself. `{}`. [It stops a rule of its own](launchers.md#a-launcher-stops-its-own-rule) |

Where the table does not say who calls for an agent's launch, that depends on the launch protocol: with 3 the
launch's credential, before that the agent.

### Trusted launcher registration

This section is about the launches of `warden launch`. A [trusted app](launchers.md) registers its own on
the same routes. An agent [authenticates](postgres.md#trusted-launchers) the registration, and
[with protocol 3](#the-credential-of-an-agents-launch) nothing else, except to close the launch. With the
protocols before that, it uses the same authentication on every call, including WebSocket upgrades.
Use [trusted device authentication](#trusted-device-authentication) or
sign the exact request with a fresh nonce and the pinned broker audience.
Never mix modes or retry with another identity. Device mode covers every
process on the machine. Use JSON without query parameters.

`POST /v1/launch/register` takes `session`, `generation` and `project`
(three distinct 32-digit lowercase hex identifiers), `repository`
(lowercase owner/name), `target` and `goal`. The broker checks the pinned
identity, repository, project and target against offline policy. A successful
response is HTTP 200 with the canonical HTTPS `origin` and exclusive Unix
deadline `end_before`. Before protocol 3, an authenticated renewal of the same live registration
extends the lease to 900 seconds from the broker's current time. Neither
registration nor renewal grants or extends provider access.

For a [Tailscale target](1password-items.md#tailscale-target) the response also has `tailnet`, the name of
the tailnet. Without the field the calls go to Nomad. If the broker cannot read the target, it answers 503
instead of leaving the field out. Each such answer counts as a request towards the [limits](configuration.md#request-limits) of
the agent, and past them it answers 429. A launcher that does not know the field refuses the response, so
upgrade the launchers before they are enrolled for a tailnet.

`protocol` is the launch protocol the launcher speaks, `3` at most. From protocol 2 on, an operation waits for
the owner like any other request, so the launcher must renew the lease, every five minutes, for as long
as the tool runs: once it is over it cannot be renewed, and every operation of the launch ends
with it. With protocol 2 a renewal is a registration that repeats all fields, this one too. Without the field it
is protocol 1, of launchers that do not renew: their operations
end with the lease. A broker whose [`/v1/info`](#get-v1info) has no `launch_protocol`, or a
lower one, refuses the field. Upgrade the broker before the launchers.

`POST /v1/launch/close` takes only `generation`. A successful close returns
204 and ends operations for this generation, including active exchanges.
Expiry or closure requires a fresh generation. The launch can be closed after
policy removal, without a credential only while its agent is still enrolled.

#### The credential of an agent's launch

With protocol 3 the answer to the registration has `credential`: `wdl_` and 32 random bytes in base64url without
padding. It is given only here, and warden keeps only its SHA-256. Every other call of the launch shows it, alone, as
`Authorization: WardenLaunch wdl_…`: no `Warden-*` header, no second `Authorization` header and no query. The bodies and
the answers are those of protocol 2, and so are the limits on them.

- **The agent does not sign the calls of such a launch.** One that it signs, or that comes from its device, is refused
  with 403. Only a close is accepted, as it ends access and gives none. The credential calls its own launch only, and
  no route but those of [an agent's launch](#launch-routes).
- **A generation is registered once.** Registering it again answers 403 and gives no other credential. If the answer is
  lost, close the launch as the agent, and register a new generation.
- **`POST /v1/launch/renew` renews**, with the body `{}`, to 900 seconds from the broker's current time. Within 60 seconds
  of the last renewal, or of the registration, it changes nothing and answers with the `end_before` that is stored.
  Renewing a launch whose lease is over closes it for good, and the broker soon closes it by itself. A launch can be
  renewed any number of times: no age ends it.
- **It is good for as long as the agent could launch.** Each call checks that the launch is live, that its
  policy is still there, and that the agent is enrolled with the key or as the device that registered the launch. After a
  revocation, a new key or a changed policy the next call is refused, and a stream that runs is cut. Replacing the
  agent's key also closes the launch for good.
- **The credential of a device's launch works from that device only.** Each call needs [the
  capability](#trusted-device-authentication) that Serve sets for it, once, as the registration did, and is refused with 403
  without it. The launcher sends nothing for that. When the device loses the capability, a stream that runs goes on, as with
  protocol 2, and a new one is refused.
- **`status` works also once the launch is over** or its policy is gone, to tell what became of a call of that launch. It
  still needs a usable clock, the agent enrolled with the same key, and the capability of a device.
- **`close`, `cancel` and `abandon` need nothing but the credential**: they work also when the agent is revoked, the lease
  is over or the broker's clock is unusable, and without the capability of a device. They give no access, but the answer
  of `abandon`, and of a `cancel` that is accepted, names what became of the call also where `status` is refused. As with
  protocol 2, `cancel` answers 403 for a call that is over already.

A credential that is unknown or malformed answers 401. Otherwise a refusal is a 403, and 503 means that nothing was
changed and the call can be made again, or says in its message what may have been.

Keep it in the launcher's memory, away from the tool that it runs. It approves nothing: every call is decided as with a
signature.

#### Launches of a trusted app

A [trusted app](launchers.md#launches) with the role `launcher` registers launches of its own. A launch gives no
access by itself. A call of it can be [described](#describing-a-call), asked for, watched and withdrawn. The owner can [approve or deny
it](launchers.md#deciding-a-call), and the launcher then [has an approved one sent once](launchers.md#using-a-call). Bodies are JSON with
`Content-Type: application/json`, except that of `use`, which is the bytes of the call. In JSON, unlike on other routes, an unknown field is
refused. [The launch routes](#launch-routes) say who calls which one, and with what. The launch protocol of an app's launch is `3`. The
`launch_protocol` of [`/v1/info`](#get-v1info) is that of `warden launch`, and says nothing about it.

`use` has [its own codes](launchers.md#using-a-call), of which `502` `uncertain` says never to send the call again, unless it was a commit to sign, and `502`
`not_sent` that nothing was sent, also as the service could not be connected to. After `429` `busy` the approval can still be used. The table of
errors below is not for it.

`create` answers `waiting`, `refused`, or, for a call that a rule approves and for a nonce whose call was approved and
can still be sent, `approved` with `use_before`. It takes the optional field `without_rule`, `ask` or `refuse`: with
`refuse` it [never answers `waiting`](launchers.md#calls-that-never-ask-you). `status` and
`cancel` answer [a status](launchers.md#watching-and-withdrawing-a-call); `approved` has
`use_before`.

`create`, `status` and `cancel` have the errors that [Launchers](launchers.md#asking-for-a-call) lists. An agent that calls
them has [other bodies and answers](#launcher-operations).

The body of a registration has all of these fields:

```json
{"protocol":3,
 "session":"11111111111111111111111111111111",
 "generation":"22222222222222222222222222222222",
 "project":"0123456789abcdef0123456789abcdef",
 "provider":"build-agent",
 "labels":{"project":"example/service","session":"fix the login test"}}
```

- `session`, `generation` and `project` are 32 lower-case hexadecimal characters, and all three differ.
- `provider` names the tool that runs the session. It matches `^[a-z0-9][a-z0-9-]{0,31}$`.
- Each label has 1 to 64 characters, under the rules of a session label.

It answers with the credential, the exclusive end of the lease in Unix seconds, how often to renew, and the places
that the project may reach, with who signs its commits:

```json
{"credential":"wdl_…","end_before":1800000900,"renew_after_secs":300,
 "services":[{"service":"monitor","origin":"https://monitor.example.com"}],
 "ssh":[{"target":"build","user":"deploy","host":"192.0.2.30","port":22}],
 "commit":{"name":"Example Builder","email":"builder@example.com","public_key":"ssh-ed25519 AAAA…"}}
```

`services` has each service that is enrolled for the project, once, and `ssh` each target and user. Either is left
out when it would be empty. Left out of them is an item that the secret backend does not have or that has a missing or
wrong field (with a local policy, also a secret file that is missing or has the wrong permissions), a service that stands
for a provider's own API, a target without host keys, a user that the target does not take, and an origin or host longer
than 300 bytes. Neither ever holds a secret, or anything of another project. As an enrolment has at most 1,024 entries,
so have both together.

The registration is refused with 503 `unavailable` instead if the secret backend does not answer or answers with an
error, if what it gives for a service or a target cannot be parsed as an item, if an item no longer matches a pinned
catalog, or if the local policy file cannot be used or the system fails to read a file. It stays refused until the
operator repairs the fault.

`commit` is there if the project is enrolled to sign commits: the `name` and `email` that the [commit signing
item](1password-items.md#commit-signing-key) has, and its public key as
[`GET /v1/commit-signing/key`](#get-v1commit-signingkey) gives it, an OpenSSH key on one line without a comment. They
are for git's `user.name`, `user.email` and `user.signingkey`. Set them with `git config` or `GIT_CONFIG_VALUE_<n>`, not
as text of a configuration file, as a name can hold `"`, `\`, `#` or `;`. `commit` is left out if warden has no commit
signing key or one that could not sign, or if the item does not have both a valid name and address. A key could not sign
also if the commit signing item, the SSH CA item or a release signing item is one that the backend gives but warden
cannot parse or use: the registration succeeds then without `commit`, and the server's log says why. If the backend fails
to give one of these items, the registration is refused with 503 `unavailable` as above. An SSH CA item that is gone
from a pinned catalog only leaves out `commit`.

A registration that is refused before the lookups reads nothing of the backend: one that another check or a limit
refuses. All of that but the limits on lookups is checked once more after them, so a registration can also be refused then.

The credential is `wdl_` and 32 random bytes in base64url without padding. It is given only here, and warden
keeps only its SHA-256. A call shows it as `Authorization: WardenLaunch wdl_…`, where the scheme and the prefix
are case-sensitive: exactly one `Authorization` header, no `Warden-*` header and no query. Every other route
refuses it with 401 or 403.

**Lease.** A lease lasts 900 seconds, and a renewal sets it to 900 seconds from the broker's current time.
From `end_before` on, the launch is over. Renewing a lapsed launch closes it for good, and the broker soon
closes one that nobody renews. A renewal within 60 seconds of the last one, or of the registration, is quiet:
it answers 200 with the `end_before` that is stored, changes nothing and writes no audit entry.

**Generations and sessions.** An app registers a generation once, for good, also after the launch ended. A
resume is the same `session` with a new `generation`. A session keeps its `project` and `provider` for good,
and a fork is a session of its own.

**Limits** for each app: 256 live launches, 1,024 registrations in any 900 seconds, closed ones included, and
512 launches that are not closed, with those whose lease is over and that the broker has not closed yet. While the
broker reads the secret backend for a registration or a [new call](launchers.md#asking-for-a-call), an app has at most
2 of them at once, and all apps together 4. An app begins at most 1,024 such lookups in any 900 seconds, whatever became
of them. A restart of the broker forgets this count. Beyond any
limit the answer is 429 `busy`. For one of those at once, send the same registration again when another is answered.

**Closing** is 204 also for a launch that is closed or lapsed already. The credential closes its own launch
only, also when the lease is over, the role or the enrolment is gone, the broker's clock is unusable or the
audit log cannot be written. The app, signing as itself, needs the role and a usable clock. It closes any of
its own launches, also of a project that is not enrolled any more.

**Errors** of these routes have a code to act on, `{"error":"…","code":"…"}`:

| Status | `code` | When |
|---|---|---|
| 400 | `invalid` | The body is missing or not JSON, has a missing, unknown or wrong field, or lacks its `Content-Type`. For a renewal, or a close, status or cancel with the credential, also a body over 16 KiB. |
| 401 | `unauthorized` | The credential is missing, unknown, malformed or repeated, or a call with the credential has a query. |
| 403 | `not_enrolled` | Register, renew, describe, create, check: nothing is enrolled for the project. |
| 404 | `not_found` | Close: the app has no such launch, or it is not the credential's own. |
| 409 | `conflict` | The generation was registered before, or the session has another project or provider. |
| 410 | `launch_over` | Renew, describe, create: the launch was closed, its lease is over, or the app is no launcher. Register a new one. Status: the app is no launcher. |
| 429 | `busy` | Register, check: a limit is reached, which `error` names. Close a launch first, or try again later. There is no `Retry-After`. |
| 503 | `unavailable` | Nothing changed: the database or the audit log failed, the enrolment cannot be read, or the clock was set back to before the launch began. For a registration, also a secret backend that does not answer within 20 seconds or fails as said under the registration, or an enrolment that changed meanwhile: the same generation can be registered again. For a check, also a secret backend that fails, or a check that takes longer than 20 seconds in all. For a renewal, describe, create and status, also an unusable clock. Try again. |
| 503 | `unconfirmed` | The change may have been made. After a registration, use a new generation. A renewal or a close can be sent again. |

The checks that every signed call has answer without a code, as `{"error":"…"}`: a refused signature, a removed
app, `Warden-*` headers beside `Authorization` (401), an app without the role (403), a body that is too slow,
too large or finds no room (408, 413, 503). A signed call while the broker's clock is unusable also gets 503
without a code.
Who signed a call to `register` or `close` decides whose it is, never its body: an app's call without a body gets
400 `invalid`.

**Audit log.** A registration writes `launch_registered`, a renewal that is not quiet `launch_renewed`, and the end of a launch
`proxy_launch_closed`, once, also when the owner removes the app or its role. None holds the credential, its digest or the labels. Registering and renewing are
refused if the audit log cannot take the entry.

#### Describing a call

`POST /v1/launch/describe`, with the credential of an app's launch, says what a call of GitHub's API does and which
permissions it needs. That is what [asks for the call](launchers.md#asking-for-a-call). The body is the call, a JSON object of at most 2 MiB:

| Field | | |
|---|---|---|
| `repository` | required | `owner/name`, in lower case |
| `method`, `path` | required | The path is below `/repos/<repository>`, or `/graphql` for a `POST`. |
| `query` | optional | Without the question mark, only for a `GET` |
| `accept` | optional | A media type of GitHub for JSON. Any other is refused with 400 `media_type` |
| `body_b64` | optional | The JSON body, in standard base64 |

An unknown field, or one that is there twice, is refused. The `Content-Type` is not looked at. For the example in
[Launchers](launchers.md#describing-a-call), in one line and without a space between its parts, it answers

```json
{"repository":"example/service",
 "call":{"kind":"github","method":"POST","path":"/repos/example/service/issues","query":"","right":"issues:write",
         "body":{"bytes":32,"sha256":"bc10e4b3239cd21c0ae8e909386a0667347d65617aab56a69bd52ecd439b2430",
                 "text":"{\"title\":\"Nightly build failed\"}"}},
 "digest":"aaa2a4496678cc19dc99b03b9a34db70bade642582ca603ebca187bccae8f7f0"}
```

- `call` has [the form](proxy-operation.md#the-call-of-a-trusted-app) in which a call is shown. `right` has the
  permissions that the broker found, sorted and with a comma between them.
- `call.body` is the body as GitHub would get it, which the broker writes anew from the JSON. So its size and SHA-256
  can differ from those of the bytes in `body_b64`. `text` is left out if [the body cannot be
  shown](proxy-operation.md#when-a-body-is-shown-as-text).
- `digest` is the SHA-256 of the exact bytes that were sent here. The same call written differently has another.

The broker stores nothing and writes no audit entry. The answer does not say that the project may ask for the call. The
[errors](#launches-of-a-trusted-app) are those of the routes above, with these:

| Status | `code` | When |
|---|---|---|
| 400 | `invalid` | The body is not such a JSON object (a list is not one), is over 2 MiB, or takes longer than 15 seconds to arrive. |
| 400 | `media_type` | `accept` is not a media type of GitHub for JSON. |
| 403 | `denied` | The broker does not know the call or its query, or the call is not of `repository`. |
| 429 | `busy` | The app has 2 calls being read, or all apps together 4. Try again in a moment. |

### Launcher operations

Use the [wire types](../crates/proto/src/launch.rs). HTTP 200 carries
the following results. The outer body limit is 2 MiB for create
and use, 4 MiB for deploy and 16 KiB for status and cancel.

- `POST /v1/launch/deploy` starts one [deployment](proxy-operation.md#approved-deployments).
  The plan and run each have the same format as a create request's
  `request`. Optional `logs` specifies `task` and `stream` (stdout or stderr).
  Verify the plan envelope against the captured plan and verify
  `scope.deployment` against `Deploy::digest()`. The digest is SHA-256
  over `warden-nomad-deploy-v1` followed by one zero byte and the compact
  JSON serialization of the wire struct in declaration order, including
  null for absent logs and a final required boolean `cleanup` for the two
  cleanup lookups. Poll and use the plan as usual. For the exact
  registration and bounded reads, call create and require `approved`
  and `scope.deployment` equal to the plan operation digest. Each step is
  spent independently. With `cleanup` enabled, issue one
  `GET /v1/jobs?per_page=20&prefix=<id>` and then one
  `GET /v1/job/<id>?namespace=default` against the registered revision.
  Deletion requires ordinary approval with no deployment field.

- For larger Cloudflare HTTP POST, PUT and PATCH requests, use
  `POST /v1/launch/cloudflare/create` and `POST /v1/launch/cloudflare/use`.
  These endpoints use the same authentication, messages and checks as create and use below.
  Each accepts a 7 MiB JSON envelope with up to 5 MiB of decoded body. Two concurrent
  uploads share the broker, with HTTP 429 when both slots are busy.
  Reviews preserve larger binary bodies as labelled base64.
- For Cloudflare POST, PUT or PATCH above 5 MiB through 5 GiB, a protocol 3
  agent proposes the request via ordinary create with the reserved header
  `warden-cloudflare-upload: sha256-v1`. Its body is the unsigned 64-bit
  big-endian length, the raw SHA-256 of the whole payload, then one raw SHA-256
  per successive 1 MiB block including the final partial block. The broker
  strips the marker before dispatch. After approval, use the launch credential
  on `POST /v1/launch/cloudflare/stream`. Supply an exact Content-Length and
  application/octet-stream. Send a four-byte unsigned big-endian length,
  that many bytes of ordinary use JSON (at most 1 MiB, same manifest),
  then the original payload. The stream shares the two upload slots.
  The broker verifies each block before sending and the total before the last block.
- `POST /v1/launch/create` takes `generation` and `request`. The request
  includes `transport` (`http`), `method`, exact `path_and_query`, `headers`
  (at most 100 pairs of lowercase name and base64 value, stably sorted by
  name) and `body_b64` (at most 1 MiB decoded). Limit methods to 32 bytes.
  Include the effective `accept` header, inserting `*/*` if absent before
  sorting. Proposals share the agent's [pending and sliding-window limits](configuration.md#request-limits)
  before catalog lookup. Cancellation and failed delivery leave the rate charge intact. One that
  a rule approves counts against the [daily limit of that
  rule](configuration.md#calls-that-a-rule-approves) instead.
  A launch whose registration returned the origin `https://amazonaws.com` calls many hosts, so
  its `request` must also have `host`: the host that the tool called, under `amazonaws.com`,
  lower-case and without a port, which the [request hash](proxy-operation.md#request-and-operation-hashes) covers. The answer is `400`,
  and nothing is stored, when such a call has no valid `host`, or when a call of any other launch
  has one, in `deploy` too. Leave the field out there. Such a call also needs the headers `x-warden-aws-region` and
  `x-warden-aws-service`, [which the broker takes out](proxy-operation.md#aws-calls), and no signature of its own: the
  answer is `403` otherwise. A broker whose [`/v1/info`](#get-v1info) has no `launch_hosts` refuses every
  call with a `host`: upgrade it.
  Omit `accept-encoding`, `sec-websocket-*`
  and [reserved headers](proxy-operation.md#request-and-operation-hashes).
  All base64 uses standard padding. The result contains `operation_b64`
  and `status`. When an [automatic approval
  rule](proxy-operation.md#always-approve-a-type-of-call) covers the operation, `create` and
  `deploy` return `approved` at once and the owner is not notified. Except for that and for
  approved deployment steps, the operation is an
  [ordinary request](proxy-operation.md#a-call-is-a-request) and the broker notifies the
  owner after it answered: if no notification can be delivered, the status becomes
  `cancelled`. The launcher
  must verify the returned [operation](proxy-operation.md) against the
  registered context and actual bytes before polling.
- `POST /v1/launch/status` and `POST /v1/launch/cancel` take only
  `operation_b64` and return the same envelope and current status. Only
  `approved` permits an attempt. Poll only while `pending`. Each poll counts as
  waiting for the request: the broker cancels it [two minutes after the last
  one](configuration.md#how-long-a-request-waits). `expired` means that the owner
  did not decide in time, or that an approved operation was not sent in time. A cancellation
  cannot undo a request already sent. `revoked` means that an approved operation was ended
  before it was sent, by the agent, the owner, a caller timeout, the revocation of its agent,
  the end of its launch or of the rule that approved it, or a restart. It also means that the
  owner, the revocation of its agent, the end of its rule or a restart ended a deployment after
  its plan was answered. `uncertain` means that the approval was used and no answer is on record,
  and it stays so when the operation is cancelled or revoked. `{"never_sent":{"status":403}}`
  means that the approval was used and the call was never sent, because warden could not log in
  to the provider or set the call up. `status` is that of the provider's refusal of the login,
  or `null` if the provider gave none. Nothing was changed, and the launch can ask again.
- `POST /v1/launch/abandon` takes only `operation_b64` too, and says that the command which made
  the operation stopped waiting for it, for example because the tool closed its connection to
  the launcher. An operation that still waits becomes `cancelled`, and an approved one that was
  not sent `revoked`, both with the cause `caller timeout`. One that was sent stays as it is: wait
  for the reply to `use`, and tell the user what it was, or that the outcome is unknown.
  Saying it again changes nothing. A launcher that dies without saying it stops polling, which
  has the same result after the two minutes. Use `cancel` when the agent withdraws the
  operation, and `close` when the launch ends.
- From launch protocol 2 on, the answers of `status`, `cancel` and `abandon` have
  [`ended`](#what-ended-a-request) once something ended the operation before it was sent, or
  before the last step of a deployment. A deployment's plan may then have been sent.
- `POST /v1/launch/use` takes `operation_b64` and the same `request`.
  The reply contains numeric HTTP `status`, projected `headers` in the
  same pair format, and `body_b64`. An uncertain outcome, including
  disconnect after submission, requires independent reconciliation.
  Never automatically resubmit. An answer other than 200 does not say that nothing was sent:
  ask `status`, which answers `never_sent` when nothing was. Then the message of the answer,
  503, begins `Not sent:`.
  A 502 from the broker can end a deployment, for example because the plan cannot place
  every group of the job. For a single Nomad job read, 502 with `code` set to
  `nomad_job_withheld` means Nomad answered 200 and the [response policy](proxy-operation.md#nomad-http-output)
  withheld the job. The approval is spent. Confirm `completed` for the same operation
  through `status` before clearing the warning about an uncertain outcome.
  The launcher allows 310 seconds for this
  exchange to cover the broker's operation window and response delivery.
  The [Nomad token deadline](proxy-operation.md#nomad-blocking-reads)
  can end a blocking request earlier.
  For Cloudflare R2 S3, a launcher that accepts object metadata sends
  `X-Warden-R2-Metadata: 1` on the broker's `use` request. The broker can then
  return `content-length` for HEAD (200 or 206, empty body) and `content-range`
  for GET (206 or 416). Both ends check the decimal length or byte range.
  A 206 GET requires a single byte range spanning exactly the returned bytes.
  A 416 range, if supplied, is `bytes */size`.
  Older launchers omit the header and receive the original projection.

An operation [waits like any other request](proxy-operation.md#how-long-a-call-lives), and must be
sent and answered within five minutes of its approval, or sooner when the registered
lease ends. The envelope's `dispatch_before` and `end_before` are the latest times possible, not
the end of the approval. From launch protocol 2 on, one that is `pending` waits for the owner until 300 seconds
before `dispatch_before` at most. A renewal keeps the launch alive and extends no approval. Expired or
lost review state can return a refusal instead of a status. No operation
survives a broker restart as usable authority. `create` and `deploy` answer 429 when the broker
[holds too many calls](proxy-operation.md#a-call-is-a-request) of the agent. They also do when the
agent is over a request limit or the rule for the call reached its daily limit. `Retry-After` then
gives the wait in seconds, and the message says which limit it is.

### Launcher streams

For approved streaming logs and exec, use the same proposal and polling
steps. Choose transport `http` for logs and `web_socket` for exec. Omit
WebSocket handshake headers in the descriptor. Verify the returned
commitment against the exact request before connecting.
Keep the two handshakes independent. Never forward connection headers
or WebSocket keys. Only when the host enables interactive exec does the
launcher append the reserved `&stdin=true` marker to the proposed query.
Include it in the same position for upfront approval.
This [separate input permission](proxy-operation.md) is visible
to the owner. The broker removes the marker before forwarding to Nomad.

Serialize the same `Execute` used for ordinary use, once. Authenticate an empty
`GET /v1/launch/stream/{digest}` with the lowercase hex SHA-256 of those
bytes in the path. Use compact JSON. The broker checks the size of
the complete compact message, including the encoded operation, before
asking for approval. Use the broker's pinned HTTPS endpoint and a standard
WebSocket upgrade without Origin or subprotocol. A 101 switches protocols
only. Send the exact serialized JSON as the first text message within
five seconds. A changed first message ends the stream. Ping and pong
frames do not restart the timeout or the authorization check.

Expect a text message `{"kind":"head","status":200,"headers":[]}` with
the projected status (200 for logs or 101 for exec) and base64 headers,
then binary data messages.
Logs are read-only. Exec uses one complete UTF-8 JSON message per binary
frame in either direction under the reviewed input and output policy.
Nomad can omit a zero exit code inside a terminal result. The broker
normalizes `{"exited":true,"result":{}}` to an explicit `exit_code` of
zero. An absent result or a lost connection cannot confirm success.
Wait for the head before sending data. Each message is limited to 64 KiB,
including the opening message. Data is limited to 1 MiB per direction.
Only a final text message `{"kind":"end"}` confirms completion. If the
connection breaks first, reconcile independently and never retry a write.
The ordinary use route refuses streams and the stream route refuses
ordinary requests.

### `GET /healthz`

Not signed. `200` with the plain-text body `ok`.

### `GET /v1/info`

Not signed (the tailnet policy still decides who can reach it). `200`:

```json
{"protocols":["warden-request-v1"],"audience":"40ad20029e94984d193159667b296d8a","github_token_max_window":"30d","scoped_github_tokens":true,"github_token_permissions":true,"launch_protocol":3,"trusted_apps":true,"launch_hosts":["amazonaws.com"]}
```

`protocols` lists the signing protocols the broker accepts; `audience` is
the value to pin (section 2). `github_token_max_window` is retained as a legacy hint for
choosing an automatic GitHub request duration. The shared maximum is advertised as
`grant_window_max` in `GET /v1/offers`. `scoped_github_tokens` is `true` when the broker scopes GitHub
grants and tokens to repositories (a client that asks for either must refuse a broker that
leaves it out or says `false`). `github_token_permissions` is `true` when a request may name
`extra_permissions` and a mint may name `permissions`; a broker that leaves it out or says
`false` refuses bodies that hold them, and a client must not send them. `launch_protocol` is the
latest `protocol` that a [launch](#trusted-launcher-registration) can register with; a broker that leaves
it out knows only launches without the field. `trusted_apps` is `true` when an agent can ask the owner to
[trust an app](trusted-apps.md); a broker that leaves it out refuses such a request. `launch_hosts` lists the domains under
which a call of a [launch](#trusted-launcher-registration) can name its `host`; a broker that leaves it out refuses a call that does. Brokers older than
GitHub tokens leave `github_token_max_window` out; ignore any field you do not know.

### `POST /v1/requests`

Ask the owner for access. Signed; JSON body:

| Field | Type | Meaning |
|-------|------|---------|
| `goal` | string | Why access is needed: what you will do and why, naming the change, issue or error. 1 to 500 characters after trimming whitespace, one line: no control characters, no line or paragraph separators (U+2028, U+2029) and no invisible characters (Unicode category Cf: bidi controls, zero-width characters, BOM, soft hyphen…; the variation selectors other than U+FE0E and U+FE0F, which emoji use; characters that draw blank, such as the Hangul fillers, the blank braille pattern and the object replacement character; and code points no character is assigned to, which the refusal calls unknown to this version of warden), no private-use characters, no space other than U+0020 (no no-break, narrow, em or ideographic spaces) and at most 4 nonspacing or enclosing combining marks (Unicode categories Mn and Me) in a row, the first of them on a visible character. U+FE0E and U+FE0F are allowed only right after a visible character. A refusal names the first such character and its place in the trimmed text, counted from 1, such as `U+202F at character 9`. The session label and the working directory of an automatic request follow the same rule. Requests stored by an earlier version, which refused less, are still read and answered as they are. The owner decides on it alone; the notification shows the first 200 characters. |
| `access` | object | What is asked for; see below. |
| `window` | string | Requested duration for any grant kind, from `1m` through `365d` in whole minutes. Use lowercase days, hours and minutes in descending order, such as `2h30m`. The owner can edit the duration within the same range before approving. |
| `session` | string, optional | The name the session states for itself, shown to the owner as the agent's claim, and written to the notification and the audit log. 1 to 64 characters after trimming whitespace, under the rules of `goal`, and no line or paragraph separators. |
| `link` | string, optional | A page about this work, shown to the owner as the agent's claim, and in no notification and no audit entry. `https://<host>/<path>`, at most 256 bytes: lowercase `https://`, a host name of letters, digits, dots and hyphens (no user, password, port, IP address or percent-encoding; an international name as `xn--…`), and a path of printable ASCII without a backslash, a query or a fragment. A `400` otherwise, without quoting the value, and also if the host is not in the owner's [`WARDEN_REQUEST_LINK_HOSTS`](configuration.md#links-in-requests), which is empty by default. It is stored and hashed in its normal form: the host in lowercase, a path of at least `/`, dot segments resolved, and characters such as `<` percent-encoded. |

`access` for SSH (a certificate, or a session through the relay; the
target's policy decides which, and the agent does not need to know):

```json
{"kind":"ssh","target":"pi","user":"deploy","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… "}
```

- `target`: the target's name, `^[a-z0-9][a-z0-9-]{0,31}$`.
- `user`: the Unix account to log in as, `^[a-z_][a-z0-9_-]{0,31}$`. Ask
  for the least privileged account that can do the job.
- `public_key`: an OpenSSH `ssh-ed25519` public key line. Make a **new
  key pair for every request** and keep its private half in memory or in a
  dedicated `ssh-agent` (section 7); never reuse the signing key. The owner's
  approval is bound to this exact key, and one key can back only one live
  request or grant at a time (`409`, see below).

`access` for a release (the broker makes the release with its own key and GitHub App):

```json
{"kind":"release","repository":"example-owner/example-repo","tag":"v1.2.3","commit":"0123456789abcdef0123456789abcdef01234567"}
```

- `repository`: `owner/name`. The owner matches `^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`, the name
  `^[A-Za-z0-9._-]{1,100}$` and is not `.` or `..`. Compared ignoring ASCII case.
- `tag`: any name of at most 245 bytes that git accepts as `refs/tags/<tag>`, such as `v1.2.3`,
  `2026.12.1` or `cli/v1.2.0`; a `400` otherwise. It also does not start with `-` or `refs/`, is not
  `HEAD` or 40 hexadecimal digits, and has no hidden, blank or private-use character: `git tag`,
  GitHub or the owner's page would not take it as it is. Brokers up to 0.36.0 accept only
  `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`, of at most 64 bytes. A client that reads a tag in an
  answer of the broker takes a character it does not know, so that a newer broker's list stays readable.
- `commit`: exactly 40 lowercase hex characters.
- `window` must be `1d`. The broker asks GitHub before the owner is asked, and refuses with a
  `400` (a fixed message, quoting nothing GitHub said) when the tag exists on another
  commit or under another key, git cannot hold the tag beside one that exists (`cli/v1` and `cli`), the
  name of the manifest's signature would be longer than 255 characters, there is nothing left to do,
  GitHub has no such commit or the App is not installed on the repository, GitHub cannot be asked, or
  releases are not configured (`releases are not configured on this broker`).

`access` for the next releases of a repository, asked for before there is a tag or a commit:

```json
{"kind":"release_permission","repository":"example-owner/example-repo","count":2}
```

- `repository`: as for a release.
- `count`: how many releases, a whole number from 1 to 20.
- `window`: how long the owner's rule is to last, from the approval.

Approving it gives no grant. It saves a rule for the next `count` releases of this repository by this
agent, which ends after the approved time. It replaces the agent's earlier rule for the repository, and
nothing of that one carries over. The owner can change the number and the time first (on the page of a set,
only the time; the number too once that request is opened alone), and approves with the passkey only. A `400` before the owner is asked if releases are not configured for the repository, the
release App is not installed on it, or a rule allows at least as many releases already for the whole
`window`. A rule does not count for that once the signing key, the tagger, the manifest, whether the broker
publishes, or the release App is not what the owner saw: the owner is asked. A `503` if GitHub cannot be
asked. While such a request for the repository is pending, another one joins it, also with another `count`:
compare the `fingerprint`.

Then ask for each release as above, with its tag and commit. The rule approves it at once if

- the commit is on the default branch,
- the tag is not in place yet,
- this agent never had a grant for this tag and commit, from the owner or from any rule,
- no other release grant of the agent for this tag is live,
- the signing key, the tagger, the manifest, whether the broker publishes, and the release App are still as
  the owner saw them, and
- a release is left on the rule.

Otherwise the request waits for the owner, with a `rule_note`. What is refused for any release still is. So
the rule gives one grant for a release and never a second: when a step failed, the owner decides about the
next grant. The same tag at another commit is another release. A grant that the rule gives ends no later than
the rule, and ends at once when the owner pauses, removes, edits or replaces the rule, or it stops for review.

`access` for calls of `warden launch`, asked for before any of them is made:

```json
{"kind":"permission","target":"scheduler","project":"<project ID>","repository":"example/service",
 "action":{"nomad":"deploy_job"},"resource":"web","provider":{"nomad":{"namespace":"default","region":"global"}}}
```

- `target`, `project` and `repository` (in lower case): those of a launcher policy of this agent.
- `action`: what the calls do. A `400` for a name that the broker does not know lists those it knows.
  `{"nomad":{"unclassified":{"method":"…","path":"…"}}}` is any other call, by its exact method and path.
  For AWS it is `{"aws":{"service":"ec2","operation":"DescribeInstances"}}`, with `endpoint` if the name of the
  service means several. It has [names only](aws.md#ask-for-calls-ahead): the broker finds out what limits the calls from
  its own catalog and the target. `provider` is `{"aws":{"region":"…"}}`, and without the region it is the first of the target. The
  broker adds the account and the role of the target, also of one that it does not list. They can be given too, as
  `"account"` and `"role"`, and are then compared with the target. The `fingerprint` is of the request as it was sent.
- `resource`: the job, the node by its full ID or the variable by its path that the action names.
  Nomad's `read_node_status` names a single lowercase UUID and applies
  only to the bodyless `GET /v1/node/<uuid>?warden_status=1`.
  It is separate from `read_nodes`. See the
  [Nomad response policy](proxy-operation.md#nomad-http-output).
  Absent for an action that names none.
- `logs` (optional): `true` for deployments that also return the log of a task. Only with `deploy_job`.

Approving it gives no grant. It saves a [rule for this type of
call](proxy-operation.md#always-approve-a-type-of-call), which ends after the approved time or has no
end. A `400` before the owner is asked if no launcher policy of the agent covers it, no call can need
it, it is allowed already for the whole `window`, or its rule can approve no more calls today.

`access` for a [trusted app](trusted-apps.md), an app that the owner is to trust for one role:

```json
{"kind":"trusted_app","app":"desk-app","role":"approval_screen","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…","proof":"U1NIU0lH…"}
```

- `app`: the app's name, `^[a-z0-9][a-z0-9-]{0,31}$`. No agent may have it, also no revoked one.
- `role`: `launcher` or `approval_screen`. One request is for one role.
- `public_key`: the app's own key, an OpenSSH `ssh-ed25519` or `ecdsa-sha2-nistp256` public key line. It
  is no agent's key and was never that of a removed app.
- `proof`: standard base64 of a signature by that key over [this
  message](trusted-apps.md#the-proof), which shows that whoever asks has the key.
- `window`: how long the app has the role, from the approval.

Only the owner's passkey approves it: no rule can, and a [request for several
permissions](#post-v1permissionsrequest) that names one is refused whole with
`400 ask for a trusted app on its own`. Approving gives no grant. A `400` before the owner is asked if the
proof is wrong, or the name or the key is taken: the message says which.

The kind `call` is not an agent's to ask for. It is [one call of a trusted app](launchers.md#calls), for its launch.
Here and at `POST /v1/permissions/request` it is refused with `400` and `a call is asked
for by a trusted app, for its launch`. `POST /v1/permissions/check` answers `200` with `impossible` and that
reason. No agent sees such a call in any answer.

`access` for an HTTPS API (calls the broker makes with a stored secret):

```json
{"kind":"api","secret":"github","methods":["POST"],"path_prefix":"/repos/alice/widgets/"}
```

- `secret`: the secret's name, `^[a-z0-9][a-z0-9-]{0,31}$`.
- `methods` (optional): 1 to 8 method names of uppercase letters and `-`,
  starting with a letter, at most 32 bytes each, no duplicates, never `CONNECT`
  or `TRACE`, each allowed by the secret's policy. A secret whose item sets no
  methods allows any other. Absent means **read-only**: the policy's methods
  among `GET` and `HEAD`, or `GET` when the item sets none.
- `path_prefix` (optional): a path prefix under the policy's, matched on a
  segment boundary. Absent means the policy's prefix.

Example:

```json
{"goal":"list open pull requests to triage issue 42","access":{"kind":"api","secret":"github"},"window":"15m"}
```

Responses:

- `201`: `{"id":"0b8f4c1e9d2a47f3a5c6e7d8f9a0b1c2","fingerprint":"42d5-403c-c2f0","created":true,"expires_at":1793093412}`.
  The owner is notified. Show the id and fingerprint to whoever supervises
  the agent: the approval page shows the same fingerprint, as five words with
  this hex form under them. This field is always hex. `created` is `true` when
  this call made the request and `false` when the broker answered with one
  already pending (below). `expires_at` is when the pending request expires, in Unix
  seconds, and is left out when the request is already decided. Brokers older than either
  field leave it out; ignore any field you do not know.
- `400`: the body is not valid JSON or a field is invalid (the message says
  which), or the policy refuses the request (the user, window, method or
  path is not allowed; the message names the rule). Not retried, not
  notified.
- `404`: `unknown target <name>` or `unknown API secret <name>`.
- `409`: `{"error":"this public key is already bound to another request or grant"}`.
- `429`: the agent is over a limit: by default 5 requests pending at once and
  60 new requests per minute, cancelled, refused and failed ones included. The `Retry-After`
  header gives the wait in seconds, and the message says which limit it is. Wait
  that long or, for the pending limit, cancel a request. Nothing is stored and
  the owner is not asked about this request. A duplicate of a pending request
  (below) is never refused this way, if an API request gives the same `methods` and
  `path_prefix` as the pending one, or leaves out the same ones.
- `401`, `413`, `415`, `500`, `503`: see section 5.

**`?partial=1`: "I accept a grant with fewer repositories than I ask for."** Send it with a
GitHub token request only if your client reads
[`withheld`](#7-using-a-grant) and can use such a grant. Like every query it is covered by
the signature. It is not part of the request: the fingerprint is the same with and without
it. It is about repositories only: the owner can leave out a permission for any client, and
`access` and `withheld` show it. A broker that does not let the owner leave anything out
ignores it. The CLI sends it with every GitHub token request.

**Only one pending request per agent and target (or secret and scope).**
If one is already pending, the broker answers `201` with *that* request's
id and fingerprint instead of making a new one. For SSH this goes by the target
alone: the answer is the pending request even if yours names another account, also
one the target does not allow, and approving it gives access only to the account
the pending request names. To tell, compute the
fingerprint of your own request and compare: it is the first 6 bytes of
the SHA-256 of the JSON array `[<agent name>, <request body>]`, as lowercase
hex in groups of four (`xxxx-xxxx-xxxx`). The broker hashes its own compact
JSON encoding of the request: the fields in the order `goal`, `access`,
`window`, `session`, `link`; inside `access`, `kind` first, then the other fields in the order
listed above, absent optional fields left out; the goal and session trimmed; the
link in its normal form; no
whitespace between tokens; only `"`, `\` and control characters escaped,
other characters as raw UTF-8. Send the body in exactly that form and you
can hash what you sent:

```sh
printf '["build-bot",%s]' "$(cat body.json)" | openssl dgst -sha256 -r | cut -c1-12
```

This prints `42d5403cc2f0`, the fingerprint `42d5-403c-c2f0`.

On a mismatch, do not wait on the other request: it is not yours to use.
Compare the hex: the API never carries the words.

A matching fingerprint does not make the request yours to withdraw: another
process of the same agent may have made the same request and be waiting on it.
Cancel only a request whose answer said `"created":true`. If the field is absent
(an older broker), the answer cannot tell you, and a matching fingerprint is the
best you have.

To show your supervisor the words the page leads with, write the same 48 bits as
one number in base 1296, least significant digit first, five digits, each digit
an index from 0 into the
[EFF Short Wordlist 2.0](https://www.eff.org/files/2016/09/08/eff_short_wordlist_2_0.txt)
(CC BY 4.0, see [NOTICE](../NOTICE)), joined with `-`. The list's second column,
in order, is the digit's word. Showing only the hex is also fine.

```python
n = 0x42d5403cc2f0
words = []
for _ in range(5):
    n, digit = divmod(n, 1296)
    words.append(wordlist[digit])
"-".join(words)  # oceanic-receipt-varied-amuser-aftershave
```

A duplicate does not notify the owner again, and no call of this API can. An owner
who missed the notification finds the request on the Pending page of the approval
UI until it expires, and nothing about the request changes for you if they open it
there: same id, same fingerprint, same expiry.

A request of any kind answered by an [automatic approval rule](github-app.md#automatic-approvals)
adds `"automatic":"granted"` for a fresh grant or `"automatic":"reused"` for an
equivalent GitHub, commit signing or release grant that is already live. It returns the fingerprint of the request
as submitted. A reused grant has `"created":false`. Read the approved grant and
actual expiry from the status endpoint. Neither result sends an approval prompt.

A release request that waits for the owner although the owner has a rule for the next
releases of its repository adds `rule_note`, which says why that rule did not approve it:
`"rule_note":"the owner's rule for releases of this repository does not cover this: no release is left on it"`.
It is a fixed text of the broker, to show and not to parse. It is left out when there is no
such rule, when a rule approved the request, and when the request was already pending.

### `GET /v1/requests`

The agent's own requests still waiting for a decision, soonest expiry first, so a
client that lost an ID can find it again. Signed; no body. `200` with a JSON array,
empty if there are none:

```json
[{"id":"0b8f…","fingerprint":"b65b-9812-eb72","goal":"restart the web container","access":{"kind":"ssh","target":"web-01","user":"deploy","public_key":"ssh-ed25519 AAAA…"},"window":"15m","created_at":1793091000,"expires_at":1793091600}]
```

`goal`, `access`, `window` and, if the request had them, `session` and `link` are as
sent to `POST /v1/requests`. `link` is the page the agent named, not the approval
link. `created_at` and
`expires_at` are Unix seconds.

- Only `pending` requests that have not reached their expiry are listed. A decided,
  cancelled or expired request is not; read one whose ID you have with
  `GET /v1/requests/{id}`.
- Operations of `warden launch` are left out, because an earlier client cannot read their
  access kind, `operation`. `GET /v1/requests?operations=true` lists them too. Their
  `window` has no meaning. Only the [launcher routes](#launcher-operations) create one:
  `POST /v1/requests` refuses the kind with `400`.
- Requests of the kind `permission` are left out for the same reason.
  `GET /v1/requests?permissions=true` lists them too. Those of the kind `trusted_app` need
  `trusted_apps=true`. Those of the kind `release_permission` need both `permissions=true` and
  `release_permissions=true`: neither lists them alone.
- Another agent's requests are never listed, as they are `404` by ID.
- The approval link is never included: it goes to the owner, and the broker keeps
  only a hash of its token.
- Listing only reads. It does not notify the owner, is not written to the audit log
  and does not count against the [request limits](configuration.md#request-limits).
- A broker older than this route answers `405`.

Errors: section 5.

### What happens when a client dies

A request does not depend on the client that made it, but it does need someone to wait
for it. Once a client has called `GET /v1/requests/{id}` with a non-zero `wait`, the broker
cancels the request, as a [caller timeout](#what-ended-a-request), two minutes after the last
such call ended, unless another begins. Any
client of the agent keeps it pending this way. A call with `wait=0` does not. One refused
with `429` because too many calls wait already begins the two minutes again. So does a
restart of the broker, and a time in which it could not answer, such as an outage of its
database: keep retrying through both. A request that no client ever waited for
with a non-zero `wait` stays `pending` until the owner decides, the agent cancels it, or it
expires. To take over from a client that died:

1. `GET /v1/requests` finds the requests still pending.
2. `GET /v1/requests/{id}?wait=30` waits for the decision as usual, and keeps the request
   pending if you begin within the two minutes. Withdraw a request
   nobody wants with `POST /v1/requests/{id}/cancel`.
3. If the owner already approved it, it is no longer listed. `GET /v1/grants` has the
   grant, in full, for as long as it is live. With the ID, so does
   `GET /v1/requests/{id}`.

What the grant needs depends on its kind:

- `api`, `commit_signing`, `github_token` and `release`: nothing but the agent's own signature or key.
  The new client can use it.
- `ssh` and `relay`: the private half of the `public_key` in the request. The
  certificate is for that key, and the relay admits only that key. A client that
  keeps the key where it survives a crash can complete the request. A client that
  loses the key cannot, and nobody can get a new certificate for the same request:
  revoke the grant and make a new request with a new key. The `warden` CLI is in that
  position, as it keeps its per-run key only in memory
  ([Agent usage](agent-usage.md#if-the-warden-request-is-gone)).

### `GET /v1/requests/{id}` (long poll)

The state of one of the agent's own requests. Signed; no body.

Query parameter `wait` (optional, default `0`): a whole number of seconds
from 0 to 30. With `wait=0` the answer is immediate. Otherwise, while the
request is pending, the broker holds the call until the state changes or
`wait` seconds pass, then answers with the current state, which may still
be `pending`. Poll in a loop with `wait=30` and a fresh signature each time,
with an HTTP timeout above 30 seconds (the CLI uses 50). A pending request
expires at the `expires_at` of the answer that created it, 30 minutes after it was made by
default, so a loop that lasts a minute longer always sees the outcome. Do not stop in
between: a request that you waited for ends
[two minutes after you stop](#what-happens-when-a-client-dies).

`200`, one of:

```json
{"status":"pending"}
{"status":"denied","ended":{"by":"owner","reason":"the owner denied it"}}
{"status":"expired","ended":{"by":"no answer","reason":"the owner did not answer within 30 minutes"}}
{"status":"cancelled","ended":{"by":"caller timeout","reason":"the command stopped waiting, or lost contact with warden, before the owner decided"}}
{"status":"revoked"}
{"status":"error","message":"could not notify the owner: …","ended":{"by":"not notified","reason":"the owner could not be notified"}}
{"status":"approved","grant_id":"…","not_before":1793091612,"not_after":1793092512,"access":{"kind":"ssh",…}}
{"status":"allowed","until":1793092512}
```

- `pending`: no decision yet.
- `approved`: the grant is inline (`grant_id`, `not_before`, `not_after`,
  `access` and, if the owner left something out, `withheld`, described in section 7). `not_after` reflects the window the
  owner approved, which may differ from the one asked for.
- `allowed`: only for the kinds `permission`, `release_permission` and `trusted_app`. The owner approved
  it, and there is no grant. For `permission`, the calls go through without asking until `until`, which is
  absent if there is no end. Once the rule has ended the answer is `expired`, and `revoked` if the owner
  paused or removed it or it needs their review. The same goes for `release_permission`, which always has an
  end. It does not say how many releases are left: the answer stays `allowed` when none is. For
  `trusted_app`, the app has the role until `until`. Then the answer is `expired`, and it is `revoked` once a
  later approval of the same role replaced this one or the app or its role was removed.
- `denied`: do not retry the same request; ask the owner what to change.
- `expired`: the request went unanswered until its `expires_at`, or the grant
  reused by an automatic decision reached its expiry. Retry later if needed.
- `cancelled`: the agent withdrew it, or it ended as a [caller timeout](#what-ended-a-request).
- `revoked`: it was approved, then the grant was revoked, or its agent was revoked while it
  waited.
- `error`: it failed, for example no notification could be delivered;
  `message` says why.

#### What ended a request

`ended` says what ended a request before anything came of it, or ended the approval of an
operation before it was sent, or before the last step of a deployment. So `ended` does not mean
that nothing was sent: a deployment's plan may have been. `by` is the cause and `reason` a
sentence to show. A newer broker can know other causes, so show `reason` for one you do not
know. The field is absent while neither has ended, for a grant that ended later, and from
brokers of 0.36.0 and earlier.

| `by` | What ended it |
|---|---|
| `owner` | The owner denied it, or revoked the approved operation. The denial may come from an [approval screen](approver-devices.md#denying). |
| `no answer` | The owner did not answer [in time](configuration.md#how-long-a-request-waits). |
| `caller timeout` | The command that made it stopped waiting, or lost contact with warden: the broker heard nothing wait for it for [two minutes](#what-happens-when-a-client-dies), or its launcher [said](#launcher-operations) that it stopped. The owner may never have seen it. |
| `agent` | The agent withdrew it. |
| `agent revoked` | The agent was revoked. |
| `not notified` | No notification could be delivered. |
| `launch closed`, `launch not renewed`, `broker restarted` | Only for an operation: its launch ended, its launcher did not renew the launch, or the broker restarted. |
| `automatic approval rule stopped` | Only for an operation: the [rule](proxy-operation.md#always-approve-a-type-of-call) behind its approval was paused, removed or changed, or needs the owner's review. It never ends an operation that still waits for the owner. |
| `agent key changed` | Only for an operation: the agent got a new key, which stopped the rule behind the approval. It never ends an operation that still waits for the owner. |
| `not sent in time` | Only for an operation: it was approved, and not sent within five minutes, or before the rule that approved it reached its end date. |
| `login refused` | Only for an operation: its approval was used, and warden could not log in to the provider or set the call up, so it was never sent. The name stays when the provider gave no refusal. |
| `not prepared` | Only for the call of a launcher: its approval was used, and one of warden's checks refused the call, or warden could not prepare it, so it was never sent. |
| `approver removed` | Only for the call of a launcher: the approver device or passkey that approved it was removed before it was sent. |
| `nonce used` | Only for the call of a launcher: another call with its nonce was approved while it waited for the owner. |
| `no repositories named` | A request of an earlier version for a GitHub token that named no repositories. |

An [operation of `warden launch`](#launcher-operations) that still waits is also `cancelled`
when its launch ends or the broker restarts. It gives no grant, so it is never `approved` here.
Once the owner or a rule approved it, the state is:

- `error` while the launch can still use the approval, and once it used it. This does not mean
  that anything failed: `message` says that the operation was approved, and which of
  these holds. The launch can still use the approval, or it used it. Then `message` says how far
  the operation went, in the words that the owner reads in History: completed, refused by the
  provider, answered with a redirect or an error, or outcome unknown, and for a
  deployment which step that was. A message with `Not sent:` means that nothing was sent,
  and you can ask again.
  After an error (HTTP status 500 or above) or an unknown outcome, the operation may have been
  carried out, whatever ended it since: check with a separate read, and never repeat it blindly.
- `revoked`: the approval ended before the launch used it, because the agent cancelled it, the
  owner revoked it, the rule that approved it stopped, it ended as a caller timeout, its agent
  was revoked, its launch ended or the broker restarted. Nothing was sent.
  A deployment is also `revoked` if the owner revokes it, its rule stops, its agent is revoked,
  or the broker restarts, after its plan was answered: then its plan was sent. The broker refuses
  every step it has left, but its registration may have been sent before:
  `POST /v1/launch/status` with the registration's own `operation_b64` says so. If its launch
  ends after the plan was answered, the deployment stays an answered `error`.
- `expired`: its time ran out before the launch used it. Nothing was sent, and the end of the
  launch does not change this status.

An agent whose operation is `revoked` can ask again, which asks the owner anew unless a rule still
approves it.

These add no status value, so an earlier client can read them. The launcher reads
`POST /v1/launch/status`, which has a word for each.

Errors: `400` for a malformed id or `wait` (`wait must be a whole number of
seconds from 0 to 30`, `wait must be at most 30 seconds`), `404`
`{"error":"not found"}` for an unknown id or another agent's request, `429`
`{"error":"too many status requests waiting; try again"}` when the agent
already has 16 calls with a non-zero `wait` in flight (retry after a moment:
one ending frees a place; `wait=0` is never refused for this), and
section 5.

### `POST /v1/requests/{id}/cancel`

Withdraw one of the agent's own pending requests, for example when the work
no longer needs it. With the ID of [a set](#post-v1permissionsrequest), withdraw all
of it that is pending. Signed; no body (sign the empty body). The owner's
approval link then shows "Cancelled by the agent." and cannot be approved.

- `204`: cancelled; no body.
- `404` `{"error":"not found"}`: unknown id, or another agent's request.
- `409` `{"error":"request already decided"}`: no longer pending (decided,
  cancelled or expired). If it was approved in the meantime, read its state
  and revoke the grant you no longer want.
- `400`, and section 5.

### `POST /v1/permissions/check`

What the agent would get if it asked now. Signed like every agent route. It only
reads the agent's own grants, pending requests and rules, and the reads enrolled
for a device: it notifies nobody, and stores and counts nothing. It reads the secret
backend only for the target of calls to AWS, and only if the agent may launch there.

```json
{"needs":[{"access":{"kind":"commit_signing"},"secs":28800}]}
```

`needs` holds 1 to 20 entries. `access` is the one of `POST /v1/requests`. A field of
`access` that its kind does not have is refused with `400` and named, where `POST /v1/requests`
ignores it: the answer would be about something else. `secs` is whole minutes, from
60 to 365 days. `200` answers each need in order:

```json
{"answers":[{"answer":"allowed","until":1793092512},{"answer":"pending","id":"5e1c…"},
  {"answer":"needs_approval"},{"answer":"impossible","reason":"…"}]}
```

- `allowed`: a live grant or a rule covers it. `until` is the true end, and is
  absent for a rule or an enrolled read without one. An SSH grant counts only if
  the need carries that grant's `public_key`.
- `pending`: a request like it waits for the owner.
- `needs_approval`: ask with `POST /v1/requests`.
- `impossible`: a request now would not give it, for the `reason` stated. With `"misnamed":true` the
  need is wrong, such as an operation of AWS that warden does not know: name it as the `reason` says.

The answer has `notes` if there is more to say of a need: `{"need":0,"text":"…"}`, with its place in the
list from 0. They say which calls to AWS would be sent with the whole role, and why.

For a `release_permission`, `allowed` means that a rule has at least `count` releases left and lasts long
enough. For a `release` it can mean that such a rule would approve it. The check reads only the database, so
it cannot tell whether the commit is on the default branch, the tag is in place, or the signing key or the App
changed. It also looks at each need alone: with one release left, two releases are both `allowed`. The
real request decides, also in a set, and asks the owner if the rule does not cover it.

A grant or rule covers a need if it lasts until
`now + secs - min(secs / 10, 300)`. The answer is a snapshot: see [the limits of
checking ahead](agent-usage.md#checking-ahead). `400` for a body that is not such
a list. A broker without this route answers `404`.

### `POST /v1/permissions/request`

Ask for what is missing of several permissions. Signed. Each one that the owner has
to decide becomes an ordinary request. They are stored together, notify the owner
once, and take one place in the agent's limits as long as one of them is pending.

```json
{"goal":"Update the build hosts tonight","needs":[{"access":{"kind":"commit_signing"},"secs":28800}],
 "session":"release-work"}
```

`needs` is as for `POST /v1/permissions/check`. An SSH need has a new `public_key`
of its own. `goal`, `session`, `link` and `?partial=1` are as for `POST
/v1/requests` and count for each request. The body holds at most 64 KiB. `201` if
requests were made, `200` if none was, with a result for each need in order:

```json
{"set":"7c40…","results":[{"result":"waiting","id":"5e1c…","fingerprint":"…","created":true,"expires_at":1793093412},
  {"result":"allowed","until":1793092512},{"result":"approved","id":"91d2…"},
  {"result":"impossible","reason":"…"}]}
```

- `waiting`: poll `id` as for a single request. `created` is `false` for a request
  that waited already: compare its `fingerprint` with your own before you wait for it.
  A release can have a `rule_note`, as in the answer of `POST /v1/requests`.
- `allowed`: as the check answers, and for a `release_permission` only while the release policy is still as
  the owner saw it, also while a request for the same repository waits. No request was made.
- `approved`: a rule approved its request. `GET /v1/requests/{id}` has the grant.
- `impossible`: no approval gives it, for the `reason` stated. The others are
  requested all the same.

The broker answers from its database for what a live grant or a rule allows and for what is requested already, an
API need only in the same words. If that answers all needs, the call takes no place in the agent's limits. A
`release_permission` that a rule allows by what is stored of it is the exception, also while a request for the same
repository waits: the broker first compares the rule with the release policy, in the secret backend. That needs a free place, so at the limits all of
the call gets a `429`, and a `503` if the backend cannot be read. After a `503` the place stays taken. Otherwise it is
given back at once, whether the answer is `allowed` or `waiting` for a request that waited already, unless another need
had to be looked up in the policy.
Then it counts, even if that need turns out to wait already.

`set` is absent if no request was made for the owner. `POST
/v1/requests/{set}/cancel` withdraws all of the set that is pending. A wait for one
request of a set counts for all of them: when nobody waits for any, [they end
together](#what-ended-a-request). So keep one long poll open, on any that is still
pending, and ask for the others with `wait=0` every few seconds: a long poll for each
could use up the agent's 16 waits.

- `400`: a need that no request may have, or two needs that replace each other or have
  the same key. The error names the need by its place, from 1.
- `409`: an SSH key that another grant or request has.
- `429`: the agent's [limits](configuration.md#request-limits).
- `503`: GitHub or the secret backend could not be asked about one of them. That is
  never answered as `impossible`: ask for all of them again shortly.
- `404`: a broker without this route.

After an error no request of the call waits for the owner. A grant that a rule gave
before a `429` or a `503` stays.

### `GET /v1/grants`

The agent's live grants (neither revoked nor expired), soonest expiry
first. Signed; no body. `200` with a JSON array of grants, each
`{"grant_id","not_before","not_after","access"}` as in section 7, with the `goal` and
the `session` label of the request it was approved for:

```json
[{"grant_id":"5e1c…","not_before":1793091612,"not_after":1793092512,"access":{"kind":"api","secret":"github","origin":"https://api.github.com","methods":["GET","HEAD"],"path_prefix":"/","header":"Authorization","digest":"…"},"goal":"read the open issues","session":"release-work"}]
```

- `session` is absent when the request stated none, as for a grant the owner renewed or
  one issued automatically without a label. It is a claim, as on the request: the broker
  does not check it, and `POST /v1/grants/{id}/revoke` ends any grant of the agent
  whatever its label.
- A broker older than these two fields leaves both out, and so does one that cannot read
  the stored request. A missing `goal` therefore means the broker does not say, not that
  there was no session.
- Both are text an agent wrote, perhaps under an earlier version's looser rules: replace
  control and invisible characters before printing them on a terminal.

### `GET /v1/offers`

What this agent may ask for. Signed; no body. It decides no access, asks no one,
notifies no one and creates no request, and the audit log does not record it: the log
holds decisions and grants. The broker's own log notes that an agent listed offers.

The answer is the same for every agent and can be up to a minute old: an item the owner
adds, changes, hides or removes shows as such within 60 seconds, or 5 seconds after the
broker's read ended if that read took longer than 55. An answer with something
in `unavailable`, and the `503`, are given again for 5 seconds before the broker reads
again. This is only the list: a request, an approval and a use each read the policy as it
is. There is no limit on how often an agent asks, so this call is never answered `429`.

`200`:

```json
{
  "grant_window_max":"365d",
  "ssh_targets": [
    {"name":"web-01","users":["deploy"],"max_window":"1h","mode":"cert",
     "destination":{"host":"web-01.example.internal","port":22}},
    {"name":"switch-01","users":["admin"],"max_window":"30m","mode":"relay","destination":null}
  ],
  "api_secrets": [
    {"name":"home-api","origin":"https://home-api.example.internal",
     "methods":["GET"],"path_prefix":"/api/","max_window":"1h"}
  ],
  "github": {"configured":true,"max_window":"30d",
             "default_permissions":"contents:write,issues:write,metadata:read,pull_requests:write",
             "extra_permissions":"actions:read,checks:read"},
  "commit_signing": {"available":true},
  "releases": {"available":true},
  "cloudflare": [{"name":"cloud","account":"11111111111111111111111111111111"}],
  "tailscale": [
    {"name":"tailnet-01","tailnet":"example.ts.net","scopes":["devices:core","dns:read"],
     "tags":["tag:ci"],"read_at":1798362000}
  ],
  "aws": [
    {"name":"build","destination":{"account":"123456789012","role":"warden-build","regions":["eu-west-1"]}}
  ],
  "aws_launches": ["build"],
  "unavailable": ["api_secrets"]
}
```

- `cloudflare` lists pinned target names and account IDs. It is omitted for an empty
  catalog and on older brokers. This describes enrollment only. The broker validates the
  issuer when a call is requested. An invalid binding marks this section unavailable.
- `tailscale` lists each valid [Tailscale target](1password-items.md#tailscale-target), whether warden could
  sign in to it or not, with the most that a call to it can be given: `scopes` and `tags`, as Tailscale said
  at `read_at` (Unix seconds). warden reads them every ten minutes, and a minute after a read that failed.
  An older `read_at` means that warden cannot read them any more, and they may have changed. While
  `read_at` is `null` it has not read them yet, and both lists are empty, which means unknown.
  The field is left out when there is no such target, and by older brokers. A call to one is a [launch operation](proxy-operation.md#tailscale-calls).
- `aws` lists each [AWS target](1password-items.md#aws-target) that is not hidden. Its `destination` is its account, the
  name of its role and its regions, of which the first is the default. warden does not log in to say it. The field is left
  out when there is none, and by older brokers. A call to one is a [launch operation](proxy-operation.md#aws-calls).
- `aws_launches` has the names of the AWS targets that this agent, with this key, is [enrolled to launch
  at](postgres.md#trusted-launchers), also of those that are not listed. It says nothing else of them, comes from the
  enrolment alone, and is left out when there is none.
- A target or secret the owner marked `list=name` appears with `destination` or
  `origin` set to `null`; one marked `list=hidden`, or with an invalid `list` value, is
  absent. Hiding changes only what
  is listed, never what can be requested. A relay target shows its host and port when
  listed in full, although the agent never connects there.
- With explicit owner routing, both global permission fields are omitted.
  Look up the repository to get its account's policy.
- `github.default_permissions` and `github.extra_permissions` are the owner's default set and
  the permissions an agent may ask for beyond it, in the written form of a grant's and read
  leniently by a client (an unknown name is text). Both are left out when no GitHub App is
  configured, and when the owner's fields cannot be read, which marks `github` unavailable;
  `extra_permissions` is also left out when the owner listed none beyond `metadata`. The CLI shows a sensitive extra marked.
- `github.any_extra_permission` is `true` when the owner set no limit: an agent may then ask for
  any permission that the App's installation holds, and `extra_permissions` is left out. It is
  absent otherwise, and in the answers of older brokers.
- When `grant_window_max` is present, it applies to every grant kind. The per-offer
  `max_window` fields limit nothing: those of `ssh_targets` and `api_secrets` are always
  `4h`, for earlier clients that require them.
- An API secret's `methods` are those that can be asked for. `["*"]` means any method
  except `CONNECT` and `TRACE`.
- `github.max_window` is present only
  when a GitHub App is configured. Repositories are checked individually.
- A part the broker could not read is named in `unavailable` and the rest stands. Only
  when SSH targets, API secrets and commit signing all fail, the three parts every
  backend reads from its store, is the answer `503` `BACKEND_UNAVAILABLE`, like the
  other agent calls.
- `releases.available` is true when a release signing key and a release GitHub App
  both exist. No repository is named.
- `unavailable` names the parts that could not be read (`ssh_targets`, `api_secrets`,
  `github`, `commit_signing`, `releases`, `tailscale`, `aws`). The other parts are complete, and a part
  named there is empty or `false`, which means unknown, not absent.
- `503` `{"error":"secret backend unavailable"}` when SSH targets, API secrets and
  commit signing all failed, and section 5.
- The answer carries no host key, relay credential or secret value.
- A client ignores fields it does not know, and reads a value it does not know in
  `mode`, `unavailable`, `github_token` or `release` (from a newer broker) as unknown
  rather than failing. `warden list --json` prints both answers as they came.

### `GET /v1/offers/repository/{owner}/{name}`

What this agent may ask for in one repository, the one it works in. Signed; no body.
Like `GET /v1/offers`, it decides no access, asks no one, notifies no one, creates no
request and is not in the audit log; the broker's own log notes the agent and the
repository. Nothing lists every repository: the agent names one, and the broker
answers for that one.

`owner/name` must be a repository name as `POST /v1/github-token` takes it (owner
`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`, name `^[A-Za-z0-9._-]{1,100}$`, not `.` or `..`),
checked before anything else is read.

`200`:

```json
{
  "repository": "example-org/example-repo",
  "github_token": "covered",
  "commit_signing": true,
  "release": "ready"
}
```

- `github_permissions` is present for a covered repository with explicit
  owner routing. It has the same shape as `github` in the global offer,
  with the selected account's defaults and allowed extras.
- `github_token`: whether the agent GitHub App's installation covers the repository.
    The broker asks GitHub for a token limited to reading that repository's metadata,
    as it does to resolve the repositories of a `github` request, and drops it unused.
    - `covered`: GitHub issued it.
    - `not_covered`: GitHub answered that the installation cannot reach the repository
        (`422`, or a token for the same name under another owner).
    - `not_configured`: no agent App is configured for this owner.
    - `unavailable`: the broker could not tell: GitHub could not be reached, refused the
        App (`401`, `403`, `404`, a rate limit, `5xx`), answered something it did not
        understand, or the App could not be read.
- `commit_signing`: whether a commit signing key is configured, the same for every
  repository and repeated here so that one answer is enough.
- `release`:
    - `ready`: a release signing key names this repository and a release GitHub App
        loads for its owner. Whether GitHub trusts the key, and the signers file and tag ruleset, are
        not checked.
    - `no_key`: no release signing key names this repository.
    - `no_release_app`: a key names it but no release GitHub App covers its owner.
    - `unavailable`: the release signing keys or the release App could not be read.
- An answer is kept for 5 minutes per repository, whatever the case of its name, so asking again within that time
  does not ask GitHub again and may not show a change made meanwhile. An answer whose
  `github_token` or `release` is `unavailable` is not kept.
- `400` `{"error":"..."}` when `owner/name` is not a repository name.
- `429` `{"error":"this agent has asked about too many repositories; try again within an
  hour"}` (`REPOSITORY_QUESTIONS_LIMIT`): the agent has asked 60 questions in an hour that no
  kept answer covered. The hour starts at the first of them. Kept answers are still given,
  and the limit is apart from the one on GitHub tokens. Go on without the answer.
- `503` `{"error":"secret backend unavailable"}` when the commit signing key's presence
  could not be read, and section 5.
- The answer carries no token, repository id, key or secret value.

### `POST /v1/grants/{id}/revoke`

End one of the agent's grants as soon as the work is done. Signed; no
body. Relay sessions on the grant are killed and `api` calls refused.
Certificates already issued stay valid on the target until they expire,
which is why windows are short, and a login already open on the target continues
after that. End your own sessions when you revoke.

- `204`: revoked (also if it already was); no body.
- `404` `{"error":"not found"}`: unknown id, or another agent's grant.
- `400`, and section 5.

### `POST /v1/grants/{id}/http`

For a [Nomad API grant](agent-usage.md#nomad-api-grants), the path is
`/warden/nomad/acl/<rights>/v1/<endpoint>`. Rights are unique,
lexicographically sorted `policy:name` or `role:name` entries separated by
commas. Use plain paths without percent escapes. Despite the generic
`path_prefix` field name, this operation requires an exact path. The broker
removes the prefix and rights, rejects caller authorization and token
query parameters, and exchanges its assertion for a fresh local client
token with exactly the requested names. Query parameters and bodies are
within the caller's control.

For a [Nomad health grant](agent-usage.md#nomad-workload-counts), only
an exact GET of the approved origin plus `/warden/nomad/health` is valid.
Send an empty headers array and omit the body. The decoded body is a
JSON object with integer counts for `pending`, `running` and `dead`,
plus a `jobs` array of objects containing only `name` and `status`.
The `name` can include a Nomad child suffix such as `/dispatch-123-abc`.
A malformed, partial or paginated upstream result fails the call.

Have the broker make one HTTPS call with an `api` grant's secret; see
[section 7](#api-grants-kindapi) for the body and the rules.

### `GET /v1/commit-signing/key`

The public half of the broker's commit signing key. Signed; no body. It needs an active
commit signing grant, since answering means reading the private key from the backend.
After the key is replaced, the old public key can show for up to a minute, and signing is
refused meanwhile, until a grant for the new key is approved.

- `200`: `{"public_key":"ssh-ed25519 AAAA…","fingerprint":"SHA256:…"}`.
- `403` `{"error":"no active commit signing grant for this agent"}`.
- `400` `{"error":"commit signing is not configured on this broker"}`.
- `503` `{"error":"secret backend unavailable"}`, and section 5.

### `POST /v1/commit-signing/sign`

Have a commit signed under the agent's active commit signing grant; see
[section 7](#commit-signing-grants-kindcommit_signing) for the rules. Body up to 2 MiB:

```json
{"namespace":"git","payload_b64":"dHJlZSA0YjgyNWRjNi4uLg=="}
```

- `200`: `{"signature":"-----BEGIN SSH SIGNATURE-----\n…","grant_id":"5e1c…","commit":"…"}`.
  `signature` is what `ssh-keygen -Y sign` would write, and `commit` is the id git gives
  the commit with that signature in it.
- `400`: not the `git` namespace, or not a commit, with the reason: a tag object and
  anything else are refused. Also when the broker's commit signing key is one of its release
  signing keys, or a release signing key cannot be read to tell: the owner has to fix
  the item, and asking for a new grant does not help.
- `403` `{"error":"no active commit signing grant for this agent"}`: none was ever
  granted, or it ended or was revoked.
- `409` `{"error":"the commit signing key changed; request a new grant"}`.
- `413` `{"error":"the commit is too large to sign"}`: over 1 MiB.
- `429`: the grant has reached its limit of signatures for this UTC day, 5000 by default.
- `500`, or `503` `{"error":"secret backend unavailable"}`: no signature, as with an
  entry that cannot be written to the audit log.

### `POST /v1/github-read-token`

Requires a signing key or trusted device. Send the exact approved name, positive
GitHub ID and profile, either `reviews` or `issues`.

```json
{"repository":"example/app","repository_id":1234,"profile":"reviews"}
```

The broker issues or reuses a scheduled grant under the matching enabled rule
and returns the same token response as below. A missing rule or mismatched
scope returns 403 without a pending request. No ordinary grant participates.
The response includes the numeric ID and exact read permissions. Scheduled
grants carry a `scheduled` field with the profile name. Neither manual renewal
nor the ordinary token endpoint accepts them.

### `POST /v1/github-token`

File-managed installation limits are rechecked before delivery, including
cached device tokens. A reduced rule can end an in-flight grant.

When an authenticated key or device requests explicit permissions and
no live grant covers them, an enabled [installation rule](github-app.md#installation-rules)
can issue a narrow grant during this call. Its permissions are exactly the
requested set including metadata. A call without permissions does not pick
these narrow grants. Scheduled reads remain separate.

Trusted devices may append `?cache=reuse` to share an audited token in broker
memory or `?cache=refresh` to mint and replace it. Only these exact queries
on device calls use the cache. Older brokers ignore the query. Older clients
omit it and still mint on every call. Reuse needs at least five minutes left,
the same agent and device identity, grant, installation binding, repository,
permission set and choice of default or explicit permissions. All delivery
checks still apply. A concurrent reuse caller can share an in-flight mint.
A caller that waited for a mint that was refused gets the same status and
error, and starts and spends no mint of its own. If that mint was a forced
refresh, the caller gets the token already held instead, while that one can
still be reused. A forced refresh during another mint, a call past the 32
that may wait for one, and a new mint while 32 others are in progress get
`503` `{"error":"token cache busy"}`.

Mint a GitHub App installation token for one repository, under one of the agent's active
GitHub token grants that cover it, read anew for each call; the grant id is not sent. Signed.
The body names the repository, as `owner/name`, and optionally `permissions`, and nothing else:
any other field is refused. A token has the permissions the body names, or, when it names none,
**everything the grant holds, the approved extras too**. It never has more than the grant.

```json
{"repository":"example-owner/example-repo"}
{"repository":"example-owner/example-repo","permissions":"contents:read,metadata:read"}
```

`permissions` takes comma-separated `name:level` pairs. See the
[permission grammar](github-app.md#permissions). The grant must cover
each pair and GitHub must offer each requested level. Send this field
only when `/v1/info` reports `github_token_permissions: true`. Older
brokers refuse the body.

Which grant a token comes from, when several cover the repository (one per set of extras):

- With `permissions`, the least privileged grant holding them all: one without a sensitive
  permission first, then the one with the fewest permissions, then the one ending soonest,
  then the smallest grant id. The token is narrowed to `permissions`, so the choice decides
  only which grant `grant_id` and the audit log name, and which revoke stops it. When no grant
  holds them all, the same order picks among every covering grant. The
  broker reports the missing level or withholds an unapproved name.
- Without `permissions`, a grant is passed over when another covering one holds all of its
  permissions and more. Of the others: one that holds `contents:write` first, then one from which
  the owner left nothing out, then the one approved last, then the smallest grant id. The token
  gets everything that the chosen grant holds and the App's installation still does. The owner's current `default_permissions` do not matter: a later
  change neither narrows nor widens the token.
- Two covering grants with the same extras are the `409` ambiguous answer below: approving
  never leaves two.
- A covering grant whose stored permissions this version cannot read fails the mint with a
  `500`, rather than being passed over for another.
- After GitHub answers, the broker makes the same choice again for the same body: it must find
  the same grant, still active, or the token is withheld (the `409` revoked-during-the-call
  answer below). A mint that named `workflows:write` gets nothing if the grant holding it is
  revoked meanwhile, even while another grant covers the repository.

- `200`: `{"token":"ghs_…","expires_at":1793095212,"grant_id":"5e1c…","repository":"example-owner/example-repo","repository_id":1001,"permissions":"contents:write,issues:write,metadata:read,pull_requests:write"}`.
  `expires_at` is when GitHub ends the token, in Unix seconds, an hour after it was minted.
  The token is scoped to that repository's id and has the `permissions` the body asked for,
  or all of the grant's, and nothing else. `permissions` is what GitHub says the token holds: `name:level` pairs sorted by
  name, joined with commas, and fewer than the grant's where GitHub gave fewer. If the owner
  removed a permission from the App after the grant was approved, GitHub may instead refuse
  the token, which is the `409` repository-unreachable answer below. A name the client does
  not know is kept as text, not refused: a newer broker may know more names. Older brokers
  leave it out; their tokens have `contents`, `pull_requests` and `issues` write and
  `metadata` read. `lost`, such as `["contents:write"]`, lists what was asked for and GitHub did
  not give, usually because the App's installation no longer holds it. It is there only when
  something is missing. Without `contents:write` a push fails at GitHub.
  Do not log it or write it to disk.
- `400`: the body is not the shape above, or the broker holds no GitHub App
  (`{"error":"GitHub tokens are not configured on this broker"}`).
- `400` `{"error":"this warden CLI predates repository-scoped GitHub grants; upgrade it"}`
  (`OLD_CLIENT`): the body is `{}`, which is what clients sent before grants were scoped.
- `400` for malformed `permissions`. The response omits the submitted
  value. The audit records `github_token_refused`.
- `403` `{"error":"the grant does not hold this GitHub permission: contents:write"}`
  (`PERMISSIONS_NOT_IN_GRANT`). The broker checks an existing grant
  before minting. An installation rule can separately require a live
  lookup to establish a new grant.
  The suffix is `unapproved name` for a name outside the selected grant.
  `UNUSED_GRANT_ENDED`, described below, can follow it.
  The audit records `github_token_refused`.
- `403` if the grant covers the requested rank but GitHub does not offer
  that level. A temporary inability to verify a level returns `503`.
- `403` `{"error":"no active GitHub token grant for this agent and repository"}`
  (`NO_ACTIVE_GRANT`): no grant covering the repository was ever approved, or it ended or
  was revoked. Names are matched ignoring case. Match its start: when the agent's last grant
  to end for this repository, with the permissions the call names, ended in the last 30 days
  because it was unused, `; an earlier grant ended because it was unused, so ask for a new one`
  (`UNUSED_GRANT_ENDED`) follows. Nobody took that access away, so request it again. A scheduled
  read never asks the owner, and its refusal does not say this.
- `409` `{"error":"more than one GitHub grant covers this repository; ask the owner to
  revoke one of those with the same extra permissions"}` (`AMBIGUOUS_GRANT`; match its start,
  up to "revoke one"): two grants with the same extra permissions cover the name or its id.
  Grants with different extras on one repository are normal and never give this. Do not
  retry; the owner revokes one of the two.
- `409` `{"error":"GitHub would not issue a token for this repository: the App may no longer
  reach it, or it was deleted or replaced"}` (`REPOSITORY_UNREACHABLE`): GitHub refused to
  scope a token to the repository's id, or refused the grant's permissions while the broker
  could not read what the installation holds. No token is given out, it is never retried, and
  the attempt still costs the hourly budget.
- `409` `{"error":"GitHub would not issue a token with this grant's permissions: the App's
  installation no longer holds contents:write,issues:write"}` (`INSTALLATION_LOST`; the
  missing permissions follow the fixed text, joined with `,`): GitHub refused the token and the
  installation lacks permissions that the call named. Do not retry: the owner gives
  them back to the App on GitHub. It costs the hourly budget too. A call that names no
  permissions gets a token with those of the grant that are left, with the others in `lost`, and
  this answer only when nothing but `metadata` is left.
- `409` `{"error":"the GitHub App changed; request a new grant"}`: the App or installation
  is no longer the one the owner approved.
- `409` `{"error":"grant revoked during the call"}` or `{"error":"grant expired during the
  call"}`: the grant ended while the token was being minted, or was replaced by a new
  one. The token is not given out; ask again under the new grant.
- `409` `{"error":"another GitHub grant applies to this repository since the call began; ask
  again"}` (`OTHER_GRANT_APPLIES`): while the token was being minted, another of the agent's
  grants became the one to mint from for this request, such as a less privileged one the owner
  approved meanwhile. The first grant is still live. The token is not given out; asking again
  mints under the grant that applies now.
- `429` `{"error":"this agent has reached its limit of GitHub tokens for this hour; it starts
  again at the top of the hour"}`: the agent has spent 60 mint attempts
  since the top of the hour (UTC) across all its grants. Reuse does not
  spend this budget. Once a new mint is needed under a grant, the
  broker charges the attempt before live App and permission checks,
  even if verification later fails. Only the App's default permissions, for a call that
  names none, are read before that: if they cannot be read, nothing is charged.
- `429` `{"error":"too many GitHub token calls under an automatic approval: …"}` with a
  `Retry-After` header: no live grant covers the call, and the agent has made 10 such
  calls (by default) in the last 10 minutes that checked an automatic approval, refused
  and failed ones included. This limit is apart from the one on new requests.
- `429` `{"error":"too many GitHub token calls: …"}` with a `Retry-After` header: the agent
  has made 600 calls that the device cache may answer (`?cache=reuse`, `?cache=refresh` or
  `POST /v1/github-read-token`) or that name no permissions within a minute, over all its
  sessions.
- `503` `{"error":"GitHub could not issue a token; try again later"}`, or `{"error":"secret
  backend unavailable"}`. Nothing GitHub said is passed on.
- `500`: no token, as with an entry that cannot be written to the audit log.

The broker records each token it mints (grant, repository and its id, installation,
the permissions GitHub granted and expiry, never the token) before returning it, and each refusal with a fixed reason. Beyond 30 refusals a
minute per agent they are counted, as for commit signing. A token already returned is not
recalled when its grant ends: it works until `expires_at`.

## 7. Using a grant

A grant is:

| Field | Type | Meaning |
|-------|------|---------|
| `grant_id` | string | Grant id (32 hex). |
| `not_before`, `not_after` | integer | Validity, Unix seconds. |
| `access` | object | What the grant allows, tagged by `kind`: `ssh`, `relay`, `api`, `commit_signing`, `github_token` or `release`. |
| `withheld` | object, optional | What was asked for and the owner left out. Absent when nothing was, and from an older broker. |

`withheld` holds `repositories` (a list, as the request named them) and `permissions`
(`name:level` entries joined with commas) for a GitHub token, or `methods` (a list) for an
HTTPS API, each only when something of that kind was left out:

```json
"withheld":{"repositories":["example-owner/repo-b"],"permissions":"workflows:write"}
```

`access` always holds exactly what was granted, so a client that ignores `withheld` still
sees the truth. A client that reads it should:

- use the grant for what it holds, and not ask again for what the owner left out;
- treat a repository or an extra permission that was asked for, is not in `access` and is
  not named in `withheld` as an error, and revoke the grant, as the CLI does. The CLI also
  refuses a grant with an extra permission it did not ask for, and one with `withheld` that
  covers or names a repository it did not ask for or that still holds what `withheld` names.

GitHub token and HTTPS API requests can be approved in part; SSH, commit signing and release
requests are approved whole. For an API grant the owner can leave out methods only, never change
`path_prefix`, and at least one method stays. Each method is on its own: `GET` does not bring
`HEAD`. A client needs no `partial=1` for this: a grant with fewer methods than asked for is
inside what was asked. Every
client that waits on the same pending request gets the same answer, `withheld` included.
Whether a repository can be left out was settled by the client that created the request: joining it with or without
`partial=1` changes nothing. So a client that joined can get fewer repositories than it accepts. It
should then report an error and leave the grant alone, as it did not create the request.
Leaving something out is not a ban: the broker takes a new request for it like any other.
A renewal does not ask for it again.

Keep a record of each grant (id, kind, `not_after`) so you can use and
revoke it. Drop it when it expires; `GET /v1/grants` is the broker's view.

### SSH certificate grants (`"kind":"ssh"`)

```json
{"kind":"ssh","certificate":"ssh-ed25519-cert-v01@openssh.com AAAA…","host":"pi.example.ts.net","port":22,"user":"deploy","host_keys":["ssh-ed25519 AAAA…"]}
```

The broker's SSH CA signed the request's `public_key` into `certificate`
(principal `warden:<target>:<user>`, valid for the approved window, key id
`warden:<agent>:<grant id>`). To use it:

1. Check that `user` is the account you asked for and that `host` is a
   plain host name (letters, digits, `.`, `-`; not starting with `-`).
2. Load the request's private key **with the certificate** into an
   `ssh-agent`, ideally one started for this grant alone, with a lifetime of
   `not_after` minus now: write the certificate next to the key as
   `<key>-cert.pub` and run `SSH_AUTH_SOCK=<grant agent> ssh-add -t <secs>
   <key>` (it loads both), then delete the private key file. Keep the files in
   a 0700 directory, on a RAM-backed file system if you can.
3. Pin the host keys: write a `known_hosts` file with one line per entry of
   `host_keys`, `<host> <key>` for port 22 and `[<host>]:<port> <key>`
   otherwise. Drop any comment from the key, and refuse entries that are not
   a single OpenSSH public key.
4. Connect with only that agent and those keys:

    ```sh
    ssh -F /dev/null -o IdentityAgent=<grant agent socket> -o IdentityFile=none \
      -o UserKnownHostsFile=<grant dir>/known_hosts -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=yes \
      -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
      -o ForwardAgent=no -p <port> -- <user>@<host> [command]
    ```

    Pass the remote command after `--` and the destination, never as ssh
    options. With the `warden` CLI, `warden ssh-config <target>` prints the
    same options as an `ssh_config` `Host` block, for tools that run ssh
    themselves; it exits 5 when there is no active grant, or with
    `--min-remaining` none that lasts that long. See
    [Tools that run ssh themselves](agent-usage.md#tools-that-run-ssh-themselves).

### Relay grants (`"kind":"relay"`)

```json
{"kind":"relay","target":"nas","user":"backup","relay_host":"warden.example.ts.net","relay_port":2222,"relay_host_key":"ssh-ed25519 AAAA…","digest":"…"}
```

No certificate: the broker's SSH relay accepts the request's own
`public_key`, and it opens the session to the target itself with a
credential that never leaves the broker. To use it:

1. Load the request's private key (alone, no certificate) into a grant
   `ssh-agent` as above.
2. Pin `relay_host_key` for `[relay_host]:relay_port` (or `relay_host` on
   port 22) in the grant's `known_hosts`.
3. Log in to the relay **as the target name** (not the Unix user; the relay
    logs in to the target as `user`):

    ```sh
    ssh -F /dev/null -o IdentityAgent=<grant agent socket> -o IdentityFile=none \
      -o UserKnownHostsFile=<grant dir>/known_hosts -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=yes \
      -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
      -o ForwardAgent=no -p <relay_port> -- <target>@<relay_host> [command]
    ```

A shell or one command per session; port forwarding, agent forwarding, X11
and subsystems (`sftp`, so also `scp` in its default mode) are refused: move
files through stdin and stdout. A session that the relay ends or refuses
exits 255 with a message starting `warden relay:` on stderr. `digest` is the
approved destination; a client only passes it through.

### API grants (`"kind":"api"`)

```json
{"kind":"api","secret":"github","origin":"https://api.github.com","methods":["GET","HEAD"],"path_prefix":"/","header":"Authorization","digest":"…"}
```

The agent never sees the secret. It sends each call to the broker, which
checks it against the grant and the secret's current policy, adds the
`header` carrying the secret, makes the call and returns the answer with the
secret redacted. `origin`, `methods` and `path_prefix` say which calls the
grant covers; pick the grant whose scope covers the call.

`POST /v1/grants/{id}/http`, signed, with the JSON body:

| Field | Type | Meaning |
|-------|------|---------|
| `method` | string | HTTP method, one of the grant's `methods`. |
| `url` | string | Absolute URL: `https`, exactly the grant's `origin`, a path under `path_prefix` on a segment boundary. Printable ASCII, no spaces, no user info, no fragment; the path has no `.` or `..` segments, `//`, `;`, `\` or encoded separators (`%2e`, `%2f`, `%5c`, `%3b`, `%25`, any case), no `%` without two hex digits and no escapes that decode to a control character or to other than UTF-8. The query is free. |
| `headers` | array | Request headers, as `[name, value]` pairs: `[["Content-Type","application/json"]]`, at most 100. Not allowed: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Proxy-*`, the grant's `header`, `Accept-Encoding`, `Range`, `If-Range`, `Request-Range`, `A-IM`, `Accept-Charset`, a `charset` other than `utf-8`, `utf8` or `us-ascii` in `Accept` or `Content-Type`, method and URL override headers, forwarding, host-override and client-address headers (`Forwarded`, `Via`, `X-Forwarded-*`, `X-Original-*`, `X-Rewrite-*`, `X-Envoy-*`, `X-Override-*`, `X-Real-IP`, `X-Host`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `*-Client-IP`, `*-Connecting-IP`), and any name or value with CR, LF or NUL. Names are compared with every character but letters and digits read as `-`. |
| `body_b64` | string or null | The request body, **standard base64** (RFC 4648 alphabet with `+` and `/`, `=` padding, no line breaks, no whitespace), at most 1 MiB once decoded. Absent or `null` for no body. |

```json
{"method":"POST","url":"https://api.github.com/repos/alice/widgets/issues","headers":[["Content-Type","application/json"]],"body_b64":"eyJ0aXRsZSI6InN0YWxlIGZvcmsifQ=="}
```

The signature covers this JSON body (its SHA-256 is the `body-sha256`),
not the upstream call inside it.

`200` with the upstream answer, whatever its status:

```json
{"status":200,"headers":[["content-type","application/json"]],"body_b64":"W3sibnVtYmVyIjo0Mn1d","redactions":0}
```

- `status`: the upstream status code. Redirects are not followed: a 3xx comes
  back as is.
- `headers`: the response headers as `[name, value]` pairs, names lowercase,
  hop-by-hop headers and `Content-Length` removed.
- `body_b64`: the response body, standard base64 with padding (decode it
  strictly).
- `redactions`: how many occurrences of the secret were replaced with
  `[REDACTED]`.

Errors:

- `400`: the call breaks a rule of the grant or policy; the message names the
  rule (`URL refused: …`, `header refused: …`, `body refused: …`, `method is
  not allowed for this secret`, …).
- `404` `{"error":"not found"}`: unknown id, or another agent's grant.
- `409`: the grant cannot be used: `grant revoked`, `grant expired`,
  `grant is not for API access`, `policy changed; request access again` (the
  owner changed the secret's policy after approval; for a device's standing read it is
  `policy changed; revoke this grant, then request access again`, as asking again gives
  the same grant until it is revoked or ends), or, when this happens
  while the call is out, `grant revoked during the call` / `grant expired
  during the call` (the call is stopped and nothing of its response is returned).
  Its outcome upstream is unknown: the upstream may have acted on it, so do not
  repeat a call that changes something without finding out. Request access again.
- `413`: the JSON body is over 2 MiB.
- `429` `too many concurrent calls`: at most 4 calls per agent (16 overall)
  may be in flight; wait for one to finish.
- `429` `this grant made N calls today, its limit; calls fail until 00:00 UTC, and the
  owner was told`: the grant has used its calls for this UTC day (10000 by default, set by
  the owner with `WARDEN_PROXY_MAX_CALLS_PER_DAY`). Every further call on it fails the same
  way until 00:00 UTC, so do not retry before then. Stop and tell the person. Other grants
  are not affected. A call is counted once it has passed every check, just before its start
  is recorded. One refused before that uses none of the budget: a 400, a changed secret, a
  grant already over, a device's GET that is not the exact one approved (403), the secret
  backend unavailable (503), or the concurrent-call 429 above. A counted call stays counted
  even if it then fails before it reaches the API: its start could not be recorded, the
  grant ended meanwhile, or the API could not be reached.
- `502`, `504`: the upstream failed, timed out (30 s per call), sent a
  compressed, partial or oversized (over 1 MiB by default) response, or one in a charset the
  broker cannot check for the secret; the message is
  fixed and never quotes the upstream.
- `503` `grant state unavailable during the call`: the broker could not read the
  grant for 10 s while the call was out, so it stopped the call. Its outcome
  upstream is unknown. The grant may still be good, so a client that
  retries 503s must not retry this one blindly. `warden http` exits 8 for it.
- `503` `grant state unavailable`, without `during the call`: the broker could not read
  the grant while it was still connecting to the upstream. Nothing was sent.
- `500`, `503`, and section 5.

**Whether the call may have taken effect.** Once the broker has connected to the
upstream, the upstream may act on the call whatever the agent gets back. From then on,
every error says so, whatever its status: it ends in `; the call may have taken effect:
find out before repeating it`, or, for a grant that ended, in `during the call`. The
broker says it for every method, because it cannot know what a request does: a call that
only reads can simply be repeated. An error without either was given before anything was
sent, such as `upstream unreachable`, or `grant revoked` or `grant state unavailable`
while the broker was still connecting. A broker up to 0.27 adds the sentence to none of
its errors, so there a `500`, `502`, `503` or `504` leaves it open. So does an answer
that never reaches the client, one that is not in the format above, such as a gateway's
error page, or a 5xx from a gateway between the client and the broker, whatever its
format.

Every call is recorded in the broker's audit log (method, origin and path,
never the query; status, size, redactions).

### Commit signing grants (`"kind":"commit_signing"`)

Asked for with `{"kind":"commit_signing"}` as `access` and a `window` in days:

```json
{"grant_id":"5e1c…","not_before":1793091612,"not_after":1795683612,"access":{"kind":"commit_signing","key_fingerprint":"SHA256:…","digest":"…"}}
```

There is nothing to install and the grant id is not needed: `POST
/v1/commit-signing/sign` uses the agent's own active grant, read anew for each signature.
An agent has one at a time: approving a new one ends the one before it, whose `not_after`
stops counting. Signing is refused once the broker's key is no longer the one with this
`digest`.

The broker signs in the `git` namespace only, with `ssh-ed25519`, and only a payload that
is a commit exactly as git writes one:

- `tree`, `parent`… (ids of 40 or 64 lowercase hex digits, all one length, at most 64
  parents), `author`, `committer`, in that order, each once.
- Then at most one `encoding`, then `mergetag` blocks, and no other header. A `gpgsig`
  header is refused, since a verifier drops it before checking.
- Headers are UTF-8, and a NUL byte is refused anywhere. The message may be any other
  bytes.

Every signature is recorded before it is returned, and every refusal is recorded, without
the payload: its SHA-256 only. Beyond 30 refusals a minute per agent, they are counted.

`warden` is a client of this: [Signing commits](agent-usage.md#signing-commits). Git runs it
as `warden -Y sign -n git -f <public key> [-U] <file>` and reads `<file>.sig`.

### Release grants (`"kind":"release"`)

Asked for with the `release` access above and a `window` of `1d`:

```json
{"grant_id":"5e1c…","not_before":1793091612,"not_after":1793178012,"access":{"kind":"release","repository":"example-owner/example-repo","tag":"v1.2.3","commit":"0123456789abcdef0123456789abcdef01234567","key_fingerprint":"SHA256:…","steps":{"tag":true,"manifest":"warden-1.2.3-SHA256SUMS","publish":true},"digest":"…"}}
```

`steps` is what the owner approved: `tag` is false when the tag was already in place, `manifest`
is the file name of the manifest the broker signs (absent when it signs none) and `publish` is
whether it publishes the draft release. `digest` binds the grant to the facts and the key the
owner saw. `"off_default_branch":true` is there only when the owner approved a commit that was not
on the default branch. There is nothing to install. The grant lasts for the approved duration or until
every covered step is done, whichever comes first. `warden release tag`, `sign-manifest` and `publish` make
the three calls below.

#### `POST /v1/release/tag`

Signed like every agent call, with the body `{"repository":"example-owner/example-repo","tag":"v1.2.3"}`.
The broker signs the tag with the release key and creates it on the approved commit, then
answers `200` with `{"grant_id","tag","object","commit"}`, where `object` is the id of the tag
object. Each step is done once: the broker records it as used before it acts, and a repeat is
refused even when the first attempt failed, so the agent asks the owner again.

A step takes the broker up to 45 seconds, and a few more when it waits to write its audit log. A
client waits at least 60 seconds for the answer of each of the three steps. The broker finishes a
step whose client has gone. So a client that gets no answer, or one it cannot read, does not know
whether the step was done: it checks the release on GitHub and does not repeat the step. The CLI up
to 0.27.0 waits 50 seconds.

| Status | Body | Meaning |
|---|---|---|
| `403` | `no active release grant for this agent` | No grant for this release, or it ended or was revoked |
| `409` | `this step of the release was already used, and it may not have finished; check the release on GitHub, and if the step is still to do, ask the owner for a new release grant` | The tag step was used, whatever became of it. After GitHub refused the tag, a repeat gets that message below again instead, until the broker restarts |
| `409` | `another call for this release is still running, and this one used nothing; once it has finished, check the release on GitHub before you call again` | The steps of a grant run one at a time. The other call may be an earlier one for this same step |
| `409` | `this step is not part of the approved release` | The tag was already in place when the owner approved |
| `409` | `policy changed; request access again` | The release key or the release App is no longer the one the owner approved |
| `409` | `the tag already exists`, `the approved commit is not on the repository's default branch` | GitHub no longer matches what the owner approved; nothing was used. The second one only when the commit was on the default branch at the approval |
| `409` | `git cannot hold this tag beside one that exists, as with cli and cli/v1: neither name can be a folder in the other; choose another tag` | The other tag appeared after the approval; nothing was used |
| `409` | `GitHub refused to put the signed tag in place, and the step is used; do not call again or ask for a new grant, which can end the same way. The signed tag is on GitHub as object <id>: ask the owner to put it in place as "When GitHub refuses the tag" in docs/github-app.md says, then go on with the steps left under this grant` | GitHub made the tag object and answered the call for its ref with a `4xx`, as for a tag ruleset or [workflow files](github-app.md#when-github-refuses-the-tag), and there is no tag of that name. Not for `401`, `408`, `429` and a `403` whose headers say that it is a limit on calls. The step was claimed and stays used |
| `409` | `a tag of this name appeared on GitHub before the signed one was in place, and the step is used; do not call again, and do not delete or move that tag: ask the owner to find out who made it` | Someone else made the tag between the broker's checks and its call for the ref. The step was claimed and stays used |
| `400` | `releases are not configured on this broker` | No release key for the repository, or no release App |
| `403` | `no active release grant for this agent: it ended before the step changed GitHub` | The grant was revoked or ended after the claim |
| `409` | `the broker could not write the start of the step to its audit log, so GitHub was not changed, and the step is used; do not call again, ask the owner for a new release grant` | The step was claimed and stays used |
| `409` | `the broker could not sign for the step, so GitHub was not changed, and the step is used; do not call again, ask the owner for a new release grant` | The step was claimed and stays used |
| `409` | `GitHub did not create the tag that was signed, so no tag was put in place, and the step is used; do not call again, ask the owner for a new release grant` | The tag object GitHub made had another id than the one signed; no ref was created |
| `409` | `the tag was created, but the broker could not write that to its audit log, and the step is used; do not call again, tell the owner` | The tag exists. Neither the audit log nor the broker's database took its entry |
| `409` | `GitHub could not complete the step, and the step is used; do not call again, check on GitHub what was done, then ask the owner for a new release grant` | GitHub failed, limited the broker's calls, did not take its token or did not answer in time, after the claim. It may have done part of the step, or all of it |
| `409` | `the broker failed during the step, which is used and may have taken effect; do not call again, check the release on GitHub and tell the owner` | An internal error of the broker after the claim. It records `release_step_failed` |
| `409` | `one of GitHub's answers for the checks before the step is larger than the broker reads; nothing was used, and calling again gives the same answer: tell the owner` | The broker reads at most 1 MiB of an answer. The two steps below can answer this too |
| `503` | `the checks before the step did not finish: GitHub could not be read, or the time ran out; nothing was used, try again later` | GitHub failed, or the broker could not claim the step in time |

#### `POST /v1/release/manifest`

Signed like every agent call, with the body
`{"repository":"example-owner/example-repo","tag":"v1.2.3","name":"warden-1.2.3-SHA256SUMS","content_b64":"…"}`:
the manifest, in standard base64 (at most 64 KiB decoded; the request body is limited to 128 KiB).
`name` must be the file name the owner approved. The broker checks the manifest, signs it with the
release key in the namespace the key's item names (`ssh-keygen -Y verify -n <namespace>`), deletes
any asset of the draft release called `name` or `name.sig`, uploads both, and answers `200` with
`{"grant_id","name","signature_name","sha256"}`, where `sha256` is the manifest's digest.

The manifest is refused unless all of this holds:

- At most 64 KiB, UTF-8, at least one line, every line ending with a line feed (no carriage
  returns).
- Each line is 64 lowercase hex digits, two spaces and a name.
- A name is a file name (`A-Z a-z 0-9 . _ + -`, not `.` or `..`) that carries the release's
  version as a component, or an image reference `<registry>/<path>:<version>` of lowercase
  `a-z 0-9 . _ -` segments whose tag is exactly the release's version. A file name carries the
  version when the version starts it or follows `-` or `_`, and ends it or is followed by `-`,
  `_`, or a `.` that is not followed by a digit: `warden-1.2.3-x86_64.tar.gz`,
  `warden_1.2.3_amd64.deb` and `warden-1.2.3-1.x86_64.rpm` carry `1.2.3`, `warden.tar.gz` and
  `warden-1.2.3.4.tar.gz` do not.
- No name appears twice.

The step is claimed once the checks pass and the tag has a draft release; a refusal before that
uses nothing, so the agent may fix the manifest or create the draft and call again.

| Status | Body | Meaning |
|---|---|---|
| `403` | `no active release grant for this agent` | No grant for this release, or it ended or was revoked |
| `409` | `this step of the release was already done` | The manifest was signed and attached |
| `409` | `this step of the release was already used, and it may not have finished; check the release on GitHub, and if the step is still to do, ask the owner for a new release grant` | The manifest step was used and did not finish |
| `409` | `another call for this release is still running, and this one used nothing; once it has finished, check the release on GitHub before you call again` | The steps of a grant run one at a time. The other call may be an earlier one for this same step |
| `409` | `this step is not part of the approved release` | The grant has no manifest step |
| `409` | `policy changed; request access again` | The release key or the release App is no longer the one the owner approved |
| `409` | `the tag has no draft release`, `the release is already published` | Nothing was used; create the draft, then call again |
| `400` | `the request body is not valid`, or a message naming the rule the manifest broke (and a line number) | Nothing was used; the message never quotes the manifest |
| `400` | `releases are not configured on this broker` | No release key for the repository, or no release App |
| `403` | `no active release grant for this agent: it ended before the step changed GitHub` | The grant was revoked or ended after the claim |
| `409` | `the broker could not write the start of the step to its audit log, so GitHub was not changed, and the step is used; do not call again, ask the owner for a new release grant` | The step was claimed and stays used |
| `409` | `the broker could not sign for the step, so GitHub was not changed, and the step is used; do not call again, ask the owner for a new release grant` | The step was claimed and stays used |
| `409` | `the manifest was signed and attached to the draft, but the broker could not record that, and the step is used; do not call again, tell the owner` | Both files are on the draft. If the broker did not keep their digests, it refuses to publish them |
| `409` | `GitHub could not complete the step, and the step is used; do not call again, check on GitHub what was done, then ask the owner for a new release grant` | GitHub failed, or did not answer in time, after the claim. It may have done part of the step, or all of it |
| `409` | `the broker failed during the step, which is used and may have taken effect; do not call again, check the release on GitHub and tell the owner` | An internal error of the broker after the claim. It records `release_step_failed` |
| `503` | `the checks before the step did not finish: GitHub could not be read, or the time ran out; nothing was used, try again later` | GitHub failed, or the broker could not claim the step in time |

#### `POST /v1/release/publish`

Signed like every agent call, with the body `{"repository":"example-owner/example-repo","tag":"v1.2.3"}`.
The broker makes the draft release of the tag public and answers `200` with `{"grant_id","tag"}`.
Before it claims the step it checks that the tag has a release and that it is still a draft, and
that the tag is in place: when the grant has a tag step, that step was done, and in every case the
tag on GitHub is an annotated tag on the approved commit whose signature verifies with the release
key (publishing a draft whose tag is missing would make GitHub create an unsigned tag at any
commit the draft names). When the grant has a manifest step, it also checks that the step
finished and that the draft holds the manifest and its `.sig`, each once, with the SHA-256 the
broker recorded when it attached them. A file someone replaced, a missing file, or digests GitHub
does not report refuse the call. A refusal before the claim uses nothing. The grant ends when its
last step is done.

The publish sets the release's tag name to the approved tag. When GitHub gives no usable answer to
it, the broker reads the release again, up to 5 times over 15 seconds, within the time of the step: it waits at most 12 seconds for the
answer to the publish itself. A release that is public then is handled as any other, so the call can still answer `200`.

A broker up to 0.27.0 answers `503` `GitHub could not complete the step; try again later` also when
the step was used, and `this step of the release was already done` also for a step that failed. With
such a broker, check the release on GitHub before believing either.

| Status | Body | Meaning |
|---|---|---|
| `403` | `no active release grant for this agent` | No grant for this release, or it ended or was revoked |
| `409` | `this step of the release was already used, and it may not have finished; check the release on GitHub, and if the step is still to do, ask the owner for a new release grant` | The publish step was used, and the broker did not see it finish |
| `409` | `another call for this release is still running, and this one used nothing; once it has finished, check the release on GitHub before you call again` | The steps of a grant run one at a time. The other call may be an earlier one for this same step |
| `409` | `this step is not part of the approved release` | The grant does not publish |
| `409` | `policy changed; request access again` | The release key or the release App is no longer the one the owner approved |
| `409` | `the tag has no draft release`, `the release is already published` | Nothing was used |
| `409` | `the tag is not in place on the approved commit` | The grant's tag step was not done, or the tag is missing, lightweight, on another commit or not signed by the release key; nothing was used |
| `409` | `the manifest has not been signed` | The grant has a manifest step that did not finish; nothing was used |
| `409` | `the draft's files are not the ones signed` | The manifest or its signature is missing from the draft or differs from what the broker attached; nothing was used |
| `409` | `GitHub did not report the files' digests` | The files cannot be compared; nothing was used |
| `409` | `the release was published, but its files or tag changed, or could not be compared, after they were checked; do not call again, tell the owner` | The release is public, but read back after the publish, its tag name, its manifest, its signature or its tag differed from what the broker checked, or the broker could not compare them; the broker records it and tells the owner. The step is used |
| `409` | `the release was published, but the broker could not write that to its audit log; do not call again, tell the owner` | The release is public and was as it was checked. Neither the audit log nor the broker's database took its entry |
| `400` | `the request body is not valid` | Nothing was used |
| `400` | `releases are not configured on this broker` | No release key for the repository, or no release App |
| `403` | `no active release grant for this agent: it ended before the step changed GitHub` | The grant was revoked or ended after the claim |
| `409` | `the broker could not write the start of the step to its audit log, so GitHub was not changed, and the step is used; do not call again, ask the owner for a new release grant` | The step was claimed and stays used |
| `409` | `the time of the step ran out before the release was published, so GitHub was not changed, and the step is used; do not call again, ask the owner for a new release grant` | Writing the start of the step took all of its time, so the publish was not sent |
| `409` | `GitHub did not publish the release: it is still a draft, and the step is used; ask the owner for a new release grant` | GitHub refused, or gave no usable answer, and the release was still a draft when the broker read it again |
| `409` | `the release may have been published: GitHub gave no usable answer and the release could not be read again; do not call again, tell the owner` | The broker cannot tell. It records `release_publish_unconfirmed` and tells the owner. The step is used |
| `409` | `the broker failed during the step, which is used and may have taken effect; do not call again, check the release on GitHub and tell the owner` | An internal error of the broker after the claim. It records `release_publish_unconfirmed` and tells the owner |
| `503` | `the checks before the step did not finish: GitHub could not be read, or the time ran out; nothing was used, try again later` | GitHub failed, or the broker could not claim the step in time |

### GitHub token grants (`"kind":"github_token"`)

Asked for with `{"kind":"github_token","repositories":["example-owner/example-repo"]}` as
`access` and a `window` in the shared duration range. `repositories` is one to 10 distinct
`owner/name` values (repeats are compared ignoring case); it is required, and a request
without it is refused. The CLI's own requests for `git` and `gh` also set `automatic` (`by`:
`git_credential` or `gh_wrapper`, and an optional `dir`), with exactly one repository, so that
the owner sees a tool asked. The grant, once approved, carries the repositories with the ids
GitHub gave them: ids come when the owner first opens the approval page, or, for a renewal,
when it is created:

```json
{"grant_id":"5e1c…","not_before":1793091612,"not_after":1795683612,"access":{"kind":"github_token","app_id":"123456","installation_id":7890123,"digest":"…","repositories":[{"name":"example-owner/example-repo","id":1001}],"permissions":"contents:write,issues:write,metadata:read,pull_requests:write"}}
```

`permissions` is the grant's set, in the same written form as the token's; a grant from a
broker before 0.15 leaves it out and means those four. A grant approved with extras also holds
`extra_permissions`, the extras alone, in the same form and sorted: they are part of
`permissions`, and let a client tell which were asked for. A client reads it leniently, as
text for a name it does not know.

**Extra permissions.** An agent may send
`"extra_permissions":"checks:read,actions:read"` inside `access`.
The [set](github-app.md#permissions) must contain a permission beyond
`metadata:read` and cannot accompany `automatic`. Malformed names return
`400`. When the owner set a limit, only a level within it may be requested.
The broker checks the limit at request time and during approval. It
verifies live App and installation support before approval. The grant
contains the defaults and the approved extras.

When the owner set no limit, the broker asks GitHub at request time whether
the installation holds the extras beyond the default. If it lacks one, the
answer is a `400` that names it (`INSTALLATION_LACKS`), and the owner is not
asked. If GitHub cannot say, no request is made: try again later. For an extra
outside the limit the broker returns `400` with the following detail.

- `this broker does not allow that extra GitHub permission: ` and the permission
  (`EXTRA_NOT_ALLOWED`), or `<name>:<level> (only <level> is allowed)` when a lower level
  is listed.

An agent has one pending request per repositories and set of extras (the owner's default
is not part of it): asking with other extras creates another request, and asking again with the
same extras returns the pending one, as before.

A refusal outside the owner's policy is recorded as
`github_token_refused` with no grant. Only validated permission
identifiers and levels can appear in the refusal.

A renewal starts with the previous approved duration and keeps the extras. If the allowlist no
longer holds an extra, the renewal is made and the approval page says which, and cannot be approved.

The request is refused with a `400` when the broker holds no GitHub App
(`GitHub tokens are not configured on this broker`).
There is nothing to install and the grant id is not needed: `POST /v1/github-token` picks
among the agent's active grants for the named repository, read anew for each token, as
[above](#post-v1github-token) says. An agent may
hold several grants at once, but two with the same extra permissions never cover the same
repository: they overlap when they share a repository id or a repository name (ignoring
case), and approving a grant ends the agent's overlapping ones with exactly the same
extras, which the owner is told on the approval page before approving
(the approval is refused with a `409` if that set changed meanwhile). Minting is refused with a
`409` once the broker's App or installation is no longer the one with this `digest`. A
grant approved before grants were scoped has no `repositories`: it ends at upgrade and
mints nothing. Renewing a grant carries its repositories over, and the owner sees a rename.

A token covers one repository of the grant, with at most the grant's permissions: the owner's default
when the request was made (`contents`, `pull_requests` and `issues` write and `metadata` read, unless
the owner set another), which the approval page showed, plus the `extra_permissions` the request named (see below). A grant
made before this setting existed holds those four. It cannot reach another repository
the App is installed on, though GitHub still lets it open a new issue on a public repository
the App is installed on, and to be assumed, open issues and comment on any public repository,
installed or not. A client chooses the repository, and may narrow the token with
`permissions`; it can never widen the grant's. Unlike the other kinds, this grant gives the agent a credential that outlives
the grant: tokens last an hour, and neither revoking the grant nor its expiry recalls one,
so a token can work for up to an hour past the grant's end. A client should keep the
token only in memory or in a file only its user can read, mint another when less than 5
minutes of it remain, and never log it. `warden` is a client of this:
[GitHub tokens](agent-usage.md#github-tokens). Git runs it as `warden git-credential get`.

## 8. A worked client in POSIX shell

`warden-call` signs and sends one request. It needs `curl`, `openssl`,
`ssh-keygen` (OpenSSH 8.9+) and an `ssh-agent` at `SSH_AUTH_SOCK` holding the
enrolled key. `sha256sum` works in place of `openssl dgst -sha256 -r`.

```sh
#!/bin/sh
# warden-call METHOD TARGET [BODY_FILE]
# Send one signed request to a warden broker and print the response body.

# The HTTP status goes to stderr. Configuration (none of it secret):
#   WARDEN_URL       broker URL, e.g. https://warden.example.ts.net
#   WARDEN_AGENT     agent name

#   WARDEN_PUBKEY    path to the enrolled public key (.pub); the private key
#                    is used through the ssh-agent at SSH_AUTH_SOCK
#   WARDEN_AUDIENCE  the audience pinned at setup (GET /v1/info)
set -eu
: "${WARDEN_URL:?}" "${WARDEN_AGENT:?}" "${WARDEN_PUBKEY:?}" "${WARDEN_AUDIENCE:?}" "${SSH_AUTH_SOCK:?}"
[ $# -ge 2 ] || { echo "usage: warden-call METHOD TARGET [BODY_FILE]" >&2; exit 2; }
method=$1 target=$2 body=${3:-}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# The exact bytes that will be sent, and their hash (empty file: no body).
if [ -n "$body" ]; then cp -- "$body" "$tmp/body"; else : > "$tmp/body"; fi
body_sha256=$(openssl dgst -sha256 -r "$tmp/body" | cut -d' ' -f1)

timestamp=$(date +%s)
nonce=$(openssl rand -hex 16)

printf 'warden-request-v1\naudience:%s\nagent:%s\nmethod:%s\ntarget:%s\ntimestamp:%s\nnonce:%s\nbody-sha256:%s\n' \
  "$WARDEN_AUDIENCE" "$WARDEN_AGENT" "$method" "$target" "$timestamp" "$nonce" "$body_sha256" \
  > "$tmp/message"

# Sign through the ssh-agent; drop the armor lines and join the base64.
ssh-keygen -q -Y sign -n warden-request-v1 -f "$WARDEN_PUBKEY" < "$tmp/message" > "$tmp/message.sig"
signature=$(sed '1d;$d' "$tmp/message.sig" | tr -d '\n')

set -- --silent --show-error --path-as-is --globoff --max-time 60 \
  --request "$method" \
  --header "Warden-Agent: $WARDEN_AGENT" \
  --header "Warden-Timestamp: $timestamp" \
  --header "Warden-Nonce: $nonce" \
  --header "Warden-Signature: $signature" \
  --write-out '%{stderr}HTTP %{http_code}\n'
if [ -n "$body" ]; then
  set -- "$@" --header 'Content-Type: application/json' --data-binary "@$tmp/body"
fi
curl "$@" "$WARDEN_URL$target"
```

`--data-binary` sends the file byte for byte (`-d` would strip newlines and
change the hash), `--path-as-is` stops curl from normalising the path, and
`--globoff` keeps `[]{}` literal. warden's tests run this script, exactly as
shown here, against a broker with Ed25519 and P-256 keys in an `ssh-agent`.

A session with it (`jq` only for reading the answers). Read the audience once, at
setup, store it and check it is unchanged from then on. `warden-call GET /v1/grants`
confirms enrollment with `[]`, the loop long-polls until the request is decided
(each call is signed anew), and the last call ends the grant:

```sh
export WARDEN_URL=https://warden.example.ts.net WARDEN_AGENT=build-bot
export WARDEN_PUBKEY="$HOME/.ssh/warden-build-bot.pub"
export WARDEN_AUDIENCE=$(curl -sS "$WARDEN_URL/v1/info" | jq -r .audience)

warden-call GET /v1/grants

printf '%s' '{"goal":"list open pull requests to triage issue 42","access":{"kind":"api","secret":"github"},"window":"15m"}' > req.json
id=$(warden-call POST /v1/requests req.json | jq -r .id)

while :; do
  state=$(warden-call GET "/v1/requests/$id?wait=30")
  [ "$(printf '%s' "$state" | jq -r .status)" = pending ] || break
done
grant=$(printf '%s' "$state" | jq -r .grant_id)

printf '%s' '{"method":"GET","url":"https://api.github.com/repos/alice/widgets/pulls","headers":[["Accept","application/vnd.github+json"]],"body_b64":null}' > call.json
warden-call POST "/v1/grants/$grant/http" call.json | jq -r .body_b64 | openssl base64 -d -A

warden-call POST "/v1/grants/$grant/revoke"
```

A real client also handles `denied`, `expired`, `cancelled` and `error`
(stop), retries 5xx and transport errors with backoff, and cancels the
request (`POST /v1/requests/$id/cancel`) if it stops waiting.

## 9. Where to keep the signing key

Pick the strongest option the machine has. The key must be usable without a
person present (every call is signed, long polls included), so choose
settings that need no touch or biometric prompt per signature. A hardware
key cannot be copied off the machine, which is the point: an attacker who
gets in can use it only while they are in, and revoking the agent ends that.

The key must also sign while nobody is at the machine, including with the
screen locked: that is when an agent needs warden. On macOS, keys in the
Secure Enclave and in the 1Password SSH agent refuse to sign while the Mac is
locked, so they do not fit; an unattended Mac agent uses a bearer key, which
the login Keychain still serves while locked. Whatever you pick, lock the
screen once and check that signing still works before relying on it.

- **Linux: TPM via [ssh-tpm-agent](https://github.com/Foxboron/ssh-tpm-agent).**
  Create a P-256 key sealed to the machine's TPM with `ssh-tpm-keygen`
  (without a PIN, or with one the agent can unlock unattended), run
  `ssh-tpm-agent`, and point `SSH_AUTH_SOCK` at its socket. The private key
  file it writes is only usable with that TPM.
- **YubiKey PIV.** Generate an ECC P-256 key in a PIV slot with PIN policy
  `never` (or once per session) and touch policy `never`, for example with
  `ykman piv keys generate --algorithm ECCP256 --pin-policy NEVER
  --touch-policy NEVER`, and expose it to an `ssh-agent` through PKCS#11
  (`ssh-add -s <path to libykcs11>`).
- **Plain key file** (weakest: anyone who copies the file can sign). Create a
  dedicated key, `ssh-keygen -t ed25519 -f ~/.ssh/warden-<agent>`, mode 0600,
  used for nothing else, preferably loaded into an `ssh-agent` (or pass the
  private key file to `ssh-keygen -Y sign -f` directly).

**Why not FIDO security keys (`sk-*`).** An `sk-ssh-ed25519@openssh.com` or
`sk-ecdsa-sha2-nistp256@openssh.com` key requires a physical touch for every
signature, and an agent signs every call, including every 30-second long
poll; an unattended agent cannot do that. Such keys are refused at
enrollment. Use a PIV or TPM key instead: they are equally non-exportable
and need no touch.

Never use the signing key for anything else, and never use it as the
`public_key` of an SSH request: those keys are fresh per request.

## 10. Security notes

What signing protects:

- **No reusable secret on the wire, nor at rest if the key is in hardware.** A
  request is useless to
  whoever captures it: the nonce is single-use, the timestamp limits it to 60
  seconds, the audience to one broker, and the signature covers the method,
  path, query and body, so it cannot be redirected to another endpoint, grant
  or body.
- **The key cannot leak if it is in hardware.** Unlike a bearer key, a
  Secure Enclave, TPM or PIV key cannot be copied off the machine; revoking
  the agent ends all use of it.
- **Unauthenticated callers cannot fill the broker's nonce store**: a nonce
  is stored only after its signature verifies.

What it does not protect:

- **A compromised agent machine** can sign whatever it wants while it can
  reach the key's `ssh-agent`. Every request still needs the owner's
  approval on their phone, with a goal and fingerprint the owner reads;
  grants are short, scoped and revocable. Limit who can use the
  `SSH_AUTH_SOCK` socket (it is the key).
- **Responses are not signed.** Their integrity and confidentiality rely on
  TLS, which Tailscale Serve terminates with the broker node's certificate.
  Do not disable certificate verification. A [pinned server key](#5-api-conventions)
  replaces the public authorities as what is verified.
- **Headers other than the four `Warden-*` ones are not signed.** The
  broker does not act on them (`Content-Type` only gates JSON parsing).
- **Network access.** Signed agents do not need the owner's Tailscale
  identity, so who can reach the broker's API is decided by the tailnet
  policy (and the gateway's application capability, where there is one).
  Grant it only to agent machines, and never grant the approval UI to them.
- **Content is not hidden from the broker.** The broker sees every request
  and call it makes on the agent's behalf, and records them in its audit log.
- **Clock.** A machine whose clock is off by more than 60 seconds cannot
  call the broker; fix the clock rather than retrying.
