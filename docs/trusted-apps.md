# Trusted apps

A trusted app is a program that you trust for one or two roles, by a key of its own. An agent on the
app's machine asks for it, and you approve it with your passkey, for a time that you choose.

**Nothing uses the roles yet.** This version keeps the app, its key and its roles. An app can sign one
call, which [reads its own roles](#calling-warden). There is no page that lists the apps.

## Roles

| Role | What it is for | What it never allows |
|---|---|---|
| `launcher` | It says which session and project a call comes from, and warden believes it. | Approving, or making a rule |
| `approval_screen` | It can read every waiting request, with its commands and data, deny requests, and carry the answers of your enrolled phones. | Approving |

One request is for one role. For a second role, or a later end, the agent asks again. Approving a role that
the app has replaces its end.

## The key

The app makes an SSH key, `ed25519` or ECDSA P-256, and keeps the private half where no agent can read it.
Whoever has that key is the app.

- **Use the key for nothing else.** Warden refuses the key of an agent, also of a revoked one, and refuses
  an app's key for an agent.
- A name is one of an agent or of an app, never of both, also after a revocation.
- One name has one key. To change the key, the app has to be removed first.
- A key that was removed is never trusted again. Its name is free for a new key.

## Asking

An agent sends an ordinary [request](agent-protocol.md#post-v1requests), signed with its own key:

```json
{"goal":"Show waiting requests at my desk","window":"30d",
 "access":{"kind":"trusted_app","app":"desk-app","role":"approval_screen",
           "public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…","proof":"U1NIU0lH…"}}
```

`window` is how long the app has the role, from 1 minute to 365 days. You can change it when you approve.
The request waits, counts against the agent's [limits](configuration.md#request-limits), notifies you and
shows in History like any other.

### The proof

`proof` shows that whoever asks has the key. The app signs these five lines, each with a line feed after it,
also the last:

```text
warden-app-enrolment-v1
audience:<the broker's audience, from GET /v1/info>
app:<name>
role:<launcher or approval_screen>
key:<the SHA256:… fingerprint of the public key>
```

The signature is an SSHSIG in the namespace `warden-app-enrolment-v1`, with the hash `sha512` or `sha256`.
`proof` is the standard base64 of its binary form, on one line, which is what `ssh-keygen -Y sign` writes
between its `BEGIN` and `END` lines:

```sh
ssh-keygen -Y sign -n warden-app-enrolment-v1 -f app_key < message | sed '1d;$d' | tr -d '\n'
```

A proof is good for one broker, one name and one role. Someone who copies it can only ask for the same
app again.

## Approving

The page asks, for example, "Trust desk-app as an approval screen?". It says in red what the role allows,
then shows the name and the whole fingerprint of the key. **The name proves nothing**, as the agent chose
it: compare the fingerprint with the one that the app shows you.

Only your passkey can approve it, each time. There is no **Always approve…**, no rule covers it, and an
agent cannot put it in a request for [several permissions at
once](agent-usage.md#asking-for-several-permissions-at-once).

When you approve, warden checks the proof, the name and the key again. If something changed since the page
loaded, nothing is approved. The app, its role and an entry `trusted_app_enabled` in the audit log are
stored together, or not at all.

## Calling warden

The app signs its calls like [an agent that has a signing key](agent-protocol.md#3-signing-requests), with its
own name in `Warden-Agent`. The same rules apply: a signature is good for one call, to one broker, for about
a minute. An app needs no `Tailscale-User-Login`.

An app is not an agent. Every other call of the agent API that asks who is calling answers it with
`401 {"error":"unauthorized"}` (`GET /healthz` and `GET /v1/info` ask nobody). This one answers an agent with
the same:

`GET /v1/apps/self` gives the app's name and the roles that it holds now, with their ends in Unix seconds:

```json
{"app":"desk-app","roles":[{"role":"approval_screen","ends_at":1800000000}]}
```

- `200` with `"roles":[]`: every role of the app has ended. It has to ask again.
- `401`: no app has this key, or the app was removed. The answer does not say which.
- `503`: the broker's clock is unusable, so it cannot tell which roles have ended.

## When it ends

A role stops at its end. **An app whose roles have all ended can still sign calls and read itself until it is
removed, and holds no role.** A removed app can do neither.

The agent that asked reads the state of the role [by the ID of its
request](agent-protocol.md#get-v1requestsid-long-poll): `allowed` with its end, `expired` after that, and
`revoked` if a later approval of the same role replaced it before its end. A role that expired stays
`expired`, also when you approve it again. Revoking that agent does not end the role: it is the app's, not
the agent's.

History shows you the same: when the role expires or expired, or when it was revoked.
