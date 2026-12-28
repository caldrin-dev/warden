# Tailscale as a provider, with no stored Tailscale secret

Bead: `warden-ripo`. Status: design approved by the owner on 2026-12-27.

## Intent

A session can ask for any call to the Tailscale control-plane API
(`https://api.tailscale.com/api/v2/…`). The owner sees what the call can do, with a
warning when it is dangerous, and approves it once or saves a rule, exactly as for a
Nomad call. The broker then makes the call with a token that can do only what was
approved and that is dead a moment later.

Warden holds no Tailscale secret for this. Today a deployment that wants Tailscale
through warden stores a static API key with every permission, valid for up to 90 days,
and warden limits it by method and path only.

## Goals

- Every Tailscale API call is an ordinary request with the access kind `operation`:
  same notification, Pending, approval page, History, "Always approve…" and asking
  ahead as a Nomad call ([proxy operation](../../proxy-operation.md)).
- The approval page says what the call does and the worst it can do, from the call's
  type alone, for every type of call.
- The token that carries a call holds only the Tailscale scopes of that call's type, so
  Tailscale itself refuses anything else, even if warden misreads the call.
- No long-lived Tailscale credential in warden, in 1Password or on disk. No token ever
  reaches the session, a log, the audit log or an error.
- The owner sets the ceiling of what sessions can ever ask for, in Tailscale, and
  warden shows it.

## Non-goals

- The OAuth client-credentials exchange for other services (`warden-rrq.8`). It stays a
  separate feature. Tailscale does not use it.
- Joining warden's own machine to a tailnet, or SSH through Tailscale.
- Filtering the fields of Tailscale's answers. Answers are returned whole
  (see [Answers](#answers)).
- Using the new signing identity for other providers. The issuer is built so that this
  is possible later, and nothing more.
- A helper for one Tailscale feature, such as defining a Service. Those are plain API
  calls and need nothing of their own.

## Anti-goals

- A rule that covers a more dangerous call than the page of that rule says.
- A call sent with a broader token because the narrow one could not be made.
- A page that shows a scope name and leaves the owner to work out what it means.

## What Tailscale does, as tested on 2026-12-27

Tailscale's API description does not cover its token endpoints, so these were tested
against the live service with a throwaway identity. Each is a fact that the design
depends on, and a builder should keep a test double that behaves the same way.

| Fact | Consequence |
|---|---|
| A federated identity accepts a signed pass from any public HTTPS issuer, whose key file can be a static file | Warden can be the issuer with one static public file |
| `POST /oauth/token-exchange` takes `client_id` and `jwt`. A `scope` parameter is ignored: the token always has every scope of its identity | A narrow token needs a narrow identity |
| An identity made without an `audience` accepts passes whose `aud` is `api.tailscale.com/<id>`. The `id` in the answer that makes it is also its `client_id` at the exchange, and its name in `/tailnet/-/keys/{id}` | Warden sends no audience, and needs only the `id` |
| The token lasts 3600 seconds, whatever is asked | Ending it early needs another way |
| The same pass is accepted again until it expires | Passes live seconds, and name one identity |
| Deleting a federated identity ends its live tokens within seconds, and later exchanges answer 401 | Deleting the identity is the revocation |
| An identity with the scope `federated_keys` can create, list and delete federated identities, itself included | Warden can make identities by itself |
| It can give a new identity only scopes that it holds itself (`403 actor cannot set scopes: [x]`) | The parent's scopes are the ceiling. Tailscale enforces it |
| What an identity made outlives it: an auth key and another identity were both still valid after their maker was deleted | Deleting the child after each call does not undo the call |
| A new identity's tags must be among its maker's, and an identity with `auth_keys` must have a tag (`400` otherwise). An auth key's tags must be among those of the identity that makes it | The ceiling covers tags, and Tailscale enforces it |
| A new identity works at once. Create, exchange and delete take about 0.4, 0.6 and 0.4 seconds | A call costs about 1.5 seconds more |
| `PUT` of an identity needs its `audience` in the body. A description takes letters, digits and hyphens | Details for the client code |

Not tested:

- Rate limits: no header announces one.
- Whether the signature algorithm can be anything but RS256.

## Approaches

**A. Warden's own signing key, and one throwaway identity per approved call (chosen by
the owner).** The broker signs a pass, gets a token for a standing parent identity,
creates a child identity with exactly the scopes of the approved call, gets the child's
token, makes the call and deletes the child. The token is exact and dies with the child.
Costs about 1.5 seconds and three more Tailscale calls for each call, a sweep for
children that a crash left behind, and more lines in Tailscale's own audit log.

**B. A fixed set of identities, one per permission level.** Simpler and faster. A token
is as broad as its level, lives an hour in the broker's memory and cannot be ended by
itself. A new kind of permission needs a new identity that the owner sets up. Dropped:
it does not give a token for one request.

**C. An OAuth client secret in 1Password.** Tailscale documents per-token narrowing
here. Dropped: it is a stored secret that makes tokens with every scope if it leaks,
which is what the owner wants to avoid.

**D. The pass that Nomad signs for the broker's own task.** Needs no key at all where
the broker runs as a Nomad job. Dropped: the pass belongs to a job name, so whoever can
register that job or is root on its worker gets warden's Tailscale access; warden and
Nomad would each guard the other's credentials; and it works only on Nomad.

## Design

### The issuer

The broker has one signing identity for federation, separate from every other key it
holds.

- A 1Password item tagged `warden:issuer` holds `issuer` (an HTTPS URL without a
  trailing slash) and `jwt_key` (a concealed RSA private key, at least 2048 bits, used
  for nothing else). Doctor refuses a key that another item uses, as it does for Nomad.
- `warden-server issuer files <dir>` writes the two public files,
  `.well-known/openid-configuration` and `.well-known/jwks.json`, from the item. The
  owner publishes them at the issuer URL, on any static host. The key ID is the
  SHA-256 thumbprint of the public key. The command also takes a second public key to
  list, so that a new key can be published before it is used.
- Doctor fetches both files from the issuer URL and compares them with the item. A
  missing file, a different key or another issuer is an error that names the URL.
- A pass is RS256, with `iss`, `sub`, `aud`, `iat`, `nbf`, `exp` and a random `jti`. It
  lives 60 seconds. It is a secret for that minute and is treated as one.

Whoever can change the public files can pose as warden to Tailscale. The deployment
guide says so, and says to give no standing write access to that host.

### The Tailscale target

A 1Password item tagged `warden:tailscale`, one per tailnet, holds no secret:

| Field | Meaning |
|---|---|
| title | The target's name, as for other targets |
| `tailnet` | The tailnet's name or ID, used in paths and shown to the owner |
| `parent` | The client ID of the parent federated identity |
| `description` | Optional, one line |

The owner creates the parent identity once in Tailscale: issuer as above, subject
`warden:tailscale:parent`, the scope `federated_keys`, and every scope and tag that
sessions may ever be given. That list is the ceiling. Warden never changes the parent.

Doctor exchanges a pass for a parent token, reads the parent's own entry, and reports
its scopes and tags. It warns when `federated_keys` is missing. `warden list` shows the
target and the ceiling that the broker last read.

The running broker reads the ceiling itself, since doctor keeps nothing for it: at
start, every ten minutes with the sweep, and again after Tailscale refuses a scope. It
keeps the last one it read, with its time. While it has none, requests are still
accepted, and the page says that warden could not read what it may do in Tailscale, so
the call may be refused. Tailscale enforces the ceiling whatever warden knows of it.

The two new item tags are new kinds in the catalog, whose list of kinds is fixed in
the database, so they come with a migration.

### A call, from approval to the end

For each approved call, inside the supervised dispatch that Nomad calls use:

1. Sign a pass for the parent and exchange it. The parent token is used for steps 2
   and 5 only and is dropped after them. It is never cached.
2. Create a child identity: issuer as above, subject `warden:tailscale:call:<request
   id>`, description `warden-<request id>`, and exactly the scopes and tags of the
   call's type.
3. Sign a pass for the child and exchange it.
4. Send the call with the child's token. Return the answer.
5. Delete the child, whatever happened in steps 3 and 4.

- If step 1, 2 or 3 fails, nothing was sent, and the record must say so. Today an
  approval is spent before the adapter runs, and any failure of the adapter reads as
  "may have been carried out". So the ledger gains one outcome, **not sent: the
  provider refused warden's own login**, with the provider's status, in the database,
  History, the agent's status and the audit log. A failed Nomad login uses it too. This
  is a change to shared code and a pull request of its own.
- If step 2 answers that a scope cannot be set, the ceiling changed since the check
  below. The request ends the same way, and its record names the scope.
- Step 5 does not run inside the call's own future: a revocation, an expiry or a lost
  launch drops that future. The broker notes the child before it creates it, and a task
  of its own deletes it, with a new parent token. The same task serves the sweep.
- If step 5 fails, that task leaves it to the sweep, which then comes when Tailscale's
  `retry-after` says, or after a minute. A try at once would meet the same refusal. The
  request stores that its token may still live, until the deletion is confirmed, and
  History says so.
- **The sweep.** At start and every ten minutes the broker lists the identities whose
  subject starts with `warden:tailscale:call:` and deletes those older than ten
  minutes. Each deletion is audited. Doctor reports any that exist.
- A deployment with several steps does not exist for Tailscale. One approval is one
  call.

A rule changes nothing here: each call that a rule approves gets a child of its own.

### What a call is

`Provider` gains `Tailscale { tailnet }`, and `Action` gains `Tailscale(tailscale::Action)`.
The adapter in `crates/broker/src/operation/tailscale/` names an action from the method,
the path and, where the body decides what the call does, the body. Each action has:

- its words for the page and for a rule, as Nomad's have;
- its danger, or none for a call that only reads and returns no secret;
- the Tailscale scopes it needs: those of its endpoint, and for a call that creates or
  changes a credential also those in its body, because a maker can give only what it holds;
- its tags: for a call that creates a key or changes a credential, the tags that its body
  names; for a call on devices, every tag of the ceiling, because the device's own tags
  would take a read before each call; for any other call that needs `auth_keys` or
  `devices:core`, such as deleting a key, every tag of the ceiling too, because Tailscale
  makes no identity with these scopes and without a tag; for the rest, none. A key that
  Tailscale would refuse for want of a tag is refused before the owner is asked;
- the one thing it names, if any: a device, a user, a key, a webhook, a service.

The scopes of each endpoint come from Tailscale's published API description. A pinned
copy of that file is in the repository, and a test checks that the table in the code
agrees with it for every operation the file lists.

**Before the owner is asked,** the broker compares the action's scopes and tags with the
ceiling that doctor last read. A call beyond the ceiling is refused at once, and the
answer names the missing scope: warden cannot make that call, so it says so and rings
nobody.

**A call that warden does not know,** or could read in two ways, is matched by its exact
method and path, as for Nomad. Warden cannot tell its scopes. The page warns in red
that the call is unknown, and that it is sent with every scope and tag of the ceiling
except `federated_keys`, which is warden's own right to make identities and is given
only to a call that warden knows to need it (the owner's decision: allow with a
warning, not refuse). A rule for such a call says the same.

### What the owner is told

Calls fall into groups by what they can do. The page says the words, never only the
scope:

| Group | Examples | Warning |
|---|---|---|
| Reads of the network's shape | devices, DNS settings, services, users, the policy file, checking a policy file without saving it | None, marked Read-only. Reading the policy file and logs says so: they show who can reach what, and who talked to whom |
| Changes to one device | rename, authorize, expire its key, set its routes or tags, delete it | Red for delete, for routes (it can attract traffic) and for tags (they decide what it may reach) |
| DNS changes | nameservers, search paths, split DNS | Red: it can send every device's lookups elsewhere |
| The policy file | replace it | Red: it decides who can reach what, and who owns which tag |
| New ways in | auth keys, device invites, user invites | Red: it lets a new machine or person join. An auth key is returned to the session |
| Standing credentials | OAuth clients, federated identities | Red, the strongest: it creates access that lives outside warden and that warden cannot end |
| People | change a role, suspend, delete | Red |
| Where data goes | webhooks, log streaming, posture integrations | Red: it can send events or logs elsewhere |
| Settings | tailnet settings, contacts | Red for those that weaken a check, such as device approval |

Creating a credential is bound to its whole body but the description. The page shows what
the new key can do: its scopes, its tags, whether it is reusable, ephemeral or already
authorized, how long it lives, and whom a federated identity is for. These are kept with
the request as the one thing that the call names: a canonical line of the issuer, the
subject, the audience and the claims, the sorted scopes and tags, the three flags and the
lifetime in seconds. None of it is secret. A rule matches that line exactly, as it
matches a job's name, so no rule engine change is needed, and asking ahead gives the same
line. A key with another lifetime, flag, scope, tag, issuer, subject, audience or claim
asks the owner. Changing a credential shows what it becomes in the same words, and a rule
for it names the credential and covers any change of it.

### Answers

Tailscale's answers are returned whole, within the size limits that Nomad's have. They
describe configuration, and filtering their fields would need a model of every answer.
Two things are different:

- When the answer to an action carries a new secret (an auth key, a client secret, a
  webhook secret), the page says before approval that the session will receive it.
- A token of the broker that an answer echoes stops the exchange, as for Nomad.

### What the session does

A session uses `warden launch` with an enrolled tool, and the tool needs no change. This
covers whatever calls Tailscale's web API: `curl`, the Terraform and OpenTofu provider,
`gitops-pusher`, a script that uses Tailscale's client library.

Unlike the Nomad CLI, these tools refuse to start without a credential, so the launcher
gives them one that is worth nothing:

- It sets `TAILSCALE_API_KEY` to a fixed placeholder, and the tailnet's name where the
  tool reads it from the environment.
- It removes the `Authorization` header of every request before the request is bound
  and shown, so nothing that the tool sends as a credential reaches the broker or
  Tailscale. A real key that a session puts there is dropped the same way. For a Nomad
  target the launcher keeps refusing such a request, as it does today.
- It passes `If-Match` on, and returns `ETag`, because Tailscale's policy file is
  changed safely with them. Today's launcher returns only the content type, Nomad's
  own headers and `Retry-After`.
- A checkout's launch profile names one target today. It gains a list of targets, and
  `warden launch --target` chooses among them, so that one checkout can reach both a
  Nomad cluster and a tailnet.
- A tool that is set up with an OAuth client first asks `/api/v2/oauth/token` for a
  token. The launcher answers that call itself with the placeholder and sends nothing
  to Tailscale.

The `tailscale` command itself is not such a tool. It talks to the Tailscale service
on its own machine, not to the web API, so `tailscale up`, `status` or `serve` never
pass through warden. A session that has to join a machine asks for the API call that
creates an auth key.

Asking ahead works as for Nomad:
`warden check tailscale list_devices --for 8h`, then `warden request tailscale …`.
`warden prime` lists the target and how to ask.

### Fail closed

- An unreadable item, an issuer whose public files differ, or a ceiling that cannot be
  read: no Tailscale request is accepted, and doctor says why.
- A change of the target's item, the issuer or the parent's client ID puts the target's
  rules in review, as a change of a Nomad target does.
- Revoking an approved call that was not sent ends it. One that is in flight is cut,
  and its child is deleted, which also ends the token.

## Constraints

- No Tailscale token, pass or key in a log, an audit entry, an error or an answer. All
  are `secrecy` types and are redacted from upstream text.
- Tests fake Tailscale at the HTTP level: token exchange, identity create, read, list
  and delete, with the behaviour of the table above. No test waits on time.
- The adapter parses untrusted input, so it gets a fuzz target, as `fuzz/AGENTS.md`
  requires.
- Files stay under about 800 lines: the action list, its words and its scopes are
  separate files from the start, as for Nomad.
- Docs in the same pull requests: `configuration.md`, `1password-items.md`,
  `deployment.md`, `agent-usage.md`, `agent-protocol.md`, `proxy-operation.md`,
  `interfaces.md`, `threat-model.md`, `assurance-case.md`, `security-assessment.md`
  and the changelog.

## New risks, for the threat model

- The issuer's private key signs for every identity that trusts it. A leak gives the
  whole ceiling until the key is replaced in the public file.
- The host of the public files can replace the key.
- The parent identity holds the whole ceiling. Its token exists in the broker's memory
  for about a second per call.
- A child that is not deleted leaves a token that works for up to an hour, with that
  one call's scopes.
- Tailscale's own audit log gains three entries per call.
- An unknown rate limit could refuse calls under a busy rule. The broker reports a 429
  as Tailscale's refusal and does not retry by itself.

## Left to the builder

- The names of the actions and the exact wording of each warning, within the groups
  above and the design language.
- How the pinned API description is stored and compared in the test.
- Whether the issuer's code lives in the broker crate or in one of its own.
- The split into pull requests. A natural order: the issuer and its doctor check; the
  target item and the ceiling; the adapter and its table; the dispatch and the sweep;
  the launcher and the CLI; the docs and the threat model.
