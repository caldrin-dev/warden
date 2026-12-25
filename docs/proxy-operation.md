# Proxy operation v1

The [shared protocol crate](../crates/proto/src/operation.rs) binds one
application request to its effective authority. This format alone grants
no access. Existing API grants and controller decisions do not authorize
a proxy operation.

## Nomad management exchange

The broker's [Nomad adapter](../crates/broker/src/operation/nomad.rs)
reconstructs the operation commitment and its disclosure policy inside
the supervised dispatch. It requires a distinct management target. It
checks liveness before login, verifies the returned local management
token has no roles or policies and a lifetime at most 120 seconds,
then checks the target and launch again before the application request.
The dedicated cluster must use the global region and default namespace
when the request omits them. For job writes the broker also reads the
request's namespace and region and the nested job's corresponding fields.
This follows [Nomad's job routing](https://github.com/hashicorp/nomad/blob/v2.1.1/command/agent/job_endpoint.go#L957-L1051)
for unambiguous inputs. Duplicate routing parameters, conflicting scopes
and multiregion deployments are refused before approval. A single region
cannot describe a multiregion job's full deployment scope.

For [raw dispatch](https://github.com/hashicorp/nomad/blob/v2.1.1/command/agent/job_endpoint.go#L822-L860),
the payload remains part of the operation commitment, but routing uses
only the query. JSON and binary payloads are treated alike. Ordinary
dispatch reads the outer write request. Scale, tag, periodic force and job
parsing use the query. Validation takes the namespace from the nested job
and the region from the query or outer request.

The initial HTTP response policy returns status only. A bodyless job
list or single job GET also permits the numeric Nomad index. Error
bodies, login credentials and other headers stay inside the broker.
The [launcher routes](agent-protocol.md#launcher-operations) verify
launch identity and bind the decision to the operation shown on the
owner listener. Open the private notification link to approve, deny
or revoke. No reusable grant is created. There is no automatic rule.
Keep the link to check the outcome during the operation window.
Only the broker process that prepared a review can finish it. At most
128 reviews and 16 MiB of escaped request details are retained at once.
The clock sweep removes expired reviews. The audit ledger survives.

## Broker obligations

1. Authenticate the agent or delegate. Verify the launch, generation and
   enrolled checkout independently of any session label. Resolve the
   target, effective region and namespace from trusted policy and the
   request. Reject conflicting interpretations, including repeated routing
   parameters. Keep the effective defaults fixed through dispatch.
2. Build the exact request to forward. Reject ambiguous targets, credential
   input and unsupported encodings before binding. Enforce the provider's
   limits on header count and bytes, body size and operation duration.
   Retain query order, escaping, duplicate application headers and body
   bytes. Pass the final origin-form target to the protocol. No URL
   normalization, redirects, application header changes or body rewrites
   may follow approval.
3. Present the effects and output policy to the owner. Bind the [server-side
   passkey ceremony](threat-model.md#approval-binding) to the **full**
   operation digest. Keep the trusted approval record separate from client
   input. Exclude request bytes from storage, logs and diagnostics. Protect
   the commitment too, since a digest can identify guessable input.
4. At dispatch, verify that the stored operation still matches the approved
   digest. Reconstruct the live scope from authenticated state and the
   current policies. Call `Operation::verify` with that scope, the exact
   request about to be sent and broker time. Atomically consume the live
   operation once before sending. Revocation, liveness, replay protection
   and output filtering remain broker responsibilities. An uncertain
   outcome cannot authorize another send.

## Broker lifecycle

The [broker ledger](../crates/broker/src/operation.rs) is an internal
service behind the launcher and owner routes. Only an authenticated owner handler
may begin an approval, verify the resulting assertion or deny or revoke
access. The passkey challenge is single-use and bound to the full digest
in broker memory. A broker restart invalidates outstanding challenges.

The broker serializes approval, cancellation, revocation, generation
closure and consumption with principal changes. A pending operation
needs its own passkey decision even for a delegate. The adapter supplies
current authority and destination policy at consumption and throughout
the supervised exchange. It must cancel a disconnected request and close
the generation on exit. Each transition commits together with a queued
audit event. Dispatch requires confirmation of the consumption audit.

A consumed operation is recorded as uncertain until a known response
is confirmed. A crash, lost reply, cancellation or revocation can leave
that state permanently. Never repeat the original mutation. Reconcile
with a separately authorized read. Revocation cancels ongoing work but
cannot undo upstream effects. Keep the [operation tables](postgres.md#proxy-operation-records)
with the other broker state.

## Canonical encoding

Use the precise field order and spelling in the [reference
vector](../fuzz/seeds/proxy_operation/nomad), excluding the file's final
newline. The envelope is compact UTF-8 JSON up to 4096 bytes. Reject extra,
duplicate, missing or reordered fields, alternate encodings and unknown
versions. All hashes are SHA-256 in lowercase hex.

- `audience` identifies the broker. The principal is either
  `{"agent":"build-agent"}` or `{"delegate":"launcher"}`. Equal names across
  those types describe different identities.
- Session, generation, project, operation and nonce are five distinct
  32-digit lowercase hex identifiers. A UUID can be represented without
  hyphens. The operation identifies one dispatch, even for identical
  requests. A workflow needs separate identities for each step.
- Bind the lowercase repository, target and resolved provider scope.
  Nomad namespace and region names must contain 1 to 128 bytes of ASCII
  letters, digits, hyphens, underscores or periods. The namespace also
  accepts the literal `*`, which must be displayed as all namespaces.
- The broker supplies three mandatory policy digests. `destination` binds
  the upstream origin, TLS trust and credential configuration. `authority`
  binds permissions, effects, workflow step and constraints, including job
  index and provenance of derived IDs. `output` binds permitted fields,
  errors, headers and stream disclosures. The adapter must define a stable,
  unambiguous encoding for each policy and change its digest whenever its
  meaning changes.
- Unix seconds satisfy `0 < issued <= now < dispatch_before <= end_before`.
  The broker sets deadlines within policy limits. Stop a stream on the
  earliest of revocation, loss of launch, credential expiry and
  `end_before`. The dispatch window does not extend credential validity.

## Request and operation hashes

A frame is the byte length as an unsigned eight-byte big-endian integer
followed by exactly those bytes. The request hash covers, in order,

1. ASCII `warden-proxy-request-v1` then a zero byte.
2. A single byte, zero for HTTP or one for a WebSocket handshake.
3. One frame each for method and exact path with query.
4. One frame each for lowercase header name and raw value, for each
   forwarded application header in order. End with an empty name frame.
5. One frame for the request body, even when empty.

The broker supplies transport framing, origin and authentication from
the bound configuration. For WebSockets it generates the handshake key
and version. Approval of a handshake alone never authorizes arbitrary
interactive messages. Bind the allowed interaction in the authority and
output policies.

Hash ASCII `warden-proxy-operation-v1`, a zero byte, then the canonical
envelope to obtain the full operation digest. The reference vector uses
HTTP `POST /v1/jobs?region=global&namespace=build`, the sole header
`content-type` with value `application/json` and the two bytes `{}`.
Its operation digest is
`a4bbe401f905182d44755348b6278376691cf8fb6585c201c67ced1927873b15`.
