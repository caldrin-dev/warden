# Native controllers

A trusted launcher can ask Warden to perform one operation for a verified
native session. A controller can approve its own requests inside a ceiling
set by the broker operator. **Anyone with the controller credential and
access through the owner's Serve identity can exercise that ceiling.**
Leave it empty unless the launcher can establish and supervise the actual
process that will receive the result.

The controller checks the active process, launch generation, enrolled
checkout, permitted repositories, local rule or human decision and caller
liveness. Warden authenticates the controller and independently checks
every operation. It cannot inspect a remote process. Agent labels, working
directories and signed agent requests have no authority on these routes.
Existing agents, grants, passkeys and release approval use their original
protocols. No agent can claim a controller decision.

## Operator setup

Start with the [usual private ingress](deployment.md#2-tailscale). Expose
only the agent listener through Serve. Prevent direct untrusted access to
its socket. The controller must verify the broker's HTTPS identity and
disable redirects. Keep its credential in the controller service's private
credential store, out of agent environments, arguments, worktrees, logs,
reports and browser storage. Never put a real token into a test.

Run operator commands on the broker host with its database and audit
settings. The lifecycle is separate from agent enrollment. Have the
controller generate 32 random bytes with the OS random generator. Its
bearer is `wdd_` followed by the unpadded base64url encoding of those
bytes. Store the bearer in the controller's private credential store.
Compute SHA-256 over that complete ASCII string, including the prefix
and without a newline. Send only the 64 lowercase hexadecimal digits
over the authenticated operator channel to the add command. It accepts
one optional trailing LF. Warden records enrollment in the audit log
before accepting the verifier. Neither names nor digests can be reused.

| Operator command | Effect |
| --- | --- |
| `warden-server delegate add launcher` | Read the verifier from standard input. Initially nothing is permitted. |
| `warden-server delegate list` | Show names, creation and revocation times. |
| `warden-server delegate configure launcher` | Read a complete JSON array from standard input. A successful replacement invalidates prior requests, approvals and active uses. |
| `warden-server delegate revoke launcher` | Disable this credential permanently, including in-flight uses. Names cannot be reused. |

`warden-server launcher from-delegate launcher` prints the part of the policy
that a [launcher, a trusted app](launchers.md#from-a-native-controller), can be
enrolled for, and changes nothing.

Review the whole policy before replacement. Keep a private operator copy.
For example, the following single entry permits one project to look up
repository metadata. Obtain the immutable repository ID from a trusted
source. The name is lowercase and must match the installation's response.

```json
[
  {
    "project": "33333333-3333-4333-8333-333333333333",
    "repository": "example/service",
    "repository_id": 1001,
    "permission": {"kind":"github","right":"metadata:read"}
  }
]
```

All entries require a project UUID and a repository. Supply
`repository_id` only for GitHub, fetch and push, with the same ID for every
entry for that repository. The maximum policy is 1,024 entries and 256 KiB.
Permission objects are independent. Add `session` beside `project` to
limit one entry to a specific controller-attested session. Add
`generation` alongside `session` to bind it to one launch. Both are
distinct lowercase v4 UUIDs. Omit both to share the entry across the
project and repository. An explicit null is invalid. Every right in a
request must match the same caller context. The project-wide GitHub
catalogue excludes session-specific entries.

| Example | Limit |
| --- | --- |
| `{"kind":"github","right":"pull_requests:read"}` | One exact right. Each right in a compound operation needs its own entry. |
| `{"kind":"fetch"}` | Git upload-pack discovery and version 2 reads. |
| `{"kind":"push","prefix":"topic/"}` | One non-deleting branch update below this prefix, including discovery. No tags, default branch, protected branches, branch rules or push options. |
| `{"kind":"api","secret":"monitor","method":"GET","prefix":"/v1/status"}` | An HTTPS secret whose item allows that method and path. An item without `methods` allows any method but `CONNECT` and `TRACE`, and no one is prompted: this entry is then the only limit. Prefix matching requires a segment boundary. |
| `{"kind":"ssh","target":"build","user":"builder"}` | An exec command as the named non-root user on an existing pinned target. Use a restricted target account. |
| `{"kind":"commit"}` | An SSH signature on a parsed Git commit. No tag, release or arbitrary signing. |

GitHub allows classified repository metadata, content, releases, issues,
pull requests, checks, actions and statuses reads. Separate writes cover
selected pull request and issue operations and merging with an expected
head SHA. Only `contents`, `issues` and `pull_requests` have write rights.
GitHub App permissions and Warden's sensitive permissions policy still
apply. No endpoint returns the installation token. Classified operations exclude arbitrary GraphQL,
user and installation administration, release publishing and interactive
SSH forwarding.

### Explicit GitHub REST operations

For an operation outside the classifier, add a separate entry for the
exact endpoint. This authorizes the full semantics of that method and
path, including any query parameters and JSON fields GitHub accepts.
Use this only for endpoints you trust the controller to operate. For
example, to read the timeline of one issue, put the following permission
in a scope with a repository ID, session and generation.

```json
{"kind":"github_rest","method":"GET","path":"/repos/example/service/issues/7/timeline","right":"issues:read"}
```

Repeat the `github_rest` entry for each selectable right on that route,
including `pull_requests:read` for this example. These entries grant no
classified operations or rights on other routes.
Prepare the action directly and hash the exact use body. For example,
the following action selects two rights. GitHub also requires
`metadata:read` on every installation token.

```json
{"kind":"github_rest","method":"GET","path":"/repos/example/service/issues/7/timeline","right":"issues:read,pull_requests:read"}
```

The body is `{"query":[["per_page","5"]],"body_b64":""}`. Use standard
base64 for a JSON payload on methods other than GET and HEAD. The
response has the same filtering as classified calls. Rights must be
unique, sorted by name and comma-separated. Warden verifies the exact
minted set. GitHub decides whether that set is sufficient. The operator
can change the endpoint or mix of ordinary rights without a new binary.

Sensitive, administrative and unknown rights require the owner's passkey
through [GitHub requests](agent-usage.md). For exact sets on that path,
set the App's `default_permissions` to `metadata:read`. If you set
`extra_permissions`, it must hold the selectable rights. The CLI adds requested rights to the App
defaults. A preview alone never grants authority to a controller.

## Preview a permission set

A controller can check its operator ceiling without asking for a token.
Send a JSON object to `POST /v1/delegate/permissions/preview` with the
usual controller authentication and at most 16 KiB.

```json
{
  "project":"33333333-3333-4333-8333-333333333333",
  "repository":"example/service",
  "session":"11111111-1111-4111-8111-111111111111",
  "generation":"22222222-2222-4222-8222-222222222222",
  "selection":{"kind":"github","rights":["checks:read","issues:read"]}
}
```

Use one provider per selection and 1 to 64 distinct, sorted entries.
Configure a separate permission for each entry. Matching is exact,
including the AWS resource string. Warden does not interpret an IAM
wildcard as a match for other resource strings.

| Selection | One operator permission |
| --- | --- |
| `{"kind":"github","rights":["checks:read","issues:read"]}` | `{"kind":"github","right":"checks:read"}` |
| `{"kind":"aws","target":"build","resource":"*","actions":["ec2:DescribeInstances","sts:GetCallerIdentity"]}` | `{"kind":"aws","target":"build","resource":"*","action":"ec2:DescribeInstances"}` |
| `{"kind":"nomad_acl","target":"cluster","rights":["policy:report","role:deploy"]}` | `{"kind":"nomad_acl","target":"cluster","right":"policy:report"}` |

New names use the same syntax. Bind sensitive rights to **both** session
and generation. These include all named Nomad policies and roles because
the cluster can change their meaning, unclassified GitHub permissions,
and AWS actions other than `sts:GetCallerIdentity` and
`ec2:DescribeInstances`. AWS selections take exact service actions and
a commercial ARN or `*`. GitHub takes a single level per permission name.

A successful response contains the policy `revision`, the expanded
`permissions` and a `sensitive` boolean for the whole set. A missing
permission denies the entire selection. This checks only the local
ceiling. It does not contact a provider, establish upstream access,
authorize an operation or change what the execution endpoints support.
Never treat this response as a credential.

## AWS

Use an [AWS target](1password-items.md#aws-target) with a `service`. [AWS](aws.md) says how to set up the account.
For each requested action, configure the corresponding `aws` permission
from the preview table with both session and generation. All native
role calls require launch-bound entries, including ordinary actions.
Require a trusted controller to approve the
actual service request, including its body. The action list limits what
the request can do. It does not describe the body.

```json
{"kind":"aws","request":{"target":"build","actions":["ec2:DescribeInstances"],"resource":"*","method":"POST","path":"/"}}
```

The use body is a JSON object with `content_type`, a list of string pairs
in `query`, and standard base64 `body_b64` for the exact service payload.
For AWS JSON protocols, `target` sets the X-Amz-Target header. No other
headers, custom endpoint or presigned query is supported. Use the same
safe paths and methods as API calls. The response contains a numeric
`status` only by default. Setting `return_body=yes` on the role includes
`body_b64` and delegates access to potentially sensitive service results.
Failures with an unknown outcome require checking
the service before retrying.

The broker signs a pass with its own issuer and requests
[AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
in the first of the target's `regions`, for 900 seconds, with the verified session UUID as source identity and
the request fingerprint as role session name. Each operation compares the issuer's key with those of every Nomad
and GitHub App item, so one such item that cannot be read or used stops all AWS operations until it is corrected.
An approval ends if the item's role, regions, `whole_role` or native
fields, or the issuer's URL, change. The broker supplies an allow for
the exact actions and resource, an explicit deny outside those actions
and, for a restricted resource, an explicit deny outside that resource.
The compact policy must fit 1,800 characters. The broker uses the
temporary credentials for one regional operation. The original role
policy and other AWS controls continue to apply.

Only regional HTTPS endpoints with the same DNS prefix and signing
name are supported. This transport does not cover global, custom,
streaming or service-specific signing variants. Review service responses
and side effects when delegating. Allowing a secret read, an operation
that issues another credential, or code execution can grant access
beyond the lifetime of a Warden operation. Limit the role itself.

## Nomad

Authorize each policy and role with a separate launch-bound `nomad_acl`
entry as in the preview table. The broker signs a JWT valid for at most
60 seconds and exchanges it via [Nomad login](https://developer.hashicorp.com/nomad/api-docs/acl/login).
It accepts only a local client token with the exact requested names and
at most five minutes remaining. It never returns the login response.

In API mode, the action can use any approved combination. For example,

```json
{"kind":"nomad_api","target":"cluster","rights":["policy:report","role:runner"],"method":"GET","path":"/v1/jobs"}
```

Send `{"query":[["namespace","build"]],"body_b64":""}` for a bodyless
request. Use standard base64 for a JSON body. The path must begin with
`/v1/`. The adapter accepts HTTP 200 and returns `status`, plus `body_b64`
only when the operator opts in. The cluster ACL is the authority for
namespace and resource access. A policy can allow broad access including
job submission and sensitive reads. Review its contents before delegation.

In job mode, additionally authorize the exact job operation with a
`nomad` permission containing just the `request` object and `kind`.
A controller action also supplies the requested rights.

```json
{"kind":"nomad","rights":["role:runner"],"request":{"target":"scheduler","namespace":"build","job":"runner","operation":"status"}}
```

Configure a [Nomad target](1password-items.md#nomad-target) in Connect.
Allow network access only to the intended HTTPS endpoint. The local
backend refuses this action. The exact two bytes `{}` are the use body
for both operations. They count against the proxy capacity and daily
API budget. The response includes a numeric `status` of 200 on success.

- `status` requires `read-job`. The broker returns only `job_status`
  (pending, running or dead), excluding job configuration and logs.
- `dispatch` requires `dispatch-job`. The broker sends an empty object to
  [Nomad's dispatch endpoint](https://developer.hashicorp.com/nomad/api-docs/jobs#dispatch-job)
  and returns `dispatched_job_id`. Use only parameterized jobs that need
  no inputs and use the default child ID format. No jobspec, metadata,
  payload, stop or template registration is accepted.

Keep template administration separate. Dispatch approves the job by name,
so a trusted installer must prevent unreviewed replacement. Prefer a new
job ID per revision. Revocation does not stop a dispatched job. After an
uncertain result check the scheduler before issuing a new approval.

## Wire protocol

Use the private agent listener under `/v1/delegate`. Send exactly one
`Authorization: Bearer` header with the controller token. The owner's
Serve login is mandatory. Do not mix in device or signed-agent headers.
The [conformance cases](../crates/broker/tests/fixtures/native-v1.json)
show the version 1 envelope and negative examples.

An error has the body `{"error":"<word>"}`. A 503 with the word `unconfirmed` means that
the database did not confirm a change, so it may have been made. Read the state of the
request before you do anything else. A 503 with the word `unavailable` carries no such
warning.

### Inspect GitHub permissions

Send `POST /v1/delegate/github/permissions` with a project UUID and the
lowercase repository name, for example
`{"project":"82eb38cc-01a6-48b0-94b4-d627ab8b63b7","repository":"example/service"}`.
The broker checks controller scope and the repository's numeric identity
before returning version 1, `project`, `repository`, an opaque `revision`
and `catalogue`. The catalogue includes `checkedAt`, `referenceComplete`
and a list of `permissions`. Each row carries its name, scope, levels,
App and installation levels, broker policy and the subset in `delegated`.
An incomplete public list can still describe confirmed App rights.

Show only implemented operations within `delegated` as choices. Recheck
the revision before saving a selection. The timestamp does not change
the revision. Discovery confers no grant. Execution always verifies the
operation separately.

### Request an operation

1. Prepare the exact operation bytes. For classified GitHub calls, send these to
   `POST /classify` first. It returns the inferred `action`, `repository`
   and lowercase SHA-256 `digest`. Classification makes no upstream call
   and authorizes nothing. Verify the result against the enrollment.
2. Send `POST /native` with version 1, four distinct canonical UUIDv4
   strings for session, generation, project and nonce, provider
   (`claude` or `codex`), repository, action, digest, and `issued` and
   `expires` as Unix seconds. Use a fresh nonce and a lifetime of at most
   300 seconds. The response contains `intent`, `fingerprint` and `state`.
   Check the entire returned intent and retain the broker's fingerprint.
   An identical create is idempotent. A different use of that nonce conflicts.
3. `GET /requests` returns only this controller's pending envelopes.
   Reconcile with `GET /native/{nonce}`. Any unfamiliar launch must be
   canceled. Never infer approval from a pending list entry disappearing.
4. Send `POST /native/{nonce}/decision` with `fingerprint` and `choice`
   (`approve`, `deny`, `cancel` or `revoke`). Approve only while the
   exact local caller and decision remain valid.
5. Send the original bytes once to `POST /native/{nonce}/use`. Supply
   `X-Controller-Session`, `X-Controller-Generation` and `X-Operation`
   with the session UUID, generation UUID and broker fingerprint.
   Consumption is atomic and precedes dispatch. A consumed request may
   already have changed upstream state. Never replay it after response loss.
   The broker learns whether the GitHub App holds a right only here, when it
   asks GitHub for the token. If the App lacks the right or cannot reach the
   repository, the answer is 403 `denied` and nothing was sent to the
   repository. Add the right to the App, then send a new request.
6. Withdraw active calls with `revoke`. On termination send
   `POST /native/close/{generation}`, verify the returned `closed` UUID
   and retry uncertain cleanup. A closed launch remains fenced across
   restart. Resume with a fresh generation verified by the launcher.

### Operation bytes

- GitHub takes JSON with `repository`, `method`, `path`, optional `query`,
  `accept` and `body_b64`. The action carries the method, path and sorted
  comma-separated rights. The broker parses the payload again before use,
  verifies node ownership for mutations and checks the selected App.
- Git takes the literal bytes `advertise` or `rpc` followed by a newline
  and the pkt-line body. The action is `fetch` or `push`. A successful
  reply streams a Git advertisement or result, capped at 512 MiB. Truncated
  transfers and stream errors are failures.
- API takes JSON with a list of header pairs in `headers` and optional
  `query` and `body_b64`. The action contains `secret`, `method` and
  `path`. As with GitHub, the JSON reply contains the upstream status,
  selected headers, base64 body and redaction count. Check the status.
- SSH takes JSON with `command` and optional `stdin_b64`. The action
  carries `target` and `user`. The reply returns the exit `status`,
  `stdout_b64` and `stderr_b64`. Combined output is limited to 4 MiB.
- Commit takes the exact Git commit payload. The response carries the SSH
  `signature`, `commit` and `public_key`. Verify the key and signature
  locally before handing them to Git.

Each action has a `kind`. Use standard padded base64. Request limits are
16 KiB for envelopes, 1 KiB for decisions, 256 KiB for commits, 16 MiB for
Git, two bytes for Nomad job mode and 2 MiB for other operations. A controller may create up to 128 new
requests per minute and have up to 128 pending or approved at a time.
Ordinary agent signature processing, controller decisions and long-running
operations have separate body budgets. A controller shares the proxy and
relay capacity limits and has its own usage counts under the broker limits.

### Adding a service to the broker

The envelope's `provider` identifies the launcher family. Add a service
operation as a typed `Action` in `crates/broker/src/delegate/intent.rs`.
Keep its authority in the operator's `Permission` and the backend's pinned
destination in `limit.rs`. Validate the action, describe its resource for
audit and check every required right against the same project and repository.
A caller without a repository needs a new protocol design.

Choose a body limit, capacity reservation, rolling budget and audit outcome
in `profile.rs`. Git fetch, push and GitHub HTTP share the hourly `github`
budget. The daily `api`, `ssh` and `commit` counters are separate. These
names are persisted, so changing one would discard usage history.

Dispatch the action in `delegate/run.rs` to an adapter under `upstream/`. Keep
authentication, single-use consumption and revocation in the common path. The adapter must
validate the exact payload against the approved action, recheck before
sending, and return a bounded response without credentials. Test the
operation through the controller routes, including refusal and revocation.

## Revocation and recovery

Treat an invalid response, broken stream, unavailable broker or unknown
permission as a refusal. A 409 can mean the request was consumed.
A 429 indicates capacity or usage limits. A 503 after `use` leaves the outcome
unknown: the operation may have taken effect. Check state before any recovery.
Track active calls locally. On restart cancel obsolete decisions and close
all previous generations before releasing work. Store only recovery IDs and
the decisions needed for cleanup. Do not persist bodies or credentials
with them.

For an emergency stop revoke the controller. To disable all operations while
keeping its identity configure `[]`. Both commit the cut even when the
audit log takes no entry. Check the error output for queued entries and repair
the log. The log records the session, generation, nonce, repository,
resource and outcome. Signing also records the payload hash and public key
fingerprint. Closed operations expire from the database after the longest
usage window, at least a day past their expiry. Closure markers remain.

Revocation prevents future use and interrupts active transfers. It cannot
undo a completed write, erase bytes already delivered, or guarantee that a
remote job exits when its connection closes. An authorized shell can act
with the target account's full rights, including any elevation the target
allows. Repository checks cannot prove the origin of commit bytes.
A malicious host administrator or a compromised launcher is outside the
process identity guarantee. Keep broader actions behind individual passkey
approval in the normal Warden workflow.
