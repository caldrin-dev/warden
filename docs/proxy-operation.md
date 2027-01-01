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
For plans and registrations, the approval includes the supplied job ID
and rejects disagreement with a path ID. Registration shows an enforced
modify index when requested. Job IDs in those requests must use up to 128
ASCII letters, digits, dots, underscores or hyphens.

For [raw dispatch](https://github.com/hashicorp/nomad/blob/v2.1.1/command/agent/job_endpoint.go#L822-L860),
the payload remains part of the operation commitment, but routing uses
only the query. JSON and binary payloads are treated alike. Ordinary
dispatch reads the outer write request. Scale, tag, periodic force and job
parsing use the query. Validation takes the namespace from the nested job
and the region from the query or outer request.

Warden also refuses, before it asks the owner, a URL that it could not send exactly as it is
written, because its HTTP client escapes some characters: write `'` in a query as `%27`, and no
`.` or `..` as a part of the path. The refusal says so.

### Nomad HTTP output

Each approval binds the [response policy](../crates/broker/src/operation/nomad/disclosure.rs).
Only these routes under `/v1/` can return a body, and only on HTTP 200.

| Operation | Fields that may leave the broker |
| --- | --- |
| PUT or POST `job/:id/plan` | Job and task group names, change types, update and placement counts, evaluation triggers and indexes |
| PUT or POST `jobs` or `job/:id`, DELETE `job/:id` | Evaluation ID and indexes |
| GET `jobs`, `job/:id`, `job/:id/summary` | Workload, namespace, pool, group and datacenter names, type, status, counts, priority, timestamps and indexes |
| GET `job/:id/evaluations`, `evaluation/:id`, `job/:id/deployment`, `deployment/:id` | Operational IDs, status, triggers, timing, group names, counts and indexes |
| GET `allocations`, `job/:id/allocations`, `evaluation/:id/allocations`, `allocation/:id` | Operational IDs, group, state, timing and indexes. Single allocation lookup also returns task names and limited job identity |
| GET `node/:uuid?warden_status=1` | Only the named worker's ID, health, drain state, scheduling eligibility and capacity |

The worker view requires a separate `read_node_status` permission scoped to
the exact UUID. The ordinary routing probe and the node list continue to
return HTTP status only.

GET requests must have no body. These routes can return numeric
`X-Nomad-Index`, `X-Nomad-LastContact`, `Retry-After` and boolean
`X-Nomad-KnownLeader`. Other requests receive only the HTTP status.
The broker withholds error bodies, free text, credentials and job specs. So the agent does not
get the reason why a deployment or a task failed or why a group could not be placed, nor the
warnings about a job. The approval page
says so, and the launcher tells the agent [when a text is missing](agent-usage.md#standalone-launcher).
It reads at most the smaller of the configured response limit and 1 MiB.
Compressed, invalid or oversized data and detected token echoes stop the
exchange. A stopped exchange after dispatch can still have changed the cluster.
Pagination tokens are withheld. Returned names are limited to 256 ASCII
letters, digits and the punctuation in `-_./[]*`.

The [plan](https://github.com/hashicorp/nomad/blob/v2.1.1/command/job_plan.go)
and [status](https://github.com/hashicorp/nomad/blob/v2.1.1/command/job_status.go)
views are partial. Plan omits field values, warnings and preemption details.
Status omits configuration and task internals. Job lists preserve periodic
and parameterized flags and withhold multiregion configuration.
Single job reads with periodic, parameterized or
multiregion configurations fail closed because hiding the configuration
could misrepresent the job or suppress [stop confirmation](https://github.com/hashicorp/nomad/blob/v2.1.1/command/job_stop.go#L178).
When Nomad answers such a read with 200, Warden records the completed read with
that status and returns [`nomad_job_withheld`](agent-protocol.md#launcher-operations)
without any of the job. The approval is spent. If Warden cannot confirm completion,
the outcome stays uncertain.
The broker rejects `Accept-Encoding` before approval. Clients must
remove compression negotiation before binding the request. Use
dedicated non-sensitive resource names. Do not rely on these views to
reconstruct a job specification or to review all effects of a change.

The [launcher routes](agent-protocol.md#launcher-operations) verify
launch identity and bind the decision to the operation shown on the
owner listener.

### A call is a request

Each operation is stored as an ordinary request: that of an agent with the access kind `operation`, and
[that of a trusted app](#the-call-of-a-trusted-app) with the kind `call`, which [Launchers](launchers.md#calls) covers
and the rest of this section does not. An agent's rings
the owner once, is listed in **Pending** and **History**, and is approved or denied on
`/approve/{token}` like any other. **Review** in Pending gives it a new link. Its agent can
cancel it, and it ends when nobody decides or nobody waits for it any more. One that a
[rule](#always-approve-a-type-of-call) approves rings nobody and is never pending.

The database keeps the provider, namespace, region, target, repository, project, method, path
without its query, type of call, launch and digest. The type says what the query decides, such as
a stop that also deletes the job, or that a list has a filter. Of the body it keeps one thing: the
ID of the job that a registration, a plan or a deployment names, because `nomad job run` sends
`PUT /v1/jobs` for every job. The broker keeps only an ID that it could check: at most 128 letters,
digits, `-`, `_` and `.`. The rest of the body, the query and the headers are only in the broker's
memory, and on the approval page.

The approval page, Pending, Access, History and the page of a rule say what a call does and the
worst it can do from that type, and name that job. The notification and the audit log say what the
call does and name the job, without the warning. A stored type that the broker cannot read counts
as a call that warden does not know. At most 128 calls and 16 MiB of
escaped details are held at once, of which one agent can have 40 calls and 12 MiB. A call is
forgotten when its request ends without an approval, when it was answered or cancelled, when
its launch ends, when its agent is revoked, or when its time is over. A deployment is held
until its time is over, unless the agent cancels it before its plan is answered.

### How long a call lives

A call waits for the owner [as long as any other
request](configuration.md#how-long-a-request-waits), 30 minutes by default. Once approved, it
must be sent within five minutes, and its reply or stream ends within the same five minutes. A
deployment has five minutes from its approval for all of its steps. An approval that is not
used in time is worth nothing, and the agent has to ask again.

All of this needs a live launch. The launcher renews the launch's lease every five minutes, and
each renewal lasts 15. When the lease is over nothing of the launch is sent any more, and the
broker soon cancels its waiting requests, with the cause `launch not renewed`, revokes its
approved calls and cuts those in progress. A lease that is over cannot be renewed.

From launch protocol 3 on, the launcher registers the launch with the agent's key or device and then calls with [the
credential](agent-protocol.md#the-credential-of-an-agents-launch) that it got for this launch. Nothing else changes: each
call is still checked against the launch's policy and the agent's key as they are then. If the agent is revoked or gets another
key, or the policy is gone, nothing more of the launch is sent and a call in progress is cut.

A [trusted app](trusted-apps.md) with the role `launcher` can register launches too. Such a launch can ask for a
[call](#the-call-of-a-trusted-app), which the broker sends once after you approve it, and not for an operation of the kind that
this page describes. It has a lease, which ends it in the same way, and it is live only while the app
is trusted and holds the role. When the app or its role is removed, or the role's time is over, nothing of the
launch is sent any more. The broker soon closes it for good, with the cause `launch closed`, or `launch not
renewed` if its lease is over by then too. A launch of an app whose lease is over is closed also if nothing of it
waited, unlike one of `warden launch`. It does not come back if you give the role again, however soon: that
closes at once what is still open. If you give the role again before it ends, the launch goes on.

The tool can have a time limit of its own, shorter than the owner's time to answer. When it
closes its connection before the call is sent, the launcher tells the broker at once. The call
then ends as a **caller timeout**: a waiting request can no longer be approved, and an approval
that was not used is revoked. If the launcher itself dies, the request ends the same way two
minutes after nothing [waits for it](configuration.md#how-long-a-request-waits).

A call that was sent stays sent. When the tool leaves one, the launcher takes no further call of
it, waits at most 310 seconds for the outcome, and ends the launch with an error, even if the tool
ended with success or still runs. The error says what the provider answered, or that the outcome
is unknown, and to check what the call did before running the command again.

A launcher from 0.36.0 or earlier cannot renew. Its calls wait only until its lease ends, at
most 15 minutes after the launch started.

Only the broker process that holds a call can have it approved. A broker that starts cancels
every request for a call that still waits, with the cause `broker restarted`. It revokes
every approved call that was not sent and every deployment with steps left, and stops every call
that was sent and has no answer, whose outcome stays unknown.

An approval allows one call, or one deployment, and makes no grant.

### Always approve a type of call

**Always approve…** on the approval page saves a rule for the type of the call, for example
"deploy any version of job web in namespace default". Later calls of that type are approved
without asking the owner, whatever their query values, headers and body. Each is still a
request of its own that is sent once, [within five minutes](#how-long-a-call-lives) and before the
rule ends, and Access and History say which rule approved it.

If two calls are waiting when you save a rule on one, the other still needs its own
decision. Choose **Approve once** or **Deny** for that call. Warden shows where to
find the saved rule instead of offering to save a duplicate. You can also manage
paused and expired rules under **Access**. A rule marked **Needs review** can
still be reviewed and replaced from a matching request.

An agent can also [ask for such a rule before it makes a call](agent-usage.md#calls-of-warden-launch-ahead).
The page then says what the rule allows, as the review of a rule does, and offers **Approve**, for the
time that you set, and **Always approve…**, with an end date or none. There is no **Approve once**: no
call exists yet. The rule is an ordinary one, marked **Asked ahead**. If you have a rule for the same
calls, approving replaces it, also when it is paused or ends later, and the page says so.

A rule matches the agent and its key, the target, project, repository, region and namespace, the
action, and the job, node or variable that the call names. For a deployment it also matches
whether a log can be returned. It stores nothing else of the call. Anything different asks
the owner.

- **Calls that name an allocation, evaluation or deployment by its ID** reach it in whatever
  namespace it is, because Nomad looks it up by ID. That includes exec, logs and restarts. A
  rule for one of these covers every job of every namespace, whatever namespace a call names, and
  the page says so. A Nomad agent that runs the allocation itself does not check the region
  either, so a rule to read, restart or signal an allocation, for its logs or for exec has no
  region.
- **A list with a `filter`** is a search, and a rule for the plain list does not cover it. Nomad
  runs the filter on everything it stores of a job, node, allocation, evaluation, deployment or
  variable, also on what the [answer](#nomad-http-output) withholds. Whether something is found,
  or the filter fails, tells the agent about that value, and repeated searches can read it
  whole: a password in a job's environment, for example. Only the contents of variables are
  encrypted when the filter runs. The page of a single search warns of this too.
- **A plan** changes nothing, but its answer says whether each group of the job differs from the
  stored one. An agent that repeats a plan with a guessed value learns whether the guess is right,
  also for a value that the answer withholds. So a plan is not marked Read-only, and its page and
  that of a rule for it say this.
- **A stop** is a type of its own when it deletes the job for good (`purge`), when it reaches every
  region (`global=true`) and when it does both. A rule for one does not cover another.
- **A rule to deploy a job** also lets the agent stop it, with a version that says so or that runs
  nothing.
- **A rule to change deployments** covers marking their allocations healthy or unhealthy, as well
  as promoting, pausing, resuming, failing and unblocking them.
- **A call that warden does not know, or that could be read in two ways,** is matched by its exact
  method and path only. Examples are an encoded or empty path part, a wildcard namespace for one
  job and a body that names another object than the path. The page warns in red that the call
  is unknown to warden.
- **A call to AWS** is matched by the account, the role, the region, the service and the operation, and by what limits
  its credential: the exact list of allowed actions, or the reason that it has the whole role. It is also matched by
  the kinds of warning that it had when you saved the rule. [What you are told of
  a call](aws.md#what-you-are-told-of-a-call) has the rest. If the agent [asked
  ahead](aws.md#ask-for-calls-ahead), it sent names only, and the broker found out the same of the operation.
- **When the target's address, credentials or TLS settings, or the launcher policy, change,** the
  rule stops and shows **Needs review**, and the call asks the owner. It then counts as a request. A rule that
  this version of warden cannot read covers nothing and needs review too. Warden finds it when it starts or at a call.
- **These calls do not count against the agent's [request
  limits](configuration.md#request-limits),** because they ring nobody. One rule approves up to
  [100000 calls a day](configuration.md#calls-that-a-rule-approves). A deployment counts as one.
- **Pausing, changing or removing the rule, or its end date,** ends what it approved. So does approving a
  permission [asked for ahead](agent-protocol.md#post-v1requests) that replaces the rule. A call that is waiting for
  its answer is cut off, and a deployment gets no further step. What was already sent may
  still take effect.
- **A new key for the agent** (`warden-server agent set-key`) puts its rules in review and ends what
  they approved in the same way, for good, even if the agent gets its old key back. A call that
  you approved once, without a rule, is not marked as ended, as such a grant is not. But a launch
  belongs to the key that its launcher policy names, so with another key that call cannot be sent,
  and one that is waiting for its answer is cut off. From launch protocol 3 on, the new key closes the
  launch itself, and so ends such a call for good too: it is marked `launch closed`.

Until it is over, **Access** lists the approved call with **Revoke**, which works in whatever
state the audit log and the server's clock are. It stops a call that is not sent yet, ends one
that is waiting for its answer, and refuses every step a deployment has left. It cannot undo
what was already sent, which may still take effect.

**History** then says how far the call went: never sent, not sent, outcome unknown, refused,
answered with a redirect or an error, or completed. A call is *not sent* when the provider refused
or did not answer warden's own login, or warden could not log in or set the call up, after the approval was
used: nothing was changed, and the agent can ask again. For a deployment it says which step that was, whether the
job was registered and how many reads were answered after it. An unknown outcome means that the approval
was used and no answer is on record, so the call may have been carried out: look at Nomad before
you repeat it. When a restart of the broker cut the call off, History says so.

The HTTP status that Nomad answered decides the rest. From 300 to 399, it answered with a
redirect, which warden does not follow, so the call was not carried out. From 400 to 499, Nomad
refused the call. From 500 on, it answered with an error and may have carried out the call all
the same. A plan changes nothing, so its error leaves no such doubt. A deployment is over once Nomad did not
answer its plan or its registration with 200.

History, the [status that the agent
reads](agent-protocol.md#get-v1requestsid-long-poll) and the audit log agree on how a call
ended. In the audit log, the `outcome`, `http_status` and `by` of its `proxy_operation` entries
say it:

| What happened | History | Agent | Audit log |
|---|---|---|---|
| Its time was over before it was sent | Expired, never sent | `expired` | `approved` alone |
| It was ended before it was sent | Never sent, revoked, with the time and by whom | `revoked` | `revoked`, `by` |
| Its approval was used and warden's login or setup failed | Not sent: Nomad refused warden's own login (403). Nothing was changed, and you can ask again. If Nomad gave no status: Not sent: warden could not log in to Nomad. Nothing was changed, and you can ask again | `error`: the same words | `consumed`, then `never-sent`, `by`, `http_status` of the login |
| It was answered below 300 | Completed | `error`: completed | `completed`, `http_status` |
| Nomad answered with a redirect | Nomad answered with a redirect (307), which warden does not follow | `error`: the same words | `completed`, `http_status` |
| Nomad refused it | Nomad refused it (409) | `error`: Nomad refused it (409) | `completed`, `http_status` |
| Nomad answered with an error | Nomad answered with an error (500): it may have been carried out | `error`: the same words | `completed`, `http_status` |
| Its approval was used and no answer came | Outcome unknown | `error`: it may have been carried out | `consumed`, then `stopped`, `by`, if something ended it |
| After the plan of a deployment was answered, the owner revoked it, its agent was revoked, its rule stopped, also by a new key of its agent, or the broker restarted | How far it went, and revoked, by whom | `revoked` | `completed` for the plan, then `revoked`, `by` |

`by` is `owner`, `agent`, `caller timeout`, `launch closed`, `launch not renewed`, `agent
revoked`, `broker restarted`, `automatic approval rule stopped`, `agent key changed` or, for
`never-sent`, `login refused`. For a call to AWS and for that of a
[launcher](launchers.md#watching-and-withdrawing-a-call) it can also be `not prepared` for `never-sent`, and for that of
a launcher `approver removed`. A single call whose approval
was used never reads as revoked, whatever stopped it. One whose time is over ended by that, and
nothing that happens later changes its record, except that the owner can still revoke one that was
not sent while its launch is open. When a deployment is revoked, each step that was under way or allowed has an entry of
its own.

The `approved` entry of a call that a rule approved has `rule_id` and `revision`, and no
`passkey_id`. So has the `deployment-approved` entry of each step of a deployment that a rule
approved. The `consumed` entry of a launcher's call that a rule approved also has them.

While the server's clock is wrong, only the owner's **Revoke**, the end of a rule, the agent's
cancellation and, for the call of a launcher, the removal of the approver device that approved it
change the record of an approved operation. The end of its launch, the revocation of its agent and
a restart still stop it, but the record does not say so, as nobody can tell then which operations
had ended by themselves.

### Nomad blocking reads

Blocking job queries preserve the original index and wait parameters.
A long wait can return early when the index changes. The broker ends the
call before the local management token expires (at most two minutes from
issuance), or sooner on operation expiry, cancellation or revocation.
No token renewal, shortened query or automatic retry occurs.

### Nomad allocation streams

The [stream adapter](../crates/broker/src/operation/nomad/streams.rs)
uses the same single-use approval, destination verification and local
token as a job operation. It has no independent network listener.

* GET `/v1/client/fs/logs/:allocation` requires a full allocation UUID,
  task and stdout or stderr. The approval covers follow mode, origin and
  offset. Plain output is task data. The [Nomad JSON format](https://github.com/hashicorp/nomad/blob/v2.1.1/api/fs.go)
  returns data and offsets only. File paths and events are withheld.
* WebSocket GET `/v1/client/allocation/:allocation/exec` requires a full
  UUID, task, tty boolean and [JSON command array](https://github.com/hashicorp/nomad/blob/v2.1.1/api/allocations_exec.go).
  The review shows the exact ASCII command, up to 2048 serialized bytes.
  Only a reviewed final `&stdin=true` permits input data. The broker removes
  this control before contacting Nomad. TTY resizing requires interactive
  permission and a TTY. A noninteractive client may signal EOF and send
  heartbeats. Only standard output, standard error and exit results leave
  the exec stream. The broker validates the upstream WebSocket handshake.

Both modes have a 64 KiB delivery frame limit and a 1 MiB limit per direction.
The broker accepts up to 96 KiB per upstream JSON log envelope for 64 KiB
of decoded data. It splits larger projected records across delivery frames.
Launchers must use the [authenticated stream route](agent-protocol.md#launcher-streams)
for these operations. The ordinary use route refuses them.
The configured response limit also caps output. Approval, launch or
token expiry, revocation, cancellation and lost connections stop delivery.
The adapter checks live authority before each output and exec input.
An interrupted session cannot prove whether a task command finished.
No credential renewal or automatic reconnect occurs.

## Approved deployments

A [deployment request](agent-protocol.md#launcher-operations) covers one
specific plan and registration. The launcher captures both before
approval. The broker shows both bodies, requires identical serialized
`Job` objects and pins the whole descriptor to the owner's passkey
decision. It accepts only a PUT plan with diff enabled and a PUT to
`/v1/jobs` with `EnforceIndex` true in the default namespace and global
region. Zero is the create-only index. A mismatched job ID or index,
placement failure or lost plan result cannot authorize registration.
Nomad checks the same index at registration to protect against a change
after planning. Capacity can still change.

For up to five minutes from the approval, the same launch can spend up to
24 reads including optional log access. The broker accepts only evaluation
IDs from the registration and subsequent matching evaluations, deployments
from those evaluations and allocations from their allocation lists.
It checks job identity and index where available. At most one non-following
stdout or stderr log is allowed, on the selected task of the first allocation
in a returned evaluation allocation list. If that allocation lacks the task,
log access may fail. Logs can contain secrets. Exec, unrelated requests and further
writes are outside this decision.

Every step has its own nonce, request commitment, audit and durable
single-use record. The launcher cannot supply a parent digest to claim
access. The broker retains result IDs in memory, expires them with the
decision and rechecks the root on every child dispatch.
Consumed steps retain their uncertain outcome. Closing the launch or
restarting the broker ends access.

If requested in the deployment, cleanup uses two of the 24 reads.
The prefix lookup returns only the exact job. Both lookups must match
the registered ID, default namespace and `JobModifyIndex`. Only these
three fields are disclosed. The owner approves deletion separately.
Nomad stop cannot atomically
compare a job index. A replacement with the same ID could be removed.
The only saved cross-project exception described here is the existing
[filtered health rule](agent-usage.md#nomad-workload-counts). It requires
explicit owner enrollment and a separate client identity, caps grants at
15 minutes and provides no deployment authority.

## Tailscale calls

An operation can also be a call to [Tailscale's API](https://tailscale.com/api), if the launch is for a
[Tailscale target](1password-items.md#tailscale-target). It is asked for, approved, sent once and recorded
as a call to Nomad is, and a rule or a permission that is asked for ahead can cover it. An agent makes these calls with
[`warden launch`](agent-usage.md#tailscales-api). Only plain HTTP calls are sent: a
WebSocket, a stream and a deployment are Nomad's.

The method and the path of a call say what it does, and for a new key its body does too. The page
says it in words, with the worst that it can do in red, or the Read-only badge. These are the
actions, by the names that an agent uses for them, as in `{"tailscale":"delete_device"}`:

| Actions | What a rule for one names | Scopes of the token |
|---|---|---|
| `list_devices` | | `devices:core:read` |
| `read_device` | the device | `devices:core:read`, `devices:routes:read` or `devices:posture_attributes:read`, by what is read |
| `rename_device`, `authorize_device`, `expire_device_key`, `set_device_tags`, `set_device_ip`, `delete_device` | the device | `devices:core` |
| `set_device_routes` | the device | `devices:routes` |
| `set_device_posture` | the device | `devices:posture_attributes` |
| `read_dns` | | `dns:read` |
| `change_dns` | | `dns` |
| `read_policy`, `preview_policy`, `validate_policy` | | `policy_file:read` |
| `replace_policy` | | `policy_file` |
| `list_keys` | | `api_access_tokens:read`, `auth_keys:read`, `federated_keys:read`, `oauth_keys:read` |
| `read_key` | the key | the same |
| `delete_key` | the key | `api_access_tokens`, `auth_keys`, `federated_keys`, `oauth_keys` |
| `create_auth_key` | [what the key can do](#new-keys) | `auth_keys` |
| `create_oauth_client` | [what the client can do](#new-keys) | `oauth_keys`, and every scope that the client gets |
| `create_federated_identity` | [whom the identity is for and what it can do](#new-keys) | `federated_keys`, and every scope that the identity gets |
| `change_credential` | the client or the identity | `oauth_keys` for a client or `federated_keys` for an identity, and every scope that it gets |
| `list_device_invites` | | `device_invites:read` |
| `invite_device` | the device | `device_invites` |
| `list_users`, `list_user_invites` | | `users:read` |
| `read_user` | the user | `users:read` |
| `invite_user` | | `users` |
| `change_user_role`, `suspend_user`, `restore_user`, `approve_user`, `delete_user` | the user | `users` |
| `read_webhooks` | | `webhooks:read` |
| `create_webhook` | | `webhooks` |
| `change_webhook`, `delete_webhook` | the webhook | `webhooks` |
| `read_log_streaming` | | `log_streaming:read` |
| `change_log_streaming` | | `log_streaming`, and to set where logs go also `device_invites` and `policy_file` |
| `read_logs` | | `logs:configuration:read` |
| `read_network_logs` | | `logs:network:read` |
| `read_posture_integrations` | | `feature_settings:read` |
| `change_posture_integrations` | | `feature_settings` |
| `read_settings` | | `feature_settings:read`, `logs:network:read`, `networking_settings:read`, `policy_file:read` |
| `change_settings` | | `feature_settings`, `logs:network`, `networking_settings`, `policy_file` |
| `read_contacts` | | `account_settings:read` |
| `change_contacts` | | `account_settings` |
| `read_services` | | `services:read`, or for the devices of a service `devices:core` and `services` |
| `change_service` | the service | `services`, and to approve a device also `devices:core` |
| `delete_service` | the service | `services` |
| `change_own_login`, `delete_own_login` | warden's own identity in the tailnet | those of `change_credential` and `delete_key` |
| `log_in` | | no token: see [A login of the tool](#a-login-of-the-tool) |
| `unclassified` | the exact method and path | all that warden can give in the tailnet, except `federated_keys`, `federated_keys:read`, `all` and `all:read` |

The token of a call on devices has every tag that warden can give in the tailnet, because a device is
reached only with one of its own tags. So has that of any other call that needs `devices:core` or
`auth_keys`, which Tailscale gives to no identity without a tag: `delete_key`, and reading or
approving the devices of a service. The page says so, and so do Pending, Access and the page of a
rule. A token that creates a key, or changes a client or an identity, has the tags that the body
names, and any other has none.

The scopes are those that Tailscale publishes for each endpoint, with one exception: Tailscale lets
an identity give only the scopes and tags that it has itself, so a token that creates or changes a
client or an identity also has those of the body. The page says that too.

Tailscale names no scope for creating invites or listing those of users. It creates invites for a
person's own token only, so it may refuse `invite_device` and `invite_user`, and their pages say so.
To send logs to a private endpoint takes `device_invites` and `policy_file` besides `log_streaming`.
Warden cannot tell whether an endpoint is private, so the token always has them, and the page says why.

A change or a deletion of the target's own *parent* identity is an action of its own, with a red warning
that it changes or ends warden's login to the tailnet. A rule for `change_credential` or `delete_key`
never covers it, and an agent cannot ask for it ahead.

**What warden cannot fully read is `unclassified`**, with a red warning. That is a path or method
that is not in the table, a query parameter or a body that Tailscale does not document for it, and a
path with an escape or an empty part. For a key it is also a body that is not JSON, a client or an identity
without a scope, and an auth key that ends after 0 seconds, which could mean at once or the usual time. Such a call can also return a secret, or create access that
warden cannot end. Deleting the tailnet, turning the key expiry of a device on or
off, changing attributes of many devices at once, a new secret for a webhook and the apps that people
sign in to with Tailscale are unclassified too. A call to another tailnet than that of its target is
refused, however its path spells it.

Reading the policy file or a log, or listing invites, is Read-only. A line under the badge says what
it shows, because it tells more than other reads do. A list of invites has their links, and whoever
has one can use the device or join the network.

### A login of the tool

A call to `/api/v2/oauth` or below is `log_in`. Warden reads the path without its query, decodes it once, takes
an escaped slash as a slash, resolves empty, `.` and `..` segments and ignores the case of letters, so `%74oken`,
`oauth%2Ftoken` and `OAuth` are read as logins. Other spellings, such as `x%2f..%2f..` after `oauth`, `%256fauth`
or `oauth;a`, are not: each is an unknown call, with the red warning, that gets a token of warden's.

With a `log_in` call, the tool logs in to Tailscale with a credential of its own in the body, such as a client secret or a pass of a workload. Warden makes no identity for it and
sends it without any token. It cannot tell what the credential allows, nor for which tailnet it is. The page says
so, with a red warning that the session can receive a real token, which warden does not limit and cannot end. It shows the
body, and so the credential. An agent cannot ask for this ahead, but a rule that you make from such a call covers any
later login. Warden logs in for none of these calls, so one that is approved and never sent says that warden could not
set the call up.

[`warden launch`](agent-usage.md#tailscales-api) answers a `POST` to `/api/v2/oauth/token` itself, with a placeholder, so
that one never gets here from its tool.

### How a call to Tailscale is sent

Warden stores no Tailscale secret. Before the owner is asked, it compares what the call needs with the
[ceiling](1password-items.md#tailscale-target) that it last read. A call that needs more is refused with the scope or
the tag that is missing, and no request exists. If warden has not read the ceiling, the page says that the
call may be refused.

For each approved call but a [login of the tool](#a-login-of-the-tool), also one that a rule approved, the broker then:

1. notes the call in [`tailscale_children`](postgres.md#migration-0015), and gets a token of the parent
   identity with a pass that it signs;
2. makes a *child* identity with the scopes and tags of this call and nothing else, and records its ID before
   it asks for a token;
3. gets the token of the child, and checks once more that the approval, the launch and the target still hold;
4. sends the call with that token, once;
5. deletes the child, which ends its token, also when the call failed, was revoked or lost its launcher.

If warden gets no token, or cannot set the call up, the call is recorded as [never sent](#recovery-contract), with
Tailscale's status or the scope or tag that it would not give. If Tailscale named one, warden reads the ceiling
again. Warden does not try again by itself, also not after a 429. A failure from step 4 on leaves the outcome
unknown. So does an approval or a launch that ends before it, or that warden cannot check at that moment, although
nothing was sent then.

The session gets the status, the whole body and the headers `content-type`, `etag` and `retry-after`. A body
over 1 MiB, or over `WARDEN_PROXY_MAX_RESPONSE_BYTES` if that is less, an encoded one, and an answer that has
the token of the call in it are withheld. A new key or an invite link in the answer goes to the session, and the
page says so.

**A child that is left has a token that works for up to an hour.** If Tailscale refuses the deletion, warden tries
again when Tailscale's `retry-after` says, but not within a minute and after ten minutes at most, or after a minute if
it says nothing. Until the
deletion is confirmed, History says `Its token may still work until` and the time, unless Tailscale refused
to give a token. At its start and every ten minutes the
broker also looks in each tailnet that is a target for the children that it made, and deletes those older than ten
minutes, which a broker that stopped can have left. It
knows them by its issuer and their subject, `warden:tailscale:call:<request ID>`, and deletes no other
identity. The audit log has an entry `tailscale_child` for each that is `created`, `deleted` or `swept`. One that
Tailscale made without telling warden has no `created`. [Doctor](configuration.md#checking-a-setup) lists those that
are left.

### New keys

The body of `POST /api/v2/tailnet/-/keys` says what the key can do. Warden writes that as one line,
which the rule for such a call matches whole:

- an auth key: `tags=tag:ci;reusable=no;ephemeral=yes;preauthorized=no;seconds=3600`
- an OAuth client: `scopes=dns:read;tags=tag:ci`
- a federated identity:
  `issuer=https://issuer.example.org;subject=repo:example/service:*;audience=example;claims=environment=production;scopes=dns:read;tags=tag:ci`

A part that the body does not have is left out. Tags, scopes and claims are sorted, and each is there
once. In the issuer, the subject, the audience and the claims, `%`, `;`, `,` and `=` are written as
`%25`, `%3B`, `%2C` and `%3D`. A key with one more tag, that ends later or that is for another subject
has another line, so the rule does not cover it. The description is not in the line.

The page of the call says all of this in words, and what a broad scope such as `all` or `policy_file`
lets its holder do. It says the same of `change_credential`, whose body has what the credential
becomes. A rule for that action names the credential alone and covers any change of it.

These leave the call `unclassified`:

- a field that Tailscale does not document, that is there twice, of the wrong type or of another kind
  of key, and `nodeAttributes`
- a scope that Tailscale does not publish
- more than 20 scopes, 20 tags or 10 claims
- `keyType` `api`: Tailscale documents no way to create such a token here
- a change without a `keyType`, or of an identity without its `audience`

Warden refuses a call without asking you when it names no tag and Tailscale needs one: for an auth
key, and for a client or an identity with the scope `auth_keys` or `devices:core`. It also refuses a URL
that it could not send exactly as it is written, because its HTTP client escapes some characters: write `'` in
a query as `%27`, and no `.` or `..` as a part of the path.

The page says when the session receives a new secret: that of an auth key, an OAuth client or a
webhook. A federated identity has none.

## AWS calls

An operation can also be a call to AWS, if the launch is for an [AWS target](1password-items.md#aws-target). [`warden
launch`](aws.md#use-the-aws-cli) makes them from what the stock AWS CLI sends. A launcher adds two headers of its own to each call:
`x-warden-aws-region` and `x-warden-aws-service`, which say what the tool signed the call for. They are part of the
[request hash](#request-and-operation-hashes), and are not shown to the owner or sent to AWS. A call that carries a
signature or a credential, or a header value that is not printable ASCII, is refused before the owner is asked.

For each approved call, also one that a rule approved, the broker then:

1. reads the target again, and compares the account, the role, the regions and what the call is with what was approved;
2. logs in to the role, in the region of the call, with a pass that it signs. The session policy allows [the actions that
   the page named](aws.md#what-you-are-told-of-a-call) and denies all others. A call that needs the whole role has none;
3. checks once more that the approval, the launch and the target still hold;
4. signs the approved bytes with that credential and sends them, once.

Warden neither logs in nor signs for an operation that AWS takes without a signature.

If AWS refuses the login, the call is recorded as [never sent](#recovery-contract) with AWS's status. It is also recorded
so when AWS does not answer the login, and as *not prepared* when AWS's answer has no credential that warden can use or
warden cannot set the call up. Warden does not try again by itself. A failure from step 4 on leaves the outcome unknown. So
does an approval or a launch that ends before it, although nothing was sent then.

The session gets the status, the whole body, every header that starts with `x-amz`, and `accept-ranges`, `cache-control`,
`content-disposition`, `content-encoding`, `content-range`, `content-type`, `etag`, `expires`, `last-modified`, `location`
and `retry-after`. The answer to a `HEAD` also has the `content-length` that AWS gave. An error of the service is an answer
like any other. A body over 1 MiB, or over `WARDEN_PROXY_MAX_RESPONSE_BYTES` if that is less, an encoded one, and an answer
that has the session token, the secret key or the signature of the call in it are withheld. So is one with a header that is
not UTF-8. The outcome of such a call reads as unknown, and the audit log has AWS's status and why the answer was withheld.

The launcher gets `503` for a call without an answer to pass on. Its reason starts with `The call was sent` or, if warden
could not connect or the launch ended meanwhile, `The call may have been sent`. It then says why there is no answer, such as
`the answer is larger than 1 MiB`, and what to do about a read and about a change.

The ID of the key alone opens nothing: it is replaced by `[REDACTED]`, and an answer that has it in the name of a header is
withheld.

**When the target changes, each rule for calls to it needs review**, also if it is changed back later. Warden finds the
change at the next call to that target that an agent proposes, or when you resume a paused rule: that then needs review, and
its page says that the target changed. A target that was changed and changed back in between is as it was when the rule was
saved, and the rule stands.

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

The request holds the decision, and the ledger holds what became of the operation after its
approval. The approval of the request, the operation's row in the ledger and the audit entry
are one transaction, made only if the passkey is still enrolled. Closing a launch cancels its
waiting requests, revokes what was approved and retires its generation, in one transaction
too, so an approval and a closure cannot both win.

The broker serializes approval, cancellation, revocation, generation
closure and consumption with principal changes. An operation
needs its own passkey decision unless the broker derives a step of an
approved deployment. The adapter supplies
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

- `audience` identifies the broker. The principal is
  `{"agent":"build-agent"}`, `{"delegate":"launcher"}` or, for a trusted app,
  `{"launcher":"<app id>"}` with its 32-digit ID. Equal names across those types
  describe different identities.
- Session, generation, project, operation and nonce are five distinct
  32-digit lowercase hex identifiers. A UUID can be represented without
  hyphens. The operation identifies one dispatch, even for identical
  requests. A workflow needs separate identities for each step.
- Bind the lowercase repository, target and resolved provider scope.
  Nomad namespace and region names must contain 1 to 128 bytes of ASCII
  letters, digits, hyphens, underscores or periods. The namespace also
  accepts the literal `*`, which must be displayed as all namespaces.
  The scope of a tailnet is `{"tailscale":{"tailnet":"example.ts.net"}}`, with 1
  to 253 bytes of ASCII letters, digits, hyphens or periods.
- The scope of a trusted app's call has no `target` and no `provider`. In their
  place it has `call`, the [commitment to what was shown](#the-call-of-a-trusted-app).
  A scope with both forms, with neither or with half of one is refused, when
  an envelope is made and when it is read. So is a scope with `call` whose
  principal is not a `launcher`, or that has a `deployment`. An envelope of an agent or a
  delegate has no field `call`, not even an empty one.
- The broker supplies three mandatory policy digests. `destination` binds
  the upstream origin, TLS trust and credential configuration. `authority`
  binds permissions, effects, workflow step and constraints, including job
  index and provenance of derived IDs. `output` binds permitted fields,
  errors, headers and stream disclosures. The adapter must define a stable,
  unambiguous encoding for each policy and change its digest whenever its
  meaning changes.
- Unix seconds satisfy `0 < issued <= now < dispatch_before <= end_before`.
  The broker sets deadlines within policy limits. They are outer limits: an
  approval ends five minutes after it was given, or at `end_before` if that is
  sooner, and nothing is sent or streamed after that. Stop a stream on the
  earliest of revocation, loss of launch, credential expiry and the end of the
  approval. The dispatch window does not extend credential validity.

## Request and operation hashes

A frame is the byte length as an unsigned eight-byte big-endian integer
followed by exactly those bytes. The request hash covers, in order,

1. ASCII `warden-proxy-request-v1` then a zero byte.
2. A single byte, zero for HTTP or one for a WebSocket handshake.
3. One frame each for method and exact path with query.
4. One frame each for lowercase header name and raw value, for each
   forwarded application header in order. End with an empty name frame.
5. One frame for the request body, even when empty.

A request that names its host has a hash of its own version. The tag is
`warden-proxy-request-v2`, and one frame with the host follows the frame of the
path. The host is 1 to 253 bytes of lower-case ASCII letters, digits, `-` and
`.`, without a port. Each label between its dots is 1 to 63 bytes, and does not
start or end with a hyphen. Only the calls of a launch whose origin is
`https://amazonaws.com` name one, and all of them do, because they go to many
hosts: the broker takes only a host under `amazonaws.com`, not that domain
itself. Every other request is hashed as above. The request of the vector below, with the host
`ec2.eu-west-1.amazonaws.com`, has the request hash
`734922507e9f92d6737c15c242af3ef4de3e9639bcba92e51b339ae4b29b7bb4`.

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

### The call of a trusted app

An app can [ask for such a call](launchers.md#asking-for-a-call), you can [approve or deny
it](launchers.md#deciding-a-call), and the broker [sends an approved one once](launchers.md#using-a-call). An approval writes one row of the ledger: the operation
below, the app's ID, the launch, the revision of the enrolment, the passkey or the approver device that gave it, and
the time until which it may be sent, at most 5 minutes later. This is its
[wire form](../crates/proto/src/launch/call.rs). The broker
[stores and lists it](launchers.md#calls) as a request, and [describes
it](agent-protocol.md#describing-a-call) from its bytes.

The app first describes the call and names the SHA-256 of the bytes that make it. It hands over the bytes, with
`POST /v1/launch/use/{operation}`, once the call is approved. Three hashes hold them together:

| Hash | Covers |
|---|---|
| `request` of the envelope | the exact bytes of the call, as plain SHA-256 without a prefix |
| `call` of the scope | what the broker stores of the call, and all that the owner was shown |
| the operation digest, which is approved | the whole envelope, and so both of the others |

`call` is the SHA-256 of, in order,

1. ASCII `warden-launcher-call-v1` then a zero byte.
2. One frame for `CallAccess`, what the broker stores: the app, project and its label,
   repository and its ID, session, launch, action, and the SHA-256 of the bytes. The
   action is the kind of call and, for GitHub, its method, path and permissions. For a git fetch it is
   `{"kind":"fetch"}` alone, for the list of branches before a push `{"kind":"push_refs"}`, and for a push it has the
   `branch` too. For a call to a service it has the `service`, the method and the path.
   For a command over SSH it has the `target` and the `user`. For a signature on a commit it is `{"kind":"commit"}`.
3. One frame for `Call`, what the owner is shown: the action again, the query, and the size,
   SHA-256 and text of the body. Without a text the field is left out. For a git fetch it is the
   action alone, so what it asks git for is bound only by the SHA-256 of its bytes in the first frame. The same holds for
   the list of branches. For a push it is the branch, the `old` and the `new` commit, and the size and SHA-256 of the
   `pack`, which never has a text. For a call to a service it is the action, the query, the `headers` in their order as
   pairs of name and value, and the body. For a command over SSH it is the action, all of the `command`, and the size,
   SHA-256 and text of its `stdin`. For a signature it is the size, SHA-256 and text of the commit `object`.

Both are compact UTF-8 JSON in the field order of the vectors for [what is
stored](../fuzz/seeds/proxy_operation/call_access) and [what is asked
for](../fuzz/seeds/proxy_operation/create_call), whose `call` is the second frame.
Fields without a value are left out. The query and the body are never stored, because they
can hold secrets, but another query or body is another commitment. The stored SHA-256 of the
bytes has no salt, so whoever sees it can confirm a guess of them.

In the strings of both frames only four characters are escaped: `"` as `\"`, `\` as `\\`, a line
feed as `\n` and a tab as `\t`. All others are written as they are, `/` and every character beyond
ASCII included, not as `\/` or `\u` and four digits. No other character that JSON must escape can
occur: a shown text holds no control character but line feed and tab, and the label of the project
and the forms of method, path, query and permissions take none. Line feeds and tabs occur only in
the text of the body. A path and the label can hold `"`, and the label also `\`.

The broker commits only to a call whose parts have the form that it reads, also when it made the
description itself:

| Part | Form |
|---|---|
| method | `GET`, `HEAD`, `POST`, `PUT`, `PATCH` or `DELETE` |
| path | starts with `/`, at most 512 bytes of printable ASCII without space, `?`, `#`, `\`, `;` or `%` |
| query | at most 4096 bytes of ASCII letters, digits and `-._~=&%+,:/`, without the question mark |
| permissions | at most 1024 bytes of permissions with a comma between them, such as `contents:read,issues:write`, sorted and each once |

Permissions are compared as whole `name:level` strings, byte by byte: `a0:read` comes before
`a:read`, and `issues:read,issues:write` is taken, as the two strings differ.

The broker's own checks of a call start with these and are stricter.

The app chooses the bytes, so they could spell what the hash of a request to a target covers.
Therefore bytes are bound only to a scope with `call`, and a request only to one with a target.
Bytes that were changed, another scope and a use at or after `dispatch_before` all fail
verification.

**When the call is sent,** the broker derives the whole description from the bytes again. It
makes the `call` of the live scope with `CallAccess::live_commitment`, from what is stored, that
description and the bytes, and then calls `Operation::verify_bytes`. There is no other way to
obtain `call` for the live scope. The scope that was approved must never be passed as the live
one: it agrees with itself, also when the app described a harmless call and gave the SHA-256 of
the bytes of another.

The broker keeps no description of an approved call, so it derives both forms that the owner can have been shown, with
the text of the body and without it, and takes the one whose `call` is the approved one. The live scope is otherwise
made from the launch whose credential was shown, the project's enrolment as it is then and the GitHub App as the backend
has it then. `Ledger::consume_bytes` reads the launch, the role, the ledger row, the enrolment and the limit in the one
write transaction that marks the row `consumed`, so an approval is spent once. The ledger's `used_at` and `budget`
count the use. While the call is sent, the broker checks the launch, the role, the enrolment and the row several times a
second and before each request to GitHub, and compares the GitHub App before each request. The row then becomes
`completed`, with the HTTP status, or, for a signature on a commit, with 200, which stands for no answer over HTTP and which nobody is told. Or it becomes `revoked` with `ended_by` of `login refused`, or `not prepared` for a launcher's call, if the call was never sent. It stays
`consumed` if nobody knows what became of it. [Using a call](launchers.md#using-a-call) says what the app is told.

When [the command behind a call stops waiting](launchers.md#when-the-command-stops-waiting) after the approval and
before the use, the row becomes `revoked` with `ended_by` of `caller timeout`, and can never be consumed. The approval is
then a pass: a row of [`launch_passes`](postgres.md#migration-0025), which is no operation. A pass gives a later request
its approval, and that request gets an operation of its own, with its own digest, limit of 5 minutes and single use. The
approval of a call whose command had already left does the same at once: its row is written and `revoked` in one
transaction. What a pass covers is held as a digest of what the call does. A pass is marked as used in the transaction
that writes the row of the call that uses it.

A git fetch has nothing to derive but that its bytes only read, which the broker checks before it spends the approval.
Of a push it derives the branch, both commits and the pack from the bytes. The bytes `advertise` are the same for a fetch
and for a push, and the stored action says which list is asked for. The answer of each is a stream inside the supervised send. The row becomes `completed` after the last byte was handed to the app's connection,
and only then does the body end normally. A request below HTTP/1.1 is refused before the approval is spent, as its
answer would have no such end. The checks go on several times a second until that, and before each part that is passed
on. [Fetching with git](launchers.md#fetching-with-git) and [Pushing with git](launchers.md#pushing-with-git) have the
rest.

#### When a body is shown as text

The body is shown as text only if it is at most 8192 bytes of valid UTF-8 and every character
shows as itself. Otherwise only its size and SHA-256 are shown, as text that hides something could
pass for another body. The rule is part of the wire form. General categories are those of Unicode
18.0: a code point that 18.0 does not assign counts as unassigned, also when a later version of
Unicode assigns it. A text can hold line feeds (U+000A) and tabs (U+0009). Apart from these it
holds none of the following:

- a character of the categories Cc (control), Cf (format, such as bidirectional controls and
  zero-width characters), Zl and Zp (line and paragraph separators), Cn (unassigned) or Co (private
  use);
- a space (category Zs) other than U+0020;
- a combining mark (categories Mn, Mc and Me). The presentation selectors, U+FE0E and U+FE0F, are
  marks, so none is allowed, not even after an emoji;
- another character that is invisible or blank: U+034F, U+115F to U+1160, U+17B4 to U+17B5, U+180B to
  U+180F, U+2065, U+2800, U+3164, U+FE00 to U+FE0D, U+FFA0, U+FFF0 to U+FFF8, U+FFFC, U+13441 to
  U+13442, U+1D159 or U+E0000 to U+E0FFF.

So a body with a carriage return, a joined emoji or an emoji with a selector is not shown as text.
The rule on marks has a cost. Text that needs one is shown only as size and SHA-256: most text in
scripts such as Hindi, Thai, Bengali, Tamil, Khmer and Burmese, pointed Hebrew or Arabic, and an
accent written as a character of its own (decomposed). A font can draw a mark as nothing, also
after a Latin letter, so no mark is taken.

A text whose size or hash is not the one beside it, or that breaks this rule, is refused. Whoever
reads a call never makes a text itself: it checks the one that it got, and refuses the call if its
own tables disagree. A call without a text is read, and its body shows as size and SHA-256. Without
a text nothing about the body is checked when a call is read: the size can be false, and an app can
leave out a text that could be shown. The broker does not have the real bytes when the owner is
asked, so it must compare the body with the one that it makes from them before it sends anything.

The rule leaves these to whoever shows the text:

- Strong right-to-left letters, such as Hebrew and Arabic ones, are shown. They can reorder the
  digits and punctuation beside them without any control character. A screen must isolate the text
  and force left-to-right order.
- Line breaks, tabs and runs of spaces, also at the end of a line, are in the text as they are. A
  screen must keep them, and keep them from passing for its own words.
- A tab can draw exactly like spaces, and spaces at the end of a line are not seen. A screen must
  mark tabs and trailing spaces visibly, or say that they cannot be told apart.
- Different characters can have the same shape, such as a Latin and a Cyrillic letter, or the
  Hangul syllable U+AC00 and the two letters, U+1100 and U+1161, that make it. The rule does not
  find these.

#### The vector of a call

The [envelope of a call](../fuzz/seeds/proxy_operation/call) is made from those two vectors, for
the bytes
`{"repository":"example/service","method":"POST","path":"/repos/example/service/issues","body_b64":"eyJ0aXRsZSI6Ik5pZ2h0bHkgYnVpbGQgZmFpbGVkIn0="}`.
Its operation digest is
`3e0bda2c136f1b2e4a1dd6585ce6a5060209211770f2b20de87ab08fa9b6849b`.
[Describing a call](agent-protocol.md#describing-a-call) defines the format of these bytes.

A second vector is for the escapes. Its text holds line feeds, a tab, quotes, a backslash, `/` and
characters beyond ASCII. With the same [stored call](../fuzz/seeds/proxy_operation/call_access)
and the `call` of [this request](../fuzz/seeds/proxy_operation/create_call_text), the `call` of the
scope is `72a0f5d167bdb3c1253bdc6e38dac13e6c54d3217485caee38fb2ab19d4cb5e1`.

A third is for a git fetch by the bytes `advertise`. The stored call has the action `{"kind":"fetch"}` and the `digest`
of [this request](../fuzz/seeds/proxy_operation/create_call_fetch), and is otherwise the same. The `call` of the scope is
`9e600818a101ec87b69c40856a098c7a9dc5f0b321e6f8089fe7fa3ff7e4dd0f`.

Two more are for a git push. The [list of branches](../fuzz/seeds/proxy_operation/create_call_push_refs) has the bytes
`advertise` too, and its action makes another `call` of the scope:
`3588d20a6f689899736a7b14899842b4535255bd639c61e72b191b171a9025f5`. That of [the
push](../fuzz/seeds/proxy_operation/create_call_push) is
`989e4139e6dc1b53594a8d37b9ce2d215d24b5b53fc79bd07ab32c65f0120edf`.

A sixth is for a call to a service. The stored call has no `repository_id`, and its action has the `service`, the
`method` and the `path` with the kind `api`. The `call` of [this
request](../fuzz/seeds/proxy_operation/create_call_api) also has the query, the headers and the body, and that of the
scope is `2697044d8fe4d1b9a8362eb31cd6012c77d837ebdd247d800780e1d2d5623302`.

A seventh is for a command over SSH. The stored call has no `repository_id`, and its action has the `target` and the
`user` with the kind `ssh`. The `call` of [this request](../fuzz/seeds/proxy_operation/create_call_ssh) also has the
`command` and its `stdin`, and that of the scope is
`624337e24e9d3758a6d7b658003cdeb7d8a4a9d2fc2ccc8357813dbf8941e417`.

The last is for a signature on a commit. The stored call has no `repository_id`, and its action is `{"kind":"commit"}`.
The `call` of [this request](../fuzz/seeds/proxy_operation/create_call_commit) has the commit `object`, whose `sha256` is
also the `digest`, as the bytes are the commit itself. That of the scope is
`4a588eeeb8bccfdf50acf9ac6728186516ea2f1e6b0eeace6a89a6233960102d`.
