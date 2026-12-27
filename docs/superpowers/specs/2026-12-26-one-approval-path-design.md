# One approval path for every request

Epic: `warden-49bn`. Status: approved by the owner on 2026-12-26.

## Intent

Nomad operations arrive as notifications, but Pending and History do not show them, and
their automatic approval is a different feature with other options. The owner wants every
request to arrive the same way, with the same options (owner's decision). They also set a rule for
all of warden: **warden informs and enforces, and is never opinionated about permissions**
(owner's decision). `AGENTS.md` now carries that rule.

## Goals

1. Any request that needs the owner is in Pending, in History, and behind one approval page.
2. One rule engine, one "Always approve…" flow, with the same options for each kind.
3. Any request can be always approved, Nomad writes, deletes, exec and streams included.
4. Where warden refused or withheld because something seemed unwise, it warns instead.
5. A request waits 30 minutes by default, and ends early when nobody is waiting for it (owner's decision).
6. A saved rule does not use up the agent's allowance of new requests.

Non-goals: Tailscale as a provider (`warden-ripo`), the controller path in `native_requests`
(`warden-s9a5`), time-based Nomad access.

Anti-goals: a union view over two systems; weakening what is bound to the passkey; storing
request bytes; a second copy of decision state that can disagree with the first.

## Today

| | Ordinary requests | Nomad operations |
|---|---|---|
| Decision state | `requests` | `proxy_operations.phase` |
| What is reviewed | row, current policy | `Reviews`, in memory only |
| Page and routes | `/approve/{token}` | `/operation/{token}` |
| Pending, History | yes | no |
| Rules | `automatic_rules`, versions | `proxy_rules` |
| Rule limits | cap per grant, optional end date | 15 min, 1 h or 24 h, and 1 to 100 uses |
| Pause, edit, versions | yes | no |

`propose()` calls `reserve_review` before it looks for a rule, so a call that a rule approves
still takes one of the agent's 10 new requests per 10 minutes.

## Approaches

1. **One request record, with the single-use ledger kept behind it.** Chosen (owner's decision).
2. Merge only the screens. Quicker, but keeps two engines, and each new provider adds to both.
3. Time-based Nomad grants, like SSH. Fewer prompts, but an agent then holds open management
   access. Rejected.

## Design

### Requests

- `Access` gains `Operation`. Its stored body holds what can be kept: provider, target,
  namespace, region, repository, project, method, path **without its query**, effects, operation
  digest and launch generation. No query values, headers or bodies, except the ID of the job that a
  body registers or plans.
- Only the launcher routes create one. `POST /v1/requests` refuses the kind by name.
- It waits as long as any other request. See "How long a request waits".
- `dedupe_key` contains the operation ID, so two calls never join.
- Creating it goes through the ordinary insert, notification, limits and audit entries. The
  notification's text comes from the same function as the others.
- `requests.status` is the only record of the decision. The ledger row is created **by the
  approval, in its transaction**, in phase `approved`, with a reference to the request. Phases
  `pending`, `approving`, `denied` and `cancelled` go. `consumed`, `completed` and `revoked` stay, as do the
  nonce, the closed-launch check and the rule that a consumed operation is never sent again.
- Closing a launch cancels its pending requests in the same transaction that revokes its ledger rows.
- The pending limit counts `requests` rows. A reservation ends when its request is stored, so a call
  counts once, and a denied or cancelled call frees its place at once.
- Reads derived from an approved deployment stay ledger children. They are not requests. History shows
  their number under the deployment.
- No `grants` row is made. A grant is a period; this is one call. `automatic_decisions.grant_id`
  becomes nullable, with a check that exactly one of a grant and an operation is set. **[call]**

### How long a request waits

- `WARDEN_REQUEST_PENDING_SECS` replaces the fixed 10 minutes. Default 1800, from 60 to 86400. (owner's
  decision: 30 minutes; the setting and its range: **[call]**)
- **Withdrawing** exists: `warden request cancel <id>`, and Ctrl-C on the command that made the
  request. Both now cover operations, and ending `warden launch` withdraws its requests.
- **Nobody listening.** Once a client has waited on a request with a long poll, the broker cancels it after
  two minutes with no wait on it. Two minutes covers the CLI's retries and a short network loss. **[call]**
  - Any client waiting on the same request keeps it alive. A plain status read does not.
  - Time when the broker itself was down does not count: at startup the two minutes begin again.
  - A request that no client ever waited on, such as an owner's renewal or one filed by the `git` or `gh`
    helper, stays until its deadline.
  - It ends as `cancelled`. History, the audit log and an open approval page say that the agent stopped waiting.
  - Approval and this cancellation compete in one transaction, like approval and expiry.
- The CLI waits until the expiry that the broker gives it, not a fixed 11 minutes. Creating a request
  returns that expiry.
- **Operations.** The envelope's times are fixed before approval, so `dispatch_before` becomes the end of the wait plus five
  minutes. The ledger row also stores its own limit: the call must be sent within five minutes of approval.
  A deployment's five minutes also start at approval.
- A launch lease lasts 15 minutes. The new CLI renews it while it runs, through the existing register route, and an
  operation is live only while its lease is. A lost launcher therefore also counts as nobody listening.
  For an older CLI, which does not renew, the wait ends with the lease, as today.

### What is reviewed

- `Reviews` stays in memory, keyed by request ID instead of by link token. Bytes can hold
  secrets, so they are never stored.
- An entry gives up its bytes as soon as its call is over, and keeps only what status needs. Each
  agent has a share of the 128 places, so one agent cannot block the others. **[call]**
- The link token is the ordinary `approval_token_hash`. **Review** in Pending therefore works
  and replaces the link as it does today.
- When the broker starts, it cancels pending operation requests: their bytes are gone. History says "The
  broker restarted". The agent asks again. **[call]**

### Pages

- One page, `/approve/{token}`. For an operation it shows the call, its effects, what the agent gets
  back, and the escaped bytes under Technical details. Where others have a duration, it says "One
  call", or "One deployment, up to 5 minutes from approval".
- Approve, deny and rule setup use the ordinary routes. The passkey still commits to the full
  operation digest, plus the owner's output choice below.
- **Access** lists approved and running operations, with Revoke. History shows outcome: sent,
  completed or unknown.
- `/operation/*`, `/proxy-rules/*`, their page, their JavaScript and `ring_operation` are deleted.
- If "Always approve…" cannot be offered, one line says why. One function decides this for every kind.
  Two cases remain: a partial approval has no whole request to match, and without an enrolled passkey
  nothing can sign a rule. An agent with a bearer key gets rules too, bound to a one-way fingerprint of
  that key. The review and the rule warn in red that whoever copies the key gets what the rule allows.

### Rules

- **A rule covers a type of permission: an action in a context.** It does not cover one identical call
  (owner's decision). As pushing to a repository does not depend on the commit, deploying a job does not
  depend on its image or arguments.
- `RuleTarget` gains `Operation`: the action, the context, the destination and the output choice.
  - **Action:** what the call does, named by the provider's adapter from the method and path, for example
    read jobs, plan, deploy, stop, scale, exec, read logs, read or write variables. A path that the adapter
    does not know is an action of its own: its method and its path without the query. It is shown as unclassified.
  - **Context:** agent, target, namespace, region, project, repository and the resource that the call names,
    such as the job. An action on all jobs of a namespace has no job in its context. Allocations,
    evaluations and deployments have IDs that change each time, so their context is the namespace, and the
    page says "in any job of this namespace". **[call]**
  - Arguments are never part of it: body, headers, query values, polling position, IDs.
  - The adapter returns the action and context beside the effects. Each provider supplies only this; the rule engine
    does not know Nomad.
- A deployment and a direct registration of the same job are one action. A rule covers its log only if the
  reviewed deployment had one.
- One approval still commits to the exact bytes. Only a rule covers the type.
- The rule's slot is the agent, target, project, repository, action and context. A changed
  destination, credential or launcher policy marks the rule for review, as for other kinds. Today
  such a Nomad rule silently stops matching.
- **Review and enable** on such a rule reads the current destination, shows what changed and saves
  a new version with the passkey. Today an edit keeps the old destination, so the next call marks
  the rule again. This is fixed for every kind that names an exact destination.
- Same options as every rule: until removed or an end date, pause, edit, versions, history. There is no
  use counter, and no cap per grant, since each use is one call. **[call]**
- Every operation can have a rule. The review page says in words what the rule will allow, such as
  "build-agent can deploy any version of job web in namespace default". It warns in red for writes, deletes,
  exec, logs and unclassified calls. A deploy rule says that the agent can change everything in the
  job: image, commands, mounts and privileges. An exec rule says that the agent can run any command.
- A new launch, session or reason does not matter, as today.
- Rules already in `proxy_rules` are not converted. They last at most 24 hours. The migration runs
  with the broker stopped: it drops the table and empties `proxy_operations`. No operation can
  survive a restart anyway, and the audit log keeps their history. The upgrade notes say so.
- Rules for all kinds lose the fixed one-hour cap per grant. Fifteen minutes stays the default, and
  the page warns above an hour. A limit that the operator set on a secret still applies: that is the
  owner's own choice.

### Asking ahead

An agent that knows what its task needs can check and ask before it starts, while the owner is there
(owner's idea). It then does not stop in the middle of the night.

- **Permissions, not calls.** What is asked ahead is a type of permission, in the same terms as a rule: push to a
  repository, deploy a job in a namespace, SSH as a user on a target, methods under an API path.
  `Access` gains `Permission` for operations. The other kinds can already be requested ahead.
- **Check.** `POST /v1/permissions/check` takes a list and how long each is needed. For each it answers
  allowed until a time, waiting for the owner, needs approval, or impossible with the reason. A permission that ends
  before the asked time counts as needing approval. It only reads: no notification, no place in the
  limits, no reserved access. An agent learns only about itself.
- **Request.** `POST /v1/permissions/request` takes the same list and requests what is missing. Each is an ordinary
  request with its own row, decision and History entry. They share a set ID, ring the owner once, and take one place in the limits.
  At most 20 in a set. **[call]**
- **The owner's page** lists the set. Each entry has its own warning, duration, and approve, always approve or leave out. One
  passkey approves the chosen ones, and commits to exactly those. What is left out is denied. **[call]**
- Approving a permission for operations for a time makes an ordinary rule with that end date. "Always" makes one without. A live
  operation gets the same three choices: once, for a time, always.
- **A permission asked ahead has no "once".** Once means one exact call: the owner sees its bytes, and the approval is
  bound to them and is used up by it. Ahead of time there are no bytes. "The next call of this type" would look as narrow
  as that and be as wide as a rule, since the agent would choose the bytes after the approval. It would also be used up by the
  first call, also one that fails, and the agent would stop again at night. For one use, the owner sets a
  short time, or denies the request and approves the call when it is made.
- **CLI.** `warden check` and `warden request` take the same words, or a JSON file with the list. `check` exits 0 only if all
  is allowed for the asked time. `warden prime` tells agents to do this at the start of long work.
- A set waits like any request and also ends when nobody listens.
- A permission can still end or be revoked before it is used. The check is a snapshot, and says so.
- `docs/design/advance-approval.md` proposed something narrower with fixed caps. It is removed.

### Limits

- The order is: find the rule's slot (database only), charge the rule's daily number, then read the
  destination from the secret backend. If the destination changed, the charge stays, the rule is
  marked for review, and the call becomes an ordinary request with its own place.
- A call with no rule takes a place among new requests, before the backend is read, as now.
- A call that a rule approves takes none. It counts against a daily number per rule, set by
  `WARDEN_PROXY_MAX_CALLS_PER_DAY` (10,000), as calls under an API grant do. At the limit the call
  is refused and the owner is told once.

### From refusing to informing

| Today | Then |
|---|---|
| The agent gets only the HTTP status for anything outside a fixed list, such as variables or node lists | The owner chooses on the page: **Filtered** (default) or **Full response**, with a warning that it can hold secrets. Full is saved with the rule. The broker's own token is still removed, and size limits stay |
| Reading one periodic, parameterized or multiregion job fails | Works with Full response |
| Multiregion jobs are refused | Accepted; the page names every region |
| Deployments only in namespace `default` and region `global` | Any namespace and region |
| Periodic and parameterized jobs cannot use a deployment | They can; the page says that later runs start without approval. Nomad returns no evaluation for them, so an accepted registration is the end |
| During a deployment, any other call is refused | It becomes a request of its own |

The output choice is not part of the operation envelope, which the launcher already holds. The
passkey challenge commits to the operation digest and the choice together, and the ledger row
stores the choice. The broker applies it at dispatch. For a deployment, one choice covers the plan, the
registration and its reads, and the page says so. Response headers stay the six passed today.

These stay refused, because warden could not say truthfully what it approves or could not enforce it:
duplicate or conflicting routing fields, encoded path aliases, credentials in the request, unknown
transports. Technical limits stay and are shown: 1 MiB, 120 seconds of token life, five minutes to
send.

### Compatibility

- A 0.35 CLI keeps working against the new broker for all it can do today. It gives up after 11 minutes,
  and the broker then cancels the request two minutes later. The deployment changes need
  the new CLI, which has the same limits built in: namespace, region, periodic jobs, and separate
  calls during a deployment. The new CLI says that it knows separate calls. For an older one the
  broker refuses such a call before the owner is notified, as today.
- An older CLI cannot parse the new kind in `GET /v1/requests`. The list includes operations only when the
  client says that it knows them, by a query parameter, as `accepts_partial` does.
- One new PostgreSQL migration, applied by hand like the others. It is edited across these pull
  requests until a release contains it.

## Security

- Unchanged: exact-byte binding, single use, live launch checks, short-lived token, audit before
  dispatch, revocation, no request bytes at rest.
- Riskier, by the owner's decision: a request can be approved 30 minutes after it was made; a rule covers calls that the owner never
  saw, such as a deployment with another image, and a forgotten one does so without end,
  and a full response can give the agent secrets. The controls are the warnings, end dates, pause,
  History and the daily limit. `docs/threat-model.md` and `docs/security-assessment.md` say so.

## Work

Each is one pull request, in order. There is no release until all are merged: after the second,
Nomad calls ask every time until the third lands.

1. `warden-49bn.6` How long a request waits, for the existing kinds.
2. `warden-49bn.1` Requests, Pending, page, History, Access, the wait and lease for operations, the pending limit and the migration. Delete the
   operation page and the old rule engine.
3. `warden-49bn.2` Operations in the ordinary rules, Review and enable, no one-hour cap.
4. `warden-49bn.3` The daily number per rule, and releasing finished reviews.
5. `warden-49bn.4` Say why "Always approve…" is missing.
6. `warden-49bn.5` From refusing to informing, broker and CLI.
7. `warden-49bn.17` Asking ahead.

The removal of other opinionated limits (owner's decision) is in the epic's other beads, from an inventory of the code.

Then one release and the broker upgrade, after 0.36.0.

## Verification

- Contract tests that run over every kind of request: it appears in Pending and History, its link can be
  replaced, it can be denied, expired and cancelled, and a rule can be saved, paused and removed.
- Races: approve against close, deny, expiry and restart; two dispatches of one approval.
- A request survives a short network loss and a broker restart, and ends two minutes after its client is killed.
- A rule approves the same action with other arguments, and not another action, job, namespace or repository.
- A rule-approved call takes no place among new requests.
- Nothing from a query, header or body is in the database, logs or audit log.
- Screenshots at the usual sizes, light and dark. The stock Nomad client against a disposable cluster.

## Left to the builder

Names, module layout, exact wording within `docs/design-language.md`, SQL shape.
