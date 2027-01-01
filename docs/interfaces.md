# External interfaces

The broker uses the Cloudflare v4 API over HTTPS for token management and approved calls. R2 object requests use the account's S3 endpoint. See [Cloudflare](cloudflare.md).

The [native controller protocol](native-controller.md) adds authenticated
classification, session operations, revocation and generation closure to
the private agent listener. The broker may contact GitHub's API and Git
HTTPS endpoints, a configured API origin, a pinned SSH target or the
[configured Nomad endpoint](native-controller.md#nomad) over mutual TLS.
A [health operation](agent-usage.md#nomad-workload-counts) uses the existing
agent API grant routes. The broker performs a Nomad login followed by a
jobs listing and returns only job names, states and counts.

The optional [GitHub rules file](github-app.md#file-managed-approvals) is
operator input. The web interface shows the proposed permissions for review.

The web approval interface supports [installation-wide GitHub rules](github-app.md#installation-rules).
The existing token endpoint can issue a narrow grant under those rules.

[Device authentication](agent-protocol.md#trusted-device-authentication)
adds a Serve capability on the agent listener and two operator audit events,
`device_added` and `device_read_approved`. The owner listener is unchanged.

Everything warden accepts from, or sends to, the outside, and where each one is
specified. Interfaces with a reference of their own are linked, not repeated.

## What warden accepts

| Interface | Who uses it | Reference |
|---|---|---|
| Launch registration and closure | Enrolled device or signed launcher | [Launcher protocol](agent-protocol.md#trusted-launcher-registration) |
| `Authorization: WardenLaunch` on [the routes of an agent's launch](agent-protocol.md#launch-routes), `POST /v1/launch/renew` among them | From launch protocol 3 on, the credential of that launch, in place of the enrolled launcher and for this generation only. For a launch of a trusted device, with the capability that Serve sets too, but for closing the launch and giving up a call | [The credential of an agent's launch](agent-protocol.md#the-credential-of-an-agents-launch) |
| `POST /v1/launch/{register,close}` on the agent API | Trusted apps with the role `launcher`: they register a launch of an enrolled project, which answers with the places that the project may reach and who signs its commits, and close their own. 429 beyond [the limits](launchers.md#registering), such as 2 registrations of an app at once | [Launches of a trusted app](agent-protocol.md#launches-of-a-trusted-app) |
| `POST /v1/launch/{renew,close}` on the agent API | The credential of a trusted app's launch: it renews the lease and closes that launch | [Launches of a trusted app](agent-protocol.md#launches-of-a-trusted-app) |
| `POST /v1/launch/describe` on the agent API | The credential of a trusted app's launch: the exact bytes of a GitHub call, at most 2 MiB. Answers with what the call does and the permissions it needs. Stores nothing and asks nobody | [Describing a call](agent-protocol.md#describing-a-call) |
| `POST /v1/launch/create` on the agent API | The credential of a trusted app's launch: such a description, at most 64 KiB. Stores a request and notifies the owner once, or refuses what the project is not enrolled for. With `"without_rule":"refuse"` it refuses what no rule of the owner approves, and notifies nobody. The owner can [approve it](launchers.md#deciding-a-call). 409 for a nonce that names another call, or one that was decided. 429 beyond [the limits](launchers.md#asking-for-a-call), such as 8 waiting calls of the launch or 128 new ones of the app in a minute | [Asking for a call](launchers.md#asking-for-a-call) |
| `POST /v1/launch/check` on the agent API | Trusted apps with the role `launcher`: 1 to 20 calls in a project, at most 64 KiB. Answers for each whether a rule would approve it now, with the ID of the rule, or `no_rule` or `not_enrolled`. Asks nobody, stores nothing of the calls and promises nothing. 403 for a project that is not enrolled for the app, 429 beyond its lookups or 2 checks at once | [Calls that never ask you](launchers.md#calls-that-never-ask-you) |
| `GET /v1/launch/{rules,requests}` on the agent API | Trusted apps with the role `launcher`: the rules that the owner saved for the app's calls, and its requests, at most 100 in one answer. Read only. No query, header, body, command or commit. 404 for a `before` that is no request of the app, 429 beyond 2 at once | [Reading rules and requests back](launchers.md#reading-rules-and-requests-back) |
| `POST /v1/launch/rules/{id}/{pause,remove}` on the agent API | Trusted apps with the role `launcher`, for a rule of the app's own calls that is enabled. `{}` in, `204` out. Only ends access: nothing resumes, edits or adds a rule. 409 for the removal of one that is paused or needs review, which only the owner removes. 404 for any other rule, 429 beyond 2 at once | [A launcher stops its own rule](launchers.md#a-launcher-stops-its-own-rule) |
| `POST /v1/launch/{status,cancel}` on the agent API | The credential of a trusted app's launch: where a call that this launch asked for stands, after at most 30 seconds, and withdrawing it. 404 for any other call, 429 beyond 4 waiting status calls of the launch or 16 of the app | [Watching and withdrawing a call](launchers.md#watching-and-withdrawing-a-call) |
| `POST /v1/launch/use/{operation}` on the agent API | The credential of a trusted app's launch: the exact bytes of a call that the owner approved, at most 2 MiB, or 16 MiB for a git fetch or push and 256 KiB for a commit. Sends the call once, with a credential that the app never gets, runs the one command over SSH or signs the one commit, and answers with what GitHub or the service answered, with the output of the command or with the `signature`, the ID of the signed `commit` and the `public_key`, for a git fetch or push as a stream that breaks off with an error if it is cut. 400 for other bytes, 409 for an approval that was used, 429 beyond the limit of the app, such as 60 calls of GitHub in an hour, 502 `not_sent` or `uncertain`, of which the second must never be sent again, unless it was a commit to sign | [Using a call](launchers.md#using-a-call) |
| `POST /v1/launch/{create,status,cancel,use}` | Enrolled launcher for this generation | [Launcher operations](agent-protocol.md#launcher-operations) |
| `GET /v1/launch/stream/{digest}` over WebSocket | Enrolled launcher for this generation | [Launcher streams](agent-protocol.md#launcher-streams) |
| `POST /v1/launch/deploy` | Enrolled launcher for this generation | [Approved deployments](proxy-operation.md#approved-deployments) |
| Agent API (HTTPS, through Serve), including `GET /v1/offers` (what an agent may request, with the default and extra GitHub permissions), `GET /v1/offers/repository/{owner}/{name}` (account-specific GitHub permissions and whether GitHub tokens, commit signing and releases work for one repository), the release steps `POST /v1/release/{tag,manifest,publish}`, `POST /v1/permissions/check` (what the agent is allowed now) and `POST /v1/permissions/request` (ask for several permissions at once). `POST /v1/requests` also takes a request to [trust an app](trusted-apps.md), and one for [the next releases of a repository](agent-protocol.md#post-v1requests), of which no grant comes but a rule | Agents | [Agent protocol](agent-protocol.md), a complete specification with test vectors |
| `GET /v1/apps/self` on the agent API | Trusted apps | [Calling warden](trusted-apps.md#calling-warden) |
| `POST /v1/approver/enrolments`, `POST /v1/approver/enrolments/{id}/reveal`, `GET /v1/approver/enrolments/{id}`, `GET /v1/approver/devices`, `POST /v1/approver/devices/{id}/remove` on the agent API | Trusted apps with the role `approval_screen`: they carry the enrolment of an approver device, and list and remove those that they enrolled | [Enrolling](approver-devices.md#enrolling) |
| `GET /v1/approver/requests/{id}/display` on the agent API | Trusted apps with the role `approval_screen`: what an approver device shows of a waiting request, and the signed statement of what may be chosen | [Getting a statement](approver-devices.md#getting-a-statement) |
| `POST /v1/approver/challenges` on the agent API | Trusted apps with the role `approval_screen`: the challenge that an approver device they enrolled signs over, for what the owner chose | [Getting a challenge](approver-devices.md#getting-a-challenge) |
| `POST /v1/approver/decisions` on the agent API | Trusted apps with the role `approval_screen`: they carry the decision that an approver device signed, and get the signed outcome | [Sending a decision](approver-devices.md#sending-a-decision) |
| `POST /v1/approver/requests/{id}/deny` on the agent API | Trusted apps with the role `approval_screen`: deny a waiting request | [Denying](approver-devices.md#denying) |
| `GET /v1/approver/asks` on the agent API | Trusted apps with the role `approval_screen`: a stream (`text/event-stream`) of the calls of the app's own launches that wait for the owner, each with its signed statement, and of how each ended. 429 beyond 2 streams of the app | [The stream of asks](approver-devices.md#the-stream-of-asks) |
| `POST /v1/approver/asks/{request}/ack` on the agent API | Trusted apps with the role `approval_screen`: that they have an event of that stream. Decides nothing. 404 for a request that is not of the app's own launches | [Acknowledging](approver-devices.md#acknowledging) |
| SSH relay (SSH, through a Serve TCP forward) | Agents | [Below](#ssh-relay), and [using a relay grant](agent-protocol.md#relay-grants-kindrelay) |
| Approval UI (HTTPS, through Serve) | The owner's browser | [Below](#approval-ui) |
| `warden-server` commands | The operator | [Server commands](configuration.md#server-commands) |
| `warden` commands | Agents and people on the agent's machine | [CLI commands](configuration.md#cli-commands), [exit codes](agent-usage.md#exit-codes) |
| Server settings | The operator | [Environment variables](configuration.md#server-environment-variables), [secrets in files](configuration.md#secrets-in-files) |
| Git's signing program (`warden -Y sign -n git -f <key> [-U] <file>`, writing `<file>.sig`) | Git on the agent's machine | [Signing commits](agent-usage.md#signing-commits) |
| Git's credential helper (`warden git-credential get`, with git's `key=value` lines on stdin and the token on stdout) | Git on the agent's machine | [GitHub tokens](agent-usage.md#github-tokens) |
| CLI settings and files | The agent's machine | [CLI environment and files](configuration.md#cli-environment-and-files) |
| 1Password items | The owner, in the vault | [1Password items](1password-items.md) |
| Local policy and secret files, with `WARDEN_SECRET_BACKEND=local` | Whoever can write them on the host | [Local files](local-backend.md) |

## What warden calls

| Interface | Why | What it sends | Reference |
|---|---|---|---|
| 1Password Connect API | Bound credential fields. In `warden-server doctor` also the titles and tags of the vault's items, to find an AWS access key that is no longer used | Read-only requests by vault and item ID, and in doctor one for the vault's list of items | [Credential catalog](postgres.md) |
| Home Assistant webhook, ntfy | Notifications | The agent, the access, its sensitive GitHub permissions, a stated session label, a shortened goal, a link. When a rule approves a release: the agent, the repository, the tag, the short commit, the releases left and a link | [Notifications](notifications.md) |
| `api.github.com` | Minting GitHub tokens, and asking whether the installation covers a repository an agent names (the answer is kept for 5 minutes) | A JWT signed with the App's key, as a bearer, in a `GET` of the App and installation (read live at discovery and at each approval step), and in a `POST` to the installation's access tokens with at most the grant's permissions (the set the mint names, or all of the grant that the installation still holds), or with `metadata: read` only for that one repository, whose token is dropped unused | [GitHub tokens](github-app.md) |
| `api.github.com` | Published GitHub App permissions and installation token levels | Anonymous GET of two fixed GitHub repository contents paths, with no App or installation credential | [Permission discovery](github-app.md#sensitive-permissions) |
| `api.github.com` | Only when the operator runs `warden-server doctor --check-github`: whether GitHub accepts the Apps, what their installations cover, and each release repository's signers file and tag rulesets | `GET` requests with a JWT signed with each App's key, then with an installation token that only reads: `metadata: read` for the agents' App, and `contents: read`, `metadata: read` for the one repository for the release App. A `POST` makes each token and a `DELETE` revokes it after use. | [Checking a setup](configuration.md#checking-a-setup) |
| `api.github.com`, `uploads.github.com` | When an agent asks for the next releases of a repository: whether the release App is installed on it. [Releases](agent-usage.md#releases) that the owner or a rule approved: reading the commit, the tag, the changelog and the draft, creating the tag, attaching the manifest and publishing the draft | A JWT signed with the release App's key, then calls with the installation token it got (`contents: write`, `metadata: read`, for the one repository). No call sends a token to the agent. | [The release App](github-app.md#the-release-app) |
| API origins | Proxied calls | The agent's call, with the secret in the policy's header | [HTTP proxy mode](design.md#83-http-proxy-mode-secret-injection) |
| The [issuer](1password-items.md#issuer)'s URL | Only when the operator runs `warden-server doctor` and there is an issuer: whether its two public files are published and list its key | Two anonymous `GET` requests. No redirect is followed | [Checking a setup](configuration.md#checking-a-setup) |
| `api.tailscale.com` | Only with a [Tailscale target](1password-items.md#tailscale-target): what its parent identity may give a call, at the start, every ten minutes, a minute after a read that failed, and in `warden-server doctor`. Also for each approved call, and at the start, every ten minutes, and again after a deletion or a list of them that failed, to delete the identities that calls left | A pass that warden's issuer signed, for a token of the parent identity, then a `GET` of that identity with the token. For a call: the identity that it is made with, a pass for its token, the call itself, and the deletion. For what is left: the list of the tailnet's keys, and deletions. No redirect is followed | [Tailscale target](1password-items.md#tailscale-target), [How a call is sent](proxy-operation.md#how-a-call-to-tailscale-is-sent) |
| `sts.<region>.amazonaws.com`, port 443 | Only with an [AWS target](1password-items.md#aws-target): the login for each operation of a [native controller](native-controller.md#aws) and for each approved [call of a launch](proxy-operation.md#aws-calls), and in `warden-server doctor` | A pass that warden's issuer signed, the role, the names of the session and its session policy, without a signature. In doctor then a signed `GetCallerIdentity`. No redirect is followed | [AWS](aws.md) |
| `<service>.<region>.amazonaws.com`, port 443 | Only with an AWS target that has a `service`: each approved operation of a native controller, in the first of the target's regions | The controller's request, signed with the credential of its 15-minute session. No redirect is followed | [Native controllers](native-controller.md#aws) |
| The host of a service under `amazonaws.com` that warden knows, port 443 | Only with an [AWS target](1password-items.md#aws-target): each approved call of a launch, in one of the target's regions or to a global service | The request that the owner approved, signed with the credential of its 15-minute session, or unsigned if AWS takes the operation so. No redirect is followed | [AWS calls](proxy-operation.md#aws-calls) |
| Relay targets | Relayed sessions | An SSH login with the item's credential | [SSH relay mode](design.md#82-ssh-relay-mode) |
| Certificate targets | Nothing: the agent's `ssh` connects, and warden never does | A certificate, presented by the agent | [SSH targets](ssh-targets.md) |
| OpenSSH tools on the agent's machine | The CLI runs `ssh` and `ssh-agent`, and talks to `ssh-agent` sockets | Keys, and data to sign | [One-time setup](agent-usage.md#one-time-setup) |
| Trusted macOS launcher | Enrolled executable under `sandbox-exec`, private loopback TLS, device or key authentication | Checkout labels, launch IDs, operation bytes and approved responses. For a tailnet and for AWS also a placeholder key in the tool's environment. For a tailnet it is also the answer to a request for an OAuth token, which the launcher gives itself | [Standalone launcher](agent-usage.md#standalone-launcher), [Tailscale's API](agent-usage.md#tailscales-api), [AWS](aws.md#use-the-aws-cli) |
| Nomad deployment | Isolated stock Nomad CLI commands in one authenticated launch | Captured plan and registration, constrained monitor reads and optional task logs | [Deployment](agent-usage.md#nomad-deployment) |
| Nomad logs and exec | Authenticated WebSocket upgrade and bounded frames over TLS | Approved log output or bidirectional exec messages | [Launcher streams](agent-protocol.md#launcher-streams) |
| Optional macOS controller | Anonymous Unix socket on stdin, kernel peer credentials and `/bin/ps` for the parent executable path | Session, generation, project and optional exact HTTP request | [Controller channel](agent-protocol.md#controller-channel) |
| macOS system tools | `warden doctor --proxy` starts `/usr/bin/curl` under `/usr/bin/sandbox-exec` and uses `/usr/sbin/lsof` to inspect established sockets | Loopback HTTPS requests, temporary public CA certificates, process IDs, descriptors and socket endpoints | [Agent checks](agent-usage.md#either-way) |
| `git` on the agent's machine | `warden setup github` runs `git config` to set the credential helper, globally or with `--local` for one repository, and `warden doctor` reads it. Git runs `warden git-credential` for `https://github.com`. | Settings, and git's credential lines | [GitHub tokens](agent-usage.md#github-tokens) |
| `git` and `ssh-keygen` on the agent's machine | `warden setup git` runs `git config`, also to undo it and to record in `[warden "<setting>"]` sections what it replaced. Git runs `warden` as its signing program, which sends every `-Y` operation except signing on to `ssh-keygen` as it is. | Settings, and what git asked to verify | [Signing commits](agent-usage.md#signing-commits) |
| Claude Code on the agent's machine | `warden setup claude` runs `claude plugin` to add this repository's marketplace, pinned to the CLI's release tag, and to install and update the `warden` plugin. It first reads `claude plugin marketplace list --json`: a marketplace from another tag or git repository is removed first, and one that is a local folder is left as it is, unless given `--github`. Before a removal it reads `claude plugin list --json`, to turn a plugin that was off back off. Homebrew installs the same marketplace with the CLI, for an account to load from there instead. The plugin's hooks run `warden hook session-start` and `warden hook check`, which read Claude Code's hook event as JSON on standard input and answer on standard output. | Plugin commands; hook events and answers | [The Claude Code plugin](agent-usage.md#the-claude-code-plugin) |

## What warden writes

| Output | Format | Reference |
|---|---|---|
| Audit log | One JSON object per line, in a hash chain: `{"seq","ts","prev","event","hash"}`. `event` has a `type`. The types are in [`audit/event.rs`](../crates/broker/src/audit/event.rs). For a GitHub token, `approved` holds `permissions` and `repository_ids` (granted), and `asked_permissions` and `asked_repository_ids`: they differ when the owner left something out. For an API grant approved with a passkey it holds `methods` (granted) and `asked_methods`. | [Audit log](design.md#11-audit-log), `warden-server audit verify` |
| `~/.local/bin/gh` and `github-token.json` | `warden setup github` writes a `gh` wrapper. Key and bearer logins cache tokens by repository and permission set in the state directory (0600). Devices use broker memory. | [GitHub tokens](agent-usage.md#github-tokens) |
| `.well-known/openid-configuration` and `.well-known/jwks.json` | `warden-server issuer files <dir>` writes both under `<dir>` (0644): the [OpenID Connect discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) document and the public keys as a JSON Web Key Set. Nothing in them is secret. | [Publish the issuer's files](deployment.md#publish-the-issuers-files) |
| Standard output | Logs (`RUST_LOG`), and each audit entry again under the target `audit` | [Server data](configuration.md#server-data) |
| PostgreSQL | Internal state, the audit log and credential metadata, in the deployment that `WARDEN_DEPLOYMENT` names | [Migration and backup](postgres.md) |

## Approval UI

On the approval listener (`WARDEN_APPROVAL_LISTEN`). The caller must be the owner
(`Tailscale-User-Login` equal to `WARDEN_OWNER_LOGIN`) on every route, or the
answer is `403 {"error":"forbidden"}`. Each `POST` must also carry the exact
`Origin` of `WARDEN_PUBLIC_URL` (otherwise 403) and
`Content-Type: application/json` (otherwise 415), with a body of at most 64 KiB.
A request that came through Tailscale Funnel gets `401` before any of this.
Every response has a strict Content-Security-Policy, `Referrer-Policy: no-referrer`,
`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

These routes serve warden's own pages. They are listed for review, and are not a
stable API for other clients. The code is in
[`approval/mod.rs`](../crates/broker/src/approval/mod.rs).

| Route | Body | What it does |
|---|---|---|
| `GET /approve/{token}` | | The approval page for a pending request. With `?trim=1&r=<repository id>&p=<name:level>`, `r` and `p` once for each item to keep, the page of that part of a GitHub token request. For an API request it is `?trim=1&m=<method>`, `m` once for each method to keep. 400 if those are malformed, name anything that was not asked for, or keep too little: no repository, no permission besides `metadata:read`, or no method. For a GitHub token request, 409 while a live grant of its agent cannot be read: the page then names the grant and can only deny. |
| `GET /approve/{token}/choose` | | The page to choose what to keep of a GitHub token or API request, a plain form that leads to the page above. Approves nothing. 400 if the request has nothing to choose from. |
| `POST /approve/{token}/begin` | `{"window","target","keep","releases"}`: the chosen window, and the destination digest the page showed. `releases` is optional and only for the next releases of a repository asked for ahead: how many of them, from 1 to 20, in place of the number asked for. `keep` is optional and only for a GitHub token or API request: `{"repositories","permissions"}`, the ids and the `name:level` entries to grant, or for an API request those two empty and `methods`, when that is less than was asked | Starts a passkey ceremony bound to the request and the duration the owner chose. An invalid duration outside `1m` through `365d` returns 400. A changed destination returns 409, and so does a `keep` other than the page's. One that names anything the request did not ask for, or keeps too little, returns 400, and so does `releases` for any other request. |
| `POST /approve/{token}/finish` | `{"ceremony","credential"}` | Verifies the assertion and makes the grant. Returns the confirmation message and the grant expiry as `not_after` (Unix seconds). For a permission asked for ahead it saves the rule and makes no grant, and returns the rule's end as `rule_ends`, `null` without one. For a [launcher operation](proxy-operation.md#a-call-is-a-request) the `target` is its full digest, the approval allows one use after checking the live launch and destination, and there is no `not_after`. So it is for [a call of a trusted app](launchers.md#deciding-a-call), for which the enrolment is checked too. |
| `POST /approve/{token}/deny` | `{}` | Denies the request. Takes no passkey. |
| `GET /pending` | | The pending requests, each with Approve… and Deny buttons. |
| `GET /pending/live?shown=<id>,<id>` | | The pending requests' ids and seconds left, as JSON, for Pending and an open approval page to refresh. For each id in the optional `shown` that no longer waits, `ended` has its `id`, a `title` that says how it ended, as History does, and a `text`, the whole line for the page, with the title in it unless its sentence says that already. 400 if one is malformed. Changes nothing. |
| `POST /pending/{id}/open` | `{}` | Gives a pending request a new approval link, returned as `{"link"}`; the old link stops working. Approves nothing. 404 if the request is no longer pending. |
| `POST /pending/{id}/deny` | `{}` | Denies a pending request, as `POST /approve/{token}/deny` does. Takes no passkey. 404 if the request is no longer pending. |
| `GET /grants` | | Access page with live grants, approved launcher operations, approved [calls of trusted apps](launchers.md#calls), automatic approval status and saved rules, including rules with no active grants. |
| `GET /grants/live` | | Live grants and approved launcher operations, as JSON, for the page to refresh. |
| `POST /grants/{id}/revoke` | `{}` | Revokes a grant. Takes no passkey. |
| `POST /requests/{id}/revoke` | `{}` | Revokes the [launcher operation](proxy-operation.md#a-call-is-a-request) approved by that request, with the steps a deployment has left, or the approved [call of a trusted app](launchers.md#deciding-a-call). Takes no passkey. 404 if none was approved, 409 if it is over already. |
| `POST /grants/{id}/renew` | `{}` | For an active commit signing or GitHub token grant: makes a request of its agent for the same length (for a GitHub grant, for the same repositories, noting a rename as `<new> (approved as <old>)`), and returns its approval link as `{"link"}`. If that agent already has a request of that kind waiting, gives that one a new link instead. Approves nothing and takes no passkey: the grant keeps working until the owner approves the renewal on its page. The owner can edit the duration there. 404 for any other grant, or one that has ended. |
| `GET /history` | | Up to 100 requests per page, with filters by agent (or a trusted app's name), repository, outcome and rule. Each request shows the decision and the grant's state, or how far a launcher operation went. |
| `GET /automatic`, `GET /automatic/review`, `GET /approve/{token}/automatic` | | Rule settings and the review of a new or edited rule, optionally with approval of the pending request. |
| `GET /automatic/github-permissions?owner=…` | One GitHub owner | Owner-only permission catalogue and revision. The picker sends the revision to review. See [native controllers](native-controller.md#inspect-github-permissions) for the separate, scoped controller endpoint. |
| `POST /automatic/begin`, `POST /automatic/finish` | Reviewed rule input and digest at begin, input and passkey assertion at finish | Bind a single-use passkey ceremony to the exact review and check it again before enabling any rule. |
| `POST /automatic/{id}/pause`, `POST /automatic/{id}/delete` | `{}` | Disable the rule and revoke its live grants. Owner identity and same-origin JSON are required. |
| `GET /apps` | | The [trusted apps](trusted-apps.md#seeing-and-removing-apps), with their keys and roles, removed ones too. |
| `POST /apps/{id}/remove`, `POST /apps/{id}/roles/{role}/remove` | `{}` | Removes a trusted app, or one of its roles. Takes no passkey. `404` if it is removed already. |
| `GET /devices` | | The [approver devices](approver-devices.md), removed ones too, with the rules that each saved and that still approve requests, and the field for the code of a new one. |
| `POST /devices/enrol/begin` | `{"code"}`: the check code, as the owner typed it | Finds the enrolment that has the code and starts a passkey ceremony bound to it and its key. Returns the app's name as `app` and its `label` for the approver device. 400 for what cannot be a code, 404 if no enrolment has it, 409 if two have it or the app lost its role, 429 after too many wrong codes. |
| `POST /devices/enrol/finish` | `{"ceremony","credential"}` | Verifies the assertion and trusts the key. 409 if the enrolment is over, the app lost its role or the key was enrolled before. |
| `POST /devices/{id}/remove` | `{}` | Removes an approver device. Takes no passkey. `404` if it is removed already. |
| `GET /automatic/{id}/versions/{revision}` | | The historical scope and duration of that rule version. |
| `GET /enroll` | | The page for enrolling a passkey. |
| `POST /enroll/begin` | `{"code","label"}` | Spends an enrollment code and starts registration. |
| `POST /enroll/finish` | `{"ceremony","credential"}` | Stores the passkey. |
| `GET /static/warden.js`, `GET /static/warden.css` | | The only script and stylesheet. |
| Any other path | | A 404 page. |

A ceremony must be finished within 120 seconds and works once. A request keeps its 4
newest, and opening it from the pending page drops them all. Enrollment has room for
8 at a time, and approvals as a whole for 1024 (429 beyond those).

## SSH relay

On the relay listener (`WARDEN_RELAY_LISTEN`), when `WARDEN_RELAY_PUBLIC_ADDR` is
set. The code is in [`relay/`](../crates/broker/src/relay/mod.rs), and the
[design](design.md#82-ssh-relay-mode) has the reasoning.

| Part | What it accepts |
|---|---|
| Identification | Banner `SSH-2.0-warden`. Host key: Ed25519, announced in each relay grant and pinned by the client. |
| Login | User name: the **target name**. Public key only: the key bound into an approved request whose grant is active. At most 3 attempts and 10 s. Everything else is refused in the same way. |
| Channels | One session channel per connection. |
| Before the session starts | `pty-req`, `env` (`LANG`, `LC_*`, `TERM`; at most 16 variables, values up to 256 bytes), `window-change`, `signal`. At most 32 messages or 64 KiB, and 30 s from login to start. |
| Session | `shell`, or `exec`. |
| Refused, with a message on stderr | Port forwarding (both ways), agent forwarding, X11, subsystems such as `sftp`, a second session. |
| Failure | Exit status 255, with a message starting `warden relay:`. The audit log holds the reason. |
| Limits | 4 sessions per grant and 16 overall (`WARDEN_RELAY_MAX_SESSIONS`); 10 connections logging in at once, 5 per address, [paced](design.md#82-ssh-relay-mode) if they do not log in, with 40 more waiting for their turn, 20 per address; 15 minutes without bytes; [flow control](design.md#82-ssh-relay-mode) on data no one reads. |
| End | The grant's end or revocation, the limits above, or a broker that cannot read grant state. |

## Stability

warden uses semantic versioning for the whole workspace. These are the public
interfaces: the agent protocol (which has its own name and version,
`warden-request-v1`), both command lines with their exit codes, the settings, the
1Password item conventions and the audit log's format. A breaking change to them
is recorded in the [changelog](../CHANGELOG.md). Before 1.0, it may come with a
minor version.
