# Security assurance case

The Cloudflare broker tests exercise zone isolation, replay rejection and deferred revocation. These tests use a scripted HTTPS upstream and do not establish service compatibility. See [Cloudflare](cloudflare.md).

**2026-12-25, the audit log in PostgreSQL.** R7 and "Audit before action" below
follow it: a change that gives access is committed with its entries, and one that
ends access does not wait for the log. The
[security assessment](security-assessment.md) has the risks that moved.

[Launcher request tests](../crates/broker/tests/it/native/nomad/exchange/launch/requests.rs)
check that nothing of a query, a header or a body is stored except the ID of the job that a
registration or a plan names, that one decision wins against a closure, denial, expiry or
cancellation at the same time, and that an approval is sent once.
[Launcher time tests](../crates/broker/tests/it/native/nomad/exchange/launch/times.rs)
check that an approval ends after five minutes, and with its launch, its lease or its agent.

[Rule tests](../crates/broker/tests/it/native/nomad/exchange/launch/rules.rs) check that a rule
approves its type of call and asks for any other, that a changed destination or launcher policy
stops it, that removing it ends a running call, and that it stores no query value or body.

[Deployment tests](../crates/broker/tests/it/native/nomad/exchange/launch/deploy.rs)
exercise passkey approval, mismatched plans, index enforcement, one-use
registration, result-linked reads, exact revision filtering for cleanup,
separate deletion approval and revocation.

For a [call to Tailscale](threat-model.md#calls-to-tailscale), the claim is that it is sent with no more than
the owner was shown, and that no identity made for it is left unnoticed. The tests run against a fake of
Tailscale's API, not the service.
[Call tests](../crates/broker/tests/it/tailscale/launch.rs) check that the call has a token of its own with
exactly its scopes and tags, that the parent's token is never used for it, that a call beyond the ceiling
or with a URL that could not be sent exactly is refused before a request exists, and that an answer that repeats
the token or cannot be passed on whole is withheld.
[Failure tests](../crates/broker/tests/it/tailscale/endings.rs) check that a refusal before the call is recorded
as never sent, that a revocation and a caller timeout still delete the identity, that one that cannot be
recorded gets no token, that a refused deletion is tried again when Tailscale allows it, and that History says when a
token may still work. [Sweep tests](../crates/broker/tests/it/tailscale/sweep.rs) stop a broker before it knows of
the identity and before it deletes it, and check that the next one deletes it. They also check that the identity of
a call under way is left, and one that is not warden's never deleted.
[Rule tests](../crates/broker/tests/it/tailscale/rules.rs) check that a rule covers one device or one lifetime
of a key and no other, and stops when the parent identity changes.

[Launcher integration tests](../crates/broker/tests/it/launch.rs) cover
signed registration, rejected identity substitutions, expiry, closure
and an outstanding audit claim. They do not establish host isolation.
[Device launcher tests](../crates/broker/tests/it/native/nomad/exchange/launch/device.rs)
check Serve authentication, explicit policy, revocation and separation
of device-wide saved decisions from signed agents.
[Signed operation tests](../crates/broker/tests/it/native/nomad/exchange/launch.rs)
join the agent and owner listeners with a software passkey, disposable
PostgreSQL and a local TLS upstream. They check substitutions, policy
replacement, cancellation, replay and response projection.
[Stream tests](../crates/broker/tests/it/native/nomad/exchange/launch/streaming.rs)
exercise the HTTP upgrade through the real listener, the first message
digest, transport selection and shutdown with an upgraded socket. A
two-way exec test bridges a launcher input frame to a local TLS WebSocket
and checks the result and completion signal.

For [native controllers](native-controller.md), separate credentials,
tables and routes keep authorizations out of the agent grant pool.
[Authentication tests](../crates/broker/tests/it/delegate_auth.rs) cover the
two principal types. [Operation tests](../crates/broker/tests/it/native.rs)
exercise concurrent consumption, expiry, revocation and recovery against
the broker. The controller must separately demonstrate local caller identity.
[Nomad tests](../crates/broker/tests/it/native/nomad.rs) exercise the Connect
item, client TLS authentication, exact target and operation, one-use dispatch
and the restricted response. The same tests cover filtered health reads,
one-time decisions, recurring rules, expiry, changed policy names and
rejection of raw controller calls on a health target.
[Management identity tests](../crates/broker/tests/it/native/nomad/management.rs)
check agent and controller exclusion, rejection of shared Nomad keys,
audiences and auth method names, and client lookups after a credential
rotation reuses a management signer for TLS.
[Exchange tests](../crates/broker/tests/it/native/nomad/exchange.rs)
use a software passkey and a mutual TLS server to exercise local management
token constraints and limited response disclosure.
[Job lifecycle tests](../crates/broker/tests/it/native/nomad/exchange/disclosure.rs)
exercise filtered plan, run, status, monitoring and stop results, including
oversized data, malformed metadata and a reflected management token.
[Allocation stream tests](../crates/broker/tests/it/native/nomad/exchange/streams.rs)
cover mutual TLS, an exec upgrade, input permissions, output limits
and a credential split across JSON log records.
The operator remains responsible for the
template and the scope of its ACL.

For a [file-managed installation](github-app.md#file-managed-approvals), a
passkey approves the ceiling. Migration 0016 records reductions. The
[integration tests](../crates/broker/tests/it/github_token/automatic/file.rs)
cover concurrent cuts, rollback, malformed files and grant revocation.

For R3, the operator may allow all live read and write requests. Admin
requires an explicit extra. The [catalogue tests](../crates/broker/tests/it/native/catalogue.rs)
cover the boundary between live permissions and controller scope.
The passkey holder can delegate current and future permissions to one agent
for an entire installation. [Installation rules](github-app.md#installation-rules)
still require live repository and permission checks before issuance.

Device authentication depends on isolated Serve ingress. The
[identity tests](../crates/broker/tests/it/identity.rs) cover malformed and
mismatched claims and revocation. [Proxy tests](../crates/broker/tests/it/proxy.rs)
check the exact GET restriction. The tests simulate Serve and cannot establish
the deployment's ingress isolation.

[Device token tests](../crates/broker/tests/it/github_token/device.rs) check
that concurrent requests can share one audited mint without crossing
repository, permission or grant boundaries. Revocation and missing App
configuration prevent reuse.

This page argues why warden meets its security requirements, and points at the
code that does the work so that you can check. It does not repeat the
[threat model](threat-model.md), which says what warden protects, who it trusts
and which risks are accepted, or the [design](design.md), which says how it
works. The [security assessment](security-assessment.md) ranks what is most
likely to go wrong and lists what this review found.

This is the project's own argument. Nobody independent has reviewed it, and a
page like this one can be wrong. Each pointer below was checked against the code
of the `main` branch on 2026-11-01. Links go to files, and name the function or
constant to look for, because line numbers go stale.

Contents:

1. [Security requirements](#1-security-requirements)
2. [Trust boundaries](#2-trust-boundaries)
3. [Secure design principles](#3-secure-design-principles)
4. [Input validation](#4-input-validation)
5. [Common weaknesses](#5-common-weaknesses)
6. [Cryptography](#6-cryptography)
7. [Replacing credentials](#7-replacing-credentials)
8. [How the project keeps this true](#8-how-the-project-keeps-this-true)

This case describes the recommended 1Password backend. The weaker [local backend](local-backend.md) gives up the vault's separation from the host: [the threat model](threat-model.md#the-local-secret-backend) says what changes.

## 1. Security requirements

What warden is meant to do, for anyone deciding whether to rely on it. What it
does *not* do is at the top of the [threat model](threat-model.md#in-short), and
its guarantees hold only under the
[deployment assumptions](threat-model.md#deployment-assumptions).

| # | Requirement | Where it is enforced |
|---|---|---|
| R1 | An agent can only ask. The owner's passkey authorizes individual approvals and permission rules. An [approver device](approver-devices.md) that it enrolled can approve ordinary requests, by a signature that `verify` in [`approver/proof.rs`](../crates/broker/src/approver/proof.rs) checks. It saves a rule in two ways only: by approving a permission asked ahead for calls of `warden launch`, or with its approval of a [launcher's call](approver-devices.md#saving-a-rule-with-an-approval), for the session, the repository or the project of that call and never for all sessions. It never saves one that replaces a rule that is paused or needs review, nor, with a launcher's call, one that could approve a call which such a rule of the app is for. So every version of a rule is authorized by the passkey, or by an approver device in one of those two ways. A rule for the next releases of a repository is saved with the passkey only. A broker operator can separately pre-authorize [exact device GETs](trusted-devices.md). | [`approve_finish`](../crates/broker/src/approval/decision.rs) and the [rule review](../crates/broker/src/approval/automatic.rs) require user verification through [passkeys](../crates/broker/src/approval/passkeys.rs). `check_shown` in [`approval/checked.rs`](../crates/broker/src/approval/checked.rs) makes the rule of a device from what it was shown, and [`automatic/overlap.rs`](../crates/broker/src/requests/automatic/overlap.rs) compares it with the stopped ones. `store_versions` in [`automatic/prepared.rs`](../crates/broker/src/requests/automatic/prepared.rs) stores no rule for the next releases without a passkey. |
| R2 | An approval applies to the request and window or the rule scope and limits the owner saw. | [`ApprovalBinding`](../crates/broker/src/approval/checked.rs) binds individual approvals, with what the owner chose to keep of a GitHub token or API request. `check_methods` in [`requests/methods.rs`](../crates/broker/src/requests/methods.rs) checks an API grant against that before each proxied call. `check_extent` in [`requests/trimmed.rs`](../crates/broker/src/requests/trimmed.rs) compares that grant with the request and the choice before it is stored. [`SetBinding`](../crates/broker/src/approval/passkeys/set.rs) binds the decision on several requests made together: a digest of the link, of each request and of what the owner was shown and chose for it, worked out again before the passkey is checked. `decide_set` in [`requests/set_decision.rs`](../crates/broker/src/requests/set_decision.rs) applies all of it in one transaction or nothing. [The rule review](../crates/broker/src/approval/automatic.rs) binds the rule version and rechecks it before commit. [Rule scopes](../crates/broker/src/requests/automatic/scope.rs) bind the destination independently of the stated goal and the per-grant SSH key. |
| R3 | Access is bounded in time and scope, and the agent cannot widen it. A GitHub token is scoped to one repository of an active grant that covers it, by the repository's id, and holds only the permissions of that grant, which a mint may narrow and never widen: the owner's default set plus the extras approved for that grant, within the limit in the App's item if the owner set one. The grant lasts for the approved window. Each issued token can last up to one hour ([`api/github_token.rs`](../crates/broker/src/api/github_token.rs), [`proto/src/github_permissions.rs`](../crates/proto/src/github_permissions.rs)). On a certificate target the time bound applies to new logins only: [an open login outlives the certificate](threat-model.md#accepted-residual-risks). | `check_policy` in [`approval/decision.rs`](../crates/broker/src/approval/decision.rs); [`ssh_ca::issue`](../crates/broker/src/ssh_ca.rs); [`proxy/rules.rs`](../crates/broker/src/proxy/rules.rs); `scope` in [`policy/api.rs`](../crates/broker/src/policy/api.rs). |
| R4 | The agent never receives a reusable secret: no CA key, API secret, relay credential, signing key, release key or GitHub App key (the agent's or the release App's). It keeps only its own identity key, which can ask and use active grants, and [can be copied](security-assessment.md#ranked-risks) unless held in hardware. **The one exception is a GitHub token**: a bearer secret the agent holds for an hour, that neither revoking nor the grant's expiry recalls ([threat model](threat-model.md#github-tokens)). | Grant types in [`proto/src/grant.rs`](../crates/proto/src/grant.rs) carry no secret field. The token is returned only by `POST /v1/github-token` ([`api/github_token.rs`](../crates/broker/src/api/github_token.rs)), under an active grant. [`proxy/client.rs`](../crates/broker/src/proxy/client.rs) adds the secret itself and [`proxy/redact.rs`](../crates/broker/src/proxy/redact.rs) redacts answers. |
| R5 | A secret reaches only the place the owner configured. | Exact origin match in `check_url` ([`proxy/rules.rs`](../crates/broker/src/proxy/rules.rs)); no redirects and no proxy in `client_for` ([`proxy/client.rs`](../crates/broker/src/proxy/client.rs)); pinned host keys in `check_server_key` ([`relay/onward.rs`](../crates/broker/src/relay/onward.rs)). |
| R6 | Secrets are not logged, audited, sent to notifiers or put in errors. | `Debug` of secret types prints `<redacted>` ([`policy/mod.rs`](../crates/broker/src/policy/mod.rs), [`agents.rs`](../crates/broker/src/agents.rs), [`config.rs`](../crates/broker/src/config.rs)); fixed upstream errors in `ProxyError` ([`proxy/client.rs`](../crates/broker/src/proxy/client.rs)); the `Scrubber` in [`doctor/mod.rs`](../crates/broker/src/doctor/mod.rs). |
| R7 | Every request, decision and grant is recorded, and every use that passes through warden: relay sessions and proxied calls. A change to the record can be detected, unless someone who can write the database's tables, such as its administrator, rewrites the chain and the last entry recorded: only a backup or an `audit export` kept elsewhere shows that. **warden does not see certificate logins** (B9 below): it records the issue, and only the target's `sshd` logs the login. | [`audit.rs`](../crates/broker/src/audit.rs) (hash chain), `commit_recorded` in [`requests/transition.rs`](../crates/broker/src/requests/transition.rs). Exceptions: finding [F15](security-assessment.md#findings-of-this-review), and revocation, which [does not wait for the log](threat-model.md#what-the-audit-log-can-miss) ([`requests/revocation.rs`](../crates/broker/src/requests/revocation.rs)). |
| R8 | When state cannot be read, warden refuses. | Fail-closed paths are listed under [Fail-safe defaults](#3-secure-design-principles). |
| R9 | An agent always gets an explicit outcome. | `RequestStatus` in [`proto/src/lib.rs`](../crates/proto/src/lib.rs). |
| R10 | The demo cannot reach a real deployment. | [`scripts/check-demo-not-shipped.sh`](../scripts/check-demo-not-shipped.sh), run in CI, also against the built image. |
| R11 | A release is made only as the owner approved it on the phone: the tag, the commit, the repository and the manifest's name. Under a [rule for the next releases](threat-model.md#automatic-approvals) the owner approves the repository, a number from 1 to 20 and an end date instead, and the agent chooses the tag and a commit on the default branch: the rule gives one grant for each release, and none for one that had a grant. The release key and the release App's token stay on the broker, and each step runs once. Not covered: [the agent's routine token can publish a draft early, and the owner's `gh` token is readable by agents until #186](threat-model.md#phone-approved-releases). | `POST /v1/release/{tag,manifest,publish}` in [`api/release.rs`](../crates/broker/src/api/release.rs), [`api/release/manifest.rs`](../crates/broker/src/api/release/manifest.rs) and [`api/release/publish.rs`](../crates/broker/src/api/release/publish.rs): the grant's digest is checked, GitHub is read, then the step is claimed in one statement, then GitHub is written to. The tag object is built and signed in [`release_signing/tag.rs`](../crates/broker/src/release_signing/tag.rs), the manifest checked and signed in [`release_signing/manifest.rs`](../crates/broker/src/release_signing/manifest.rs). What such a rule covers is decided in [`automatic/fit.rs`](../crates/broker/src/requests/automatic/fit.rs), and what it has left in [`automatic/releases.rs`](../crates/broker/src/requests/automatic/releases.rs), in the transaction that gives the grant. |

**The limit of R2.** The passkey signs a random challenge chosen by the WebAuthn
library, not a hash of the request. The tie between the signature and the request
is state kept on the server, so whoever controls the broker can apply an approval
to something else. That is consistent with the threat model, where the broker is
trusted, but it is weaker than a signature over the request itself. An approver device does
sign the request, what it showed and the choice, and the audit log keeps that signature.

## 2. Trust boundaries

```text
                         tailnet policy (outer control)
                 ┌───────────────────────────────────────────┐
 agent machine ──┼─B1─▶ Tailscale Serve ──▶ agent API ─┐     │
 agent machine ──┼─B2─▶ Serve TCP forward ─▶ SSH relay ─┤    │
 owner's phone ──┼─B3─▶ Tailscale Serve ──▶ approval UI ┤    │
                 └───────────────────────────────────────│───┘
                                                         ▼
                 operator on the host ──B4──▶  warden-server
                                                 │  │  │  │
          1Password Connect ◀──B5────────────────┘  │  │  │
          notifiers (Home Assistant, ntfy) ◀──B6────┘  │  │
          API origins ◀──B7────────────────────────────┘  │
          relay targets ◀──B8─────────────────────────────┘
 agent machine ──B9 (OpenSSH, certificate)──▶ certificate targets
```

| Boundary | What crosses | Untrusted side | Controls | Code |
|---|---|---|---|---|
| **B1** Agent to API | Signed or bearer requests; grants, redacted answers | The agent, and anything that reaches the port | `refuse_funnel`; the signature, or a bearer key plus the owner's login; body size and time limits; typed input | [`signed.rs`](../crates/broker/src/signed.rs), [`identity.rs`](../crates/broker/src/identity.rs), [`api.rs`](../crates/broker/src/api.rs) |
| **B2** Agent to relay | An SSH session | The agent, and anything that reaches the port | Public-key login only, with the approved key; limits before login; one session channel; no forwarding or subsystems | [`relay/server.rs`](../crates/broker/src/relay/server.rs), [`relay/server/handler/protocol.rs`](../crates/broker/src/relay/server/handler/protocol.rs), [`relay/session/limits.rs`](../crates/broker/src/relay/session/limits.rs), [`relay/read_ahead.rs`](../crates/broker/src/relay/read_ahead.rs) |
| **B3** Browser to approval UI | Pages; WebAuthn ceremonies; deny and revoke | The browser, and anything that reaches the listener | `require_owner`; `require_same_origin_json`; a strict CSP; server-rendered pages that show agent text as text; a passkey to approve | [`approval/mod.rs`](../crates/broker/src/approval/mod.rs), [`approval/pages.rs`](../crates/broker/src/approval/pages.rs), [`approval/warden.js`](../crates/broker/src/approval/warden.js) |
| **B4** Operator to broker | Settings, `warden-server` commands | None: the host is inside the trust boundary | Validated settings that are never echoed; secret-file checks; changes to agents and passkeys audited | [`config.rs`](../crates/broker/src/config.rs), [`main.rs`](../crates/broker/src/main.rs), [`main/startup.rs`](../crates/broker/src/main/startup.rs) |
| **B5** Broker to Connect | The token out; policy, secrets and the CA key back | Connect is trusted, but its answers are still validated | Fields are parsed and refused when invalid; redirects off; proxy variables ignored; secrets held in wiped memory. TLS only if the URL says so: see [Cleartext](#5-common-weaknesses) | [`policy/onepassword.rs`](../crates/broker/src/policy/onepassword.rs), [`policy/onepassword/items.rs`](../crates/broker/src/policy/onepassword/items.rs) |
| **B6** Broker to notifiers | The agent, the access, a stated session label, a shortened goal, a link | The notifier and its push provider | A link alone approves nothing; redirects off; errors drop the URL | [`notify/mod.rs`](../crates/broker/src/notify/mod.rs) |
| **B7** Broker to API origin | The real secret, the agent's call; the answer | The origin's answer, the agent's call | Rules checked before sending; verified TLS; compressed and partial answers and unreadable charsets refused; size and time limits; redaction | [`proxy/`](../crates/broker/src/proxy/mod.rs) |
| **B8** Broker to relay target | The onward login | The target, until its pinned key is proven | Host key checked before the credential is sent; only pinned algorithms; channels opened by the target are refused | [`relay/onward.rs`](../crates/broker/src/relay/onward.rs) |
| **B9** Agent to certificate target | A certificate limited to one principal | warden is not on this path | The target's `sshd` decides, using the [principal mapping](threat-model.md#deployment-assumptions); warden sees no logins and cannot end one | [`ssh_ca.rs`](../crates/broker/src/ssh_ca.rs), [`cli/src/ssh.rs`](../crates/cli/src/ssh.rs) |
| **B10** Broker to GitHub | The App's JWT out; an installation token back | GitHub's answer | Fixed host, verified TLS, redirects off, 64 KiB token response limit and 256 KiB per private catalogue response. The broker returns validated fields only. A token is asked for one repository id and at most the grant's permissions (the named set, or the default limited to the grant), and a refusal for it becomes a fixed text. The JWT lives 9 minutes and the key signs only through `aws-lc-rs` | [`github_app.rs`](../crates/broker/src/github_app.rs), [`api/github_token.rs`](../crates/broker/src/api/github_token.rs) |
| **B11** Broker to AWS, on 443: `sts.<region>.amazonaws.com`, `<service>.<region>.amazonaws.com` in the target's regions and, for a call of a launch, the hosts of the services in warden's catalog | A pass of warden's issuer, then a call signed with the credential it gave; the credential and the answer back | AWS's answers | Hosts made only of a checked region and service name, or matched against the catalog and the regions; verified TLS, redirects and proxies off; time limits, and 64 KiB for the answer to a login. A pass is for STS alone, names one target and one role, and lives 60 seconds. Only a temporary credential of at most 15 minutes is used, wiped after use but for the headers of the call, which the HTTP client frees. Of a refused login only the status is kept. A call of a launch is sent once, as the bytes that were approved; its answer is limited to 1 MiB and to named headers, and withheld if it repeats the credential | [`operation/aws/send.rs`](../crates/broker/src/operation/aws/send.rs), [`upstream/aws/login.rs`](../crates/broker/src/upstream/aws/login.rs), [`upstream/aws.rs`](../crates/broker/src/upstream/aws.rs), [`policy/aws.rs`](../crates/broker/src/policy/aws.rs) |
| Public GitHub permission data | Anonymous GET requests to fixed paths | Published names and supported levels | Bounded responses (2 MiB and 32 MiB), at most 512 reference names, cached separately. The App, installation and operator policy each limit a grant. | [Reference reader](../crates/broker/src/github_app/reference.rs), [catalogue checks](../crates/broker/src/github_app/catalogue.rs) |

Three more lines matter:

- **The tailnet policy decides who reaches which port.** warden cannot see it.
  In particular, the rule that an agent machine cannot reach the approval UI is
  a policy rule, not something warden enforces.
- **Inside the broker's process there is no boundary.** A flaw there can reach
  the Connect token, and through it everything in the vault.
- **The agent hook is not a boundary.** `warden hook check`, which the Claude Code
  plugin runs before each Bash tool call, catches honest mistakes. It runs as the
  agent's own user, which can edit its configuration and cache, it reads only the
  command's text, which can be obfuscated, and it sees no tool but Bash. No control
  above relies on it ([threat model](threat-model.md#the-agent-hook)).

## 3. Secure design principles

The Saltzer and Schroeder principles, with how each applies, and where warden
falls short.

- **Economy of mechanism.** One broker, and PostgreSQL for its state and its audit log, a
  table to which the service role can only add. warden writes no local file. The cost is
  that nothing outside the database witnesses the log (R7). No plugin system. The approval UI is server-rendered with one script. A separate
  question is size: the relay and its dependencies are the largest part of the
  attack surface, and it can be left off (`WARDEN_RELAY_PUBLIC_ADDR` unset).
- **Fail-safe defaults.** Access is denied unless a grant says otherwise, and:
    - a request without `methods` is read-only, whether or not the item limits
        the methods (`scope` in
        [`policy/api.rs`](../crates/broker/src/policy/api.rs));
    - listeners default to loopback ([`config.rs`](../crates/broker/src/config.rs));
    - an item with a missing or invalid field is unusable
        ([`policy/onepassword/items.rs`](../crates/broker/src/policy/onepassword/items.rs));
    - if the grant state cannot be read for 10 s, relay sessions end
        (`RelayLimits::fail_closed_after` in [`relay/server.rs`](../crates/broker/src/relay/server.rs));
    - if `proxy_call_started` or `relay_session_started` cannot be written, nothing
        is sent ([`api/proxy_call.rs`](../crates/broker/src/api/proxy_call.rs),
        `relay/server/start.rs`);
    - past its daily limit of calls an API grant gets a 429 and nothing is sent, and a call
        refused before it starts writes at most 30 entries a minute per agent, the rest
        counted ([`api/proxy_call.rs`](../crates/broker/src/api/proxy_call.rs),
        [`requests/daily_use.rs`](../crates/broker/src/requests/daily_use.rs));
    - past its daily limit of sessions a relay grant has new sessions refused, and a
        session refused is written one by one up to 30 a minute per grant, the rest counted
        ([`requests/daily_use.rs`](../crates/broker/src/requests/daily_use.rs),
        `relay/server/start.rs`);
    - refused relay logins are written 5 a minute per address (per /64 network for IPv6)
        and 10 overall, the rest summed in one entry a minute (`relay/server/conn.rs`,
        `audit_throttle.rs`);
    - a route that lacks the signature middleware still refuses `Warden-*` headers
        (`AuthedAgent` in [`identity.rs`](../crates/broker/src/identity.rs));
    - `doctor` never counts a check that could not run as passed
        ([`proto/src/doctor.rs`](../crates/proto/src/doctor.rs)).
- **Complete mediation.** Every API call is authenticated by an extractor the
  handler cannot run without. Policy is read from 1Password again at request, at
  approval, and at each call or session start; the vault id is cached, for a minute (up to
  five while Connect cannot look it up), and so, for a minute at most, are two answers that
  only show something: the offers and the public commit signing key. The relay checks live
  grants every second.
- **Open design.** All of this is public. The only secrets are keys and tokens,
  all of which [can be replaced](#7-replacing-credentials).
- **Separation of privilege.** Approving takes the owner's Tailscale identity
  and a passkey with user verification, on an approval token. Asking and approving
  are on separate listeners, which the tailnet policy gives to separate devices.
  Where it falls short: the identity alone can get a new token from the pending
  screen, and deny and revoke take only the identity, which anything
  that reaches a listener directly can forge, as the
  [deployment assumptions](threat-model.md#deployment-assumptions) say.
- **Least privilege.** Certificates carry one principal and only `permit-pty`
  ([`ssh_ca.rs`](../crates/broker/src/ssh_ca.rs)). The image runs as a non-root
  user in a distroless base ([`Dockerfile`](../Dockerfile)), with nothing that user could
  write, which [CI checks](../.github/scripts/image_files.py). It declares no volume: CI
  [refuses one in the Dockerfile](../scripts/check-demo-not-shipped.sh), and only
  [a script that a person runs](../scripts/test-image-serving.sh) would see one that a new
  base image brings. The [systemd unit](../deploy/systemd/warden.service) has its own sandbox. The
  Connect token should be read-only, which warden
  [cannot check](configuration.md#checking-a-setup). Where it falls short: one
  token reads the whole vault, because every secret passes through one process.
- **Least common mechanism.** A fresh HTTP client per proxied call, so no trust
  decision is shared between secrets (`client_for`). One `ssh-agent` per grant
  on the agent's machine ([`cli/src/agent.rs`](../crates/cli/src/agent.rs)).
  Where it falls short: grants of one agent are not separated by task
  ([#49](https://github.com/caldrin-dev/warden/issues/49)).
- **Psychological acceptability.** The page and the notification say **Read-only**
  or **Can modify:** ([`approval/pages.rs`](../crates/broker/src/approval/pages.rs)).
  `doctor` says what to fix. Where it falls short: approving is one tap and a
  passkey, so a tired owner can approve a persuasive goal. This is the first risk
  in the [assessment](security-assessment.md#ranked-risks).

Also:

- **Limited attack surface.** Two HTTP listeners and an optional SSH one, meant
  to be reachable only through Tailscale. No listener handles TLS, because Serve
  terminates it, so warden trusts Serve's headers and depends on nothing else
  reaching the listeners.
- **Defence in depth.** Redaction backs up the destination rules, and passkey
  approval backs up the tailnet policy. Neither is treated as enough on its own.
- **Audit before action.** For proxied calls, relay sessions and changes that give
  access, nothing happens without its entry: the start of a call or session is
  committed before it goes out, and a change that gives access is committed with its
  entries (`commit_recorded` in
  [`requests/transition.rs`](../crates/broker/src/requests/transition.rs)). A change
  that ends access [does not wait for the log](threat-model.md#what-the-audit-log-can-miss):
  its entry is stored with it and written after
  ([`requests/revocation.rs`](../crates/broker/src/requests/revocation.rs)).

## 4. Input validation

Input from outside is checked against what is allowed, not against what is known
to be bad, and parsed into a type before it is used. An invalid value cannot be
constructed, so code holding the type does not check again.

| Input | Allowed | Code |
|---|---|---|
| Agent, target and secret names | `^[a-z0-9][a-z0-9-]{0,31}$` | `AgentName`, `TargetName`, `SecretName` in [`proto/src/names.rs`](../crates/proto/src/names.rs) |
| Unix user | `^[a-z_][a-z0-9_-]{0,31}$` | `UnixUser`, same file |
| Goal | 1 to 500 characters, one line, no control, separator, invisible, blank, unassigned or private-use characters, no space but U+0020, combining marks and presentation selectors only on a visible character, at most 4 marks in a row | `Goal`, same file; the rules in [`proto/src/free_text.rs`](../crates/proto/src/free_text.rs) |
| Ids | 32 lowercase hex characters | `Id` in [`proto/src/lib.rs`](../crates/proto/src/lib.rs) |
| Window | Whole minutes from `1m` through `365d` | `Window` in [`proto/src/window.rs`](../crates/proto/src/window.rs) |
| SSH public key in a request | One OpenSSH `ssh-ed25519` key | `check_ed25519` in [`requests.rs`](../crates/broker/src/requests.rs) |
| Agent signing key | `ssh-ed25519` or `ecdsa-sha2-nistp256`; not `sk-*`, not a certificate, not a published test key; a P-256 point only in uncompressed form | `SigningPublicKey` in [`proto/src/signing.rs`](../crates/proto/src/signing.rs) |
| Signature headers | Exactly four, each once; visible ASCII; timestamp digits only; nonce 32 hex; signature at most 4096 characters | `SignatureHeaders::parse` in [`signed.rs`](../crates/broker/src/signed.rs) |
| Request bodies | 16 KiB, 64 KiB for several permissions asked for at once, 128 KiB for a release manifest, or 2 MiB for a proxied call or a commit to sign, on the agent API; 64 KiB on the approval UI; JSON into typed structures | `BODY_LIMIT`, `MANIFEST_BODY_LIMIT`, `PROXY_BODY_LIMIT` in [`api.rs`](../crates/broker/src/api.rs); `BODY_LIMIT` in [`api/request_set.rs`](../crates/broker/src/api/request_set.rs); `BODY_LIMIT` in [`approval/mod.rs`](../crates/broker/src/approval/mod.rs) |
| Proxied URL, method, headers, body | The rules in [the design](design.md#83-http-proxy-mode-secret-injection), inspected as sent | `check` in [`proxy/rules.rs`](../crates/broker/src/proxy/rules.rs) |
| Relay session requests | `pty-req`, `env` (`LANG`, `LC_*`, `TERM`), `window-change`, `signal`, `shell`, `exec`; limits before start | [`relay/server/handler/protocol.rs`](../crates/broker/src/relay/server/handler/protocol.rs), `admit_before_start` in [`relay/server/handler.rs`](../crates/broker/src/relay/server/handler.rs) |
| 1Password items | Every field parsed, an item with an invalid field refused | [`policy/onepassword/items.rs`](../crates/broker/src/policy/onepassword/items.rs) |
| Local policy and secret files | The same validators as 1Password items, plus owner, mode, link, single-file mount and content digest checks on what was opened, each read. A problem refuses the start or the request. | [`policy/local.rs`](../crates/broker/src/policy/local.rs), [`policy/local/files.rs`](../crates/broker/src/policy/local/files.rs), [`policy/local/seal.rs`](../crates/broker/src/policy/local/seal.rs) |
| Answers from the broker, in the CLI | Control characters removed from messages; hosts checked by `is_safe_host`; host keys parsed and written again | `sanitize` in [`proto/src/doctor.rs`](../crates/proto/src/doctor.rs); [`cli/src/agent.rs`](../crates/cli/src/agent.rs) |
| `warden-server agent add --server` | `https` (or `http` on loopback), a root URL, a plain host name, because the printed command is pasted in a shell | `parse_agent_api_url` in [`enrollment.rs`](../crates/broker/src/enrollment.rs) |
| Release request and steps | Repository `owner/name` by the GitHub rules, tag of at most 245 bytes that git accepts as `refs/tags/<tag>`, that starts with neither `-` nor `refs/`, is not `HEAD` or 40 hexadecimal digits and has no hidden or blank character (what is stored or answered may also hold a tag that versions up to 0.36.0 accepted, or a character that this version does not know), and that reaches a file name only as `[A-Za-z0-9._+-]+` without a dash or dot first, commit exactly 40 lowercase hex; a manifest of at most 64 KiB, lines of 64 lowercase hex digits and a plain file name carrying the approved version as a component or an image reference tagged with it, no name twice, every line ending in a line feed. Errors name the rule and never quote the manifest or GitHub | `RepoName`, `ReleaseTag`, `CommitId` in [`proto/src/release.rs`](../crates/proto/src/release.rs); `check` in [`release_signing/manifest.rs`](../crates/broker/src/release_signing/manifest.rs) |
| GitHub token requests and grants | Repository `owner/name` by the GitHub rules, one to ten, none twice ignoring case; a mint body of exactly `{"repository": …}`, with an optional `permissions` set; a permission set of `name:level` pairs, each a bounded identifier with a supported `read`, `write` or `admin` level, for the grant's extras and for a mint's narrowing; only parsed ids, validated names and validated levels are kept from GitHub's answers | [`proto/src/github_token.rs`](../crates/proto/src/github_token.rs), [`requests/github_scope.rs`](../crates/broker/src/requests/github_scope.rs) |
| The owner's choice of what to keep of a GitHub token request | Repository ids and `name:level` items, each exactly as asked for and named once; at least one repository and one permission besides `metadata:read`; no repository left out for a client that did not accept that. Anything else refuses the whole choice, with a fixed text | `Asked::keep` in [`requests/choice.rs`](../crates/broker/src/requests/choice.rs), `choice_in` in [`approval/choose.rs`](../crates/broker/src/approval/choose.rs) |
| The owner's choice of what to keep of an API request | Methods, each exactly as asked for and named once, at least one, and nothing of another kind. Anything else refuses the whole choice, with a fixed text | `keep` in [`requests/methods.rs`](../crates/broker/src/requests/methods.rs), `choice_in` in [`approval/choose.rs`](../crates/broker/src/approval/choose.rs) |
| Several permissions checked or asked for at once | 1 to 20, each with the checks of a single new request; a field that its kind does not have is refused by name; no two that would replace each other or have the same SSH key | `Needs` and `StrictAccess` in [`proto/src/permissions.rs`](../crates/proto/src/permissions.rs), `SetRequest::requests` in [`proto/src/request_set.rs`](../crates/proto/src/request_set.rs), `check_apart` in [`requests/create/sets.rs`](../crates/broker/src/requests/create/sets.rs) |
| A permission for calls of `warden launch` asked for ahead | An action that warden knows, with the job, node or variable that it takes and no other; a namespace and a region as in a call; `logs` only for a deployment; a target, project and repository that a launcher policy of the agent covers. For AWS a service and an operation by name, and a region of the target. What limits the calls is never read from the request | `Permission::asked` in [`operation/permission.rs`](../crates/broker/src/operation/permission.rs), `asked_at` in [`operation/aws/ahead.rs`](../crates/broker/src/operation/aws/ahead.rs), `permission_terms` in [`requests/automatic/permission.rs`](../crates/broker/src/requests/automatic/permission.rs) |
| The next releases of a repository asked for ahead | A repository `owner/name` as in a release request, for which releases are configured and on which the release App is installed; a whole number from 1 to 20, from the agent and again from the owner; a window from `1m` through `365d`, so the rule always has an end. A stored rule without an end or with another number is not read | `RepoName` and `ReleaseCount` in [`proto/src/release.rs`](../crates/proto/src/release.rs), `check_release_permission` in [`requests/automatic/release_permission.rs`](../crates/broker/src/requests/automatic/release_permission.rs), `RuleScope::decode` in [`requests/automatic/scope.rs`](../crates/broker/src/requests/automatic/scope.rs) |
| The owner's choices for a set | Every request that waits, each once and in order, with the digest of the destination it was shown with; approve, always approve or leave out, a duration within the provider's maximum. Anything else refuses the whole decision | `work_out` in [`approval/sets.rs`](../crates/broker/src/approval/sets.rs) |
| Secret files | Regular file, no access for others, one line, at most 32 KiB | `read_secret_file` in [`config.rs`](../crates/broker/src/config.rs) |

Two inputs are deliberately not restricted: the query string and the body of a
proxied call belong to the agent, and the commands of a relay session or
certificate login are not inspected. The
[threat model](threat-model.md#proxy-mode-residual-risks) records both.

### SSH input before login

The relay's port takes SSH from peers who have not logged in. **`russh` parses
that input, not warden**: the version line, packet framing and decryption, key
exchange, and the login requests, including public keys and certificates (it
verifies a certificate's signature before warden refuses the login) and the
password and keyboard-interactive forms, which warden does not offer. Channels
and session requests are handled only after login.

warden's own code sees two values from such a peer. The user name must be a
target name (`TargetName`, which the `validated_names` fuzz target covers), and
warden records only that name, or a fixed placeholder for one that is not valid. The
public key, as `russh` decoded it, must be Ed25519 and match an approved grant.
**Decision: warden has no fuzz target of its own for the SSH wire format**, as it
would test `russh`, not code of warden's.

What limits an attacker here:

- at most 10 connections logging in at once, and 5 per address
  ([one shared limit behind Tailscale Serve](threat-model.md#relay-mode-residual-risks));
- connections that end without a login may come 100 at once and then 5 a second per
  address, and 200 at once and then 10 a second overall: beyond that a new one waits, and
  `russh` reads nothing from it before its turn; at most 40 wait at once, 20 per address;
- 10 seconds to log in from its turn, version exchange included, and 3 refused attempts;
- 64 KiB read ahead of `russh` per connection, 4 KiB before its turn, and `russh`'s own packet size cap;
- `russh` pinned to an exact version, checked for advisories by `cargo deny` in
  CI and nightly;
- the tailnet policy in front of the port, and the relay being optional.

**What this does not cover:** a flaw in `russh` or the libraries under it that no
advisory reports yet. warden does not fuzz them. These limits bound how long
one connection can try, how many can try at once and how often a connection without a login reaches `russh`.
They do not bound what a memory or CPU bug in the parser can use: a panic ends
that connection's task, but a stack overflow or memory exhaustion would end the
broker.

## 5. Common weaknesses

Using [CWE](https://cwe.mitre.org/) names. "Not applicable" means the code has no
such path, which was searched for on the date above.

| Weakness | How it is countered | Limit |
|---|---|---|
| Memory corruption (CWE-787 and others) | Rust with `unsafe_code = "forbid"` in every crate of the workspace ([`Cargo.toml`](../Cargo.toml)). | Dependencies contain `unsafe`. |
| Integer overflow (CWE-190) | Release builds panic instead of wrapping (`overflow-checks` in [`Cargo.toml`](../Cargo.toml)), as test builds do. | A panic ends the task it is in, or a CLI command. Not covered are `as` conversions, where clippy's `cast_*` lints refuse the lossy ones, atomic counters and arithmetic in SQL. |
| SQL injection (CWE-89) | Every query is a constant string with bound parameters (`sqlx`); no query is built with `format!`. | |
| Cross-site scripting (CWE-79) | `maud` escapes by default and `PreEscaped` is not used. The CSP allows only same-origin scripts and styles. [`warden.js`](../crates/broker/src/approval/warden.js) builds DOM text nodes. `every_page_renders_self_contained` fails on inline styles, external origins or other scripts. | |
| Cross-site request forgery (CWE-352) | `require_same_origin_json`: every state-changing request needs the exact `Origin` and a JSON content type. | |
| Clickjacking (CWE-1021) | `frame-ancestors 'none'`. | |
| Missing authentication or authorization (CWE-306, CWE-862) | The extractors `Owner` and `AuthedAgent`; middleware on the whole approval router; another agent's request or grant is a 404. | The owner's identity is a header: anything that reaches a listener directly [can forge it](threat-model.md#deployment-assumptions). |
| Replay (CWE-294) | Single-use nonce, ±60 s, audience, signed method, target and body ([`signed.rs`](../crates/broker/src/signed.rs)). A ceremony is used once and an approval token is valid only while its request is pending and until a newer one replaces it. | Bearer keys can be replayed by design. |
| Cleartext transmission (CWE-319) | Serve terminates TLS on the listeners. The proxy is `https_only`. `WARDEN_PUBLIC_URL` must be https. The CLI refuses a remote `http` server. | **`WARDEN_OP_CONNECT_URL` and the notifier URLs may be plain `http`** to a host the URL shows to be [local or private](configuration.md#plain-http), or to any host when the owner lists the variable in `WARDEN_ALLOW_PLAIN_HTTP`. The Connect token and the secrets then cross that network in clear, which is why Connect must be on [its own network](threat-model.md#deployment-assumptions) or reached over the tailnet or TLS. warden resolves no name and cannot see who shares the network. |
| Improper certificate validation (CWE-295) | See [`crypto_certificate_verification`](#certificate-verification). | |
| Weak cryptography (CWE-327, CWE-326) | See [Cryptography](#6-cryptography). | |
| Weak randomness (CWE-330) | Tokens, keys, nonces and ids come from the OS (`getrandom`, `OsRng`). Failure is an error or a panic, never a fallback. | |
| Hard-coded credentials (CWE-798) | None. The only keys in the repository are throwaway test keys, and the published test key is [refused at enrollment](../crates/proto/src/signing.rs). | |
| Secrets in logs or errors (CWE-532, CWE-209) | See R6. Errors from `reqwest` use `without_url()`. Parse errors from Connect's answers are not passed on, because they can quote a value. | With `RUST_LOG` above `info`, dependencies log too, and their output was not reviewed. Keep the default. The goal and `exec` commands are logged as sent, so an agent that puts a secret there has it recorded. |
| Secrets left in memory (CWE-316) | `secrecy` and `zeroize` types, and the CA key is dropped after each signature. | Best effort: see [the accepted risks](threat-model.md#accepted-residual-risks). |
| OS command injection (CWE-78) | The CLI runs `ssh` and `ssh-agent` without a shell, with options before `--` and a checked host ([`cli/src/ssh.rs`](../crates/cli/src/ssh.rs)). `warden-server` runs no programs. | |
| Path traversal (CWE-22) | No path comes from a request. On the proxy, the rules refuse dot segments, encoded separators and malformed, control or non-UTF-8 escapes (`check_url`), and the URL is sent as checked. | |
| Server-side request forgery (CWE-918) | The origin comes from the vault and must match exactly; redirects are not followed. | The origin's DNS is trusted, within what TLS verifies. |
| Header injection (CWE-113) | CR, LF and NUL refused; reserved, routing, override and client-address headers refused (`check_headers`). | |
| Log and terminal injection (CWE-117, CWE-150) | Goals have no control, separator or invisible characters. The CLI removes them from what it prints. Logs are structured fields. | |
| Unsafe deserialization (CWE-502) | `serde` into typed structures; no code or type names in data. | |
| Resource exhaustion (CWE-400, CWE-770) | Size and time limits on bodies, proxied calls and relay sessions, with counts per agent and overall; pre-login limits, on how many connections there are and how often they come; GitHub token calls counted per agent before the App is read; a nonce is stored only after its signature verifies. A budget for bodies read before their signature is checked, with a share per agent and a limit on how many of one agent's are read at once, a cap on waiting long-polls per agent, a connection cap per listener and a header read timeout keep agents from using up what the approval UI needs. | **The database's request history and the audit log are never pruned, so they grow for as long as warden runs, at a bounded rate.** Access requests are limited per agent ([request limits](configuration.md#request-limits)): by default 5 pending and 60 new ones every minute, so up to 3,600 notifications an hour. Calls that only read warden's own state, such as listing grants, have no limit on how often they are made. See [the assessment](security-assessment.md#findings-of-this-review). An agent may ask 60 uncached questions an hour about repositories with `GET /v1/offers/repository/{owner}/{name}`, each of which mints a token at GitHub. It may call `GET /v1/offers` as often as it likes: the broker reads every target and API secret item for it, values read and dropped, about once a minute for all agents together, or every 5 seconds while something cannot be read ([threat model](threat-model.md#what-an-agent-can-learn-about-what-warden-covers)). |
| Time-of-check to time-of-use (CWE-367) | One item read gives both policy and secret. The destination digest is checked at approval and at use. Approval is one conditional `UPDATE`. A public key's binding is checked inside the write transaction. | |
| Hash truncation (CWE-328) | The 48-bit fingerprint is for people to compare and is not a security check: the approval is tied by token hash and ceremony. | An agent can find two requests with the same fingerprint, so a match proves little if the agent is the attacker. |
| Timing leaks on secrets (CWE-208) | Bearer keys and approval tokens are looked up by SHA-256 hash, so no secret is compared byte by byte. A signed request is looked up by the key it carries, so its answer does not depend on whether the agent name exists. | A peer that has an agent's public key can tell [whether it is enrolled](threat-model.md#authentication-of-callers), which is accepted. |

## 6. Cryptography

warden implements no cryptographic primitive itself. It calls published
libraries through published protocols. It does assemble some of the framing: for a
P-256 request signature, the broker parses the SSHSIG's signature blob and passes
the signed data to `p256`, and the CLI has its own small `ssh-agent` client
([`cli/src/ssh_agent.rs`](../crates/cli/src/ssh_agent.rs)).

| Use | Algorithm | Strength | Library | Code |
|---|---|---|---|---|
| SSH CA and certificates | Ed25519, refused otherwise | about 128 bits | `ssh-key` | `CaKey::new` in [`policy/mod.rs`](../crates/broker/src/policy/mod.rs) |
| Ephemeral agent keys | Ed25519, refused otherwise | about 128 bits | `ssh-key` | `check_ed25519` in [`requests.rs`](../crates/broker/src/requests.rs) |
| Agent request signatures | SSHSIG with Ed25519 or ECDSA P-256; hash SHA-512 or SHA-256 | about 128 bits | `ssh-key` for Ed25519, `p256` for P-256 | `check_signature` and `sshsig_verifies` in [`signed.rs`](../crates/broker/src/signed.rs) |
| GitHub App's JWT | RSASSA-PKCS1-v1_5 with SHA-256 (`RS256`), signed with an unencrypted RSA key of at least 2048 bits, PKCS#1 or PKCS#8; refused otherwise | about 112 bits at 2048 bits | `aws-lc-rs` | `GithubAppKey` in [`policy/github_app.rs`](../crates/broker/src/policy/github_app.rs); `mint` in [`github_app.rs`](../crates/broker/src/github_app.rs) |
| Release tags and manifests | SSHSIG with Ed25519, in the `git` namespace for tags and in the item's own namespace for a manifest; the key must differ from the commit signing key, the SSH CA key and every other repository's release key | about 128 bits | `ssh-key` | `sign_tag` in [`release_signing/tag.rs`](../crates/broker/src/release_signing/tag.rs); `sign_manifest` in [`release_signing/manifest.rs`](../crates/broker/src/release_signing/manifest.rs) |
| Relay host key | Ed25519 | about 128 bits | `ssh-key`, `russh` | [`relay/host_key.rs`](../crates/broker/src/relay/host_key.rs) |
| Receipt key, which signs what warden tells an approver device | Ed25519, refused otherwise | about 128 bits | `ssh-key` to read it, `ed25519-dalek` to sign | [`approver.rs`](../crates/broker/src/approver.rs) |
| Approver device's key | A point on P-256, refused otherwise; ECDSA with SHA-256 over the rebuilt decision, `r || s` | about 128 bits | `p256` | [`approver/device_key.rs`](../crates/broker/src/approver/device_key.rs) |
| Check code of an enrolment | 40 bits of a SHA-256 over both keys and a random 256-bit nonce of each side, after a commitment to the device's half | 40 bits, online only: 4 enrolments per 10 minutes, and 5 wrong codes | `sha2`, `getrandom`, `subtle` | [`approver/enrolment.rs`](../crates/broker/src/approver/enrolment.rs) |
| Relay target login key | Ed25519, refused otherwise | about 128 bits | `ssh-key`, `russh` | `RelayCredential` in [`policy/mod.rs`](../crates/broker/src/policy/mod.rs) |
| Pinned target host keys | Ed25519, ECDSA P-256, P-384 or P-521, or RSA; verified only | at least 128 bits for the elliptic curves; for RSA, what the operator pinned ([below](#key-lengths)) | `russh`, `ssh-key` | `host_key_algorithms` in [`relay/onward.rs`](../crates/broker/src/relay/onward.rs) |
| SSH transport (relay, both sides) | `mlkem768x25519-sha256`, `curve25519-sha256`, then Diffie-Hellman with SHA-2: group exchange (at least 3072 bits as a client), groups 14 to 18. ChaCha20-Poly1305, AES-GCM, AES-CTR. HMAC with SHA-2. No compression. | at least 112 bits | `russh` defaults, with `aws-lc-rs` and the features `Cargo.toml` lists | the test `transport_algorithms` in [`relay/mod.rs`](../crates/broker/src/relay/mod.rs) |
| Passkeys | ES256, ES384 or RS256; user verification required; origin and RP id checked | about 128 bits for ES256 | `webauthn-rs` (RustCrypto) | `COSEAlgorithm::secure_algs` in `webauthn-rs-proto` 0.6.2 |
| TLS out of the broker and CLI | TLS through `rustls`, certificates verified; a CLI with a pinned server key [checks that key instead](#certificate-verification) | as `rustls` configures | `reqwest` with `rustls` | `client_for` in [`proxy/client.rs`](../crates/broker/src/proxy/client.rs) |
| Challenge for an approver device | 256 random bits; in memory only; single use, 120 seconds | 256 bits | `getrandom` | `Challenges::begin` in [`approver/challenge.rs`](../crates/broker/src/approver/challenge.rs) |
| Approval tokens | 256 random bits; stored as SHA-256 | 256 bits | `getrandom`, `sha2` | `approval_token` in [`requests.rs`](../crates/broker/src/requests.rs) |
| Bearer keys | 256 random bits; stored as SHA-256 | 256 bits | `getrandom`, `sha2` | `AgentKey::generate` in [`agents.rs`](../crates/broker/src/agents.rs) |
| Enrollment codes | 60 random bits; stored as SHA-256; single use, 10 minutes | 60 bits, online only | `getrandom`, `sha2` | `create_enrollment_code` in [`approval/passkeys.rs`](../crates/broker/src/approval/passkeys.rs) |
| Ids, nonces, audience | 128 random bits | 128 bits | `getrandom` | `Id::random` in [`proto/src/lib.rs`](../crates/proto/src/lib.rs); `Audience::random` in [`proto/src/signing.rs`](../crates/proto/src/signing.rs) |
| Passes of warden's issuer | RSA with SHA-256 (`RS256`), 60 seconds, for one audience | about 112 bits at 2048 bits, the least accepted | `aws-lc-rs` | `Issuer::pass` in [`issuer.rs`](../crates/broker/src/issuer.rs) |
| Audit chain, destination digest | SHA-256, unkeyed | detects changes only | `sha2` | `compute_hash` in [`audit.rs`](../crates/broker/src/audit.rs) |

Plain SHA-256 is right for tokens and keys here because they are long and random,
so a salt or a slow hash would add nothing. No password is stored or checked by
warden: the only password it handles is a relay target's, read from 1Password
and sent to that target.

TLS on the listeners is outside warden: Tailscale Serve terminates it with the
node's `ts.net` certificate.

### No algorithm with a known serious weakness

`crypto_weaknesses`. By default warden uses none of MD4, MD5, single DES, RC4 or
SHA-1, for signing or otherwise, and the `russh` lists above have no CBC mode,
no 3DES, no SHA-1 MAC and no SHA-1 key exchange. Evidence: the table above; the
relay's own algorithms come from `host_key_algorithms` in
[`relay/onward.rs`](../crates/broker/src/relay/onward.rs), with tests in the
same file.

Points you should know about:

- **No SHA-1 on a pinned RSA host key.** warden asks a target for `rsa-sha2-512` or
  `rsa-sha2-256`, never `ssh-rsa`, and `russh` refuses a host key signature
  whose algorithm is not the negotiated one
  (`matches_negotiated_host_key_algorithm` in `russh` 0.66.2 `client/kex.rs`).
- **The `russh` default list for the relay's own host key names `ssh-rsa`.** The
  relay holds only an Ed25519 host key and accepts only Ed25519 logins, so it is
  never used.
- **RSA host keys.** The relay uses RustCrypto `rsa` 0.10.0 for public-key
  verification. The GitHub Apps sign JWTs through `aws-lc-rs`.
- **Certificate targets.** The login between the agent's `ssh` and the target is
  OpenSSH on both sides, and their settings decide its algorithms.

### Key lengths

`crypto_keylength`. Every key warden generates or requires by default meets the
NIST minimum through 2030 (112 bits of security): see "Strength" above. The keys
warden holds are Ed25519, and other types are refused rather than warned about, with these
exceptions, which are RSA and which warden refuses below 2048 bits: the GitHub Apps' keys (the agent's
and the release App's), which GitHub makes, and the keys that sign for Nomad and for warden's own issuer. Otherwise RSA keys appear only as pinned host keys of targets. **warden does not check their
length**: `ssh-key` parses the item's key without a check, and the `rsa` crate, used
for verifying, refuses only a key under 1024 bits. So the operator can pin an RSA key that is too short, and must not: pin
one of at least 2048 bits, or a better type. The operator can weaken only what the
operator supplies from outside: a target's host key, or a pinned `ca_pem`, whose
key sizes warden does not inspect beyond what `rustls` accepts.

### Certificate verification

`crypto_certificate_verification`. Verification is on by default, and nothing
calls `danger_accept_invalid_certs` or `danger_accept_invalid_hostnames`. One
piece of code replaces it: the CLI's check of a
[pinned server key](agent-usage.md#pinning-the-servers-key), `PinnedKey` in
[`cli/src/pin.rs`](../crates/cli/src/pin.rs), used only when the configuration has
a `server_key`. The CLI then does not check the certificate's chain, names or
expiry. It accepts only a certificate whose public key has the pinned SHA-256,
over TLS 1.3, and verifies the handshake signature against that key, so the server
must hold the private half. There is no fallback to the ordinary checks.
`only_the_pinned_key_is_accepted` and `a_server_without_the_private_key_is_refused`
in [`pin/tests.rs`](../crates/cli/src/pin/tests.rs) check this.

| Client | Verification | Code |
|---|---|---|
| Proxied API calls | Hostname always checked. System roots, or only the item's `ca_pem`. `https_only`. Redirects not followed. | `client_for` in [`proxy/client.rs`](../crates/broker/src/proxy/client.rs); `untrusted_cert_refused_without_ca_pem` in [`tests/proxy/upstream.rs`](../crates/broker/tests/it/proxy/upstream.rs) and `redirect_is_returned_not_followed` in [`tests/proxy/forwarding.rs`](../crates/broker/tests/it/proxy/forwarding.rs) |
| CLI to broker | Without a pin, `reqwest` defaults, which verify; `warden launch` trusts only its `broker_ca` when that is set. With a `server_key`, only that key, as above. `http` only to loopback and never with a pin. Redirects not followed. | `http_client` in [`cli/src/client.rs`](../crates/cli/src/client.rs), `Broker::new` in [`cli/src/launch/broker.rs`](../crates/cli/src/launch/broker.rs), `pinned` in [`cli/src/pin.rs`](../crates/cli/src/pin.rs) |
| Notifiers | `reqwest` defaults. Redirects not followed. | `http_client` in [`notify/mod.rs`](../crates/broker/src/notify/mod.rs) |
| Connect | `reqwest` defaults, when the URL is `https`. Redirects not followed. | `OnePasswordConnect::new` in [`policy/onepassword.rs`](../crates/broker/src/policy/onepassword.rs) |

The health check talks plain `http` to its own listener on loopback
([`health.rs`](../crates/broker/src/health.rs)), and the demo serves plain HTTP on
loopback.

SSH has the same idea with pinned keys. There is no trust on first use: the
target's host keys come from the vault, the relay checks them before sending a
credential, and the CLI writes them to a per-grant `known_hosts` with
`StrictHostKeyChecking=yes` ([`cli/src/ssh.rs`](../crates/cli/src/ssh.rs)).

### Replacing credentials without recompiling

`crypto_credential_agility`. No credential is in the code or the image. See
[the next section](#7-replacing-credentials). Changing which *algorithms* warden
accepts does take a new release, which is deliberate: the
[signing protocol](agent-protocol.md) has a name and a version
(`warden-request-v1`) so that it can change, and `/v1/info` lists what a broker
accepts.

## 7. Replacing credentials

Credentials and private keys are stored apart from the code and from the
configuration that is not secret. All of them can be replaced by the operator,
without recompiling. The procedures below follow from what the code does; apart
from the operations that tests cover, **they have not been run as a whole against
a live deployment**. Try one before you need it.

| Credential | Where it lives | How to replace it | What happens to what exists |
|---|---|---|---|
| **SSH CA key** | 1Password item tagged `warden:ssh-ca` | [Below](#the-ssh-ca-key) | Read at each approval, so no restart. |
| **GitHub App's private key** | The account’s 1Password item tagged `warden:github-app` | Add a key to the App on GitHub, replace `private_key` in the item, then delete the old key on GitHub. | Read for each mint, so no restart. Every agents' App key is also read at each release request, approval check and step, and at a repository question that a release signing key matches, to compare it with the release App's. Grants stay: the key is not part of the destination digest. Tokens already minted last until GitHub ends them, at most an hour. Changing the App id or installation blocks grants for that binding. The mint tests ([during a mint](../crates/broker/tests/it/github_token/mint.rs), [against the approval](../crates/broker/tests/it/github_token/mint/approved.rs)) cover transfers and changes during a mint. |
| **Release signing key** | The 1Password item tagged `warden:release-signing`, one per repository | Generate a new key, replace `private_key` in the item, and list the new public key in `docs/release-signers` (and the tap's copy) before the next release. | Read for each step. The key, the tagger, the manifest name and the publish setting are part of what a release grant is bound to: a grant still open fails its remaining steps with `policy changed; request access again`. Tags and manifests already signed stay valid for those who trust the old key. |
| **Release App's private key** | The matching owner’s 1Password item tagged `warden:github-release-app` | Add a key to the App on GitHub, replace `private_key` in the item, then delete the old key on GitHub. | Read for each step, so no restart. A grant follows the App, not the key, so replacing only the key keeps open grants; changing the App id makes them fail with `policy changed; request access again`. |
| **Issuer's key** | The 1Password item tagged `warden:issuer` | [Publish the new key beside the old one](deployment.md#publish-the-issuers-files), replace `jwt_key` in the item, then publish the files without the old key. | Read for each pass, so no restart. Services accept the old key until it is out of the published files and their caches. |
| **API secret** | Its 1Password item | Change the value in the item. | The next call uses it: the value is not part of the destination digest. Changing the origin, prefix, methods, header, format or CA invalidates the grants. |
| **Relay target's key or password** | Its 1Password item | Change it on the target and in the item. | The next session uses it. Open sessions are unaffected. |
| **Target host keys** | Its 1Password item | Change `host_keys`. | Part of the destination digest: open grants stop working and the agent asks again. |
| **Connect token** | Environment, or the file `WARDEN_OP_CONNECT_TOKEN_FILE` names | `op connect token create`, replace it, restart `warden-server`, then revoke the old one. | Grants survive a restart. Relay sessions and calls in flight end. |
| **Notifier URL or token** | Environment, or a `_FILE` | Replace it and restart. | As above. |
| **Key-signed agent's key** | The agent's machine; the broker holds the public half | Make a new key, then `warden-server agent set-key <name> '<line>'`. | The old key stops at once, even with the server running: the key is read for every request. Its automatic approval rules stop for review, and their grants and the `warden launch` calls they approved end; other grants stay. The launches that the old key registered with launch protocol 3 are closed for good, with every call of them. Keys already enrolled by any agent, revoked or not, are refused. |
| **Bearer agent key** | The agent's machine; the broker holds a hash | There is no command to replace it. Better: move to a signing key with `agent set-key`. Otherwise `agent revoke <name>` and `agent add` under a **new** name, as a revoked name stays taken. | `set-key` deletes the bearer key at once, stops the agent's automatic approval rules for review and ends their grants. `revoke` also ends the agent's requests and grants. |
| **Ephemeral key, certificate** | The agent's per-grant `ssh-agent` | Nothing to do: a new one for each request. | No new login after the window. A login already open continues. |
| **Relay host key** | Your secret store, as the file `WARDEN_RELAY_HOST_KEY_FILE` names | Store the output of `warden-server relay-key` in its place, then restart. | Each relay grant stores the old public key, so its logins are refused by the agent's `ssh` until it asks again. Revoke those grants first. |
| **Receipt key** | Your secret store, as the file `WARDEN_RECEIPT_KEY_FILE` names | Store the output of `warden-server receipt-key` in its place, then restart. | Every approver device ends: remove each on **Approver devices** and enroll it again, with a new key. |
| **Approver device's key** | The approver device; the broker holds the public half | Remove it on **Approver devices**, or with `warden-server approver-device remove <id>`, then enroll it again with a new key. | Takes effect at once. The removed key is never enrolled again. Removing a phone ends neither the rules it saved nor the access it approved. End those on Access. |
| **Passkey** | The owner's authenticator; the broker holds the public key | `warden-server enroll` to add the new one, `warden-server passkey remove <id>` to remove the old one. | Takes effect at once. |
| **Passkey's relying party** | `WARDEN_PUBLIC_URL` | Changing the host invalidates every passkey: enroll again. | |
| **Audience** | The database, in `broker_identity` | Not a credential, and it is not meant to change. A new one makes every key-signed agent log in again. | |

### The SSH CA key

warden uses whichever key the item holds when an approval happens, so the
transition is on the targets. `TrustedUserCAKeys` and `authorized_keys` can each
hold several CA keys.

1. Generate a new unencrypted Ed25519 key.
2. On every certificate target, **add** the new public key, keeping the old one.
3. Replace the private key in the item tagged `warden:ssh-ca`. Keep exactly one
   item with that tag: two is an error, and refused until fixed.
4. Run `warden-server doctor`: the `ssh-ca` check loads the key. Make one request
   to confirm that a target accepts the new certificate.
5. Wait for the last certificate signed by the old CA to expire. The longest
   possible duration is 365 days after step 3.
6. Remove the old public key from every target, and reload `sshd` if the key was
   in a `TrustedUserCAKeys` file.

**If the old key may be compromised**, or you must cut certificate access off now,
do step 6 straight away. That refuses new logins with any certificate that key
signed, and it is the one way warden's setup offers to
[revoke certificates](threat-model.md#accepted-residual-risks) today. Agents with a
live grant have to ask again.

**It does not end sessions that are already open**, and neither does a certificate
expiring: `sshd` checks a certificate when it authenticates, and not afterwards.
We confirmed this on a throwaway OpenSSH 10.3 server: a session kept running after
its certificate expired and after the CA was removed and `sshd` reloaded, while new
logins were refused. So on each target, also:

7. See what the account is running: `ps -u <user>`. `who` is not enough, as it
   misses sessions without a terminal.
8. If the account is [used by warden alone](ssh-targets.md#the-recommended-setup-one-user-per-agent),
   end all of it, **as root**: `pkill -KILL -u <user>`. Run from another account it
   only fails. That also ends what a session left running in the background. Then
   check with `ps -u <user>`, and repeat until nothing is left: a process that keeps
   forking can slip past one pass. If it cannot be cleared, restart the host. On an
   account that does other work too, `pkill -u` would stop that as well, so kill the
   processes you identified instead.
9. Look for what would outlast this: cron jobs, added `authorized_keys` lines,
   services, and anything started under another account through `sudo`, which
   `pkill -u` does not match. warden cannot see any of it. Anyone holding the old
   key could also have signed any principal, so read each target's `sshd` log for
   the period: it names each certificate's key id and CA.

We ran steps 7 and 8 in a Debian 12 container with OpenSSH 9.2: `pkill` as root
ended a live session, and a process that kept replacing itself took a second pass.
They have not been run on a real target. Check that they work on yours, in
particular on an appliance whose tools differ.

To refuse one certificate and not the whole CA, `sshd`'s `RevokedKeys` setting takes
a list of keys ([`sshd_config(5)`](https://man.openbsd.org/sshd_config#RevokedKeys)).
It too applies to new logins only.

## 8. How the project keeps this true

- **Every change** passes `cargo fmt`, clippy with `all` and `pedantic` denied,
  all tests and `cargo doc` with warnings denied. A lint is silenced only with
  `#[expect]` and a reason, which clippy enforces. The list is
  [`gate.sh`](../scripts/gate.sh), which [`ci.yml`](../.github/workflows/ci.yml) calls.
- **The tests** cover forgery and replay ([`signed/`](../crates/broker/tests/it/signed/)),
  approval binding ([`approval/`](../crates/broker/tests/it/approval/)), proxy
  rules and redaction ([`proxy/`](../crates/broker/tests/it/proxy/)), and the
  relay against a real OpenSSH server ([`relay/`](../crates/broker/tests/it/relay.rs)).
  This document's claims are not themselves tested, but the
  [protocol's test vectors and worked client](agent-protocol.md#4-test-vectors) are.
- **Dependencies**: `cargo deny` for advisories, licences and sources, nightly
  too ([`advisories.yml`](../.github/workflows/advisories.yml)); a 3-day minimum
  age for new crate versions
  ([`crate_age.py`](../.github/scripts/crate_age.py)); dependency review on pull
  requests.
- **CI itself**: actions pinned to full commit hashes, checked by `zizmor`.
- **Static analysis**: GitHub CodeQL, and OpenSSF Scorecard
  ([`scorecard.yml`](../.github/workflows/scorecard.yml)).
- **The `main` branch** takes pull requests only, with signed commits, linear
  history and required checks.
- **What the checks do not prove**: the workflows' checks run from the pull request's own
  files, the workflows and the scripts they call included, so a change can weaken the check
  that judges it and still be green. They catch mistakes, not a change written to get past
  them. What stands against that is the maintainer's decision to merge: nobody else has to
  approve the maintainer's own changes ([governance](../GOVERNANCE.md#review)), and some
  Dependabot updates [merge by themselves](../.github/workflows/dependabot-automerge.yml)
  once the checks pass. A release also needs the owner's approval, within the limits of R11
  [above](#1-security-requirements). A change to a workflow, a script or a test's
  configuration needs the closest reading.
- **Releases**: the image, the CLI's packages and the CLI and server binaries have build-provenance attestations
  ([`release.yml`](../.github/workflows/release.yml)). The Homebrew tap's formula
  is bumped from the release's signed manifest, and the tap's required checks verify
  it against that manifest before it merges
  ([caldrin-dev/homebrew-tap](https://github.com/caldrin-dev/homebrew-tap)).
- **Fuzzing and coverage**: a scheduled job fuzzes the code of warden's own that
  parses the input easiest to reach (the targets are in
  [`fuzz/`](../fuzz/Cargo.toml)). The SSH wire format is
  [`russh`'s to parse](#ssh-input-before-login). CI
  also reports which lines the tests do not reach.
- **Not yet in place**: an independent review.

When behaviour changes, [`AGENTS.md`](../AGENTS.md) requires the documents to
change in the same pull request. That includes this page and, for anything that
moves a risk, [the assessment](security-assessment.md).
