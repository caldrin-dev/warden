# warden

[![CI on main](https://github.com/caldrin-dev/warden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/caldrin-dev/warden/actions/workflows/ci.yml?query=branch%3Amain)

warden is a self-hosted **approval broker** for AI agents and scripts.

An agent asks for temporary access to a server or an API and says why. You
get a notification on your phone, read the goal and exactly what would be
granted, and approve with a passkey. warden then hands out access for a limited
window. When the window ends, API calls through warden are refused and relay
sessions are closed. On an SSH certificate target new logins stop, but a session
already open keeps running until it ends or is ended on the target. The agent's
machine holds no reusable target SSH key, API token or target password.
It authenticates with an agent key or an explicitly enrolled
[trusted device](docs/trusted-devices.md). The exception is a [GitHub token](#github-tokens), which the agent holds for an hour.

The [project page](https://warden.caldrin.dev/) shows the flow, the
use cases and how to start.

<img src="docs/design/mockups/approve-iphone-light.png" alt="The approve page on a phone: the agent, the access with a read-only badge, the goal, the fingerprint, the grant window and the Approve and Deny buttons" width="320">

For [Cloudflare](docs/cloudflare.md), run enrolled Wrangler, cf and HTTP clients through
`warden launch`. The broker mints and revokes a child token for each approved request.

For [AWS](docs/aws.md), run the stock AWS CLI through `warden launch`, with no AWS key. The broker
logs in to a role for each approved call, and the credential, which lasts 15 minutes, stays with it.

## Try the demo

A local demo shows the whole flow on one machine, with no Tailscale, 1Password,
Docker or phone. **It is a demo and is not secure for real use**: everyone on the
machine counts as the owner. You need a browser on that machine that can create a
passkey.

Build the [demo from source](docs/demo.md) with [Rust](https://rustup.rs), a C
toolchain and PostgreSQL 16 or newer. The script creates a private database
cluster for this run and removes it on exit.

```sh
git clone https://github.com/caldrin-dev/warden && cd warden
cargo build --locked -p warden-demo -p warden-broker-cli
bash scripts/postgres-test.sh target/debug/warden-demo
```

It covers API calls only.
[What it does and does not show](docs/demo.md).

For a real setup, go on to the [recommended setup](#recommended-setup) and the
[quick start](#quick-start).

## Who warden is for

warden is for people who leave AI agents or scripts working for them while
they get on with something else, and want them to reach their own servers,
devices and APIs without holding a standing credential for them. You run the server
yourself, so you need to be comfortable administering a Linux host and a
tailnet.

Each warden server has one owner and can serve many agents. The owner approves
individual requests and can set [automatic approval rules](docs/github-app.md#automatic-approvals)
for recurring grants. **Approve once** grants a single window. **Always
approve** reviews the exact permission for that agent and lets you limit each
future grant and set an end date. In **Access**, revoke a grant to stop it now,
or remove the rule to stop future approvals too.

**Status: early.** The current release is **0.48.0**. warden has a single
maintainer and has not had an independent security review. Before 1.0,
expect this to change:

- **Settings and upgrades.** Releases can include breaking changes, and
  database migrations are one-way. Read the [changelog](CHANGELOG.md) and
  back up before you upgrade.
- **How you install and set it up.** Setup is manual.
- **Which setups exist.** See [Supported setups](#supported-setups).

## Why warden

Password managers already keep secrets away from agents. With 1Password,
for example, an agent can use an SSH key through the SSH agent or run a
command with `op run`, and never see the secret itself. But each use is
approved on the computer, with the desktop app unlocked. That works while
you sit next to the agent. It does not work when you are away from that
computer, or when the agent runs on another machine. The request waits for
an unlock or a fingerprint you cannot give from where you are. Nothing is more
frustrating than coming back to your Mac to find the agent has sat on a
1Password prompt the whole time.

The usual way around this is a standing credential on the agent's machine,
such as an API token, an SSH key or a vault service account token. Those
work unattended, but they also work for anything at any time, and the
agent (or whatever compromises it) holds them for good. warden exists because
that is not an acceptable price for never getting stuck: no SSH key, API token or
target password on the agent's machine. On a trusted device, every process
can use the machine's grants and standing permissions. The operator can allow
repeated GETs to exact URLs at enrolment. No device gets these by default.

Password managers are starting to close this gap. As of late 2026,
1Password lets some personal agents sign in to websites after you approve
each request. Its enterprise Privileged Access product grants
just-in-time access to infrastructure, with approvals in team tools like
Slack. Neither covers what warden is for: a coding agent in a terminal
getting SSH and API access to your own servers and devices, approved from
your phone, on a server you run.

warden takes a different approach: approval moves to your phone. The agent
asks for one piece of access, for one stated goal and a proposed duration. You
can edit the duration, approve the request, or deny it from wherever you are. The secrets stay in your vault
and on the warden server (with the [weaker local backend](docs/local-backend.md),
on the server alone), and the agent only gets access for a limited window.

warden still needs a person. It frees you from the computer, not from
deciding. If nobody answers, the request expires after 30 minutes by default, or
soon after the agent stops waiting for it, and the agent has to ask again.
You can approve any grant for 1 minute through 365 days. An agent working
through the night has to stop and wait when its grant ends, or when it needs
something you have not approved, until you wake up. That is the trade: you stay in the loop,
and the agent holds no lasting credential for your servers or APIs.

## How it works

```
 agent machine                  warden (your server)              your phone
 ─────────────                  ────────────────────              ──────────
 warden request ssh web-01 ──▶  checks policy in PostgreSQL
   --goal "restart the …"       notifies you ───────────────────▶ notification
                                                                  approval page
                                approval ◀─────────────────────── passkey ✓
 ◀── grant (15 min) ─────────── issues the access

 warden ssh web-01 ───────────────────────────────────────────▶  web-01
   (short-lived certificate, or a session through warden's relay)
 warden http home-api GET … ──▶ adds the secret, calls the API,
                                redacts the answer
```

1. **Request.** The agent runs `warden request` with a target, a goal and a
   window (1 minute to 365 days). warden checks the requested access against
   the approved policy in Warden's PostgreSQL catalog.
2. **Approve.** You get a notification (Home Assistant or ntfy). The link
   opens the approval page, reachable only from your phone over Tailscale,
   where you can change the duration before approving with a passkey, or deny. Missed it? The request waits on the
   Pending page until it expires.
3. **Use.** The agent gets exactly what you approved, for the window you
   chose, and warden writes what it does to a tamper-evident audit log.

What warden can grant:

| Access | How the agent gets it | What the agent never sees |
|--------|-----------------------|---------------------------|
| **SSH, certificate mode** | A certificate signed by warden's SSH CA, for a key that exists only in memory. It is valid for new logins during the window. A session already open keeps running after it, and warden cannot end it. | A reusable key for the target. |
| **SSH, relay mode** (appliances, password-only hosts) | A session through warden's SSH relay; warden logs in to the target. warden closes the session when the window ends or the grant is revoked. | The target's key or password. |
| **HTTP API calls** | warden makes each call, adds the secret, and returns the answer with the secret redacted. Calls are refused once the window ends or the grant is revoked. Before approving, you can leave out some of the HTTP methods asked for. | The API secret. |
| **GitHub** | A token from a [GitHub App](docs/github-app.md) you create for your agents, minted by warden for each hour of use under an approved grant, for `git` and `gh`. | The App's private key. **The token itself is the exception:** the agent holds it for an hour, it covers one repository of its grant (and can still open issues, and to be assumed comment, on public repositories, installed or not), and neither revoking a grant nor its expiry recalls one already minted, which can work for up to an hour past the grant's end. |

## Recommended setup

Run warden with **Tailscale, Docker and 1Password**, on a Linux server
dedicated to it. Tailscale is required today; Docker and 1Password have
[weaker alternatives](#supported-setups). What each part protects:

- **Tailscale** keeps warden off the internet and tells it who is calling.
  The tailnet policy keeps the approval page off agent machines, so a
  prompt-injected agent cannot put an approval prompt in front of you on a
  machine it controls.
- **Docker** runs warden and 1Password Connect as hardened containers: no
  capabilities, a read-only root filesystem and no published ports. Connect
  sits on its own network, so it cannot reach warden's listeners and forge
  your identity.
- **PostgreSQL 16 or later** stores Warden's state and credential policies.
  [Initialize or migrate the database](docs/postgres.md) before starting the broker.
- **1Password** holds credentials in a dedicated vault. Warden reads them by
  vault, item and field ID through a read-only Connect token. Keep the approved
  catalog digest outside the database.

### Supported setups

The first two use Docker and differ in how warden joins the tailnet. The first
three use 1Password Connect, which 1Password ships only as a container. The fourth
row changes where the secrets are, under any of them.

| Setup | State | Access | What it costs in security |
|-------|-------|--------|---------------------------|
| **Tailscale Services** on the host | Recommended. The [guide](docs/deployment.md#1-the-recommended-layout) is the main path. | SSH certificates, API calls. No SSH relay. | [The whole host is trusted](docs/deployment.md#who-can-reach-the-listeners). Any local process can reach the listeners and forge your login. That cannot approve anything, but it can read the history, revoke grants and use a stolen bearer key, so the host must run nothing else untrusted. |
| **Tailscale sidecar** container | [Documented](docs/deployment.md#10-the-sidecar-layout-for-relay-targets), but not yet tested end to end. | SSH certificates, API calls, SSH relay. | Other host processes cannot reach the listeners, but firewall rules can no longer tell warden's traffic from Tailscale's, and hardening the Tailscale container is untested. With relay targets, warden also [reads and uses their credentials](docs/threat-model.md#relay-mode-residual-risks), so a compromised warden can expose them. |
| **systemd service**, warden outside a container | [Documented](docs/deployment-systemd.md), but not yet tested on a clean host. Needs 0.9.0 or later. Releases after v0.9.0 attach attested binaries for Linux amd64 and arm64; otherwise build from source. | SSH certificates, API calls. No SSH relay. | As for Tailscale Services, the whole host is trusted. warden also [loses the image's isolation](docs/deployment-systemd.md#1-what-holds-what-is-replaced-what-is-lost): it shares the host's filesystem (read-only) and network stack. |

| **Local files** instead of 1Password | [Documented](docs/local-backend.md). The backend is tested; its Docker and systemd examples have not been run on a real host. Needs 0.9.0 or later. | As the layout it runs on. | **A compromised host gets every secret**: the vault's separation from the host is gone, and with it the [read-only token boundary](docs/threat-model.md#the-local-secret-backend). Backups and disks hold the secrets too. 1Password stays the recommendation. |

The [local demo](docs/demo.md) is for trying warden, not one of these setups:
it is not secure for real use.

Approving without Tailscale is planned but **does not exist yet**
([#75](https://github.com/caldrin-dev/warden/issues/75)).

### Requirements

- A Linux server dedicated to warden, on a
  [Tailscale](https://tailscale.com) tailnet. warden is reachable only over
  the tailnet.
- **Docker Engine 28 or later and Docker Compose 2.33 or later.** Older
  engines let other LAN machines reach unpublished container ports, which
  would expose warden's listeners
  ([why](docs/deployment.md#deploying-warden)).
- A 1Password account that can run a
  [1Password Connect](https://developer.1password.com/docs/connect/) server
  (recommended; [local files](docs/local-backend.md) are the weaker alternative).
- A phone with a passkey (and on the tailnet).
- A notification channel: [Home Assistant or ntfy](docs/notifications.md).
- On each agent machine: the `warden` CLI and OpenSSH.

## Quick start

This is the short path through the recommended setup, and it needs everything
above. To look first without any of that, [try the demo](#try-the-demo).
[Deployment](docs/deployment.md) explains each step and the reasons behind
it; follow it for a real setup.

1. **Tailscale.** Tag the server `tag:warden-host`, and publish warden as
   two [Tailscale Services][svc]: `svc:warden` (the approval UI) granted to
   your phone only, and `svc:warden-api` (the agent API) granted to the
   agent machines only. Add policy tests so the agent machines can never
   reach the approval UI.
   [The policy and commands](docs/deployment.md#2-tailscale).
   SSH **relay** targets (appliances that cannot trust a CA) need the
   [sidecar layout](docs/deployment.md#10-the-sidecar-layout-for-relay-targets)
   instead; that recipe has not yet been tested end to end.

2. **1Password.** Create a dedicated `Warden` vault, a Connect server for
   that vault only, a read-only token, and the SSH CA key. Run this in a
   private directory: `op connect server create` writes the credentials
   file `1password-credentials.json` there, and the token is printed once
   ([how to move both safely](docs/deployment.md#3-1password)):

   ```sh
   op vault create Warden
   op connect server create warden-connect --vaults Warden
   op connect token create warden-read --server warden-connect --vault Warden,r
   op item create --vault Warden --category "SSH Key" \
     --title warden-ssh-ca --tags warden:ssh-ca --ssh-generate-key ed25519
   ```

3. **Run Connect and warden** with Docker Compose: hardened containers, no
   published ports, Connect on its own network. [Verify the image](docs/verifying-releases.md)
   before deployment.

   ```sh
   gh attestation verify oci://ghcr.io/caldrin-dev/warden:0.48.0 --owner caldrin-dev
   ```

   [The Compose file](docs/deployment.md#5-run-warden),
   [every setting](docs/configuration.md), and
   [the notification channel](docs/notifications.md), which warden needs in
   order to start.

4. **Publish the Services** on the server:

   ```sh
   tailscale serve --service=svc:warden     --https=443 --bg http://172.31.250.10:8081
   tailscale serve --service=svc:warden-api --https=443 --bg http://172.31.250.10:8080
   ```

5. **Enroll your passkey.** Run this, then open the printed URL on your
   phone and enter the code:

   ```sh
   docker compose exec warden /warden-server enroll
   ```

6. **Add a target.** Create its item in the vault and let the host trust
   the CA for that target only. [SSH targets](docs/ssh-targets.md),
   [API secrets](docs/1password-items.md#api-secret).

7. **Enroll an agent** and log in from its machine. With a signing key, on the
   server, with the agent's public key line:

   ```sh
   docker compose exec warden /warden-server agent add build-agent \
     --public-key "ssh-ed25519 AAAA… build-agent"
   ```

   Then on the agent machine, with Homebrew (binaries, `.deb`, `.rpm` and
   building from source are in Agent usage):

   ```sh
   brew install caldrin-dev/tap/warden
   warden login --server https://warden-api.example.ts.net --agent build-agent \
     --ssh-key ~/.ssh/build-agent.pub
   ```

   Which key to use (and when a bearer key is the right choice) is in
   [Agent usage](docs/agent-usage.md#one-time-setup). Then give the agent its
   instructions: `warden prime` prints them, with what the broker offers it, and
   `warden list` shows what it may ask for. [Agent instructions](docs/agent-instructions.md)
   says how to hand them over, with a session-start hook or one line in its
   `AGENTS.md`. For Claude Code, `warden setup claude` installs the warden plugin,
   which runs that hook and checks each shell command for a way around warden
   ([The Claude Code plugin](docs/agent-usage.md#the-claude-code-plugin)). The
   check catches honest mistakes; it is not a security boundary.

8. **Request and use access:**

   ```sh
   warden request ssh web-01 --user build-agent --for 15m \
     --goal "restart the web container after the config change in PR #42"
   warden ssh web-01 -- docker restart web
   ```

[svc]: https://tailscale.com/kb/1552/tailscale-services

## Signing commits

warden can hold the key that signs an agent's commits, so that a branch requiring
signed commits does not need a signing key on the agent's machine. You approve
the request with your passkey, for 30 days by default. After `warden setup git`,
git signs through warden with no prompt:

```sh
warden request signing --goal "Sign build-agent's commits"
warden setup git
git commit -m "..."
```

The goal is modest and worth stating exactly. warden keeps the key from being copied,
records every signature (grant, agent, commit, parents, tree, author), and lets you cut
off one agent at once. **A signature means warden signed the commit for that agent, not
that you reviewed the change.** During a grant, warden signs anything that agent commits.

With this set up, signing is required: with no active grant, or with the broker out of
reach, `git commit` fails and says why and how to ask. warden never makes the commit
unsigned for you. It signs commits only, never tags. See
[Agent usage](docs/agent-usage.md#signing-commits), which also says how to undo the setup,
[Deployment](docs/deployment.md#3-1password) and the
[threat model](docs/threat-model.md#commit-signing).

## GitHub tokens

For unattended review queues, [scheduled reads](docs/github-app.md#scheduled-reads)
use a separate, read-only rule and never open an approval prompt.

One broker can serve personal and organization repositories. Configure a
[private App per account](docs/github-app.md#put-the-app-in-1password).
Each request covers repositories from one account.

warden can give an agent a token for GitHub, from a GitHub App you create and install only
on the repositories the agent may reach, so that no personal access token or deploy key lives
on its machine. You approve the request with your passkey, for 30 days by default.
After `warden setup github`, `git` and `gh` take tokens from warden, and a push gets a
token for the next hour with no prompt:

```sh
warden request github example-owner/example-repo --goal "Push branches and open PRs for build-agent's fixes"
warden setup github
git push
```

`warden setup github --undo` and `warden setup git --undo` take the setup out again, and leave
what you changed since.
[Upgrading](docs/upgrading.md#undoing-the-git-setup-of-an-older-version) says what they cannot put
back after a setup by 0.27 or older.

The token is the one credential in warden that the agent holds and can use on its own: it
lasts an hour, covers one repository of its grant, with the permissions you set
(by default `contents`, `pull_requests` and `issues` write), can still open issues and, to be assumed, comment on public repositories, installed or not, and **neither revoking a grant nor its expiry recalls a
token already minted**, which can work for up to an hour past the grant's end. What an agent can do with it is decided on GitHub, by where you install the App
and the rules you set there. Use **Choose GitHub permissions** in
[automatic approvals](docs/github-app.md#installation-rules) to see what
the App requests, what its installation has and which levels your policy
allows. The picker refreshes while open. Agents can ask for any other permission
that the App holds with `--extra-permissions`, unless you [set a
limit](docs/github-app.md#permissions), and you approve each. Check sensitive ones such as
`workflows` carefully: what you approve reaches every session of that agent. Before you approve, **Choose what to allow** lets you leave out
repositories or permissions: [Approve only part](docs/github-app.md#approve-only-part-of-a-request).
See [GitHub tokens for agents](docs/github-app.md)
and the [threat model](docs/threat-model.md#github-tokens).

## Releases

For repositories under different accounts, configure a separate
[release App](docs/github-app.md#the-release-app) per owner. Each repository
still needs its own signing key.

An agent can ask you to approve one release: one tag, at one commit, of one repository. You read
the commit, its date and the changelog section on your phone, which the broker fetched from
GitHub and not from the agent, and approve with your passkey. A red warning says when the commit was
not merged into the default branch. The request defaults to one day. The grant can end sooner when its last step is used. The broker then takes the steps itself, each once, with a signing key and a GitHub
App it holds and the agent never sees. `tag` signs the tag and creates it, and
`publish` makes the draft public:

```sh
warden request release example-owner/example-repo v1.2.3 --commit <sha> --goal "Release 1.2.3"
warden release tag example-owner/example-repo v1.2.3
warden release sign-manifest example-owner/example-repo v1.2.3 warden-1.2.3-SHA256SUMS
warden release publish example-owner/example-repo v1.2.3
```

You can also approve the next releases of a repository ahead, up to 20 and until an end date, so
that a release does not wait for you when it is ready:

```sh
warden request release example-owner/example-repo --next 2 --for 7d --goal "The new import, and a fix release if needed"
```

You then do not see a release before it is made: any commit on the default branch can be released. warden
notifies you of each one, and what the rule does not cover still asks you. See [Asking for releases
ahead](docs/agent-usage.md#asking-for-releases-ahead).

The release key lives only in the broker. Two risks stay: the agent's routine GitHub token can still
publish a draft early, and until agents run as a separate user (#186) they can read your own `gh`
token. See [Agent usage](docs/agent-usage.md#releases),
[GitHub tokens for agents](docs/github-app.md#the-release-app) and the
[threat model](docs/threat-model.md#phone-approved-releases).

## Documentation

An operator can authorize a [native controller](docs/native-controller.md)
to approve individual operations for verified local sessions. This is a
separate trust decision. No controller or permissions exist on upgrade.
Agents can request [Nomad job names and status](docs/agent-usage.md#nomad-workload-counts)
with a 15-minute API grant. Only a passkey decision can save a recurring rule from such a request.
A [phone that you enrolled](docs/approver-devices.md) saves one only by approving a permission asked ahead for calls of `warden launch`,
or, for a [launcher's call](docs/launchers.md#always-approving-a-kind-of-call), with its approval.

On macOS, the [standalone launcher](docs/agent-usage.md#standalone-launcher)
can run the stock Nomad CLI, the [stock AWS CLI](docs/aws.md#use-the-aws-cli), or a single
program such as `curl` for [Tailscale's API](docs/agent-usage.md#tailscales-api), without a
controller. It runs no shell script and no
tool that starts other programs, such as Terraform. Request an exact operation
up front or review it when the tool sends the request. Each operation is a
[request](docs/proxy-operation.md#a-call-is-a-request) like any other: the owner finds it
in Pending and History, and decides on it with a passkey, or on an [approver device](docs/approver-devices.md). [Upgrade the broker and CLI](docs/upgrading.md#upgrading-to-0350)
before using device login. Operators can bind launcher policy to a
[trusted device](docs/trusted-devices.md). Every process on that device
shares the identity and can ask for operations with it.

With 1Password Connect the controller can [read Nomad job status or dispatch
a fixed template](docs/native-controller.md#nomad) without receiving an ACL token.

| Document | For |
|----------|-----|
| [Local demo](docs/demo.md) | Trying the flow on one machine, and what that leaves out. |
| [Deployment](docs/deployment.md) | Running warden safely: Tailscale, 1Password Connect, networks, notifications, backups, upgrades. |
| [Configuration](docs/configuration.md) | Every environment variable and command of the server and the CLI. |
| [SSH targets](docs/ssh-targets.md) | Setting up hosts: one user per agent, certificate-only logins, relay targets. |
| [Credential catalog](docs/postgres.md) | PostgreSQL setup, credential bindings, policy edits and migration from [legacy items](docs/1password-items.md) |
| [GitHub tokens](docs/github-app.md) | Creating the GitHub App for agents, its limits, and what to set up on GitHub; and the separate release App. |
| [Local files](docs/local-backend.md) | The weaker backend without 1Password: its policy file, secret files and what it gives up. |
| [Notifications](docs/notifications.md) | Home Assistant and ntfy. |
| [Agent usage](docs/agent-usage.md) | Setting up an agent and how it should ask for access. |
| [Agent instructions](docs/agent-instructions.md) | The rules an agent follows to ask for access, which `warden prime` prints with what the broker offers it; a session-start hook, a one-line rule or a block to paste. |
| [Examples](docs/agent-examples.md) | An SSH deployment and an API call, end to end. |
| [Agent protocol](docs/agent-protocol.md) | The agent API, for writing another client. |
| [Trusted apps](docs/trusted-apps.md) | Trusting a program by a key of its own, for a role with an end, and removing it. |
| [Launchers](docs/launchers.md) | Storing what a trusted app with the role `launcher` may ask for, with an example of each kind, converting the ceiling of a native controller, and how a launcher registers, renews and closes a launch, asks for a GitHub call, watches it and withdraws it, how you approve or deny one, and how an approved one is sent once. |
| [Approver devices](docs/approver-devices.md) | Enrolling a phone that can approve ordinary requests with a key of its own, what keeps the passkey, and what the phone and the broker sign, byte for byte, with test vectors. |
| [Verifying a release](docs/verifying-releases.md) | Checking signatures and attestations on the CLI, the image and the tags. |
| [Reproducing a build](docs/reproducing-builds.md) | Rebuilding a release and comparing it with what was published. |
| [External interfaces](docs/interfaces.md) | Everything warden accepts and calls, with the approval UI's routes and the SSH relay. |
| [Threat model](docs/threat-model.md) | What warden protects, what it does not, and what it assumes. |
| [Assurance case](docs/assurance-case.md) | Trust boundaries, design principles, weaknesses and cryptography, with pointers to the code, and how to replace each credential. |
| [Security assessment](docs/security-assessment.md) | A dated ranking of what is most likely to go wrong. The project's own, not an independent review. |
| [Design](docs/design.md) | The design and its decisions. |
| [Design language](docs/design-language.md) | The approval UI's visual design. |
| [Upgrading](docs/upgrading.md) | The upgrade path, and which releases get fixes. |
| [Building and dependencies](docs/building.md) | Building from source, and how dependencies are chosen and tracked. |
| [Roadmap](docs/roadmap.md) | What warden intends to work on next. |
| [Contributing](CONTRIBUTING.md) | Where to discuss, reporting bugs, making a change, the test policy. |
| [Governance](GOVERNANCE.md) | Who decides, roles, and who has access to what. |
| [Code of conduct](CODE_OF_CONDUCT.md) | Contributor Covenant 3.0, and where reports go. |

## Security

- **An agent can only ask.** Your passkey authorizes individual approvals and automatic approval
  rules. A phone that you enrolled with it can approve ordinary requests too. It saves a rule only by
  approving a permission asked ahead for calls of `warden launch`, or with its approval of a [launcher's
  call](docs/launchers.md#always-approving-a-kind-of-call). A [broker file](docs/github-app.md#file-managed-approvals)
  can reduce GitHub installation access. Increases require a passkey.
  [Installation rules](docs/github-app.md#installation-rules)
  can cover every GitHub repository and future permission of one installation. The approval pages
  are reachable only from your phone.
- **Bounded grants.** Each grant is limited to the duration and scope you approve,
  with a duration from 1 minute to 365 days. API requests are read-only unless the agent asks
  for more, and the page says so. On a certificate target the limit is on new
  logins: [one already open continues](docs/threat-model.md#accepted-residual-risks).
- **No standing credentials for your systems on the agent machine.** SSH keys
  are made per request and live only in memory; API and relay credentials never
  leave warden. The agent uses its device capability, a signing key or a
  bearer key. It can ask for access and use active grants until you revoke the
  agent, but cannot approve anything. A key in hardware cannot be copied; a key
  file or a bearer key [can be](docs/security-assessment.md#ranked-risks). The
  exception is a [GitHub token](#github-tokens): the agent holds it for an hour.
- **Nothing on the internet.** warden is reachable only over your tailnet,
  never through Funnel.
- **Audited.** Every request, decision, relay session and API call goes to a
  hash-chained audit log. Certificate logins go straight to the target, so
  only its `sshd` logs them. Secrets never reach the log or the notifications.

warden does not protect against whoever controls the warden host (it is the
root of trust; with the local backend it holds every secret too) or the
1Password vault, against an approved agent or code on
its machine misusing its window, or against a misleading goal you approve.
Grants are not yet tied to a task, so one
agent's sessions can share them
([#49](https://github.com/caldrin-dev/warden/issues/49)), a revoke stops an API
call in flight but cannot undo what the API did with it, and it does not cancel
an issued certificate ([#35](https://github.com/caldrin-dev/warden/issues/35)). The
[threat model](docs/threat-model.md) has the full picture.

Report a vulnerability privately as described in [SECURITY.md](SECURITY.md).

## Components

| Component | Crate | What it is |
|-----------|-------|------------|
| `warden-server` | `warden-broker` | The broker: agent API, approval UI, SSH CA, SSH relay, HTTP proxy, notifications, audit log, PostgreSQL state. Runs as a container. |
| `warden` | `warden-broker-cli` | The agent's CLI: requests access, waits for the decision, keeps the per-grant key in an `ssh-agent`, wraps `ssh` and makes API calls (`warden http`). |
| | `warden-agent-hook` | The pure detection library behind `warden hook check`: decides whether a shell command goes around warden. No I/O. |
| | `warden-broker-proto` | The wire types and the request-signing protocol shared by both. |

## Development

Start with [CONTRIBUTING.md](CONTRIBUTING.md). The tools to install are in
[Building and dependencies](docs/building.md).

The checks CI runs, such as formatting, clippy, the tests and `cargo deny`, are in
one script, which its jobs call too:

```sh
scripts/gate.sh
```

The relay tests start an unprivileged OpenSSH server, so they need
`/usr/sbin/sshd`. On Linux the password-target tests also need the current
user's password in `WARDEN_TEST_LOGIN_PASSWORD` (CI sets a random one).

Pull requests also run [zizmor](https://docs.zizmor.sh) on the workflows
(`scripts/gate.sh zizmor` locally) and [CodeQL](.github/workflows/codeql.yml).
CodeQL reports findings on pull requests and in GitHub's **Security** tab.
Every pull request runs fresh queries for all five languages. For changes
confined to [known prose files](.github/scripts/ci_scope.py), CodeQL can
reuse the Rust database from the exact base commit if its tool version
matches. Markdown embedded in the CLI or read by tests still triggers
full extraction. All five analyses also run on every push to `main` and nightly.

`cargo deny check advisories` runs
every night on `main`, so a newly published advisory shows up there before it
fails an unrelated pull request, and OpenSSF Scorecard reports weekly.

### Dependency age

Every crate version in `Cargo.lock` and `fuzz/Cargo.lock` must have been
published on crates.io at least 3 days before it is added, so a compromised or
broken release has time to be noticed and yanked. On each pull request,
[`.github/scripts/crate_age.py`](.github/scripts/crate_age.py) compares
the lockfiles with the base branch's and fails the build for a new or changed
version younger than 3 days; a lookup that fails fails the check. The release
workflow runs the same check against the previous release tag, so a tag never
ships a version that skipped it. Dependabot waits 3 days for routine updates across all ecosystems, and in a
checkout cargo itself passes over younger versions
([`.cargo/config.toml`](.cargo/config.toml)). That setting can be overridden, so CI
checks the versions actually recorded in both lockfiles.

The standard exception is the oldest release that fixes a security advisory. List
it in [`.github/crate-age-allow.toml`](.github/crate-age-allow.toml), one entry
per crate version, with a reason that names the advisory (RUSTSEC or GHSA):

```toml
[[allow]]
name = "some-crate"
version = "1.2.3"
reason = "Oldest release without RUSTSEC-2026-0001"
```

cargo refuses to lock such a version until it is told otherwise, for that command
only:

```sh
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p some-crate --precise "$VERSION"
```

The maintainer also approved `pin-project-lite` 0.2.19 for its upstream
soundness fix after all older compatible releases were yanked. The checker
accepts that report for this version only.

An entry whose version leaves `Cargo.lock` is stale and fails the check, so it
is removed with the update that replaces the crate. To run the check locally:

```sh
scripts/gate.sh crate-age
```

Pull requests follow [the template](.github/pull_request_template.md);
approval UI changes follow the [design language](docs/design-language.md).

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE),
at your option. Fingerprints are written in the EFF Short Wordlist 2.0, by the
Electronic Frontier Foundation, under CC BY 4.0: see [NOTICE](NOTICE).
