# Configuration reference

The `warden:cloudflare` catalog entry binds one issuer per account. Doctor reports overdue child cleanup under `cloudflare.tokens`. See [Cloudflare](cloudflare.md).

For a scheduler-managed standby, see [`warden-server serve --activation-file`](deployment.md#staging-a-replacement).
Without that option a broker still refuses to start if another holds the database lock.

`WARDEN_GITHUB_RULES_FILE` selects a broker-local TOML file for
[file-managed installation rules](github-app.md#file-managed-approvals).
It is independent of which permissions agents can request.

`warden login --device --server <URL> --agent <name>` verifies the Serve
capability and saves `device = true` without an SSH key or bearer. This
option conflicts with `--ssh-key`. In this mode the GitHub cache descriptions
below do not apply. See [trusted devices](trusted-devices.md).

This page lists every setting and command of `warden-server` (the broker)
and `warden` (the agent's CLI). For how to put them together, see
[Deployment](deployment.md) and [Agent usage](agent-usage.md).

## Server environment variables

`warden-server serve` reads its configuration from the environment and
refuses to start, naming the variable, when one is missing or invalid.
Values are never echoed in errors.

A `WARDEN_*` variable that the server does not know, such as a misspelled one, has no
effect, and a limit that is set but blank takes its default. The server logs a warning
for each at start, and doctor reports them under `settings`. The variables of the
`warden` CLI are known and not reported.

The broker's own HTTP clients (1Password Connect, the notifiers and the health
probe) ignore `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`: a proxy named
in the environment never sees the Connect token or the secrets it returns, and a
proxy is not supported for these connections.

### Required

| Variable | Meaning |
|----------|---------|
| `WARDEN_DEPLOYMENT` | The deployment's schema and id, `<schema>:<id>`, as `init-database` or the [offline importer](postgres.md) printed it. Not secret. warden works only on a database that holds this id, and never creates one by itself. The first [`stage-catalog`](postgres.md#catalog) runs without it; once it is set, `stage-catalog` checks it, and `--replace`, `--extend` and `--remove` need it. From an earlier version, it is the content of the file that <code>WARDEN_DB_PATH</code> named: see [Settings that are gone](#settings-that-are-gone). |
| `PGHOST`, `PGDATABASE`, `PGUSER` | PostgreSQL DNS name or absolute private socket directory, database and login. Set these on the broker and its administrative commands. |
| `PGSSLROOTCERT` | Absolute CA bundle path required for network connections. See [managed PostgreSQL](postgres.md) for TLS trust and client authentication. |
| `WARDEN_CATALOG_REVISION` | Required for Connect. Approved SHA-256 digest printed by `stage-catalog`. |
| `WARDEN_PUBLIC_URL` | The approval UI's URL: `https`, a domain name (not an IP address), no path, query or credentials. Its host is the WebAuthn relying party: changing it invalidates every enrolled passkey. Notifications link to it. |
| `WARDEN_OWNER_LOGIN` | The owner's Tailscale login (as Tailscale Serve reports it in `Tailscale-User-Login`). Only this login may use the approval UI or a bearer agent key. |
| `WARDEN_OP_CONNECT_URL` | The 1Password Connect API, for example `http://172.31.251.11:8080`. Plain `http` exposes the token and all it reads to that network, so it is accepted [only to a local or private host](#plain-http): use it only on the [private network](deployment.md#3-1password) that Connect shares with warden. Not with `WARDEN_SECRET_BACKEND=local`. |
| `WARDEN_OP_CONNECT_TOKEN` | The Connect token. Read-only, for the warden vault only. Secret; can be [read from a file](#secrets-in-files). Not with `WARDEN_SECRET_BACKEND=local`. |
| `WARDEN_NOTIFY` | The notification channels in priority order, comma-separated, lowercase: `homeassistant`, `ntfy`. See [Notifications](notifications.md). |

### Optional

| Variable | Default | Meaning |
|----------|---------|---------|
| `WARDEN_API_LISTEN` | `127.0.0.1:8080` | The agent API listener (`ip:port`). |
| `WARDEN_APPROVAL_LISTEN` | `127.0.0.1:8081` | The approval UI listener (`ip:port`). |
| `WARDEN_OP_VAULT` | `Warden` | The 1Password vault to read. Refused with `WARDEN_SECRET_BACKEND=local`. |
| `WARDEN_SECRET_BACKEND` | `1password` | Where targets, API secrets and the SSH CA key come from: `1password`, recommended, or `local`, [files on this host](local-backend.md), where a compromised host gets every secret. |
| `WARDEN_LOCAL_POLICY_FILE` | | Required with `WARDEN_SECRET_BACKEND=local`, and refused without it: the [policy file](local-backend.md#the-policy-file), an absolute path. |
| `WARDEN_LOCAL_SECRETS_DIR` | | Required with `WARDEN_SECRET_BACKEND=local`, and refused without it: the [only directory secrets are read from](local-backend.md#the-secret-files), an absolute path. |
| `WARDEN_ALLOW_PLAIN_HTTP` | | The URL settings that may use [plain `http`](#plain-http) to a host that is not clearly local or private, comma-separated. |
| `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL` | | Required when `homeassistant` is listed. Secret. |
| `WARDEN_NOTIFY_NTFY_URL` | | Required when `ntfy` is listed: the topic URL. |
| `WARDEN_NOTIFY_NTFY_TOKEN` | | An ntfy access token, sent as `Authorization: Bearer`. Secret. |
| `WARDEN_PROXY_MAX_RESPONSE_BYTES` | `1048576` (1 MiB) | The largest response a proxied API call may return, 1 to `67108864` (64 MiB). |
| `WARDEN_PROXY_MAX_CALLS_PER_AGENT` | `4` | Proxied calls in flight per agent, 1 to 64. |
| `WARDEN_PROXY_MAX_CALLS` | `16` | Proxied calls in flight overall, 1 to 256, at least the per-agent limit. |
| `WARDEN_REQUEST_PENDING_SECS` | `1800` (30 minutes) | How long a request waits for the owner before it expires, 60 to 86400 seconds. See [How long a request waits](#how-long-a-request-waits). |
| `WARDEN_REQUEST_MAX_PENDING_PER_AGENT` | database (`5`) | Requests of one agent that may wait for the owner at once, 1 to 256, at most the limit on new requests. See [Request limits](#request-limits). |
| `WARDEN_REQUEST_MAX_NEW_PER_AGENT` | database (`60`) | New requests one agent may make per window, 1 to 1024. See [Request limits](#request-limits). |
| `WARDEN_REQUEST_LIMIT_WINDOW_SECS` | database (`60` seconds) | Length of that sliding window, 60 to 3600 seconds. |
| `WARDEN_COMMIT_SIGNING_MAX_PER_DAY` | `5000` | Signatures per commit signing grant per UTC day, 1 to 1000000. At the limit commits fail until the next day, and warden tries once to notify the owner. See [the threat model](threat-model.md#commit-signing). A [launcher](launchers.md#signing-a-commit) has as many in any 24 hours, over all its projects and launches, and gets `429` beyond them. |
| `WARDEN_PROXY_MAX_CALLS_PER_DAY` | `10000` | Proxied calls per API grant per UTC day, 1 to 1000000. At the limit calls fail until the next day, and warden tries once to notify the owner. See [the threat model](threat-model.md#proxy-mode-residual-risks). |
| `WARDEN_RELAY_MAX_SESSIONS_PER_DAY` | `1000` | Relay sessions per relay grant per UTC day, 1 to 1000000. At the limit new sessions are refused until the next day, and warden tries once to notify the owner. See [the threat model](threat-model.md#relay-mode-residual-risks). |
| `WARDEN_LAUNCH_MAX_CALLS_PER_DAY` | `100000` | Calls of `warden launch` that one automatic approval rule approves per UTC day, 1 to 1000000. At the limit such calls fail until the next day, and warden tries once to notify the owner. The same number holds for each rule for the calls of a launcher, which ask the owner at the limit. See [Calls that a rule approves](#calls-that-a-rule-approves). |
| `WARDEN_GITHUB_UNUSED_DAYS` | `14` | Days after which a GitHub token grant that its agent leaves unused ends, 1 to 365, or `0` to turn this off. A grant with a sensitive permission has 3 days, or this number if it is less. Only time in which the server runs counts. See [Grants that nobody uses](github-app.md#grants-that-nobody-uses). |
| `WARDEN_REQUEST_LINK_HOSTS` | unset (no links) | The hosts a request may link to, separated by commas. See [Links in requests](#links-in-requests). |
| `WARDEN_RELAY_PUBLIC_ADDR` | unset | Where agents reach the SSH relay, `host:port`. Unset turns the relay off: requests for relay targets are refused. |
| `WARDEN_RELAY_LISTEN` | `127.0.0.1:2222` | The SSH relay listener. Used only when `WARDEN_RELAY_PUBLIC_ADDR` is set. |
| `WARDEN_RELAY_HOST_KEY_FILE` | | Required with `WARDEN_RELAY_PUBLIC_ADDR`: the file with the relay's SSH host key, which warden only reads. See [The relay's host key](#the-relays-host-key). |
| `WARDEN_RELAY_MAX_SESSIONS` | `16` | Relayed sessions open at once, 1 to 1024. Each grant may hold 4. The [commands of trusted apps](launchers.md#running-a-command-over-ssh) take up to 4 of these places, so at 4 or less they can take all of those of the agents. |
| `WARDEN_RECEIPT_KEY_FILE` | unset | The file with the broker's receipt key, which warden only reads. Unset, approver devices are off. See [The receipt key](#the-receipt-key). |
| `RUST_LOG` | `info` | Log filter, in [`tracing` `EnvFilter`](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html) syntax. Above `info`, dependencies log too, and warden does not control what they say: keep the default in production. |

Pass the secrets from a secret manager, an environment file readable only by
root, or a file as below, never on a command line or in a repository.

### Links in requests

A request can carry a link to where it came from, such as a pull request, for you
to open before deciding. By default none can. `WARDEN_REQUEST_LINK_HOSTS` lists the
hosts that are allowed, separated by commas:

```sh
WARDEN_REQUEST_LINK_HOSTS=git.example.com,sessions.example.com
```

Each is a host name, matched exactly: no scheme, port, path or wildcard, a subdomain
is another host, and an international name is written as `xn--…`. At most 64 hosts.
warden refuses to start on anything else.

**A request with a link to any other host is refused** with a 400, before anything
is stored or anyone is notified, rather than shown as plain text. A long URL in
text is still something to copy, and a request that cannot be shown as made should
not be on the page where you approve. An agent can make the request again without
the link.

The list is read at each page, too. If you remove a host, a request that already
has a link to it shows the host as text, saying that it is not a link.

List only hosts you would open a link on anyway, and where opening a page changes
nothing. Remember that **the page behind a link is the agent's too**: a compromised
agent can write a pull request as easily as a goal, and a host you list may let
anyone publish on it. A link helps you understand a request, and is not evidence for
it. The [threat model](threat-model.md) says what is checked.

### How long a request waits

A request waits for the owner for `WARDEN_REQUEST_PENDING_SECS`, 30 minutes by default. Then
it expires, and the agent has to ask again. A change of the setting applies to new requests.

It ends sooner when warden no longer hears a client wait for it. Once a client has waited for a
request with a [long poll](agent-protocol.md#get-v1requestsid-long-poll), as the CLI does, or
`warden launch` has polled the status of its operation, the broker ends the request two minutes
after the last such wait ended, as a **caller timeout**: the command stopped waiting, or lost
contact with warden, before you answered. That is not the same as **expired**, which means that
you did not answer in time. A request whose time is over is `expired`, also when the broker was
down at that moment: nothing that happens later changes that. When a tool under `warden launch`
closes its connection, the launcher tells the broker, and the request ends at once. History,
Pending, an open approval page
and the audit log (`request_ended`, with `by`) say which it was, and History has a filter for
caller timeouts. The two minutes are fixed. They begin again when the broker starts, and after
its database did not answer or it stood still, so its own downtime ends no request. A request
that no client ever waited for this way stays until it expires, such as a renewal the owner
started.

**A trusted app's call does not end this way.** After the same two minutes, or at once when its launcher
says so, the request goes on waiting for you until it expires. Its page says that the command stopped waiting, and an
approval for one time then covers the next same call: see [When the command stops
waiting](launchers.md#when-the-command-stops-waiting). The audit log has `launch_call_left` for it, not `request_ended`,
and the History filter for caller timeouts does not list it while it waits.

### Request limits

The schema owner can change the single row of `warden.request_limits` on the
primary. The broker reads it at admission, including inside the write
transaction. Changes apply on commit without restarting the broker. The
service account has read access only. To restore the older agent rate
without changing the pending limit or automatic GitHub checks, use the
schema before the colon in `WARDEN_DEPLOYMENT` in place of `warden` below.
The example requires a pending limit of at most 10.

```sql
UPDATE warden.request_limits
SET max_new = 10, window_secs = 600
WHERE singleton RETURNING *;
```

Use `SET max_new = DEFAULT, window_secs = DEFAULT` to restore the current
agent rate. After committing, verify the effective values with
`warden-server doctor`. Both counters allow 1 to 1024 calls over 60 to 3600 seconds.
The pending limit is 1 to 256 and cannot exceed `max_new`. Lowering a limit
leaves pending requests and counters in place. The broker keeps reservations
for the longest supported window, so lengthening the window can bring earlier
requests back into the count. An unreadable policy blocks new admissions.

Explicit `WARDEN_REQUEST_MAX_PENDING_PER_AGENT`, `WARDEN_REQUEST_MAX_NEW_PER_AGENT`
and `WARDEN_REQUEST_LIMIT_WINDOW_SECS` settings override the corresponding
database fields. The last two apply to both counters. Copy any overrides to
the row before removing them from the environment. Inconsistent effective
limits block requests. The `request_limits` check in `warden-server doctor` lists the
effective values and the source of each one.

A request that is approved automatically or gets an active grant back counts as a new
request like any other. GitHub token calls are counted apart, as described below, and so are
[calls of `warden launch` that a rule approves](#calls-that-a-rule-approves).
Configure rules and review decisions in the owner UI. See
[Automatic approvals](github-app.md#automatic-approvals).

Each agent has its own allowance, so that it cannot flood the owner with
notifications, grow the database or keep the secret backend busy. With the
defaults, one agent can have 5 requests waiting and make 60 new ones each
minute. A request counts from the moment the broker looks up its policy, once,
whatever becomes of it: cancelled, refused by the policy, or failed because the
backend or GitHub could not be reached. A request that repeats a pending one is
answered with that one, without reading the backend, and does not count. An API
request does so only when it asks in the same words, with the same methods and path:
otherwise only the policy tells that it is the same, so it counts, although it is
still answered with the pending one. Permissions that an agent [asks for
together](agent-usage.md#asking-for-several-permissions-at-once), at most 20, count
as one new request, also those that a rule approves or the policy refuses at once, and as one
that waits until the last of them ends. For that one place warden can read up to 20 policies: the
policy of an SSH target or an API secret, and the GitHub App and permissions for an owner, once
for the check of all of them however many of them need it, and once more for each request that a
rule approves. It reads the policy of a release for each release, and for each repository whose next releases are
asked for ahead. If all that it had to look up is whether a rule that seems to allow the next releases of a
repository still fits the release policy, that counts only until it is answered: with what the rule allows, or with a
request for that repository that waits. It counts as usual if the backend could not be read, if the
owner has to be asked, or if anything else had to be looked up, even something that turns out to wait already.

`POST /v1/github-token` calls that check an automatic approval rule because no live
grant covers them have an independent allowance of
10 every 10 minutes by default. Each counts,
whether it gets a grant, is not covered by the rule or fails, so calls that
keep failing do not hold back the agent's requests, and requests, pending ones
included, do not hold back these calls. A grant made this way does not
count as a new request. A call over this limit is recorded as `github_token_refused`
like any refused token call, without the `request_limited` entry and the notification
described below.

On a [trusted device](trusted-devices.md), the broker answers most
`POST /v1/github-token` calls from its cache, and checks the App's item in 1Password each
time. An agent may make 600 such calls a minute, over all its sessions, before the broker
refuses them until the minute is over. Calls that name no permissions count too, on any
machine. This is fixed, and recorded in the same way.

An agent over a limit gets `429` with a `Retry-After` header and a message
saying how long to wait. A request held back by the limit on new requests waits
for the window at most, so one minute by default and an hour at the highest
setting. One held back by the pending limit waits until a pending request expires,
so [30 minutes by default](#how-long-a-request-waits) at most, and less if the owner
decides one, the agent cancels one or nobody waits for one any more. An agent's
refusals do not use up another agent's allowance or stop the owner from deciding.
The limits are checked before the policy, so a refused request does not
read 1Password Connect, which is shared with everyone else. A renewal the owner
starts is held to the agent's stored requests only, not to those that
failed or were refused, and when a limit refuses it, the page says so
and nothing is recorded against the agent.

The first refusal is recorded in the audit log as `request_limited`. Further
ones are counted and written at most once a minute. The owner gets one
notification per agent per hour at most, linking to the request history and
recorded as `limit_notified`. It names the agent and nothing the agent wrote.

### Calls that a rule approves

A call of `warden launch` that an [automatic approval
rule](proxy-operation.md#always-approve-a-type-of-call) approves rings nobody, so it does not count
against the request limits, and those do not hold it back. A call that no rule covers does, and so
does one whose rule needs review or was stopped, because it asks you.

You chose the rule, so warden sets no small limit on its use. `WARDEN_LAUNCH_MAX_CALLS_PER_DAY`
only keeps an agent that runs away from filling the disk. The default of 100000 calls a UTC day for
each rule is more than one call a second all day long. `nomad job run` asks for the state of a
deployment about every 2 seconds, so 300 times for one that takes 10 minutes: the default is enough
for over 300 such runs a day in one repository. A deployment that `warden launch` runs as one counts
once, with all of its steps.

The limit holds for a [rule for the calls of a launcher](launchers.md#always-approving-a-kind-of-call) too. When that one
is used up, its calls do not fail: warden asks you about each.

Each call that is sent and answered adds about 12 KB to the database, audit log included, and
nothing deletes that. One rule that reaches the default every day adds about 1.2 GB a day. Lower the
setting if the disk is small.

The count is of the calls for which the rule was used, those that then failed included. At the
limit, the calls of that rule are refused until 00:00 UTC with `429`, a `Retry-After` header
and a message that says so. If another rule covers the call too and has room, that one approves it:
a rule for deployments with a log also covers those without. The first refusal of the day is
recorded for each rule as `launch_call_limit_reached`, and warden tries once to notify you
(`launch_call_limit_notified`). If you do not expect that many calls, remove the rule, or pause it
to be asked about each call. If you do, raise the setting. Other rules and requests go on. The count
is in the database, so a restart does not reset it, and neither does a new version of the rule.

### Secrets in files

These variables can be read from a file instead, by setting the name with
`_FILE` added to the path of that file. Then the process environment holds only
the path. [The systemd service](deployment-systemd.md) uses this.

| Variable | Read from a file with |
|----------|-----------------------|
| `WARDEN_OP_CONNECT_TOKEN` | `WARDEN_OP_CONNECT_TOKEN_FILE` |
| `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL` | `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL_FILE` |
| `WARDEN_NOTIFY_NTFY_URL` | `WARDEN_NOTIFY_NTFY_URL_FILE` |
| `WARDEN_NOTIFY_NTFY_TOKEN` | `WARDEN_NOTIFY_NTFY_TOKEN_FILE` |

`warden-server serve` reads each file once, at startup, and `warden-server
doctor` when it runs; neither prints its content. `serve` refuses to start, and
doctor fails its `config` check, naming the `_FILE` variable, when:

- both forms of one secret are set;
- the file is missing or unreadable, or is not a regular file;
- other users have any access to it (mode bits `0o007`; group access is allowed);
- it is empty, not valid UTF-8, larger than 32 KiB or more than one line. A
  line ending at the end of the file is removed.

The variables of the fixed notifier wiring before 0.5.0
(`WARDEN_HA_WEBHOOK_URL`, `WARDEN_NTFY_URL`, `WARDEN_NTFY_TOKEN`) are
refused at startup, with the name of the replacement.

## Server commands

The [controller commands](native-controller.md#operator-setup) add, list,
configure and revoke a separate principal. The operator supplies the
whole permission ceiling on standard input. Clearing it stops existing
operations, including when the audit log takes no entry.

Run them in the container, for example
`docker compose exec warden /warden-server <command>`. They use the same
environment as the server. The image's default command is `serve`. For the
systemd service, see [Server commands](deployment-systemd.md#7-server-commands)
there.

The commands that list or change agents, controllers or passkeys, `enroll` and `audit accept`
need an initialized PostgreSQL deployment.

| Command | What it does | Needs |
|---------|--------------|-------|
| `init-database` | Makes a new schema with an audience of its own, and prints the `WARDEN_DEPLOYMENT` that names it, alone on stdout. Keep that line. | The `PG*` variables, as a role that may create a schema |
| `serve` | Runs the agent API, the approval UI and, when configured, the SSH relay. One server runs per deployment: a second one stops at once. A new one waits 5 seconds before it serves, so that an earlier one that lost its database connection has ended. | All of the above. |
| `relay-key` | Prints a new [host key for the relay](#the-relays-host-key) on stdout and its fingerprint on stderr, and stores nothing. | Nothing. |
| `receipt-key` | Prints a new [receipt key](#the-receipt-key) on stdout and its fingerprint on stderr, and stores nothing. | Nothing. |
| `issuer files <dir> [--also <public-key.pem>]` | Writes the two public files of [warden's own issuer](1password-items.md#issuer) under `<dir>`, in place of those that are there, and prints the issuer's URL. With `--also`, the file of keys lists a second RSA public key too, to [replace the key](deployment.md#publish-the-issuers-files). | The Connect settings, `WARDEN_CATALOG_REVISION` and the `PG*` variables, and a directory it can write |
| `doctor [--send-test-notification] [--check-github] [--strict]` | Checks the configuration and says what to fix. With `--check-github`, also asks GitHub about the Apps and the release repositories. See [Checking a setup](#checking-a-setup). | The same environment as `serve`. |
| `enroll` | Prints a one-time code (single use, valid 10 minutes) and the URL of the enrollment page, where the owner creates a passkey. | `WARDEN_DEPLOYMENT`, `WARDEN_PUBLIC_URL` |
| `passkey list` | Lists enrolled passkeys: id, label, creation time. | `WARDEN_DEPLOYMENT` |
| `passkey remove <id>` | Removes a passkey. Refused, with the reason, while the audit log cannot be written or the server's clock is wrong. | `WARDEN_DEPLOYMENT` |
| `agent add <name>` | Creates a bearer-key agent and prints its key once, alone on stdout. On stderr, what to run on the agent's machine; `--server <url>` gives the agent API's URL to use there. | `WARDEN_DEPLOYMENT` |
| `agent add-device <name> [--allow-get SECRET=HTTPS_URL]…` | Enrol one [trusted device](trusted-devices.md). Optional exact GETs are standing authorizations. Revoke the device to remove them. | `WARDEN_DEPLOYMENT` |
| `agent add <name> --public-key '<line>'` | Creates a key-signed agent, with the public key line of its signing key (`ssh-ed25519` or `ecdsa-sha2-nistp256`). No bearer key is made. On stderr, the `warden login` command for the agent's machine, with `--server <url>` as above (`https`, or `http` on loopback; the root of the origin) and the broker's audience. | same as `agent add <name>` |
| `agent set-key <name> '<line>'` | Switches a non-device agent to key-signed requests, or replaces its signing key. Its bearer key or previous key stops working at once. | same as `agent add <name>` |
| `agent list` | Lists agents: name, creation time, `active` or `revoked@<time>`, the authentication kind and its identity (`device:<name>`, an SSH fingerprint or `-` for a bearer key). | `WARDEN_DEPLOYMENT` |
| `agent revoke <name>` | Disables the agent, ends its pending requests and grants, and ends its relay sessions. A running server notices within about 30 seconds for waiting clients and within seconds for relay sessions. It revokes even if the audit log cannot be used, then prints the entries that could not be written and exits with an error; a running server writes them once the log works. | `WARDEN_DEPLOYMENT` |
| `app list` | Lists the [trusted apps](trusted-apps.md): name, creation time, `trusted` or `removed@<time>`, the fingerprint of the key, and each role with `ends@`, `ended@` or `removed@<time>`. | `WARDEN_DEPLOYMENT` |
| `app remove <name> [--role <role>]` | Removes a trusted app, or only its role `launcher` or `approval_screen`. A running server refuses its next call. It removes even if the audit log cannot be used, then prints the entry that could not be written and exits 1. | `WARDEN_DEPLOYMENT` |
| `launcher configure <app>` | Replaces all that a trusted app with the role `launcher` [may ask for](trusted-apps.md#what-a-launcher-may-ask-for) with the JSON list on standard input. A list with entries needs the app to have the role now. `[]` ends all of it, also after the role ended, and even if the audit log cannot be used: it then prints the entry that could not be written and exits 1. Run it as the schema owner. | `WARDEN_DEPLOYMENT` |
| `launcher show <app>` | Prints [that list](launchers.md#reading-it-back) as `launcher configure` reads it, `[]` if there is none. It works for every app that is still trusted, also after the role ended. | `WARDEN_DEPLOYMENT` |
| `launcher from-delegate <delegate>` | Prints the ceiling of a [native controller](launchers.md#from-a-native-controller) as `launcher configure` reads it. What a launcher cannot be enrolled for is left out, and listed on stderr with the reason. | `WARDEN_DEPLOYMENT` |
| `approver-device list` | Lists the [approver devices](approver-devices.md): id, `created@<time>`, `trusted` or `removed@<time>`, the SHA-256 of the key, the fingerprint of the receipt key that it learned, the app that enrolled it, and what that app calls it. | `WARDEN_DEPLOYMENT` |
| `approver-device remove <id>` | Removes an approver device. Its key is never enrolled again. The rules that it saved go on: it lists on stderr those that still approve requests, for you to stop on Access. It removes even if the audit log cannot be used, then prints the entry that could not be written and exits 1. | `WARDEN_DEPLOYMENT` |
| `audit verify [--from <file>]` | Checks the audit log's hash chain, and that it ends with the last entry warden recorded. Prints how many entries it has and the hash of the last. With `--from`, checks a file instead: an export, or the log of an earlier version. | `WARDEN_DEPLOYMENT`, except with `--from` |
| `audit export` | Writes the log to standard output as JSON lines, verifying it on the way. | `WARDEN_DEPLOYMENT` |
| `audit import <file>` | Moves the log that an earlier version kept in a file into the database, which must have none. Stop warden first. It waits 5 seconds, as `serve` does. Run it as the schema owner. The file is not changed. | `WARDEN_DEPLOYMENT` |
| `audit accept [--last-entry <number>]` | Starts a new log in place of one that does not verify, which is kept in a table of its own. Stop warden first. Run it as the schema owner. Without `--last-entry` it changes nothing, says what is wrong and exits with an error. With the number it showed, the new log starts with an `audit_log_accepted` entry naming the missing one. | `WARDEN_DEPLOYMENT` |
| `healthcheck` | Requests `/healthz` on `WARDEN_API_LISTEN` (loopback when it is `0.0.0.0`); exits 0 when healthy, 1 otherwise. For container health checks. | `WARDEN_API_LISTEN` (optional) |

Agent names match `^[a-z0-9][a-z0-9-]{0,31}$`. A key belongs to one agent,
and a revoked agent keeps its key: make a new key after a revocation. A P-256
public key line must hold its point in uncompressed form, as OpenSSH writes it,
so that one key cannot be registered twice under two encodings.

### Checking a setup

`warden-server doctor` reports each check as `pass`, `FAIL` or
`COULD NOT CHECK`, says what to do about anything that did not pass, and ends
by saying what the run did. Run it in the server's container, as the broker's
user, so that it sees the same network and files:

```sh
docker compose exec warden /warden-server doctor
```

For the systemd service, see
[Server commands](deployment-systemd.md#7-server-commands) there.

| Exit code | Meaning |
|-----------|---------|
| 0 | No check failed. Some may not have run: the report lists them. |
| 1 | At least one check failed. |
| 2 | Wrong arguments. This is `warden-server`: `warden` on an agent machine exits 2 for a denied request and [64 for wrong arguments](agent-usage.md#exit-codes). |
| 7 | With `--strict` only: no check failed, but at least one could not be checked. |

warden cannot see everything, so **exit 0 does not mean everything was
checked**. A check that could not run never counts as passed: it is labelled
`COULD NOT CHECK`, and the summary lists each one with what to do by hand. Do
those. Because some of them can never run from inside the container, a working
deployment exits 7 with `--strict`.

| Check | Passes when | Reports `COULD NOT CHECK` when |
|-------|-------------|--------------------------------|
| `config` | The settings are present and valid. A failure names the first bad setting and links this page; there may be more. | Never. When it fails, everything below except `tailscale.*` is not checked. |
| `settings` | No limit is blank, and every `WARDEN_*` variable is one that warden knows. | One is not: warden cannot tell a misspelled name from another program's. |
| `plain-http` | Every service URL is `https`, or goes to a host that is clearly local or private; the detail names those that use plain `http`. | A variable in `WARDEN_ALLOW_PLAIN_HTTP` sends plain `http` to any other host: warden cannot see whether that path is safe. |
| `connect.reachable` | Connect answers. | The vault name is unusable. |
| `connect.token` | Connect accepts the token. | Connect gave no useful answer. |
| `connect.vault` | The token can see exactly one vault named `WARDEN_OP_VAULT`. | Connect gave no useful answer, or refused the token. |
| `connect.token-read-only` | Never. | Always: Connect does not report a token's permissions, and doctor will not attempt a write. Check how the token was created. |
| `connect.items` | Every item tagged `warden:ssh-target` or `warden:api-secret` is valid, by the rules a request applies, or there is none, and so are every [Tailscale target](1password-items.md#tailscale-target), Nomad and AWS item, and the [issuer](1password-items.md#issuer), if there is one. A failure names each unusable item and field, never a value: a missing or malformed field, a title that is not a valid name or that two items share, or a `list` value that is not `full`, `name` or `hidden`. An SSH target or an API secret in a state Connect does not document is a failure too, and so is an item tagged `warden:aws` anywhere in the vault: it holds an [AWS access key](1password-items.md#aws-target) that warden no longer uses. The detail counts the archived and deleted items with any warden tag, which are ignored. | Connect or the vault is not usable, or Connect could not answer for an item. |
| `issuer.files` | The two public files of the [issuer](1password-items.md#issuer) are at its URL and list its key, and no other. It shows only when `connect.items` found a valid issuer. It fails, naming the URL, if a file is missing, over 64 KiB, not served as JSON or behind a redirect, if it differs in any way from what `issuer files` writes, or if the file of keys lists another key beside the issuer's: whoever holds that one can pose as warden. Two keys are expected only while you [replace the key](deployment.md#publish-the-issuers-files), and the check fails until the old one is removed. | Never. |
| `tailscale.parent` | One for each valid [Tailscale target](1password-items.md#tailscale-target), and none without one. warden gets a token for the parent identity and reads the scopes and tags that it holds, which the detail lists: the most that a call can be given. It fails if there is no usable issuer, or if Tailscale refuses, with the status. It makes no identity. | The parent identity does not hold the scope `federated_keys`, without which warden can send no call. Or it holds `all` or `all:read`, of which a call that warden does not know gets nothing: list the scopes one by one. Or Tailscale, or Connect, gave no usable answer. |
| `tailscale.children` | One for each target whose parent identity warden can read and that holds `federated_keys`. No identity that warden made [for a call](proxy-operation.md#how-a-call-to-tailscale-is-sent) is older than ten minutes. The detail counts the younger ones, which calls under way have. It deletes nothing. | An older one is there, with its ID: its token may still work, and the running broker deletes it at its next sweep. Or there are identities that warden cannot read, which can be its own and which it never deletes: the detail counts them, and still names each older one that it can read. Or Tailscale did not give the list. |
| `aws.login` | One for each valid [AWS target](1password-items.md#aws-target), and none without one. warden logs in to the role with a session that can only ask whose it is, and the detail names the account and the role. It fails if there is no usable issuer, naming the item to correct, if AWS refuses the login with a status from 400 to 499, or if the session is of another role: see [Check it](aws.md#4-check-it). | The STS host did not answer, it answered the login with another status or without a credential that warden can use, or AWS did not say whose session it is. The detail names the step, and the status if there is one. |
| `ssh-ca` | The CA key loads, or there is no CA item and no certificate target needs one. | Connect or the vault is not usable, or a target item cannot be read. |
| `commit-signing` | The commit signing key loads, or none is configured, which leaves signing off. A key that cannot be used, or that is also the SSH CA key or a release signing key, is a failure, and so is a CA or release signing key that cannot be read to compare. | Connect or the vault is not usable, or the key cannot be read. |
| `github-app` | The GitHub App loads, or none is configured, which leaves GitHub tokens off. An item that cannot be used is a failure: duplicate owners or installation IDs, missing owners with multiple `warden:github-app` items, a missing or empty field, an `installation_id` that is not a positive number, a `default_permissions` or `extra_permissions` that is repeated, empty, or malformed (named, never quoted), an encrypted, non-RSA or short key, or a body Connect sent that cannot be read. A pass warns of [sensitive permissions](github-app.md#sensitive-permissions) in `default_permissions`, which every new request then asks for. The live broker checks GitHub’s level support, App and installation separately. | Connect or the vault is not usable, or Connect could not answer for the item. |
| `release-signing` | The release signing keys load and differ from one another, the commit signing key and the SSH CA key, or none is configured. It names each repository, never a key. An item that cannot be used is a failure, and so is a key shared with another item, with the commit signing key or with the CA, or, once there is at least one release item, a commit signing key or CA that exists but cannot be read. It does not show that releases verify against a key: see `github.release-signers`. | Connect or the vault is not usable, or Connect could not answer for an item. |
| `release-app` | The release GitHub App loads, or none is configured. An item that cannot be used is a failure: duplicate owners or missing owners among multiple `warden:github-release-app` items, a missing or empty field, or an encrypted, non-RSA or short key. So is an App that is also an agents' App (the same App id or private key), an agents' App whose id or key cannot be read to compare, and a repository with a release signing key whose owner no release App covers, which it names. It does not show that GitHub accepts the App: see `github.release-app`. It cannot tell that two items name one App by different ids and keys. | Connect or the vault is not usable, or Connect could not answer for the item. |
| `github` | With `--check-github`: there is no GitHub App to ask about. Without it, this line shows only when an App loads. | Without the flag: GitHub was not asked. With it: Connect or the vault is not usable, or an App or signing item cannot be used. |
| `github.agents-app` | With `--check-github`, as every `github.*` check. GitHub accepts the agents' App, and its installation exists, is on the item's `owner` and is not suspended. | GitHub gave no useful answer. |
| `github.agents-app.permissions` | The installation holds every permission in the item's `default_permissions` and `extra_permissions`. A failure names those it lacks. Without `extra_permissions`, agents may ask for anything else the installation holds, and the check says so. | `github.agents-app` did not pass. |
| `github.agents-app.repositories` | The installation is limited to selected repositories, and covers at least one. The detail names up to ten. | `github.agents-app` did not pass, or GitHub gave no useful answer. |
| `github.release-app` | GitHub accepts the release App, and its installation is not suspended, may write contents and is limited to selected repositories. One that covers all repositories is a failure. | GitHub gave no useful answer, or the App has more installations than doctor reads: 100 or more, and the item names no `owner` or the owner's is not among those read. |
| `github.release-repository` | For each repository with a release signing key: the release App is installed on it. | GitHub gave no useful answer or did not accept the release App, or `release-app` did not pass. |
| `github.release-signers` | `docs/release-signers` on the repository's default branch lists the public half of its signing key, for tags and for the manifest's namespace. | There is no such file, as the repository may list its keys elsewhere, it cannot be read, or the key's line has options that doctor does not judge or that `ssh-keygen` may refuse, such as `namespaces` without quotes. |
| `github.release-ruleset` | Active tag rulesets restrict creating, updating and deleting `v*` tags, and nothing but the release App may bypass them. Expect no pass from an App set up as documented: GitHub hides the bypass list from it, so the best result is "could not check". Release tags of another form, such as `cli/v1.2.0`, are not looked at. No such ruleset is a failure, and so is a bypass list that GitHub does show and that is wrong. A ruleset that nobody may bypass is fine, unless it restricts creating tags, which the App has to do. | GitHub does not show the bypass list, which is normal: it shows it only to those who can change the ruleset. Also when a ruleset leaves out some `v*` tags, such as pre-releases, or cannot be read, or there are more than doctor reads (100 or more, or more than 10 active ones for tags). Check it in the browser, as the output says. |
| `local.policy`, `local.entries`, `local.host-boundary` | Instead of `connect.*`, with `WARDEN_SECRET_BACKEND=local`. See [Checking it](local-backend.md#checking-it). | |
| `notify` | Never. | Without `--send-test-notification`: nothing was sent. |
| `notify.<channel>` | With the flag: the channel accepts the message. | Never. |
| `notify.delivery` | Never. | With the flag: warden sees that a channel accepted the message, not that it reached the phone. Confirm that it did. |
| `passkey` | At least one passkey is enrolled. | The database exists but cannot be read. |
| `audit.waiting` | No audit log entries are waiting in the database. They wait there when the log could not take them; a running server writes them once it can. | The database exists but cannot be read. |
| `audit.log` | The audit log verifies and holds the last entry the database knows, or neither has an entry yet. It fails if warden refuses the log, and [says what to do](deployment.md#if-the-audit-log-was-cut-or-replaced). It also fails if the running server refused the log, or [could not check or write it](deployment.md#if-the-audit-log-cannot-be-written), when it last looked. It reads the whole log. | The database cannot be read. |
| `audit.access` | The database role that doctor logs in as has the [documented grants](postgres.md#isolation-and-provisioning) on the audit log's tables `audit_entries`, `audit_head` and `unwritten_audit`, and cannot change or delete an entry. It also has UPDATE on the columns of `proxy_launches` that the broker changes when a launch is renewed or ends. It fails if one of these is missing, or if the role is a superuser, owns the state schema, the catalog schema or any table in them, has UPDATE (also on one column), DELETE or TRUNCATE on `audit_entries`, or may leave something that runs with the rights of the schema's owner, with TRIGGER on any table of the two schemas or CREATE on the state schema: itself, through `PUBLIC`, or through a role that it inherits from, can switch to or can grant itself. A failure names the statements that repair it. If they end a membership, it says so, because the role loses everything it had through that. It also says if other roles lose a right. The statements do not remove a trigger or a function that the role has already made, and doctor does not look for one. For a role that is itself a superuser or the schema's owner no statement helps, and it says how to give the server another role. Run doctor as the server's role, not as the schema owner. It does not judge the database's owner, who can drop the whole database, or roles that may use the database server's files. | There is no database yet, or it cannot be read. |
| `audit.size` | Always, when it can be read. It shows the space that the log takes with its index, and the number of its last entry, which is how many entries there are if `audit.log` passes. | As `audit.access`, or the role may not read the log. |
| `listener.api`, `listener.approval`, `listener.relay` | A process accepts TCP connections on the address, and the address is not `0.0.0.0` or `::`. This does not prove the process is warden. The relay is checked only when it is on. | The connection neither succeeds nor is refused. |
| `relay.host-key` | The server would take the [relay's host key](#the-relays-host-key). It shows the key's fingerprint. Only when the relay is on. A file that doctor's user may not read is a failure: run doctor as the server's user. | Never. |
| `approver.receipt-key` | `WARDEN_RECEIPT_KEY_FILE` is unset, so approver devices are off, or the server would take the [receipt key](#the-receipt-key). It then shows the key's fingerprint. A file that doctor's user may not read is a failure: run doctor as the server's user. | Never, once the configuration can be read. |
| `tailscale.funnel-off`, `tailscale.serve` | Never. | Always: from inside its container warden cannot see Tailscale's configuration. The output says what to run on the host. |

What doctor does and does not do:

- **It is read-only by default.** It creates and migrates nothing, and opens
  PostgreSQL in a read-only session.
  Its reads of the vault, the CA item included, appear in 1Password's usage
  reports like any other. With the local backend, it reads the same files by
  the same rules as the server, and audits no refusal.
- **`--send-test-notification` reaches the owner's phone.** It sends one message
  through every channel in `WARDEN_NOTIFY`, not only the first, so that a broken
  fallback shows up. The message says it is a test.
- **`--check-github` calls GitHub, and changes nothing there.** It signs in as each
  App, and makes installation tokens that only read, to list the agents' App's
  repositories and to read each release repository. It revokes each token after use
  and says how many it made and revoked. A run that is killed can leave one valid
  for up to an hour. GitHub has 15 seconds for each call and 2 minutes for all of
  them: what is left then is reported as not checked. Revoking a token already made
  has 15 seconds of its own after that.
- **`--check-github` does not check everything.** It does not say when the release
  App has more permissions than it needs, or is installed on a selected repository that
  warden does not release. In the signers file, it does not judge
  the names in front of the keys, and it does not judge validity periods or
  patterns in `namespaces`: a key listed only with those is not a pass.
- **It writes nothing to the audit log, even with a flag.** The commands that
  change an agent, an app or a passkey (`agent add`, `agent set-key`, `agent revoke`,
  `app remove`, `launcher configure`, `passkey remove`) are audited, as are enrolling a passkey and `enroll`, which makes
  a code. Those that only read (`agent list`, `app list`, `launcher show`,
  `launcher from-delegate`, `passkey list`, `audit verify`) are not. Doctor is one of those: a test message changes no
  state and decides no access, and doctor has to work when the audit log is
  what is broken.
- **It never prints a secret.** It quotes no response body, removes the
  configured secrets from everything it prints in case an upstream echoed one
  into an error, and replaces control characters.

## Plain http

`WARDEN_OP_CONNECT_URL`, `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL` and
`WARDEN_NOTIFY_NTFY_URL` carry tokens and secrets, so each must be `https`, or
plain `http` to a host that the URL shows to be local or private:

| Kind of host | Accepted for plain `http` |
|---|---|
| IPv4 address | Loopback, private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local, and `100.64.0.0/10`. That is the tailnet range and also carrier NAT, so it is accepted as an address warden cannot check belongs to your tailnet |
| IPv6 address | `::1`, unique local `fc00::/7`, which holds tailnet addresses, link-local `fe80::/10`, and the IPv4 addresses above written as IPv6 |
| Name | One without a dot, such as a Docker service name, and `localhost` and names ending in `.localhost`, `.local`, `.home.arpa`, `.internal` or `.lan`. Not `.ts.net`: it is publicly delegated, so use `https` with those names, or the opt-in below |

Anything else stops the server at startup, and `warden-server doctor` reports
it, naming the variable and never the URL. Prefer `https`. If the path to that
host is safe in a way the URL cannot show, list the variable in
`WARDEN_ALLOW_PLAIN_HTTP`, for example
`WARDEN_ALLOW_PLAIN_HTTP=WARDEN_NOTIFY_NTFY_URL`. The server then logs a warning
at each start, and doctor reports `plain-http` as not checked. An entry that
names another variable, an unset one, or one that does not need it is refused,
so that a forgotten entry cannot later let a mistyped URL through.

This judges the URL as written and resolves no name: a name that looks local
but resolves to a public address is not caught. Nor can warden see who else is
on a private network. Any other scheme is refused.

## Server data

| Path (default) | Holds |
|----------------|-------|
| PostgreSQL | All broker tables, including the credential catalog, the audience id, and the audit log: one JSON object per entry, each with the hash of the previous one. Every entry is also logged on stdout. `WARDEN_DEPLOYMENT` identifies the deployment. |

See [Backups and upgrades](deployment.md#9-backups-and-upgrades). To replace a
key or token, see [Replacing credentials](assurance-case.md#7-replacing-credentials).

### The audience and the approved catalog

The audience is a random id that signed agents pin at login, so it never changes.
`init-database` stores it, and an imported deployment keeps the one it had. The first
start stores the catalog that the deployment is approved for: `WARDEN_CATALOG_REVISION`,
or the files of the local backend. A later start with another one is refused.

### The relay's host key

An unencrypted OpenSSH Ed25519 key, in the file that `WARDEN_RELAY_HOST_KEY_FILE` names,
such as a secret that your scheduler mounts. warden never makes, changes or replaces it.
`warden-server relay-key` prints a new one, to pipe into a secret store. Keep the
key you have when you move from an earlier version: agents get its public half with each
grant, and grants made before a change of key stop working.

With the relay on, the server reads the file once, when it starts, and refuses to start if
the file:

- is missing or unreadable, or is not a regular file;
- belongs to a user other than warden's and root;
- can be written by its group, or accessed in any way by other users. Mode 0400 fits, and
  so does 0440 for a file that warden reads through its group;
- holds anything but such a key.

The file may be reached through a symbolic link, as in a Kubernetes secret volume. These rules
are then for the file that the link leads to.

### The receipt key

The key for signing what the broker tells an [approver device](approver-devices.md): an
unencrypted OpenSSH Ed25519 key, in the file that `WARDEN_RECEIPT_KEY_FILE` names. Without the
setting, approver devices are off. warden never makes, changes or replaces the file.
`warden-server receipt-key` prints a new key, to pipe into a secret store. Give warden a key of
its own, not the relay's host key.

The server reads the file once, when it starts, and refuses to start if a named file cannot be
read or is not such a key. The rules for the file are those of
[the relay's host key](#the-relays-host-key).

An approver device trusts only the key that it learned when it was enrolled. So another key ends
every approver device: remove each on **Approver devices**, and enroll it again with a new key.

### Settings that are gone

The server and `doctor` refuse to run while one of these is set, so that a change that was not
finished cannot go unnoticed. The other commands ignore them.

| Setting | Before you remove it |
|---|---|
| <code>WARDEN_DB_PATH</code> | Set `WARDEN_DEPLOYMENT` to the content of the file it names. |
| <code>WARDEN_AUDIT_PATH</code> | Move the log it names with `warden-server audit import`. |
| <code>WARDEN_AUDIENCE_PATH</code> | Check that `broker_identity.audience` is the content of the file it names. |
| <code>WARDEN_RELAY_HOST_KEY_PATH</code> | Store the key it names as a secret file, and set `WARDEN_RELAY_HOST_KEY_FILE` to that file. |
| <code>WARDEN_GITHUB_REQUEST_ALL</code> | Leave `extra_permissions` out of the GitHub App's item to let agents ask for any permission that the App holds, or set it to [limit them](upgrading.md#you-decide-which-github-permissions-an-agent-gets). |

`WARDEN_AUDIENCE_PATH` and `WARDEN_RELAY_HOST_KEY_PATH` had a default. Where they were never set, the audience is in `/data/audience` and
the relay's host key in `/data/relay_host_ed25519`. Reuse that key: a new one ends the grants
that are pinned to the old one.

A deployment that an earlier version initialized and never started has no audience in its
database, and does not start. If it has an audience file, apply migrations 0009 to 0029, then, as the
owner of the schema, set `audience` to the file's content where it is null:
`UPDATE broker_identity SET audience = '<content>' WHERE audience IS NULL`. Otherwise run
`init-database` again and use the new deployment.

## Server endpoints

| Listener | Path | Who |
|----------|------|-----|
| Agent API | `GET /healthz` | Anyone who can reach it (static `ok`). |
| Agent API | `GET /v1/info` | Anyone who can reach it (protocols and audience). |
| Agent API | `/v1/requests…`, `/v1/grants…` | Agents. See [the agent protocol](agent-protocol.md#6-endpoints). |
| Approval UI | `/approve/<token>`, `/pending`, `/grants`, `/history`, `/enroll` and their actions; [full list](interfaces.md#approval-ui) | The owner (`WARDEN_OWNER_LOGIN`). |

Every request to either listener that came through Tailscale Funnel is
refused with `401`.

## CLI commands

For [parallel programs](agent-usage.md#parallel-programs-on-one-host),
`WARDEN_PROFILE` selects a key-signed agent by its exact enrolled name.
Insert `profiles/<name>/` immediately after `warden/` in the configuration
and state directories below. This includes hook settings, the adjacent
agent rules, grant records and caches. Temporary and runtime socket
locations remain subject to the platform rules below.

`warden` is the agent's client. It needs the OpenSSH client tools (`ssh`,
`ssh-agent`, `ssh-add`). Install it with `brew install caldrin-dev/tap/warden` on
macOS (Apple silicon) or Linux. Releases after v0.8.1 also attach attested binaries,
and those after v0.9.0 `.deb` and `.rpm` packages:
[Agent usage](agent-usage.md#one-time-setup) has the commands to download and
verify one. On another platform, build the CLI from source with Rust 1.100 or later:

```sh
cargo install --locked --git https://github.com/caldrin-dev/warden --tag v0.48.0 warden-broker-cli
```

For an older release without binaries, substitute that release's tag.

For device logins, GitHub token caching below happens in broker memory.
The CLI never uses `github-token.json` for those logins. Every call
requires a reachable broker and a live grant.

| Command | What it does |
|---------|--------------|
| `warden login --device --server <url> --agent <name>` | Verify [Serve enrolment](trusted-devices.md) and save the public name and broker URL. |
| `warden login --server <url> --agent <name> --ssh-key <path.pub> [--ssh-agent-socket <path>] [--audience <id>]` | Sets up a key-signed agent: pins the broker's audience, checks that the `ssh-agent` holds the key and that the broker accepts a signed call. Stores nothing secret. |
| `warden login --server <url> --agent <name>` | Sets up a bearer-key agent: reads the key from stdin and stores it in the macOS Keychain. macOS only. |
| `warden login … --server-key <hex>` | With any of the three forms: [pins the server's key](agent-usage.md#pinning-the-servers-key), kept as `server_key` in the configuration. |
| `warden request ssh <target> --user <user> [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | Asks for SSH access and waits for the decision. Defaults to 15 minutes. `--session` defaults to `WARDEN_SESSION`; see [Telling sessions apart](agent-usage.md#telling-sessions-apart). |
| `warden request api <secret> [--methods <M,…>] [--path <prefix>] [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | Asks for brokered API calls and waits. Defaults to 15 minutes. Read-only (`GET`, `HEAD`) without `--methods`. |
| `warden request signing [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | Asks for commit signing, 30 days by default, and waits. See [Signing commits](agent-usage.md#signing-commits). |
| `warden request github <owner/name>... [--extra-permissions <set>] [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | Asks for [GitHub tokens](github-app.md) for one to ten repositories and waits. The requested duration defaults to 30 days, or 15 minutes with a sensitive extra. `--extra-permissions` names permissions beyond the owner's default, as `name:level` pairs joined with commas (a bad set exits 64): any that the GitHub App holds, unless the owner set a limit (`warden list` shows it). More than one repository prints a notice that the owner approves them together. Refuses a broker that does not report `scoped_github_tokens` in `/v1/info`, or, with `--extra-permissions`, `github_token_permissions`: upgrade the broker first. See [GitHub tokens](agent-usage.md#github-tokens). |
| `warden request release <owner/name> <tag> --commit <sha> [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | Asks for a release of `<tag>` at `<sha>` (40 lowercase hex characters) and waits. The owner is warned when it is not on the default branch. The requested duration defaults to one day. See [Releases](agent-usage.md#releases). |
| `warden request release <owner/name> --next <n> --for <window> --goal "<goal>" [--session <label>] [--link <url>]` | Asks ahead for the next `<n>` releases of a repository, from 1 to 20, before there is a tag or a commit, and waits. `--for` is required. An approval gives no grant: it saves a rule, which then approves the agent's requests for a release on the default branch until the number is used up or the rule ends. Exits 0 without asking the owner if a rule allows that many already for all of the time. That answer cannot see a changed release setup: the first release then asks the owner. See [Asking for releases ahead](agent-usage.md#asking-for-releases-ahead). |
| `warden release tag <owner/name> <tag>` | Has the broker sign the tag and create it at the approved commit, under the agent's release grant. Prints the tag and the id of the tag object. See [Releases](agent-usage.md#releases). |
| `warden release sign-manifest <owner/name> <tag> <file>` | Has the broker sign the manifest in `<file>` and attach it and its signature to the draft release. The file's base name is the name sent, and must be the one the owner approved. A file over 64 KiB is refused on your machine, before anything is sent. Prints the manifest's name, its signature's name and the manifest's SHA-256. |
| `warden release publish <owner/name> <tag>` | Has the broker make the draft release public. Prints the tag. |
| `warden request nomad <action> [<resource>] [--namespace <name>] [--region <name>] [--logs] [--target <target> --project <id> --repository <owner/name>] [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | Asks ahead for a type of call that `warden launch` will make, 8 hours by default, and waits. The target, project and repository default to those of the enrolled checkout, on macOS. Approved calls are made without asking and have no grant. See [Calls of `warden launch` ahead](agent-usage.md#calls-of-warden-launch-ahead). |
| `warden request tailscale <action> [<resource>] [--target <target> --project <id> --repository <owner/name>] [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | The same for a type of call to [Tailscale's API](agent-usage.md#tailscales-api). The target defaults to the tailnet that the checkout is enrolled for, if it is only one, and must be a tailnet that the broker offers this agent. |
| `warden request aws <target> <service>:<Operation> [--region <name>] [--endpoint <prefix>] [--project <id> --repository <owner/name>] [--for <window>] --goal "<goal>" [--session <label>] [--link <url>]` | The same for the calls of one [AWS](aws.md#ask-for-calls-ahead) operation in one region, which defaults to the first of the target. Exits 64 for a name or a region that the broker cannot take, and says what to write instead. |
| `warden request --file <path\|-> --goal "<goal>" [--session <label>] [--link <url>] [--json]` | Asks in one go for what this agent does not have yet of a list of permissions, waits and sets up what was approved. Exits 0 only if all of the list is then allowed, 5 if not. See [Asking for several permissions at once](agent-usage.md#asking-for-several-permissions-at-once). |
| `warden request app <name> --role <role> --public-key <file> (--print-message \| --proof <file> --for <window> --goal "<goal>" [--session <label>] [--link <url>])` | Asks the owner to [trust an app](trusted-apps.md#asking) for one role, and waits. With `--print-message`, prints what the app has to sign and asks the owner nothing: it reads the broker's public information, to name the broker in the message. It takes no `--proof`, `--for`, `--goal`, `--session` or `--link` then. |
| `warden request cancel <id>` | Withdraws one of this agent's pending requests, or with the ID of a set all of it that waits. |
| `warden request collect <grant>` | Starts using an `api` grant approved after the `warden request` that asked for it was gone. Refuses an SSH grant, whose key was lost with that run, and a commit signing or GitHub token grant, which need nothing on the machine. See [Agent usage](agent-usage.md#if-the-warden-request-is-gone). |
| `warden ssh <target> [-- <command>…]` | Runs `ssh` through the active grant for the target that stays valid longest. |
| `warden ssh-config <target> [--output <file>] [--json] [--min-remaining <duration>]` | Prints an `ssh_config` `Host` block for that same grant, for tools that run `ssh` themselves. See [Tools that run ssh themselves](agent-usage.md#tools-that-run-ssh-themselves). |
| `warden http <secret> <METHOD> <url> [-H 'Name: value']… [-d <body> \| --data-file <path\|->] [-i] [--fail]` | Makes one HTTPS call through an `api` grant. |
| `warden setup git [--local] [--undo]` | Has git sign every commit through the broker: sets `gpg.format`, `gpg.ssh.program`, `user.signingkey` and `commit.gpgsign`, in git's global configuration or with `--local` the repository's, and prints and records what it replaced. Exits 1, naming the setting and its file, when git still goes by another value. Needs an active commit signing grant, to read the broker's public key. `--undo` needs none: it removes what setup wrote, puts back what it replaced and leaves what was changed since, and `gpg.format` and `commit.gpgsign` if a signer was set in the same file since. See [Signing commits](agent-usage.md#signing-commits). |
| `warden setup github [--local] [--undo]` | Has git and `gh` take GitHub tokens from warden: points git's global `credential.https://github.com.helper` at warden alone (an empty value first, then `!<warden> git-credential`), sets `credential.https://github.com.useHttpPath` to `true` so that git sends the repository, and writes the `gh` wrapper `~/.local/bin/gh`, which sets `GH_TOKEN` from `warden github token --gh-args -- <gh's arguments>`. Refuses to replace a `gh` it did not write, and warns when `~/.local/bin` is not before the real `gh` on `PATH`. Writes no wrapper if `gh` is not on `PATH`. With `--local`, writes the two git settings to the current repository's configuration only, and no wrapper; `--undo` removes the global settings and the wrapper, `--local --undo` the repository's settings; both leave the values that were there before and what was changed since. Moves its settings to the end of the file when git reads another helper, or a `useHttpPath = false`, after them, and exits 1, naming the entry, when git still does. Run it again after the warden binary moves. Needs no grant. See [GitHub tokens](agent-usage.md#github-tokens). |
| `warden setup launch-links <folder>` | On macOS, in the root of a checkout enrolled for `warden launch`: puts a link to warden in the folder for each tool of `launch.toml`, by the tool's name. Started by such a name, warden runs `warden launch` for that tool, with the goal in the environment variable `WARDEN_GOAL`, and exits 64 without one or for a tool that is not enrolled. Replaces only its own links; it leaves anything else in place and exits 1. Needs no grant. See [Use the AWS CLI](aws.md#use-the-aws-cli). |
| `warden git-credential get` | Git's credential helper, run by git, not by hand (`warden setup github` installs it). Prints a GitHub token for the repository git names, with everything the grant holds. The environment variable `WARDEN_GITHUB_PERMISSIONS` narrows it, in the syntax of `warden github token --permissions`: `WARDEN_GITHUB_PERMISSIONS=contents:write git push` asks for exactly that, which the grant must hold. Set to an empty or whitespace-only value, or to an invalid or non-UTF-8 one, it prints the error on stderr and nothing on stdout, and exits 64, so git gets no token from warden rather than one with other permissions (with `GIT_TERMINAL_PROMPT=0` or no terminal, git then fails). |
| `warden setup claude [--dry-run] [--github]` | Installs the warden plugin for Claude Code, from the release tag of the CLI's own version. Run it again after an upgrade. It first reads `claude plugin marketplace list --json`. With no `warden` marketplace, or one at that tag, it runs `claude plugin marketplace add caldrin-dev/warden#v<version> --scope user`, `claude plugin install warden@warden --scope user` and `claude plugin update warden@warden --scope user`, without the install if the plugin is there but turned off. With another git source or tag, it runs `claude plugin marketplace remove warden --scope user`, which also uninstalls the plugin, then the `add` and the `install`, and `claude plugin disable warden@warden --scope user` if `claude plugin list --json` showed the plugin turned off. With a local folder, or a kind of source it does not know, it changes nothing and exits 1, unless `--github` says to replace that too. It also changes nothing and exits 1 when it cannot read a list it needs, with or without `--github`. The commands run without a shell, and the first that fails stops the rest, with its exit status. `--dry-run` reads the lists and prints the commands that would run; without `claude` on the `PATH` it prints the `/plugin` commands to type in a session and exits 0. Changes no file itself and needs no grant. See [The Claude Code plugin](agent-usage.md#the-claude-code-plugin). |
| `warden github token [--repo <owner/name>] [--permissions <set>] [--fresh] [--gh-args -- <gh's arguments>]` | Prints a GitHub token on stdout and nothing else: the cached one for that repository and permission set while it has 5 minutes left, otherwise a new one from the broker. `--permissions` gives the token only those permissions, as `name:level` pairs joined with commas (`checks:read`; `metadata:read` is always added), which the grant must hold. Without it the token has everything the grant holds. A bad set is a usage error (exit 64), and when a token must be minted (no cached one, or `--fresh`) a broker that does not announce `github_token_permissions` in `/v1/info` is refused (exit 1); a cached narrowed token is served without asking. `--fresh` skips the cache, mints a new token and caches it in place of the old one. git and the `gh` wrapper ask for everything the grant holds, unless `WARDEN_GITHUB_PERMISSIONS` names less for git (see `warden git-credential` below). With no active grant for the repository it asks the owner for one and waits. The token is for one repository on `github.com`: `--repo`, else `GH_REPO`, else the `origin` remote of the current directory. With `--gh-args`, what follows `--` are `gh`'s arguments and the repository is read from their `-R`/`--repo` instead of `--repo`. When none gives one it prints nothing and exits 1. The `gh` wrapper runs it with `--gh-args`. |
| `warden doctor [--strict]` | Checks this machine's setup and says what to fix. See [Checking an agent machine](#checking-an-agent-machine). |
| `warden launch --goal <goal> [--target <target>] [--input <file>] -- <tool> [args...]` | macOS only. Runs one tool from [the launcher enrollment](agent-usage.md#standalone-launcher), with approval on demand. The calls go to the enrollment's `target`, or with `--target` to one of its `targets`, a Nomad cluster or a [tailnet](agent-usage.md#tailscales-api). |
| `warden launch --goal <goal> --input <job.json> --deploy-index <index> [--logs <task> [--stderr]] [--cleanup] -- nomad` | macOS only. [Plan, register and monitor](agent-usage.md#nomad-deployment) in one standalone launch. Cleanup includes two job lookups and requires separate approval for deletion. |
| `warden launch --stdin --goal <goal> -- <tool> [args...]` | macOS only. Enable bounded pipe input to one [approved Nomad exec stream](agent-usage.md#nomad-streams). |
| `warden launch --managed --goal <goal> [--input <file>] -- <tool> [args...]` | macOS only. Requires an [enrolled controller](agent-usage.md#managed-launcher) on a private socket inherited as standard input. |
| `warden request launch --operation <file> --goal <goal> [--input <file>] -- <tool> [args...]` | macOS only. Gets approval for a single exact request before starting the tool. |
| `warden doctor --proxy` | macOS only. Checks isolated direct and tunneled HTTPS with the system `sandbox-exec`, `curl` and `lsof`. No broker connection or grant is needed. Runs separately from `--strict`. |
| `warden list [--json] [--repo <owner/name>]` | Shows what this agent may ask the broker for: SSH targets and users, API secrets, and whether GitHub tokens (with the default permissions and the extras that may be asked for, a sensitive one marked), commit signing and releases are available. In a checkout whose `origin` is on `github.com`, or with `--repo`, it adds what applies to that repository. Asks no one and changes nothing. `--json` prints `{"offers": …, "repository": …}`, the broker's answers as it sent them. Exits 1 when the broker cannot be reached, refuses the login, fails or is too old to answer; a repository answer that fails is a `could not be read` line, not an error. See [What warden offers here](agent-usage.md#what-warden-offers-here). |
| `warden prime [--brief]` | Prints instructions for an agent: when and how to ask warden for access, from the copy of [Instructions for an agent](agent-instructions.md) built into the CLI, with what this broker offers in place of the list and only the sections for what it offers. In a checkout whose `origin` is on `github.com` it adds what applies to that repository. `--brief` prints the short form for a session-start hook and does not ask about the repository. Gives reading the agent's key and the broker 3 seconds in all and always exits 0: when the key does not come in time, or the broker cannot be reached, does not answer in time, cannot read its policy, refuses the call or is too old, it prints the rules and a line saying which; with no configuration, one line saying warden is not set up. See [Instructions to give an agent](agent-usage.md#instructions-to-give-an-agent). |
| `warden hook check` | Reads a Claude Code `PreToolUse` event on standard input and, when the shell command goes around warden, prints the hook's answer (deny, ask or a note), by the `[hook]` settings. Makes no network call, reads the offers cache and answers within the hook's 2 s timeout, and exits 0 whatever happens. See [The `[hook]` table](#the-hook-table) and [Agent hooks](agent-usage.md#agent-hooks). |
| `warden hook session-start` | Prints what `warden prime --brief` prints, then the owner's rules file, and saves what the broker offers for `warden hook check`. Keeps `prime`'s 3 s limit and always exits 0. See [Agent hooks](agent-usage.md#agent-hooks). |
| `warden status` | Lists the grants on this machine, and the broker's view of this agent's grants and pending requests: for each grant, the session and goal of its request and, for an API grant, the methods and path. |
| `warden check <ssh\|api\|signing\|github\|release\|nomad\|tailscale> … [--json]`, or `--file <path\|->` | Says which permissions this agent has for the asked time, without asking anyone. Exits 0 if all are allowed, 5 if not. See [Checking ahead](agent-usage.md#checking-ahead). |
| `warden revoke <grant> [--session <label>] [--other-session]` | Revokes a grant on the broker and stops its local `ssh-agent`. Refuses, with exit 1, a grant whose request had another session label than `--session` or `WARDEN_SESSION`; `--other-session` ends it all the same. An invalid `WARDEN_SESSION` exits 64 without revoking, unless one of the two options is given. Spends at most 3 seconds finding out whose grant it is, then goes ahead. Ctrl-C, SIGTERM or SIGHUP exits 130 once the local state is removed, and the broker may still have the grant. See [Telling sessions apart](agent-usage.md#telling-sessions-apart). |

Every grant accepts a duration from `1m` through `365d` in whole minutes.
Use lowercase units in descending order, as in `45m`, `2h30m` or `7d`. The
owner can approve for the requested duration or edit it within the same range. Exit codes are in
[Agent usage](agent-usage.md#exit-codes).

### Checking an agent machine

`warden doctor` reports each check as `pass`, `FAIL` or `COULD NOT CHECK`, and
the summary lists what could not be checked with what to do by hand. It exits 1
when a check failed, 64 for wrong arguments, and otherwise 0. With `--strict` it
exits 7 when nothing failed but a check could not run.

| Check | Passes when | Reports `COULD NOT CHECK` when |
|-------|-------------|--------------------------------|
| `config` | The configuration file is usable. | Never. |
| `server.reachable` | The broker answers `GET /v1/info`. | There is no usable configuration. |
| `audience` | The broker reports the audience pinned at login. Another one is a failure. | The broker did not answer, or the agent uses a bearer key, which pins no audience. |
| `protocol` | The broker accepts signed requests. Only for a key-signed agent, when the broker answered. | Never. |
| `ssh-agent.key` or `bearer-key` | The `ssh-agent` holds the signing key, or the bearer key is available. It says so when the macOS Keychain took long to give the key, as when it asks someone at the Mac. | There is no usable configuration. |
| `broker.accepts-agent` | The broker accepts one authenticated `GET /v1/grants`. A 4xx answer is a failure. | The credential is not available, or the broker is unreachable or answers 5xx. |
| `github.token` | Git does not take GitHub credentials from warden here, or it does and warden's helper is the only one git asks for `https://github.com` (every `credential.helper` and every `credential.<url>.helper` that git matches to some `https://github.com` URL, a repository's or an owner's path included, in order, an empty value dropping those before it), it is this warden's, `useHttpPath` is true for every `https://github.com` URL, going by the last entry that applies to each (so git sends the repository), and the broker answers. It passes with no grant yet: the first `git` or `gh` call to GitHub asks the owner. A second helper, another warden, `useHttpPath` not true, or a 4xx from the broker is a failure. | Git cannot run or cannot read its configuration, a helper names warden in a form doctor cannot read, the credential is not available, or the broker is unreachable or answers 5xx. |
| `git.signing` | Git does not sign through warden here, or it does and all of it is right, with an active grant. A setting that does not match, or no grant, is a failure: commits would fail. | The credential is not available, or the broker is unreachable or answers 5xx. |
| `hook.settings` | Only present when the `[hook]` table is invalid, and then a failure: see [The `[hook]` table](#the-hook-table). | Never. |
| `version` | Never. | Always: the broker does not publish its version. Doctor prints the CLI's, to compare with `warden-server --version`. |

Because of `version`, a working machine exits 0, and 7 with `--strict`.

It changes nothing on the machine: unlike every other command, it does not even
clean up ended grants first. The broker handles its `GET /v1/grants` like any
other authenticated call, which for a signed call means recording the nonce.

### The `[hook]` table

`warden hook check` decides each way around warden by a setting in the `[hook]`
table of `config.toml`. Each key takes `block` (deny the command), `ask` (the
user decides), `warn` (let it run, with a note to the model) or `off`.

| Key | Default | The command it applies to |
|-----|---------|---------------------------|
| `covered-ssh` | `block` | A command reaches a host that warden covers over SSH, going around `warden ssh`. |
| `covered-api` | `block` | A command calls an API that warden covers, going around `warden http`. |
| `owner-ssh-key` | `ask` | A command uses the owner's own SSH key. |
| `secret-store` | `ask` | A command reads a secret store, such as `op`. |
| `token-read` | `ask` | A command reads a token that warden holds. |
| `uncovered-host` | `warn` | A command reaches a host that warden does not cover. |
| `owner-github` | `warn` | A command reaches GitHub with the owner's own login instead of a token from warden: `gh` with no `GH_TOKEN` or `GITHUB_TOKEN` on the command, unless the first `gh` on the hook's `PATH` is the wrapper `warden setup github` writes (a `gh` run by path, such as `/usr/local/bin/gh`, is not exempt); or `git push` to an `https://github.com` remote whose first credential helper is not warden's. Raised only when the offers say the broker has GitHub tokens. Each simple command is judged alone, so `export GH_TOKEN=$(…); gh pr list` still fires: put the assignment on the same command, `token=$(…) && GH_TOKEN=$token gh …`, with the `&&` so that `gh` does not run when warden refuses. |

```toml
[hook]
covered-ssh = "block"
owner-github = "ask"
```

A key left out has its default. An invalid table (an unknown key or value, or a
`hook` that is not a table) is not used at all: every key then has its default,
the hook says so, and `warden doctor` reports it under `hook.settings` with
what to fix. The rest of the file still loads, and `warden login` keeps the
value as it is.

The hook catches honest mistakes. It is not a security boundary: the agent runs
as the same user, so it can edit this file or obfuscate a command. Warden's
boundary stays that the agent never holds the secret or the key.

`covered-ssh`, `covered-api`, `uncovered-host` and `owner-github` need the offers
cache that `warden hook session-start` writes. With no cache, an unreadable one or
one older than 24 hours, they are not raised; the other signals do not depend on it.

For `git push`, the hook reads git's configuration without running git: the
global files (`$XDG_CONFIG_HOME/git/config` or `~/.config/git/config`, then
`~/.gitconfig`) and the configuration of the checkout the command runs in (a
worktree's is found through its `.git` file). It resolves the remote's push URL
(`pushurl`, `url`, `pushInsteadOf` and `insteadOf`; with no remote named,
`remote.pushDefault`, else `origin`) and the credential helpers git would ask for
it, in order, an empty value dropping those before it, the command's own `-c`
settings last. It does not follow `include` or `includeIf`, or read the system
file, `config.worktree` or a branch's own remote. Outside a checkout, with a file
it cannot read or parse, or for a `git -C`, `--git-dir` or `--work-tree` push, it
raises nothing. An SSH remote is a matter for `owner-ssh-key`, not this signal.

The owner's rules for this machine go in `agent-rules.md` next to `config.toml`
(`~/.config/warden/agent-rules.md`, or `$XDG_CONFIG_HOME/warden/agent-rules.md`).
`warden hook session-start` prints its first 8 KiB after the brief, under the
heading "The owner's rules for this machine", and a note when it cut the file.
The whole output stays under 9,500 characters, because Claude Code replaces a
longer `SessionStart` output with a file path, so a long brief shortens the
rules further. A file that cannot be read prints one line saying so.

### CLI environment and files

| Name | Meaning |
|------|---------|
| `~/.config/warden/config.toml` (or `$XDG_CONFIG_HOME/warden/config.toml`) | The server URL, the agent name and, for a key-signed agent, the public key, the `ssh-agent` socket and the pinned audience. Mode 0600; nothing secret. |
| `~/.config/warden/agent-rules.md` (or under `$XDG_CONFIG_HOME`) | The owner's rules for this machine, printed by `warden hook session-start`: [The `[hook]` table](#the-hook-table). |
| `WARDEN_AGENT_KEY` | A bearer key. Takes precedence over the Keychain. The only way to give a bearer key on Linux. |
| `SSH_AUTH_SOCK` | The `ssh-agent` holding the signing key, unless `--ssh-agent-socket` was given at login. |
| `WARDEN_GITHUB_PERMISSIONS` | The permissions `warden git-credential get` asks for, as `warden github token --permissions` takes them: set it on one command, such as `WARDEN_GITHUB_PERMISSIONS=contents:write git push`. Unset, git gets everything the grant holds; an empty or invalid value gives git no token (exit 64). Only the credential helper reads it. |
| `$XDG_STATE_HOME/warden` (Linux default `~/.local/state/warden`, macOS `~/Library/Application Support/warden`) | Grant records, the `known_hosts` files of grants, and `github-token.json`, the cached [GitHub tokens](github-app.md#what-the-agent-holds), one per repository and asked permission set (file version 4; a version 1, 2 or 3 file is ignored and replaced, and a new token replaces only the cached one for the same repository and permission set, and an approval through `warden request github` drops all of that repository's; mode 0600, for one agent and broker, each served only while it has 5 minutes left). Mode 0700. |
| `$XDG_STATE_HOME/warden/offers-cache.json` | What the broker offered, written by `warden hook session-start` for `warden hook check` (mode 0600). Not used once it is older than 24 hours. |
| `sockets/` in the state directory above (macOS `$TMPDIR/warden-<uid>/`) | The sockets of the per-grant `ssh-agent`s. Mode 0700. On macOS `$TMPDIR` is private to the user; on Linux `/tmp` is shared, and `$XDG_RUNTIME_DIR` is removed at logout, with the sockets of live grants. Unix socket paths are limited to 103 bytes: on Linux, when the state directory's path is too long for that, they are in `$XDG_RUNTIME_DIR/warden/`, if that variable names a directory that is yours and that no other user can write to. A grant keeps the socket its record names. |

On Linux, `warden login` cannot store a bearer key (there is no Keychain).
Write the configuration file yourself, mode 0600:

```toml
server = "https://warden-api.example.ts.net/"
agent = "build-agent"
```

and set `WARDEN_AGENT_KEY` from a secret manager when you run `warden`.
A signing key is the better choice on Linux: see
[Agent usage](agent-usage.md#one-time-setup).
