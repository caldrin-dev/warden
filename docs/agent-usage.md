# Agent usage

The broker operator manages destinations and permissions in a
[PostgreSQL catalog](postgres.md). Agents keep using the same names and
commands. After migration, request fresh access for retired grants.

`warden` is how an agent (or a person at a terminal) asks the owner for
short-lived access, an SSH shell or calls to an HTTP API that needs a
secret, and then uses it. The owner approves on their phone with a passkey.

For SSH, the CLI makes a new Ed25519 key in memory for each request. That
key goes only to a dedicated `ssh-agent` for the grant and is never written
to disk. For APIs, the agent never sees the secret: warden makes the calls.

Contents:

- [One-time setup](#one-time-setup)
- [What warden offers here](#what-warden-offers-here)
- [Rules for requesting access](#rules-for-requesting-access)
- [Checking ahead](#checking-ahead)
- [Requesting access](#requesting-access)
- [Using a grant](#using-a-grant)
- [Ending a grant](#ending-a-grant)
- [Exit codes](#exit-codes)
- [When the broker is unreachable](#when-the-broker-is-unreachable)
- [Known limits](#known-limits)
- [Instructions to give an agent](#instructions-to-give-an-agent)

[Examples](agent-examples.md) walks through an SSH deployment and an API call,
end to end.

An owner can [save a recurring grant](github-app.md#automatic-approvals)
for any agent or trusted device. Ask normally and give the current goal each time.
A matching request can finish immediately. Use the reported expiry, since
the rule may shorten the window or reuse an equivalent live grant. Revoking
your grant leaves the owner's rule in place. If the destination changed, the rule stops
and your request waits for the owner, who can renew the rule from it.

Each Nomad operation of the [standalone launcher](#standalone-launcher) needs a new decision,
unless the owner saved [a rule for that type of
call](proxy-operation.md#always-approve-a-type-of-call).

## One-time setup

For a dedicated, trusted machine, follow [trusted device setup](trusted-devices.md)
instead of key enrolment below. Use a fresh name for each machine.

For other setups, follow these steps.

1. Pick the key for the machine:

    | Machine | Use |
    |---------|-----|
    | Linux with a TPM | A signing key in the TPM. |
    | Linux without one | A signing key from a YubiKey or a key file. A bearer key only if neither is possible, through `WARDEN_AGENT_KEY`, as `warden login` cannot store one there. |
    | macOS, unattended | A [trusted device](trusted-devices.md) or a bearer key in the login Keychain: the macOS key agents refuse to sign while the Mac is locked. |
    | macOS, someone present | A signing key, for example in the 1Password SSH agent. |

2. The owner runs `warden-server agent add`, which prints the exact
   `warden login` command for the agent's machine.
3. Install the CLI there and run that command. `warden doctor` then checks
   the setup ([what it checks](configuration.md#checking-an-agent-machine)).
4. Give the agent [the instructions](agent-instructions.md). For Claude Code,
   run `warden setup claude`, which installs
   [the warden plugin](#the-claude-code-plugin); for other agents, a
   session-start hook that runs `warden prime --brief`, or the one-line rule, as
   [Instructions to give an agent](#instructions-to-give-an-agent) says.

The rest of this section gives the details.

Install the CLI on the agent's machine. It needs the OpenSSH client tools.

With [Homebrew](https://brew.sh), on macOS (Apple silicon) or Linux (x86-64 or arm64):

```sh
brew install caldrin-dev/tap/warden
```

This installs the latest release's binary from the
[caldrin-dev/homebrew-tap](https://github.com/caldrin-dev/homebrew-tap) formula, and
`brew upgrade` updates it after that. Homebrew checks each download against the
checksum in the formula, and the tap's CI refuses a formula whose checksums are not
the ones in the release's signed manifest. To check the binary as well, run
[the release checks](verifying-releases.md#homebrew) on the archive Homebrew
downloaded.

Without Homebrew, releases after v0.8.1 attach binaries for macOS arm64, Linux amd64 and Linux
arm64 (fully static, with no dependency on the distribution's libc). Pick a
release that lists `warden-<version>-<platform>.tar.gz` files on the
[releases page](https://github.com/caldrin-dev/warden/releases). Checking the
attestation needs a logged-in [`gh`](https://cli.github.com/).
[Verifying a release](verifying-releases.md) adds the check of the maintainer's
signature. That also holds if GitHub is compromised later, but only if you got the
maintainer's public key before then; there is no source for it off GitHub yet:

Set `version` to the release you picked. `platform` is `linux-amd64`, `linux-arm64` or `macos-arm64`; releases up to 0.22.0
need `publisher=pecheriere`.

```sh
version=0.48.0
publisher=caldrin-dev
platform=linux-amd64
file="warden-$version-$platform.tar.gz"
curl -fLO "https://github.com/caldrin-dev/warden/releases/download/v$version/$file"
gh attestation verify "$file" --owner "$publisher" \
  --signer-workflow "$publisher/warden/.github/workflows/release.yml" \
  --source-ref "refs/tags/v$version"
tar -xzf "$file"
mkdir -p ~/.local/bin
install -m 0755 "warden-$version-$platform/warden" ~/.local/bin/warden
```

`~/.local/bin` must be on your `PATH`. On macOS, download with `curl` as above
rather than a browser: the binary is not notarized, and macOS may block one
that a browser downloaded.

On Debian, Ubuntu, Fedora or RHEL, releases after v0.9.0 also attach `.deb` and `.rpm`
packages of the same binary, which bring in what it needs. Download one, check it the
same way, and install it. Nothing updates it for you, because there is no package
repository, so install the next release's package yourself. The file is
`warden_${version}_amd64.deb` or `..._arm64.deb`; on Fedora or RHEL it is
`warden-$version-1.x86_64.rpm` or `...aarch64.rpm`, and the last command is
`sudo dnf install "./$file"`. If the check fails, install nothing.
Releases up to 0.22.0 need `publisher=pecheriere`.

```sh
version=0.48.0
publisher=caldrin-dev
file="warden_${version}_amd64.deb"
curl -fLO "https://github.com/caldrin-dev/warden/releases/download/v$version/$file"
gh attestation verify "$file" --owner "$publisher" \
  --signer-workflow "$publisher/warden/.github/workflows/release.yml" \
  --source-ref "refs/tags/v$version"
sudo apt install "./$file"
```

The packages hold only the CLI. They are not signed with a package key, so
`dnf install` of a local file relies on the check above.

On another platform, build the CLI from source with Rust 1.100 or later:

```sh
cargo install --locked --git https://github.com/caldrin-dev/warden --tag v0.48.0 warden-broker-cli
```

For an older release without binaries, substitute that release's tag.

The machine must be on the tailnet, and the tailnet policy must let it reach
the agent API (and the relay, if you have relay targets), but **never the
approval UI**. See [Deployment](deployment.md#2-tailscale).

### Choose how the agent authenticates

A [device login](trusted-devices.md) authenticates through Serve without
a local key. Device logins always mint GitHub tokens on demand. Otherwise
choose between these two keys:

| | Signing key | Bearer key |
|-|-------------|------------|
| What the machine holds | An SSH key (Ed25519 or ECDSA P-256) behind an `ssh-agent`. Nothing secret is stored by warden. | A `wdn_…` key: in the macOS login Keychain, or in `WARDEN_AGENT_KEY`. |
| If it is copied | A hardware key cannot be copied. A key file can. | Whoever copies it can use it until the agent is revoked or gets a signing key, and gets what the owner's automatic approval rules allow without asking the owner. |
| Replay | A captured request cannot be replayed or sent to another broker. The calls of `warden launch` are the exception: they show [a credential of that launch](agent-protocol.md#the-credential-of-an-agents-launch), which can be used again until the launch ends. | The key is sent with every call. |
| Tailscale identity | Not needed: works from a tagged machine. | The call must come from a device of the owner's Tailscale login. |
| Platforms | Any, with an `ssh-agent`. | `warden login` stores it on macOS; elsewhere, set `WARDEN_AGENT_KEY`. |

Prefer a signing key held in hardware. But the key must sign **unattended,
including while the screen is locked**: that is exactly when an agent needs
warden. Check your options against that:

- **Linux with a TPM** ([ssh-tpm-agent](https://github.com/Foxboron/ssh-tpm-agent)):
  signs unattended. The best choice on Linux.
- **YubiKey PIV**, with PIN policy `never` (or `once`) and touch policy
  `never`: signs unattended while plugged in.
- **macOS: Secure Enclave keys** (for example with Secretive) **and the
  1Password SSH agent refuse to sign while the Mac is locked.** They do not
  suit an agent that runs unattended.
- **macOS, unattended: a bearer key in the login Keychain.** The login
  Keychain still serves it while the Mac is locked.
- **A plain key file**: signs unattended, but anyone who copies the file can
  sign. Still better than a bearer key: nothing reusable crosses the
  network, but for [the credential of a
  launch](agent-protocol.md#the-credential-of-an-agents-launch), which is good for that launch only.
- **FIDO security keys** (`sk-ssh-ed25519@openssh.com`,
  `sk-ecdsa-sha2-nistp256@openssh.com`) need a touch for every signature and
  are refused, as are RSA keys, ECDSA keys on curves other than P-256, and
  certificates.

Whatever you pick, lock the screen once and check that signing still works
(`ssh-keygen -Y sign` through the agent) before relying on it.

### With a signing key

1. **Make a key** the agent can sign with unattended (no touch, PIN or
    biometric prompt per signature: every call is signed, including a long
    poll every 30 seconds while a request waits. Only `warden launch` signs
    once, to [register the launch](#standalone-launcher)).

    - **TPM:** create a P-256 key sealed to the TPM with `ssh-tpm-keygen`
        (no PIN, or one the agent unlocks unattended), run `ssh-tpm-agent`, and
        use its socket. The key file it writes is usable only with that TPM.
    - **YubiKey PIV:** generate an ECC P-256 key in a slot and give the slot
        a certificate (the PKCS#11 module exposes a slot's key only when it
        holds one; a self-signed one does):

        ```sh
        ykman piv keys generate --algorithm ECCP256 --pin-policy NEVER \
          --touch-policy NEVER 9a build-agent.pem
        ykman piv certificates generate --subject "CN=build-agent" 9a build-agent.pem
        ssh-add -s <path to libykcs11>
        ssh-add -L > ~/.ssh/build-agent.pub
        ```

        Keep only the slot's line in the `.pub` file.

    - **A key file:** `ssh-keygen -t ed25519 -f ~/.ssh/build-agent`, used for
        nothing else, loaded with `ssh-add ~/.ssh/build-agent`.

2. **Have the owner enroll the public key.** Send the owner the one line of
    `~/.ssh/build-agent.pub` (it is not secret). The owner runs, on the
    warden host (in `/srv/warden` with the Compose file of
    [Deployment](deployment.md#5-run-warden)):

    ```sh
    docker compose exec warden /warden-server agent add build-agent \
      --server https://warden-api.example.ts.net \
      --public-key 'ecdsa-sha2-nistp256 AAAA… build-agent'
    ```

    It prints the command for step 3, with the broker's audience pinned.
    `--server` is the agent API's URL: the server does not know the name agents
    reach it by. Without it, the command says `<agent-api-url>`. The audience is
    left out, with a note, if warden has not started yet. Nothing in the command
    is secret.

    `docker compose exec warden /warden-server agent list` shows the key's
    `SHA256:` fingerprint; compare it with
    `ssh-keygen -lf ~/.ssh/build-agent.pub` on the agent machine.

    A key is enrolled for one agent only, and stays with it after the agent
    is revoked: a revoked agent's key can never be enrolled again. If the
    agent is revoked (for example because its machine was compromised), make
    a new key and enroll it under a new name.

3. **Log in** with the public key file (the CLI never reads a private key),
    using the command `agent add` printed:

    ```sh
    warden login --server https://warden-api.example.ts.net --agent build-agent \
      --ssh-key ~/.ssh/build-agent.pub --audience 0123456789abcdef0123456789abcdef
    ```

    The printed `--ssh-key` path uses the agent's name; change it if the file
    is elsewhere.

    `warden login` fetches the broker's audience from `GET /v1/info` and
    pins it, checks that the `ssh-agent` holds the key, makes one signed
    call to confirm the enrollment, and writes the configuration (see
    [Configuration](configuration.md#cli-environment-and-files)). Add
    `--ssh-agent-socket <path>` to use an agent other than the one at
    `$SSH_AUTH_SOCK`.

    The server URL is the agent API's URL, the root of its origin, with no
    path: the path is part of what is signed.

**The audience** identifies the broker: a signature for one broker is
refused by every other. To check it at login, pass `--audience <id>` as the
command from `agent add` does (it is also in the broker's startup log,
`audience loaded`); the login fails if the
broker reports another. Once an audience is pinned, logging in again to the same URL fails
if the broker reports a different one: you are talking to another broker,
or its data was reset. Ask the owner, then log in with `--audience <new
id>`. If a call is refused and the broker's audience has changed, `warden`
says so.

Each request carries a timestamp, so the machine's clock must be within 60
seconds of the broker's (use NTP). If a request cannot be signed (for
example while the `ssh-agent` restarts), the command stops, also while
waiting for a decision: rerun it once the agent is back. If `warden request`
then says a request is pending, cancel the old one or let it expire.

Clients other than `warden` follow [the agent protocol](agent-protocol.md).

**Migrating from a bearer key:** make the key and send its `.pub` line to
the owner, who runs, on the warden host:

```sh
docker compose exec warden /warden-server agent set-key build-agent '<the line>'
```

The bearer key stops working at once. Then run `warden login --ssh-key …`
as above. On macOS, that login prints the command that deletes the old key
from the Keychain (`security delete-generic-password -s warden-broker -a
'<server>|<agent>'`); it deletes nothing itself. Run it, and delete the key
from your password manager too.

### With a bearer key

The owner creates the agent on the warden host and gets its key once:

```sh
docker compose exec warden /warden-server agent add build-agent \
  --server https://warden-api.example.ts.net
```

Only the key goes to stdout, so it can be piped into a password manager. The
next steps go to stderr and never contain the key: the `warden login` command
for macOS, which takes the key from a prompt or stdin, and the configuration
to write on Linux.

Store the key in a password manager. On macOS, log in with it:

```sh
op read "op://Private/warden build-agent/key" \
  | warden login --server https://warden-api.example.ts.net --agent build-agent
```

`warden login` reads the key from stdin (a typed key is not echoed) and
stores it in the login Keychain (service `warden-broker`, account
`<server>|<agent>`). The server URL and agent name go into the
configuration file.

macOS lets only the exact program that stored the key read it without asking.
After an upgrade of the CLI, the first command that needs the key therefore opens
a dialog at the Mac and waits: type the login password and choose **Always
Allow**. Plain **Allow** covers one read, so the next command asks again. After
2 seconds `warden` says on stderr what it waits for, and after 2 minutes it
fails and says why. Git shows that line for a commit it signs only if signing
fails. So upgrade when someone is at the Mac, and run `warden status` there right
after. A [signing key](#with-a-signing-key) needs no Keychain.

`WARDEN_AGENT_KEY`, when set, takes precedence over the Keychain. Fill it
from a secret manager, never from a file in a repository. On Linux there is
no Keychain: write the configuration file yourself and set
`WARDEN_AGENT_KEY` (see
[Configuration](configuration.md#cli-environment-and-files)).

A bearer key is accepted only together with the owner's Tailscale login, so
the agent must run on one of the owner's (untagged) devices.

### Either way

`warden doctor` checks this machine's setup and says what to fix: see
[Checking an agent machine](configuration.md#checking-an-agent-machine).

On macOS, `warden doctor --proxy` runs a separate local isolation check.
It starts two isolated system curl processes, one connecting to an HTTPS
loopback address and one using the original URL through HTTP CONNECT.
Each trusts only its own temporary certificate authority for this check.
Warden verifies socket ownership before accepting TLS. It also checks that
another process with the same user ID cannot use that connection's listener.
The check requires the ability to start a sandbox and inspect the two
processes' sockets. A nested sandbox can prevent either operation.
No broker, grant, provider or model connection is involved. This check
does not certify a whole session or grant access to a provider.

The server URL must be `https://`, or plain `http://` to a loopback address.
On a machine other people use, do not combine a loopback `http://` URL with a
bearer key: the CLI sends the key with every call, and cannot tell the broker
from another local program listening on that port while the broker is down. Use
a signing key (`warden login --ssh-key`), which never leaves its `ssh-agent`, or
the broker's `https://` address.
The CLI never sets the `Tailscale-User-Login` header: Tailscale Serve adds it
after authenticating the machine.

#### Pinning the server's key

For a server whose certificate no public authority signed, the owner gives the
SHA-256 of its public key, 64 lowercase hex characters:

```sh
warden login --server https://192.0.2.10:8443 --agent build-agent \
    --ssh-key ~/.ssh/warden-signing.pub --server-key <64 hex characters>
```

`--server-key` works with every form of `warden login`. The CLI keeps the key as
`server_key` in its configuration and then accepts exactly that key, over TLS 1.3,
from `warden` and `warden launch` alike. The certificate's name, dates and issuer
are not checked, and no public authority is asked. A server with another key is
refused before a request is sent, and nothing turns the check off.

- The URL must be `https://`.
- A later login to the same server keeps the key. With `--server-key`, the given
  key takes its place. A login to another server URL, also another spelling of the
  same server's, does not carry it over and says so.
- Without `--server-key`, a bearer-key login refuses to replace a configuration
  file that it cannot open, or that it cannot load and that names `server_key`.
- `broker_ca` in `launch.toml` cannot be set beside it: the launch is refused.
- A `warden` older than this option ignores `server_key`, checks the certificate
  against the public authorities as before and drops the key at its next login.

### Standalone launcher

On macOS, use the trusted host launcher outside the tool sandbox. The
host's own approvals still apply. Use the machine's existing
[device login](trusted-devices.md#use-and-revoke) with `WARDEN_PROFILE`
unset. Serve authenticates the device. No extra signing key or controller
is needed. All programs on the device share that identity. A goal or session label cannot identify a caller.

The launcher needs an `https://` broker URL, also for a broker on this machine: it refuses the plain
`http://` loopback address that `warden login` accepts. For a broker with a private certificate authority,
`broker_ca` in `launch.toml` names its certificate. Only the launcher reads it: the other `warden`
commands use the system's trust store, unless the configuration
[pins the server's key](#pinning-the-servers-key).

The broker must separately enroll that identity for the project,
repository, target and origin. The launcher checks the broker's audience
over HTTPS for each device launch. An explicitly configured SSH-signed
profile also works with its own enrollment and pinned audience. A bearer
or existing API grant cannot authorize a launch. If authentication fails,
the launcher stops.

The device or the signing key is needed only to register the launch. The broker answers with [a credential for
this launch only](agent-protocol.md#the-credential-of-an-agents-launch), with which the launcher makes every later
call. So a launch goes on when its `ssh-agent` is locked or gone. It still ends when the owner revokes the agent, gives it
another key or withdraws the policy. The calls of a device's launch must also come from that device, which Serve says, so a
launch stops working when the device loses its capability. The launcher keeps the credential in memory: the tool never gets it, and it is in no
file, argument, environment variable or message. If the launcher ends before it has the credential, it closes the launch
with the device or the signing key instead.

The broker must be at least as new as the CLI. If it is too old to give a credential, the launcher stops with `this broker
is older than this CLI: upgrade the broker first`, and does not sign its calls instead.

Each operation is a [request](proxy-operation.md#a-call-is-a-request) like any other: the
owner finds it in **Pending** if the notification was missed. `warden status` shows its ID while
it waits, and `warden request cancel <id>` withdraws it. It [waits as long as any other
request](proxy-operation.md#how-long-a-call-lives), 30 minutes by default, and is sent as soon as it
is approved. The launcher says on stderr that the call waits, and for how long: once per call, and
not for one that a rule approves. The operations that still wait are cancelled when the launch ends or the broker
restarts. If the tool gives up first and closes its connection, the operation ends at once as a
caller timeout, and the owner reads that the command stopped waiting, or lost contact with
warden. The launcher then says `the command stopped waiting before its call was sent, so nothing
was sent`. That request can no longer be approved: run the command again. If the launcher itself is
killed, the end takes two minutes. So give the tool a time limit longer than the owner's time to
answer, or none. The launch has no time limit of its own: it
ends with the tool, or when the launcher has not reached the broker for 15 minutes.

Each call or deployment that no [rule](proxy-operation.md#always-approve-a-type-of-call) approves counts as a
new request against the agent's [request limits](configuration.md#request-limits): by default at most 60 in
one minute. So for work that makes many calls, ask the owner for them
[ahead](#calls-of-warden-launch-ahead).

If the tool leaves after its call was sent, the launch fails, whatever the exit status of the
tool, and takes no further call. The launcher first waits for the outcome, for at most 310 seconds, and says so on stderr
once the tool has ended. Do not stop it then. The error says what the provider answered, or that
the outcome is unknown: check what the call did before you run the command again, or it may be
done twice.

A launch can also fail after some of its calls were sent: `nomad job run` registers the job
first and then watches it. However the launch ends, the error names those calls by method and path,
at most ten of each kind: the ones that were answered and may have changed something, and every one
that was sent, or may have been, and has no answer. The outcome of these is unknown. Check what they
did before you run the command again.

When the broker refuses a call, the launch ends. The error on stderr has the broker's reason, and
for a [limit](configuration.md#request-limits) also when to try again. It names the call, except for
a whole deployment or an operation that the launcher asked for before it started the tool. The
tool is stopped at once, so its own output rarely shows the reason.

warden withholds the free text and the error messages of Nomad, why a group could not be placed,
such as too little memory, and in a plan the values of the changed fields. So `Description = <none>`
under a deployment does not mean that Nomad gave no reason. The launcher says so on stderr, once per
launch, when an answer lacks one of these. Warnings about a job that was planned or registered are
withheld too, and the launcher cannot tell when there were any. Ask the owner to look in Nomad when
you need the reason.

For [blocking reads](proxy-operation.md#nomad-blocking-reads), allow
time for Nomad to respond before the two-minute token expires. A timeout spends
the approval. The launcher never resubmits the request.

Before an exec, the stock Nomad CLI can list allocations by ID prefix,
read an allocation and check its node. Each of those reads and the exec asks the owner,
unless a rule [always approves that type of
call](proxy-operation.md#always-approve-a-type-of-call).
The node check returns only the HTTP status.

The operator puts `launch.toml` next to that profile's `config.toml`,
outside the checkout. Keep both files, any signing socket, the installed
tool and the Warden executable under host control. For example,

```toml
project = "33333333333333333333333333333333"
repository = "example/service"
checkout = "/work/service"
target = "cluster"
# Optional: others that `--target` can name. The broker enrolls each one.
# targets = ["tailnet-01"]
# Optional PEM file for a private broker. Replaces system roots for this client.
# broker_ca = "/etc/warden/broker-ca.pem"

[tools]
curl = "/usr/bin/curl"
nomad = "/opt/tools/nomad"
```

Start in the canonical checkout root with a matching GitHub origin.
The launcher supplies the local `NOMAD_ADDR` and proxy settings, or for a tailnet [those of
Tailscale](#tailscales-api).
It disables Nomad UI hints to avoid an extra agent lookup. Each
ordinary invocation receives a fresh session, generation and public CA certificate.
It cannot read the host profile or contact other services. For [Cloudflare](cloudflare.md),
the dedicated Wrangler runtime also permits forks and execution of its bundled esbuild.

**Other tools must do their work in one program**, such as the stock Nomad CLI, or the
`curl` and `perl` of macOS. The sandbox lets it start no other program, and read only the libraries of macOS, its own file, the
certificate and the file of `--input`. It can write no file, not even `/dev/null`, so `curl -o` ends with
exit status 23: leave the output on standard output, and redirect it from your shell. These fail, for Nomad as
for a tailnet:

- a shell script, and any command run by a shell
- the `python3` and `ruby` of macOS
- Terraform and OpenTofu, which start their providers as programs
- a program that needs a library or a file from elsewhere

Use `--input` to let the tool read one regular input file in the checkout.
The tool starts at `/`, so use the absolute path in its arguments.
For the enrolled `nomad job plan` and `nomad job run`, when the last
argument is the canonical input path, Warden passes that file (up to
1 MiB) as standard input and substitutes `-`. This keeps Nomad from
creating a temporary copy. The controller channel stays private.

```sh
warden launch --goal 'Check the current jobs' -- nomad job status -json
```

Warden withholds a single job with a periodic, parameterized or multiregion
configuration because leaving the configuration out could make the job look
ordinary. If you only need status, an approved list read shows job status and
the periodic and parameterized flags without reading each job separately.

```sh
warden launch --goal 'Read job status from the list' -- nomad operator api /v1/jobs
```

To check one worker without listing the cluster, use the full lowercase node
UUID. This Warden shortcut requires a standalone enrollment for the Nomad
CLI. It accepts no `--managed` controller channel or caller-supplied input.

```sh
warden launch --goal 'Check the build worker before maintenance' -- \
  nomad worker status 00112233-4455-6677-8899-aabbccddeeff
```

The owner can approve `read_node_status` for that worker. A general
`read_nodes` rule does not grant this view. The broker returns only the
worker ID, status, eligibility, drain state and capacity. No worker list,
addresses, labels or job details are included.

For maintenance, replace `status` with `disable` or `enable` to change
scheduling, or `drain` or `cancel-drain` to change the drain state.
The existing `set_node_eligibility` and `drain_node` permissions apply to
the named node. Disable scheduling before maintenance. A drain has no
deadline. Cancelling it keeps the node ineligible. Check the status again
after each change, particularly if the connection was interrupted.
Enabling scheduling can start queued work immediately.

For approval before launch, put the exact request in a JSON file. The
headers are ordered pairs of lower-case names and standard base64 values.
The launcher removes the host, content length, connection framing and
compression preference. Only unweighted lists of `gzip` and `identity`
are supported. It adds `Accept: */*` if absent. Methods are
limited to 32 bytes. Do not include credentials. For example, with
`jobs.json` containing the following request,

```json
{"transport":"http","method":"GET","path_and_query":"/v1/jobs","headers":[],"body_b64":""}
```

```sh
warden request launch --goal 'List jobs' --operation jobs.json -- \
  curl -q -fsS -H 'Accept:' -H 'User-Agent:' https://cluster.example.com/v1/jobs
```

The URL must match the configured origin. A changed request or second
operation cannot spend this approval. The on-demand form can request
additional operations individually. A tool can open up to eight concurrent
connections. HTTP bodies are limited to 1 MiB in each direction.
If a connection fails after dispatch, reconcile against provider state
before requesting any further change. Closing the launch cannot recall
an operation the provider already received.

### Tailscale's API

A single program that calls `https://api.tailscale.com`, such as `curl`, works through the same launcher, with no
key. Scripts and Terraform do not: [the tool can start no other program](#standalone-launcher). The target is a [tailnet](1password-items.md#tailscale-target) that
`warden list` shows, as `target` or one of `targets` in `launch.toml`:

```sh
warden launch --target tailnet-01 --goal 'List the devices to find the old one' -- \
  curl -q -fsS https://api.tailscale.com/api/v2/tailnet/-/devices
```

Each call is a request that the owner approves, as for Nomad, and is sent with [an identity of its
own](proxy-operation.md#how-a-call-to-tailscale-is-sent). A call that warden does not know is not
refused: the owner sees a warning in red. Each call that no rule approves counts against the [request
limits](configuration.md#request-limits), by default 60 new requests per minute.
The owner can change this limit in the database.

- The tool finds `TAILSCALE_API_KEY` and `TS_API_KEY` in its environment, because many do not start without a
  key. The value is a placeholder that opens nothing. `TAILSCALE_TAILNET` and `TS_TAILNET` have the name of
  the tailnet. In a path, that name and `-` are the same.
- The launcher takes the `Authorization` header out of each call, whatever is in it.
- A tool with an OAuth client asks for a token first, with a `POST` to `/api/v2/oauth/token`. The launcher answers
  that itself, with the placeholder, and asks nobody. Any client ID and secret will do: do not give it real ones.
- Any other call below `/api/v2/oauth`, such as `token-exchange`, is a login with a credential of the tool's own. [The
  owner decides on it](proxy-operation.md#a-login-of-the-tool), and sees the credential in the body. The tool gets the
  real token, but its later calls through the launcher do not use it, as their `Authorization` header is taken out.
- The tool can offer any compression, but must accept an answer without one.
- There is no deployment, stream or `--stdin` for a tailnet: a launch with one is refused.

A tool also has to use the proxy and the certificate in its environment, as curl does. **On macOS, a client written in
Go does not, by default.** Go leaves the check to macOS there and ignores `SSL_CERT_FILE`, so the launch ends with
`received fatal alert: BadCertificate`, before you are asked about any call. This holds for every tool that uses Go's
default HTTP client, as `gitops-pusher` does. A Go program of your own works if it loads the file that `SSL_CERT_FILE` names into
the `RootCAs` of its TLS configuration.

The `tailscale` command does not use this API and does not pass through warden: it acts on the machine that it
runs on.

### The AWS CLI

`warden launch` runs the stock AWS CLI, with no AWS key on the machine. [Use the AWS CLI](aws.md#use-the-aws-cli) has the
setup, the command forms and the limits.

```sh
warden launch --goal 'Find the stopped instances' -- \
  aws --profile build ec2 describe-instances --region eu-west-1
```

Before long work, [ask for its calls ahead](#calls-of-warden-launch-ahead).

### Nomad deployment

Use a standalone macOS launcher with a broker that supports deployments.
For a new job in the default namespace and region, run from the checkout root

```sh
warden launch --goal 'Deploy the example worker' --input job.json \
  --deploy-index 0 -- nomad
```

Supply a Nomad JSON job. Use the current job modify index for an update.
The supervisor starts isolated copies of the enrolled Nomad CLI to capture
the exact plan and registration requests locally. No preview reaches Nomad.
The owner approves both requests together with bounded monitoring of the
resulting evaluation. Each live command gets a separate sandbox in that
same generation. A changed request, failed plan, failed monitor or loss of
approval stops the sequence. Check the job state before any retry.

Add `--logs TASK` before `--` to request one bounded read of stdout from
a matching allocation. Add `--stderr` to select stderr instead.
`--cleanup` includes two lookups in the deployment approval and asks
separately to purge the job after success. Both lookups return only the
registered ID, namespace and job modify index. A mismatch stops cleanup.
A purge can remove a replacement job with the same ID.
Check the current job before authorizing deletion. Failure never triggers
automatic rollback. Managed sessions, interactive input, custom command
arguments and single-request approvals cannot be combined with this mode.

### Nomad streams

The launcher recognizes Nomad allocation logs and exec. Enable them only
with a broker and provider policy that support those streams. Each log
connection requires its own approval, including concurrent stdout and
stderr. The broker still filters what the tool can receive.

For a command without input, use `nomad alloc exec -i=false -t=false`.
For input, the trusted host must specify `warden launch --stdin` and the
broker must approve exec with `stdin=true`. Only the first exec can use
the bounded input pipe. Use `-t=false` because the pipe is not a terminal.
Managed launchers reserve standard input for their controller and refuse
`--stdin`.

Streams end on cancellation, lost approval, expiry or a stalled reader
that exceeds the 32-message output queue. Exec results reach the client
only after the broker confirms completion. A frame may carry
up to 64 KiB and each direction up to 1 MiB per stream. The launcher
reports a missing completion message as uncertain. Check the job before
repeating any command.

### Managed launcher

An optional host controller can launch the same isolated tool. Use a
dedicated profile with the standalone settings above and an absolute
canonical `controller` path before `[tools]` in `launch.toml`. Only this
mode accepts that profile. Keep the controller executable, configuration
and signing socket outside the caller's reach.

The controller starts Warden directly from the enrolled checkout with
`warden launch --managed --goal <goal> [--input <file>] -- <tool> [args...]`
and the [controller channel](agent-protocol.md#controller-channel) on
standard input. Use canonical absolute file paths in tool arguments.
To request approval up front the controller includes the exact request
in the channel. Without that request, the broker asks on demand.
The controller cannot approve requests or override the broker's decision.

Enable the integration only for a confined caller whose identity, project,
input access and connection the controller can verify for the full command.
The controller must deny direct provider access and stop the launch on
failure. Installing a command wrapper alone leaves other paths open.

### Parallel programs on one host

Use a separate **enrolled agent and signing key** per program that needs
independent access. Give each launcher only its own signing socket in
`SSH_AUTH_SOCK` and set `WARDEN_PROFILE` to its enrolled agent name for
login and every subsequent process, including Git. For example, with
`WARDEN_PROFILE=builder`, use the key login above with `--agent builder`
and `--ssh-key`. Do not set a fixed agent socket in the configuration.
A missing profile, mismatched name, device login or bearer login fails.
Leaving the variable unset selects the machine login.

The broker authenticates each program separately. Two programs can have
active grants for the same capability, including commit signing. Revoking
one program's grant leaves the other's available. Reusing an agent across
programs shares its grants even if their session labels differ.

A profile selects files. It cannot protect one program from another with
the same filesystem and socket access. For untrusted peers, isolate the
accounts or sandbox the launchers, including their state directories,
signing and grant sockets, and environment. A cached GitHub token or a
local SSH grant socket can work without another signed broker call.
For per-launch authorization
without giving an agent a reusable grant, use a
[native controller](native-controller.md).

## What warden offers here

A [managed native session](native-controller.md) may instead receive one
operation through its launcher. These decisions never appear as an ordinary
agent grant. If the controller refuses, keep the operation stopped.
The usual owner passkey workflow still applies to broader permissions.

`warden list` shows what this agent may ask the broker for: the SSH targets
and their users, the API secrets and their methods, and whether GitHub tokens,
commit signing and releases are available. It asks no one and changes nothing.
Sections with nothing in them are left out; a part the broker could not read
is printed as `could not be read` instead, and the command still exits 0.

```sh
warden list
warden list --json
```

In a git checkout whose `origin` is on `github.com`, it also prints a "this
repository" section: whether the GitHub App covers the repository, whether
commit signing is available, and whether the repository can be released.
`--repo owner/name` asks about another repository, and the section is left out
for a checkout whose remote is not on GitHub. `--json` prints
`{"offers": …, "repository": …}` with the broker's answers as it sent them, so
a field or value newer than this CLI is kept; `repository` is null when there
is no such section or its answer could not be read. In the text output, a value
this CLI does not know is printed as `unknown` (an SSH mode) or `could not be
read`.

A target or secret the owner lists as `name` shows no host or origin; one
listed as `hidden` does not show at all, but can still be requested. The list
can be up to a minute old, so an item the owner just changed may take that long
to show, or to go. A request always uses the current policy and is still decided
by the owner. Exit 0 on success, also when only the repository answer fails (its
section says `could not be read`); 1 when the broker cannot be reached, refuses
the login, fails or is too old to answer `GET /v1/offers` (it says to upgrade
it), and 64 for a `--repo`
that is not `owner/name` on `github.com`. See [Exit codes](#exit-codes).

## Rules for requesting access

These rules keep the owner's approval meaningful and the audit trail true.

- **Reuse before asking.** Run `warden status` first: asking the owner again
  for what is already granted teaches them to approve without reading. A session
  uses a grant its own request printed when that grant's goal covers the work. It
  uses another session's grant only when that grant cannot do harm (see
  [Ending a grant](#ending-a-grant)), its goal covers the work, and it is for the
  same target and user, the same repository, or an API secret with the methods
  and path needed. `warden status` shows all of these; an older broker does not
  give the goal, and then a session uses only its own grants. It never uses
  another session's grant that can do harm, and asks for its own. Otherwise it requests
  access for the task in front of it, right before it needs it, and never "in
  case it is needed". Long or unattended work is the exception: see
  [Checking ahead](#checking-ahead).
- **Revoke what can do harm, let the rest run out.** See
  [Ending a grant](#ending-a-grant).
- **An honest, precise goal.** The owner decides on the goal alone. Say what
  you will do and why, and name the change, issue or error. "maintenance" or
  "debugging" is not a goal. The goal is one line of at most 500 characters;
  the notification shows the first 200.
- **The narrowest scope.** The least privileged account; for an API, no
  `--methods` (read-only) unless you will change something, and then only
  the methods you will use, under the narrowest `--path`.
- **The shortest window** that covers the work. Every grant takes `--for` from
  `1m` to `365d` in whole minutes, for example `2h30m`. The owner can edit the
  duration before approving. The approval page starts at what you requested and
  offers 15 minutes, 1 day and 30 days as shortcuts.
- **Give the owner the fingerprint** before they decide, when you can talk to
  them, so they can compare it with the approval page.
- **Never work around warden.** If access is denied, ask what to change. If
  the broker is unreachable, stop and tell the owner.

## Checking ahead

At the start of long work, check what the task needs, so that nobody has to be
woken in the middle of it. Ask for what is missing before you start, [in one
go](#asking-for-several-permissions-at-once). `warden check` asks nobody: the owner is not notified, nothing is
stored or counted, and no secret is used.

```sh
warden check ssh build-01 --user deploy --for 8h
warden check api home-api --methods GET,POST --path /api/ --for 2h
warden check signing --for 1d
warden check github example-owner/example-repo --for 1d
warden check release example-owner/example-repo v1.2.3 --commit <sha> --for 2h
warden check release example-owner/example-repo --next 2 --for 7d
warden check nomad deploy_job web --for 8h
warden check tailscale list_devices --for 8h
warden check aws build ec2:DescribeInstances --region eu-west-1 --for 8h
warden check --file needs.json
```

`nomad`, `tailscale` and `aws` are about calls through `warden launch`: see [Calls of `warden
launch`](#calls-of-warden-launch-ahead). `release` with `--next` says whether a rule already allows that
many more releases until then: see [Asking for releases ahead](#asking-for-releases-ahead).

Each takes the arguments of the matching `warden request`, without `--goal`,
`--session` and `--link`. A file, or standard input with `--file -`, lists 1 to
20 needs as [`POST /v1/permissions/check`](agent-protocol.md#post-v1permissionscheck)
takes them. An SSH need may leave out `public_key`: `warden check` then uses the
key of this machine's longest live grant for that user and target.

```json
[
  {"access": {"kind": "ssh", "target": "build-01", "user": "deploy"}, "secs": 28800},
  {"access": {"kind": "commit_signing"}, "secs": 28800}
]
```

It prints one line for each need, or with `--json` the broker's answer:

| Line starts with | Meaning |
|---|---|
| `allowed` | A live grant or a rule covers it. `allowed until` gives the true end. |
| `waiting for the owner` | A request like it is pending. |
| `needs the owner's approval` | Ask for it with `warden request`. |
| `not possible` | Asking the owner now would not give it; the line says why. |

It exits 0 only if every need is allowed, 5 if not, 1 on an error or a broker too
old to check, and 64 for wrong arguments or for calls to AWS that cannot be asked for as you named them: the answer says
which name to use, or that there is none.

A grant or a rule covers a need if it ends no earlier than the asked time less a
tenth of it, and at most 5 minutes early. So a grant just approved for an hour
covers `--for 1h`.

The answer is a snapshot, and its limits are these:

- A grant can be revoked, and a rule paused, right after.
- The secret backend is not read, except for the target of calls to AWS. A rule whose destination changed since it was
  saved still answers `allowed`, and the real request then asks the owner. A
  target or secret that does not exist answers `needs the owner's approval`. A
  live API grant still answers `allowed` after its secret's settings changed,
  though its calls are then refused.
- A provider's limit on the time of a grant is not looked at. Each request must
  stay within it: a longer one is refused, also when a rule answers `allowed` for
  the whole time.
- A live API grant that was asked for with `--methods` or `--path` does not cover
  a check without them, as only the secret's settings say what the default is.
  Give both, as you did in the request.
- `waiting for the owner` matches as a new request would: for SSH by target only,
  so the pending request may be for another user, for a release by
  repository and tag, not commit, and for the next releases by repository, not number.
- A release that the owner's rule for [the next releases](#asking-for-releases-ahead) would approve
  answers `allowed` from the broker's database alone. The check cannot tell whether the commit is on
  the default branch, the tag is in place, or the release setup changed. It also looks at each release
  alone: with one left on the rule, two are both `allowed`. The real request decides, and asks the
  owner for what the rule does not cover.
- `release` with `--next` is answered from the database alone too. It cannot tell that the release setup
  changed since the owner approved the rule, such as another signing key or release App: the first release
  then asks the owner.
- A rule for a whole GitHub installation answers `needs the owner's approval`,
  though the request may be approved at once.
- A grant whose daily calls, sessions or signatures are used up does not count,
  although they return the next day. If a rule would only hand out that same
  signing grant again, the answer is `not possible`, with the reason. So it is
  when a rule for calls through `warden launch` has none left today.
- A rule that approves again and again answers `allowed` even if each grant is
  shorter than the asked time: ask again when one ends.
- A read [enrolled for a trusted device](trusted-devices.md#use-and-revoke)
  answers `allowed` for any time, though each request for it has the limits above.
- The limits on how many requests an agent makes are not looked at.

### Calls of `warden launch` ahead

A call to Nomad through `warden launch` asks the owner when it is made. `warden
request nomad` asks before that, for a type of call instead of one call, so that long
work does not stop to wait. Run it in the root of the [enrolled
checkout](#standalone-launcher):

```sh
warden check nomad deploy_job web --for 8h
warden request nomad deploy_job web --for 8h --goal "Roll out the web fix tonight, with retries"
```

The first word is the action. Some name what it is done to: a job, a node by its full ID
or a variable by its path. If warden does not know the action, the answer lists all
that it knows, such as `list_jobs`, `read_job JOB`, `deploy_job JOB` and `read_logs`. Ask
for each type of call that the work makes: `deploy_job` does not cover `read_job`.

- `--namespace` is `default` and `--region` is `global` unless you name others. A list
  can have the namespace `*`.
- `--logs`, only with `deploy_job`, is for deployments that [return the log of a
  task](#nomad-deployment). A permission without it does not cover those. One with it
  also covers deployments without a log.
- `--for` is `8h` by default.
- The target, the project and the repository are those that the checkout is enrolled for.
  Elsewhere, and on Linux, where `warden launch` does not run, name all three with
  `--target`, `--project` and `--repository`, or the command exits 64. In a file, `target`, `project`, `repository` and `provider` can be
  left out in the same way.

The owner approves it for a time, or always. There is no grant: until the approval ends,
`warden launch` makes these calls without asking, whatever their query, headers and body,
also in later launches and other sessions of this agent. The owner sees [what such a rule
covers](proxy-operation.md#always-approve-a-type-of-call). You cannot end it yourself: tell
the owner if it is no longer needed.

To have a permission for longer, ask again before you start a deployment, not during one.
The new approval replaces the earlier one and ends the calls that it approved and that have
not finished.

`warden request nomad` exits 0 when the calls are approved, and also, without asking the
owner, if they are allowed already for all of the time. The owner is not asked either for
what this agent may not launch, or for an action that takes another resource: the command
then fails and says why.

For calls to [Tailscale's API](#tailscales-api) it is `tailscale` instead of `nomad`:

```sh
warden check tailscale list_devices --for 8h
warden request tailscale read_device 1234567890 --for 8h --goal "Find why build-01 lost its tag"
```

All of the above holds, but there is no `--namespace`, `--region` or `--logs`. The
[actions](proxy-operation.md#tailscale-calls) are others. The target is the tailnet that the checkout is
enrolled for. If there are several, name one with `--target`. It must be one that `warden list`
shows: the command asks the broker which tailnet it is. In a file, the action is `{"tailscale": "list_devices"}`.

For calls to [AWS](#the-aws-cli), name the target, and the operation as `service:Operation`:

```sh
warden check aws build ec2:DescribeInstances --region eu-west-1 --for 8h
warden request aws build ec2:DescribeInstances --region eu-west-1 --for 8h --goal "Watch the build hosts tonight"
```

Without `--region` it is the first region of the target, which `warden list` need not show. The command exits 64 for a name or a region
that the broker cannot take, and says what to write instead, such as `--endpoint` for a service whose name means several. For
an operation that no rule can cover it says whether to make the call, for which the owner is then asked, or to leave it. If
warden would send the calls with the whole role, the command says so. [Ask for calls ahead](aws.md#ask-for-calls-ahead) has the
rules for the names. In a file, name the `target`, and the action is
`{"aws": {"service": "ec2", "operation": "DescribeInstances"}}`. For another region than the first, add
`"provider": {"aws": {"region": "eu-central-1"}}`.

## Asking for several permissions at once

`warden request --file` asks for what is missing of a list, at the start of long
work while the owner is there:

```sh
warden check --file needs.json || warden request --file needs.json \
  --goal "Update the build hosts tonight and push the result"
```

The file is the one of [`warden check --file`](#checking-ahead), and `--file -`
reads standard input. Leave out the `public_key` of SSH access: the command makes
a new key for each SSH request, as `warden request ssh` does, and refuses a list
that names one. `--goal`, `--session` and `--link` are as for a single request and
count for the whole list.

What is allowed already is not asked for. The rest becomes ordinary requests, one
for each permission. The owner is notified once and decides them on one page,
where each can be approved or left out. Together they take one place in
[the agent's limits](configuration.md#request-limits). On standard error, the
command prints a line for each permission, with the request's ID and fingerprint,
and the ID of the set. The link to the owner's page goes to the owner only.

The command waits until each request is decided, sets up each approved grant as
the command for a single one does, and prints a line for each permission. The owner
can also decide one of them alone, with **Open alone** on that page or under
Request details on Pending: its grant is then set up within seconds, while the
command waits for the others. A
request that is denied, or a grant that cannot be set up, costs the others
nothing. `--json` prints `{"set": …, "results": […]}` instead, with one result for
each permission in the order of the list:

| `result` | Meaning | Other fields |
|---|---|---|
| `allowed` | It was allowed already. If a rule allows it, there is no grant yet: ask for it when you need it. | `until` if it ends |
| `approved` | Its grant is ready to use. Calls of `warden launch` have no grant: they are made without asking. Nor have the next releases: ask for each one when it is ready. | `request`, `grant` if there is one, `until` if it ends, `covers_request`, `left_out` |
| `not_granted` | Its request ended without a grant. | `request`, `status` (such as `denied`, `expired` or `cancelled`), `reason` |
| `impossible` | No approval would give it. | `reason` |
| `failed` | It could not be asked for or set up. | `reason` |

`covers_request` is `false` when the owner approved less than was asked, such as a
shorter time or fewer releases, and `null` when the broker could not be asked.

It exits:

- 0 only if all of the list is allowed, so that `warden check` with the same list
  exits 0 too;
- 5 if some of it is not: denied, expired, withdrawn, not possible, or approved
  for less. Use what was approved, and tell the owner what you cannot do;
- 1 on an error, also when only one grant could not be set up, or if the broker is
  too old, which is then asked for nothing. If GitHub or the secret backend could not
  be reached, the owner was not asked: run it again shortly;
- 64 for a list it cannot ask for, before anything is requested;
- 130 after Ctrl-C or SIGTERM. That withdraws what still waits, and revokes a grant
  approved just before that the command had not set up. What was approved before stays,
  and the message names it: a grant with the command that revokes it, and calls of `warden
  launch` or the next releases of a repository, which only the owner can end.

Two permissions that replace each other, such as two SSH accounts on one target,
cannot be in one list: the broker refuses it whole and says which. [Calls of `warden
launch`](#calls-of-warden-launch-ahead) can be in the list, as
`{"access": {"kind": "permission", "action": {"nomad": "deploy_job"}, "resource": "web"}, "secs": 28800}`.
So can [the next releases of a repository](#asking-for-releases-ahead), as
`{"access": {"kind": "release_permission", "repository": "example-owner/example-repo", "count": 2}, "secs": 604800}`.

`warden request cancel <set>` withdraws all that waits of a set. If the command is
killed, the broker ends all of it, [as for a single
request](#if-the-warden-request-is-gone).

## Requesting access

### SSH

```sh
warden request ssh web-01 --user build-agent --for 15m \
  --goal "restart the web container after the config change in PR #42"
```

Some targets are reached through the broker's SSH relay instead of with a
certificate. You do not need to know which: the commands are the same. The
target's login credential stays on the broker. Through the relay, port
forwarding (`-L`, `-R`, `-D`), agent forwarding, X11 and subsystems such as
`sftp` (and so `scp` in its default mode) are refused: move files with a
command that reads or writes stdin and stdout instead.

### An HTTP API

An enrolled [device GET](trusted-devices.md#use-and-revoke) requires the
exact path and no request headers, body or query. Request it again after
expiry. All other API calls need the usual owner-approved grant.

Ask for the secret by name. You never see the secret: the broker adds it to
your calls.

```sh
warden request api home-api --for 15m \
  --goal "read the thermostat state to find why automation 12 did not fire"
```

A request without `--methods` is **read-only**: the `GET` and `HEAD` that the
secret allows, or `GET` for a secret that sets no methods, which `warden list`
shows as `any method except CONNECT and TRACE`. Ask for write access only when
the task needs it, and name just the methods you will use, optionally under a
narrower path:

```sh
warden request api home-api --methods POST --path /api/services/climate/ --for 15m \
  --goal "set the thermostat back to 19 °C after the automation 12 fix"
```

The owner sees **Can modify: POST** for that request, so the goal must say
what you will change. You can only narrow what the secret's item allows; a
method or path outside it is refused at once, and `CONNECT` and `TRACE`
never are. A good pattern is a read-only grant for looking around and a
short write grant for the one change; you may hold both.

The approval page shows the one origin, path prefix and methods the grant
allows, the header and value format the secret is sent in, and whether a CA
is pinned.

**The owner can approve only some of the methods** you asked for. The path cannot be changed, at
least one method stays, and each method is on its own: `GET` does not bring `HEAD`. `warden request`
still exits 0, so read its output:

```text
approved in part: grant <id> until <time>
not granted: DELETE
The owner left these out. Do not ask for them again or work around it; say what you cannot do.
```

`warden status` shows `not granted: …` with the grant. Use the grant for the methods it holds. An
older `warden` can use such a grant too, but does not print what is missing.

### The fingerprint

`warden request` prints this to stderr:

```
request 0b8f4c1e…, fingerprint dozed-crawfish-kayak-ascend-answer (b65b-9812-eb72) — waiting for approval…
```

The approval page shows the same fingerprint. A mismatch means the request
the owner sees is not yours, and they should deny it.

The words and the hex in brackets are the same 48 bits written two ways, not two
checks: the words are for people, to compare at a glance or read aloud, and the hex
is what the API and the audit log carry. The page shows both, so an agent or an older
`warden` that shows only hex can still be compared with it.

Only one request per agent and target (or secret and scope) can be pending
at a time. If one is pending, `warden request` waits on it only when the
fingerprints match:

- `warden request ssh` always stops, even when you rerun the same command,
  because each run generates a new key and the key is part of the fingerprint.
- `warden request api` waits on a pending request written the same way, with the
  same goal, window, methods and path. Otherwise it stops, even if the two ask
  for the same access: leaving out `--methods` and listing the read-only methods
  yourself give different fingerprints.

A [session label or link](#telling-sessions-apart) is part of the fingerprint too.

When it stops, it prints the pending request's ID and fingerprint in both forms,
says when it expires, and gives the command to withdraw it:
`warden request cancel <id>`.

### Waiting for the decision

The CLI waits as long as the broker keeps the request pending: up to 30 minutes by default,
[set on the server](configuration.md#how-long-a-request-waits). It gives up one minute after
the expiry the broker sent, but never sooner than after 11 minutes, so that a clock running
ahead of the broker's does not cut the wait short (with an older broker, which sends no
expiry, after 11 minutes). Killing the command ends the request about two minutes later,
[if nothing else waits for it](#if-the-warden-request-is-gone). If the broker is briefly
unreachable or fails with a 5xx, the CLI retries, pausing
1 s and doubling up to 15 s, with one note on stderr per failure. A refusal
(4xx) ends the wait at once. When the CLI gives up, it says so: the request
may still be pending, and it ends on its own. Do not make a new request
while the old one is pending: you would get the same request back, and the owner
no new notification. If the owner missed the notification, they do not need one:
the request waits on the **Pending** page of their approval UI, so tell them to
look there.

When the owner approves, it prints this to stdout:

```
approved: grant 0f3a…e1 until 2026-10-25 21:15:00 CET
```

`warden request` blocks, and its progress, including the request ID and the
fingerprint to tell the owner, goes to stderr. Do not run it through a command
that holds its output until the end, such as `warden request … 2>&1 | tail -20`:
you see nothing while the owner decides, and if the command is killed you never
see the ID. A coding agent runs it in the background with its output in a file, so
that it can read the fingerprint and tell the owner before they decide, and so that a
tool with a time limit on commands does not end it. If you have lost the output,
`warden status` lists what is pending.

### Trusting an app

`warden request app` asks the owner to [trust an app](trusted-apps.md#asking) by the app's own key. The app
signs what `--print-message` prints, which asks the owner nothing (it reads the broker's public
information, to name the broker), and you send that signature as `--proof`. Never ask for the app's private key.
Only the owner's passkey approves it. It gives you no access, and only the owner can remove the app.

### If the `warden request` is gone

If the command that made a request is killed, the request stays pending on the broker for
about two more minutes, and the owner can still approve or deny it. Then the broker cancels
it, because it no longer hears a command wait for it, and the owner sees a caller timeout: the
command stopped waiting, or lost contact with warden, before they answered.
Another command waiting on the same request keeps it pending, and the two minutes start when
the last wait ends. A request whose wait never reached the broker, as when the command was
killed at once, stays until it expires. An older broker, which sends no expiry, cancels
neither: the request expires. If only its output is lost, the command still waits, and so does
the request.

`warden status` shows your pending requests, under `pending requests:`, with the ID,
the access, the window, the fingerprint, the goal, any session label and link, and
when each was made and expires. An operation of `warden launch` is listed too, without a
window. Looking is safe: it does not notify the owner, is not written to the audit log, and
does not count against your request limits. It never shows the approval link, which goes
only to the owner.

What you can do next depends on the kind of request:

| | While it is pending | After it is approved |
|---|---|---|
| `warden request api` | Run the same command again, with the same goal, window, methods, path, session label and link, to wait on the same request. The owner gets no second notification. | `warden status` lists the grant under `broker grants:` as not on this machine. Run `warden request collect <grant-id>`, and `warden http` can use it. |
| `warden request signing` | Run the same command again, with the same goal, window, session label and link, to wait on the same request. | Nothing to do: the broker signs under the grant, which needs nothing on this machine, so `git commit` works once git is [set up](#signing-commits). `warden request collect` says so and exits 1. |
| `warden request ssh` | **It cannot be completed, even if the owner approves it.** Withdraw it with `warden request cancel <id>`, then make a new request. | **The grant cannot be used.** Run `warden revoke <grant-id>`, then make a new request if the task still needs the access. |

An SSH request cannot be recovered because `warden request ssh` makes a new key for
each run and keeps it only in memory, so that no private key is written to disk. The
broker certifies the public key the request named, or binds a relay grant to it, and
with the run gone nothing holds the private half. The grant gives nobody access, but
it stays on the owner's lists until you revoke it or it expires, so end it. `warden
request collect` refuses it and says so (exit 5). A client that uses the
[API](agent-protocol.md#what-happens-when-a-client-dies) and keeps its own key can
complete such a request.

If the command is still running, leave its request alone: `warden status` cannot
tell whether it is. Do not cancel a request another terminal is waiting on.

### Cancelling a request

If you no longer need access, withdraw the request so the owner's
notification stops being actionable:

- Press Ctrl-C while `warden request` waits. It cancels the pending request
  (waiting at most 5 s for the broker), says so on stderr and exits 130. If
  the broker cannot be reached in time, it says that too: check
  `warden status` and revoke any grant it shows. A second Ctrl-C stops
  waiting for the broker at once. It cancels only a request it made: when it
  waits on one already pending that another command made, such as the same
  request from another terminal, it says so and Ctrl-C leaves that request
  pending, for the broker to
  [end once nothing waits for it](#if-the-warden-request-is-gone). With an older broker,
  which does not say who made a request, it goes by the fingerprint instead.
- Or run `warden request cancel <id>` with the id printed on the
  `request …` line, for example from another terminal. The waiting
  `warden request` then exits 6.

If the owner approves in the instant before the cancel arrives,
`warden request` revokes the grant that approval produced and says so.
Ctrl-C after approval, while the CLI installs the grant, exits 130 at once
and names the grant: run `warden revoke <grant>` if you do not want it.

SIGTERM, which a harness sends to end a command, does what Ctrl-C does
throughout, exit code included. Closing the terminal (SIGHUP) or SIGKILL ends
`warden request` at once, without withdrawing anything: the broker cancels the request it
leaves about two minutes later, unless the owner answers it first or another command waits
for it ([or no wait ever reached the broker](#if-the-warden-request-is-gone)).

`warden request ssh` checks the local directories it needs, and that it can run
`ssh-agent`, before it asks the owner. `warden request api` checks that it can
record a grant here. Each exits 1 without making a request if it cannot.

When the grant that was approved cannot be used here, `warden request` exits 1, and the
message names the grant and says what became of it:

- **It is not what was asked for** (another kind of grant, another secret, a wider
  scope), an SSH grant cannot be installed, or an API or SSH grant has already ended by
  this machine's clock. The CLI revokes a grant that its request created, and an SSH
  grant for its key in any case. When the broker does not confirm the revoke, the grant
  may still be live: the message says so and gives the `warden revoke <grant>` command
  to run. A grant that the broker does not say the request created, such as one already
  live and shared with other sessions, is not revoked, and the message gives the command.
- **It is the API grant asked for, but recording it here failed.** The grant is left
  live, whoever created it. Fix the problem in the message, then run `warden request
  collect <grant>` to use it, or `warden revoke <grant>` if you do not want it.

A grant that is approved and only cannot be reported, because the output cannot be
written, stays.

You can cancel only your own requests, and only while they are pending. The
approval link of a request that you cancelled shows "Cancelled by the agent." and
cannot be approved; the request appears as `cancelled` in the owner's
history and the audit log.

### Commit signing

```sh
warden request signing --goal "Sign build-agent's commits on the warden repo"
```

The CLI requests 30 days by default. Use `--for` to ask for the duration the work needs. A
rebase can need many signatures, so ask once for the work. See [Signing commits](#signing-commits).

### Requesting GitHub tokens

For an unattended reader, `warden github read-token --repo example/app --repo-id 1234`
uses the [scheduled read rule](github-app.md#scheduled-reads) for pull requests
and checks. Append `--issues` only for the rule that includes issues. Both
ends must support this command. The CLI writes only the token to stdout on
success. Capture it in memory and send it only to the GitHub API. A wrapper
that obtains its own token may replace it. On failure skip the source. Never
retry with a development credential. This command uses no local token cache.

```sh
warden request github example-owner/example-repo --goal "Push branches and open PRs for build-agent's fixes"
```

Name each repository as `owner/name`, one to ten of them. More than one prints a notice that
the owner approves them together; ask for several only when the task needs them. The owner
sees the repositories, resolved against GitHub, on the approval page. The CLI requests 30 days by default. Ask once per repository for the duration your work needs. You do not have to ask ahead: with none for the repository,
the first `git` or `gh` call to GitHub for it asks by itself and waits. The CLI refuses a
broker that does not support repository-scoped grants (upgrade the broker first), and
`warden doctor` checks that too. See [GitHub tokens](#github-tokens).
Unlike every other grant, this one hands you a credential: revoking the grant stops new
tokens, and does not recall one already minted. Do not copy the token anywhere.

**Extra permissions.** A grant holds the owner's default set (`warden list` prints it; by
default `contents`, `pull_requests` and `issues` write). When the task needs more, such as
`checks:read` to read CI results, name it:

```sh
warden request github example-owner/example-repo --extra-permissions checks:read,actions:read --goal "Read the failing CI run of PR 42 to fix the test"
```

Ask only for what the task needs and explain why. The owner sees each
extra. You may ask for any permission that the GitHub App holds, unless
the owner set a limit: `warden list` shows it. A permission that the App
lacks is refused by name, and only the owner can add it, on GitHub. Use comma-separated
`name:level` pairs with `read`, `write` or `admin` where offered. Malformed
input is a usage error (exit 64). A name new to warden is shown to the owner as
sensitive. Renewing a grant keeps its extras. A request for the same repositories
with other extras waits beside the others: an agent has one pending request per repositories
and set of extras, and asking again with the same extras returns the pending one. The
automatic request of `git` and `gh` never has extras. After the owner approves, `warden
request github` drops the cached tokens of those repositories, so the next token comes from
the grants as they are now: a plain `git push` then has the extras. **So does every other session
of the same agent**, and the approval page says so.

**The owner can approve only part of the request**, and leave out repositories or permissions. The
command still exits 0, because you can use the grant for the rest:

```text
approved in part: grant <id> until <time>
not granted: example-owner/repo-b; workflows:write
The owner left these out. Do not ask for them again or work around it, and do not run git or gh there; say what you cannot do.
```

`warden status` shows `not granted: …` with the grant. `git` or `gh` in a repository that was
left out asks the owner again, so do not run them there. If this command joined a request that was
already waiting, it gets that request's answer, in part or not. What was left out stays out when
the owner renews the grant. A `warden` older than this feature can lose permissions but not
repositories, and it does not print what is missing.

**A sensitive extra** (`administration`, `workflows`, `secrets`, `environments`,
`dependabot_secrets`, `repository_hooks`, `actions_variables` or an `organization_*` permission) lets whoever holds the token change
what runs with the repository's credentials or keep access after the grant ends.
The CLI asks for `15m` by default with a sensitive extra. Say exactly why the permission is
needed and for which change.
`warden list` marks these among the extras, `warden status` lists a grant's extras after
the repositories (`+checks:read`), and the owner sees them in red on the approval page.
Other GitHub requests default to `30d`.

A token can be narrower than its grant. `warden github token --repo owner/name` mints one with
everything the grant holds, and `--permissions` gives the token exactly the set it names, such as
a read-only check. With several grants on the repository, the broker mints from the least
privileged one holding the named set. When none is named, it passes over a grant that another one
exceeds, and prefers one that can push, then one approved whole, then the newest:

```sh
warden github token --repo example-owner/example-repo --permissions checks:read
```

The set is `name:level` pairs joined with commas (`metadata:read` is always added), and a
bad one exits 64. The broker refuses a pair the grant does not hold (`403`, `the grant does
not hold this GitHub permission: <name>`; see the
[protocol](agent-protocol.md#post-v1github-token)), and when a token must be minted (no
cached one, or `--fresh`) the CLI refuses a broker that does not announce
`github_token_permissions`. With no active grant, `--permissions` first files the usual request
for the default set; a set that names an extra the grant does not hold is then refused, so
ask with `warden request github --extra-permissions` first. The CLI caches a narrowed token apart from the
plain one, and `--fresh` mints a new token instead of serving the cached one.

A plain `git push` or `gh` call has everything that its grant holds, so with one grant a push that
changes a workflow or `gh run rerun` needs nothing more once the owner approved `workflows:write`
or `actions:write`. With several grants on the repository, the one it uses can lack the extra that
another holds. GitHub then refuses a push that changes a workflow with a message that ends in
``without `workflows` permission``. Do not ask the owner again: name the permissions, and warden
finds the grant that holds them. The credential helper reads `WARDEN_GITHUB_PERMISSIONS`, in the
same syntax as `--permissions`:

```sh
WARDEN_GITHUB_PERMISSIONS=contents:write,workflows:write git push
```

If warden prints `a push to <owner/name> will fail: GitHub did not give contents:write; the GitHub
App may no longer hold it`, do not push: ask the owner to check the App's permissions. Then
run `warden github token --repo <owner/name> --fresh >/dev/null` once, as the reduced token can stay
in the cache for up to an hour. The warning comes with a new token, not with one that the CLI
serves from its cache.

The same variable gives one command less than the grant:

```sh
WARDEN_GITHUB_PERMISSIONS=contents:write git push
token=$(warden github token --repo owner/name --permissions actions:read) && GH_TOKEN=$token gh run list
```

Keep the `&&`: if warden refuses, an empty `GH_TOKEN` would leave `gh` with its own login.

A value that is empty, only whitespace or invalid makes the helper print the error on stderr and
nothing on stdout, and exit 64, so git gets no token from warden instead of pushing with another
one (with `GIT_TERMINAL_PROMPT=0` or no terminal, as for an agent, git then fails). The CLI caches
a token per repository and permission set asked for, so minting one set does not discard the
others; an approval through `warden request github` drops all of that repository's. Revoke a superseded or sensitive grant after use.

### Releases

```sh
warden request release example-owner/example-repo v1.2.3 \
  --commit 0123456789abcdef0123456789abcdef01234567 \
  --goal "Release 1.2.3: the fixes merged since 1.2.2"
```

Asks the owner to approve one release: one tag, at one commit, of one repository. Ask for it
when you are ready for the owner to read the
changelog and sign off. Before there is a tag or a commit, you can [ask for the next
releases](#asking-for-releases-ahead) instead. The repository, the tag and the commit (all 40
lowercase hex characters, not a branch name) are checked on your machine first, and the broker
checks them against GitHub before the owner is asked, so a refusal comes at once and says what is
wrong: GitHub cannot be asked, the tag already exists on
another commit or under another key, git cannot hold the tag beside one that exists, there is
nothing left to do, or `releases are not configured on this broker`.

The commit may be on any branch, also one that shares no history with the default branch. When it is
not on the repository's default branch, such as for a maintenance release, the owner's page warns in
red that this code was not merged: say in the goal why.

The tag may have any name that git and GitHub accept: `v1.2.3`, `v1.2.3-rc.1`, `2026.12.1`,
`cli/v1.2.0` or `nightly`. It is at most 245 bytes, because GitHub takes 255 with `refs/tags/`. It
has no hidden or blank character, does not start with a dash or `refs/`, and is not `HEAD` or 40
hexadecimal digits. Git cannot hold two tags when one's name is a folder in the other's, so
`cli/v1` is refused while a tag `cli` exists, and the reverse. A tag so long that the name of the
manifest's signature would pass 255 characters is refused too. A name can hold characters that a shell
reads, such as `$`, `;` or a quote: quote such a tag in the commands below. What warden takes from the tag:

- **The changelog section** the owner reads is the one in `CHANGELOG.md` headed `## [<version>]`. The
  version is the tag without a `v` before a digit, and otherwise the whole tag: `1.2.3` for `v1.2.3`,
  `cli/v1.2.0` for `cli/v1.2.0`.
- **The version in file names**, in the manifest's name and the names it lists, is that version with
  each run of characters other than letters, digits, `.`, `_`, `+` and `-` replaced by one dash, and
  no dash or dot at the start: `cli-v1.2.0` for `cli/v1.2.0`, `example-cli-1.2.0` for
  `@example/cli@1.2.0`.

Versions up to 0.36.0 of the CLI and of the broker accept only tags like `v1.2.3`, and refuse others
before the owner is asked. Such a broker also refuses a commit off the default branch. Such a CLI
[cannot list grants](upgrading.md#releases-of-any-commit-and-tag-name) while the agent has one for another tag.

The request defaults to one day and accepts `--for`. The grant ends at expiry or when
its last step is done, whichever comes first. The owner
sees the steps it covers; the signing key and the GitHub App stay on the broker. When the
request is approved, the command prints the steps: `approved steps: create the tag, sign the
manifest warden-1.2.3-SHA256SUMS, publish the release`. A tag that is already in place, on that
commit and signed by the repository's release key, leaves out the first.

#### The steps

The broker takes each step itself, under the grant, when you ask. Each runs **once**: it is
recorded as used before the broker acts, and a repeat is refused even when the first attempt
failed. Each names the repository and tag, and fails closed with the
broker's fixed message and a non-zero exit. With no active grant the message says to run
`warden request release`.

```sh
warden release tag example-owner/example-repo v1.2.3
warden release sign-manifest example-owner/example-repo v1.2.3 warden-1.2.3-SHA256SUMS
warden release publish example-owner/example-repo v1.2.3
```

In order, they print:

```text
tag v1.2.3 object 0f1e2d3c4b5a69788796a5b4c3d2e1f001122334
manifest warden-1.2.3-SHA256SUMS
signature warden-1.2.3-SHA256SUMS.sig
sha256 <digest of the manifest>
published v1.2.3
```

- **`tag`** signs the tag with the repository's release key and creates it at the approved
  commit. It refuses, with the step unused, when the tag exists or git cannot hold it beside one that
  does, or when the owner approved a commit on the default branch and it is no longer there. GitHub
  may still refuse to put the signed tag in place, with the step used. That can happen when a ruleset
  stops the release App, or when the commit is not on the default branch and its workflow files differ
  from that branch's. The message then gives the id of the signed tag, which is already on GitHub.
  Give the owner that id and [what to do with it](github-app.md#when-github-refuses-the-tag). Then go
  on with `sign-manifest` or `publish` under the same grant.
- **`sign-manifest`** sends the file you built. Its base name must be the file name the owner
  approved. The manifest is lines of `<64 lowercase hex digits>  <name>`, each ending in a line
  feed, at most 64 KiB (a larger file is refused on your machine, and nothing is sent), with no
  name twice. A name is a plain file name that carries the release's version, such as
  `warden-1.2.3-x86_64-unknown-linux-gnu.tar.gz` or `warden_1.2.3_amd64.deb`, or an image
  reference tagged with it, such as `ghcr.io/example-owner/example-repo:1.2.3`. The broker signs what you sent and
  cannot know whether a digest is that of the right artifact, so run your own checks on the
  artifacts first. It attaches the manifest and its `.sig` to the **draft** release of the tag,
  so create the draft first (your release workflow does). A manifest that breaks a rule, or a
  tag with no draft, is refused and the step stays unused: fix it and call again.
- **`publish`** makes the draft public, once. It refuses, with the step unused, when the tag is
  not in place as the owner approved it (an annotated tag on that commit, signed by the release
  key), when the draft no longer holds the manifest and signature the broker attached, or when
  the release is not a draft. Releases are immutable on GitHub: a release published without its
  manifest can never gain one. If the release GitHub published does not match what the broker
  checked, the call fails with `409` after publishing, the broker tells the owner, and the
  release stays public: do not call again, tell the owner.

The message of a step that failed says what to do next:

- **It says that GitHub refused to put the signed tag in place:** do not call again or ask for a new
  release. Give the owner the id of the object it names and the link to
  [the steps](github-app.md#when-github-refuses-the-tag), and no command of your own: a tag can hold text
  that a shell runs. Once the tag is in place, take the steps that are left.
- **It says that a tag of this name appeared:** do not call again, and never delete or move an existing
  tag. Tell the owner.
- **It says that the step is used**, or was already used or done: do not call again. Check the
  release on GitHub, and if something is left to do, ask for a new release for the same tag and
  commit.
- **It says that the release was or may have been published, or that the step may have taken
  effect:** do not call again. Check the release on GitHub and tell the owner. The second one comes
  from the CLI, when the broker's answer was lost, or from the broker, when it failed during the step.
- **It says that another call is still running:** this call used nothing, but the other one may be
  your own earlier call for the same step. Once it has finished, check the release on GitHub, and
  call again only if the step is still to do.
- **Any other refusal**, such as `the tag has no draft release` or `nothing was used`, came before
  the step was used. Fix what it names, then call again under the same grant.

An example session for a repository that only needs a signed tag (no `manifest` in its release
item, and its own workflow publishes), where the approved step is to create the
tag:

```sh
warden request release example-owner/example-repo v1.2.3 \
  --commit 0123456789abcdef0123456789abcdef01234567 --goal "Release 1.2.3"
warden release tag example-owner/example-repo v1.2.3
```

The grant ends with that step. For a repository that releases with a manifest, the order is:
request, `tag`, wait for the workflow to build the draft, build the manifest from its files,
`sign-manifest`, then `publish`. If the workflow runs again and removes the manifest, the
grant has used that step: ask for a new release for the same tag and commit, and it covers
only the steps left. When the owner approves it, the earlier grant for that release ends, so
only the new one is active.

For warden's own releases, `scripts/sign-release.sh` checks the signed manifest after
`sign-manifest`: publish only after it printed Signed for the tag. If it fails
after signing, do not publish; ask for a new release for the same tag and commit. If warden refused
to sign, its message says whether the step is used, as above.

A step refused for `policy changed; request access again` means the release item (the key, the
tagger, the manifest's name and namespace, or the publish setting) or the release App changed
since the owner approved: ask again. `this step is not part of the approved release`
means the owner's approval did not include it, such as the tag when it was already in place.

#### Asking for releases ahead

The owner can approve the next releases of a repository before there is a tag or a commit, so that
they do not have to be there when each one is ready:

```sh
warden check release example-owner/example-repo --next 2 --for 7d
warden request release example-owner/example-repo --next 2 --for 7d \
  --goal "Two releases this week: the new import, and a fix release if needed"
```

Ask for this only when the person you work for asked for several releases, or for approval in
advance. Say in the goal what the releases are for: the owner sees no version, commit or changelog.

- `--next` is how many releases, from 1 to 20. It takes the place of the tag and `--commit`, and
  the command exits 64 if you mix them.
- `--for` is required with it, from `1m` to `365d`.
- The owner approves it with the passkey: an [approver device](approver-devices.md) cannot. They can
  choose another number and another time than you asked for. On the page of a list asked with
  [`--file`](#asking-for-several-permissions-at-once), they can change only the time there, and the number too once they open that request alone.
- Only one such request of yours per repository can be pending. If one is, the command waits on it only if
  yours is the same in every word: number, time, goal, session and link (a pending one that has no
  session and no link also counts when the rest is the same). Otherwise it stops with exit 1 and
  names the pending one, with the command that withdraws it. In a `--file` list, that permission fails and
  the command exits 1.

There is no grant. The approval saves a rule for this agent and repository, which replaces an
earlier one: nothing of that one carries over. When the owner approved, the command exits 0 and prints:

```text
approved: releases of example-owner/example-repo ahead, until <end>. `warden request release` for a tag and commit on the default branch is then approved without asking, until the number that the owner approved, which may be lower than asked, is used up
```

The end is the one that the owner chose. The output does not have their number: the owner sees it on the
Access page and in History. `warden check release … --next <n> --for <window>` answers whether a rule
allows `n` releases for all of `--for`, so give a `--for` that ends before the rule does.

If a rule allows that many already for all of the time, the owner is not asked: the command prints
`allowed already: …` with the end of the rule, and exits 0. This answer, like that of `check`, cannot see a
changed release setup: the first release then asks the owner.

Then ask for each release when it is ready, with its tag and commit as above, and take its steps.
**The rule approves the access, not the decision to release:** make only the releases that you were told
to make. The request is approved at once, and the owner is notified of it, if:

- the commit is on the repository's default branch;
- the tag is not in place yet;
- this agent never had a release grant for this tag and commit, from the owner or from any rule;
- no other release grant for this tag is live, so the same tag at another commit asks the owner while the first
  grant is;
- the release item and the release App are as the owner saw them; and
- a release is left on the rule, and it has not ended.

What the rule does not cover is not refused for that, though what is refused for any release still is.
Otherwise the owner is asked as for any release. While the rule is there, a new request says why on standard
error before it waits, such as below. A rerun that waits on your pending request does not say it again.

```text
warden: the owner's rule for releases of this repository does not cover this: no release is left on it, so the owner is asked
```

- **One grant for each release.** When a step failed and you need a new grant for the same tag and commit, or
  the first grant has ended, the owner is asked. The same tag at another commit counts as another release.
- **The grant ends no later than the rule.** It also ends at once when the owner edits, pauses, removes or replaces
  the rule. Its next step is then refused, and a new request for that release asks the owner. So do not ask
  for more releases ahead while one is in progress.
- **You cannot end the rule yourself.** Tell the owner if it is no longer needed.

### Telling sessions apart

When several sessions of a coding agent run under one enrolled agent, the owner
cannot tell from the agent's name which one is asking. A request can say:

```sh
warden request ssh web-01 --user build-agent --for 15m \
  --session release-work \
  --goal "restart the web container after the config change in PR #42"
```

- **`--session <label>`**, or `WARDEN_SESSION` for every request made from that
  environment; the option wins, and a blank variable counts as unset. One line of
  at most 64 characters, with the rules of a goal, and no line or paragraph
  separators. An invalid one stops the command (exit 64), including one from the
  variable, so a setup that fills it in must keep it short.
- **`--link <url>`**: a page about this work, such as a pull request. It works
    only with hosts the owner has listed in
    [`WARDEN_REQUEST_LINK_HOSTS`](configuration.md#links-in-requests), which is empty
    by default. A link to any other host refuses the request, and nothing reaches
    the owner: make it again without the link. There is no variable for it, so that
    a setup cannot break every request on a broker without the list.

    A link must be `https://<host>/<path>`, at most 256 bytes: no user or password,
    no port, no query or fragment, no IP address, only printable ASCII (an
    international host as `xn--…`). Do not put anything secret in the path: the
    owner sees it, and the broker stores it.

The owner sees both on the approval page, Pending, Access and History, as
what the agent stated. The label is also in the notification and the audit log.
The link is in neither. Both are in the [fingerprint](#the-fingerprint), so the
two are bound to what the owner approves.

**A label is a claim, not an identity.** Sessions under one agent run as the same
OS user with the same key, so any of them can state any label, and it does not stop
one session from using another's grant ([issue #49][i49]). Separating sessions
takes separate OS users and agent keys.

**Grants are shared, so a revoke ends one for every session.** Grants belong to the
agent. `warden status` shows, for each grant under `broker grants:`, the session label
and the goal of the request, and for an API grant its methods and path. `warden revoke`
refuses, with exit 1 and the holder's label, a grant requested under another label than
this session's (`--session`, or `WARDEN_SESSION`), or under none when this session has
one, or the reverse:

- A session that named itself with `--session` on the request gives the same
  `--session` to `warden revoke`. So does one whose label has changed since.
- `--other-session` ends the grant whatever its label. Use it for a grant that was
  misused, and for one that can do harm, that only this session used and that shows no
  session: a grant the owner renewed or a rule issued automatically has no label, even
  if the session that uses it has one.
- An invalid `WARDEN_SESSION` stops `warden revoke` too (exit 64), with the grant still
  live. Either option gets past it, as neither reads the variable.

This prevents accidents only, as a label is a claim. `warden revoke` goes ahead if the
broker cannot say who asked, because it cannot be reached, is older than these fields or
cannot read the stored request. It also goes ahead if there is no answer within 3 seconds,
as when the Keychain or `ssh-agent` that holds the agent's key waits for a person.

Ctrl-C, SIGTERM or closing the terminal (SIGHUP) while `warden revoke` waits still removes
the grant from this machine, then exits 130. The message says if something could not be
removed. The broker may still have the grant: run the same command again.

**Only one request per agent and target can be pending, whatever the label.** A
second session asking for the same thing gets the first one's request back. Its
fingerprint differs, so `warden request` stops and says so.

**An older broker ignores both.** `warden request` still waits, since the access
is the same, and warns that the owner does not see them.

#### Where a name comes from in Claude Code

From Claude Code's [documentation](https://code.claude.com/docs/en/env-vars.md),
which may change; warden depends on none of it:

| What | Available to commands the agent runs? |
|---|---|
| Session ID | Yes, `CLAUDE_CODE_SESSION_ID`, an opaque ID. |
| Session title | No. A [`SessionStart` hook](https://code.claude.com/docs/en/hooks.md) gets `session_title`, but only for a custom title (`--name`, `/rename`). The [status line](https://code.claude.com/docs/en/statusline.md) gets `session_name`. |
| Session page URL | Not as a URL. `CLAUDE_CODE_REMOTE_SESSION_ID` is set in cloud sessions and `CLAUDE_CODE_BRIDGE_SESSION_ID` during Remote Control, to build one from. A local session without Remote Control has no page. |

So a session does not reliably know its title, and has to be told it or use a short
ID. A `SessionStart` hook can set the variable for the session's later commands, by
appending to the file that `CLAUDE_ENV_FILE` names:

```sh
#!/bin/bash

# The hook's input is JSON on stdin; session_title is there only for a custom title.
# An invalid WARDEN_SESSION stops every request, so keep only printable ASCII, which
# can pass any label check, and cut by bytes, which cannot split a character then.
input="$(cat)"
clean() { LC_ALL=C tr -cd ' -~' | head -c 64; }
label="$(printf '%s' "$input" | jq -r '.session_title // empty' 2>/dev/null | clean)"
if [ -z "${label// /}" ]; then
  label="$(printf '%s' "$input" | jq -r '.session_id // empty' 2>/dev/null | clean | head -c 8)"
fi
# With no usable name, set nothing: the request simply has no label.
if [ -n "${label// /}" ] && [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  printf 'export WARDEN_SESSION=%q\n' "$label" >> "$CLAUDE_ENV_FILE"
fi
```

A title in another script or with emoji loses those characters, and falls back to the
ID if nothing is left. This was run with sample input against `warden`'s validation,
not in a real session.

## Using a grant

### SSH

With no command, `warden ssh` opens an interactive shell; after `--`, it runs one
command:

```sh
warden ssh web-01
warden ssh web-01 -- systemctl status x
```

`warden ssh` uses the active grant for the target that stays valid longest.
It runs OpenSSH with your `~/.ssh/config` ignored, with only the grant's
`ssh-agent`, and with only the host keys the broker pinned
(`StrictHostKeyChecking=yes`). Passwords and keyboard-interactive login are
disabled. Everything after `--` is the remote command, never ssh options.

A relayed session can end with ssh's exit status 255 and a message starting
`warden relay:` on stderr: the access is no longer valid (revoked or
expired), the broker cannot read the target's policy or the state of grants
right now, the session could not be recorded, forwarding or a subsystem was
asked for, or the broker is shutting down. A session also ends after 15
minutes without traffic, when the target stops reading and the broker gives
up (`flow control`), or when the window ends. When a grant reached its daily limit of
sessions the message is `this grant reached its daily limit of sessions; new sessions fail
until 00:00 UTC`: retrying before then does not help. Do not retry in a loop: check
`warden status`, and request again if the grant is gone. A refused start and
a target that refuses its login look alike to ssh (255); the owner can tell
them apart in the audit log.

### Tools that run ssh themselves

Some tools need to run `ssh` themselves, with options of their own
(`BatchMode`, `ControlMaster`, `ControlPath`, `ControlPersist`, `-G`), so they
cannot go through `warden ssh`. `warden ssh-config` gives them the same grant
as an `ssh_config` `Host` block:

```sh
warden ssh-config web-01 --output "$dir/ssh_config" --min-remaining 10m
ssh -F "$dir/ssh_config" -o BatchMode=yes web-01 -- systemctl status x
```

It picks the grant `warden ssh` would use, and the block carries exactly the
options `warden ssh` passes on its command line:

```
# warden grant <id> for web-01, not_after=1800000000 (2027-01-15T08:00:00Z)
Host web-01
  HostName 192.0.2.10
  Port 22
  User deploy
  IdentityAgent "/home/agent/.local/state/warden/sockets/0123456789ab.sock"
  IdentityFile none
  IdentitiesOnly no
  UserKnownHostsFile "/home/agent/.local/state/warden/grants/<id>/known_hosts"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  ForwardAgent no
```

- The `Host` name is the target name, so `ssh -F <file> <target>` stays the
  same from one grant to the next. For a relay grant, `HostName` and `Port`
  are the relay's and `User` is the target name, as with `warden ssh`.
- Only the grant's pinned host keys are accepted: `GlobalKnownHostsFile
  /dev/null` leaves out the machine's own `/etc/ssh/ssh_known_hosts`.
- Paths are quoted, with `%` doubled. A path that quoting cannot carry (a
  `"`, a `\`, a `${` or a control character in it) is refused, with exit 1.
- Without `--output`, the block goes to stdout. `--output <file>` writes it
  0600 and atomically: a temporary file in the same directory, renamed over
  the old one. If `<file>` exists and is not a regular file, such as a symlink
  or a directory, it is refused, with exit 1; a symlink is never followed.
- `--json` prints one JSON object on stdout, also with `--output`: `target`,
  `grant` (its id), `host`, `port`, `user` (the block's `User`), `not_after`
  (Unix seconds), `socket` and `known_hosts` (plain paths, not quoted) and
  `config` (the block).
- `--min-remaining <duration>`, such as `10m`, `1h30m` or `90s`, exits 5 when
  the grant ends sooner, so the tool does not start work the grant would cut
  short. The message gives how long the grant has left and the
  `warden request ssh …` command.
- With no active grant for the target it exits 5 with the `warden request ssh …`
  command, as `warden ssh` does. If a grant has not expired but its agent no longer
  answers, as after a reboot, its key is lost: the message also gives the
  `warden revoke <grant>` command to run before asking again.

The block names this grant's agent socket, which changes with every grant.
Make it again right before each connection rather than keeping it: one
command, and it always reflects the live grant. A block from an ended grant
points at a socket that is gone, so its connections fail.

The block points at the grant's agent and its pinned `known_hosts`; no key or
certificate is written. Expiry and revocation work as for `warden ssh`: the
agent drops the key at `not_after`, and revoking removes the socket. A
connection that has already logged in, including a `ControlMaster` master the
tool keeps open with `ControlPersist`, lives until it closes, as a
`warden ssh` session does. End it when the work is done.

Keep the grant's socket inside this block:

- Do not put the socket in `SSH_AUTH_SOCK`. Every ssh, git and other program
  that reads it would then offer the grant's key, to any host.
- Do not add the block, or `IdentityAgent` with the socket, to a normal
  `~/.ssh/config`. Use it only with `ssh -F <file>`, which reads no other
  config file.
- Keep `ForwardAgent no`. Forwarding the agent lets the remote host use the
  key for as long as the connection is open.

### An HTTP API

```sh
warden http home-api GET https://home.example.com/api/states/climate.living_room
warden http home-api POST https://home.example.com/api/services/climate/set_temperature \
  -H 'Content-Type: application/json' \
  -d '{"entity_id":"climate.living_room","temperature":19}'
warden http home-api POST https://home.example.com/api/services/climate/set_temperature \
  --data-file body.json -i --fail
```

`warden http <secret> <METHOD> <url>` uses the `api` grant for the secret
whose methods and path prefix cover the call; if several do, the one that
stays valid longest. The response body goes to stdout, unchanged. With
`-i`, the status line and response headers go to stderr. `-H 'Name: value'`
adds a request header (repeatable). `-d` gives the body inline, and
`--data-file <path>` reads it from a file (`-` for standard input). A body
is at most 1 MiB.

The broker refuses, with a message that names the rule (exit 1):

- a URL that is not on the secret's origin, not `https`, or whose path is
  outside the allowed prefix or has dot segments, `//`, `;`, `\` or encoded
  separators, a `%` without two hex digits, or escapes of control characters or that are not UTF-8;
- a method or path the policy, narrowed to the grant, does not allow;
- more than 100 headers;
- headers you may not set: `Host`, `Content-Length`, `Connection` and other
  hop-by-hop headers, the secret's own header, `Accept-Encoding`, `Range`,
  `If-Range`, `Request-Range`, `A-IM`, `Accept-Charset` (and a `charset` other than `utf-8` in `Accept` or
  `Content-Type`), method or URL override headers, and forwarding or
  host-override headers (`Forwarded`, `Via`, `X-Forwarded-*`, `X-Original-*`,
  `X-Rewrite-*`, `X-Envoy-*`, `X-Override-*`, `X-Real-IP`, `X-Host`) and
  client-address headers (`X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`,
  `*-Client-IP`). Punctuation does not matter: `X_Real_IP` is `X-Real-IP`.

Redirects are not followed; a 3xx comes back to you as is. Responses over
the broker's size limit (1 MiB by default), compressed, partial (a `206`, for example) or in a charset it cannot
check are an error, and
the secret is replaced by `[REDACTED]` wherever it shows up in a response. A
call takes at most 30 seconds. An error of a call that may have reached the API, such as
a timeout, a lost connection or a refused response, says that the call may have taken
effect: find out before repeating one that changes something. A call that only reads can
simply be repeated. A 5xx error without those words, from a broker up to 0.27 or from
a gateway in between, leaves that open too. If the owner changes the secret's policy
after you were approved, or revokes the grant, or the grant expires, the
broker answers 409 (also while a call is out: the call stops, and nothing of the
response comes back) and
you request again.

`warden status` lists the grants on this machine, and the broker's view of
your live grants and pending requests. A GitHub token grant is listed with its
repositories: `github token for example-owner/example-repo  grant <id>  until <time>`.

### Signing commits

Once, on each machine, with a grant: `warden setup git`. It makes this program git's `gpg.ssh.program`,
sets `user.signingkey` to the broker's public key and turns on `commit.gpgsign`, so that
`git commit`, `git rebase` and the rest work as usual. The key stays on the broker, which
returns only the signature. Verifying goes to the real `ssh-keygen`. The program is recorded
by a path that survives an upgrade, not by the versioned directory a package manager keeps it
in: the path it was started from (`argv[0]`, looked up in `PATH` for a bare name), such as
Homebrew's `/opt/homebrew/bin/warden` on macOS or Linux, or, when it was started by the
versioned path itself, a `warden` on `PATH` that leads to it. At setup that path must be this
same binary. Nothing on the way to it, every symlink followed, may be writable by everyone (a
sticky bit does not make that safe), and nobody may be able to repoint it but you, root and
those who could replace the binary itself: a Homebrew prefix whose `bin` and `Cellar` belong
to the same group passes, unless a directory above the `Cellar` may keep that group out. Below a
directory that surely keeps everyone else out (yours or root's, mode 0700, with no access control
list that lets anyone in), the permission bits of the directories do not matter, on the same
mount. A sticky directory that a group can write, such as a shared Nix store, passes
when the entry used there is yours or root's. An access control list on the way that lets
anyone change something is refused (NFSv4 lists on Linux are not read), and so is a path through
a macOS volume mounted without ownership, as external disks and disk images are by default:
everyone owns the files there. Otherwise the resolved path is recorded. Warden checks this once, at
setup, and does not watch those directories afterwards. When the path recorded is a versioned
one, the command says so in one line, with the reason, because that path breaks on upgrade:
run the command again after upgrading. `warden doctor` fails when the recorded path no longer
exists, or is versioned and running setup again would record a better one, as after a setup by
an older version, and names the command to run.

After writing, setup asks git which values it goes by. One that git reads after warden's still
wins: in `config.worktree` after `--local`, in a file that the configuration includes further
down, or in git's environment. Setup then names the setting and its file and exits 1, and `warden
doctor` names it too: remove or change it there, as running setup again changes nothing.

A repository's own `gpg.ssh.program`, `gpg.format`, `commit.gpgsign` or `user.signingkey` also wins
over a global setup. Run there, `warden setup git` exits 0, names the setting and its file, and says
that this repository does not sign through warden. `warden doctor` passes, naming them, when the
repository chose another program or format or turned signing off, unless warden was set up in the
repository itself with `--local`: then it fails, until `warden setup git --local --undo`.

`warden setup git --undo` takes it out again, or with `--local` out of the repository's
configuration. It needs no grant. It goes by the one file that setup wrote, and by what setup
recorded there in `[warden "<setting>"]` sections, which git ignores: every value that is still
warden's becomes what it replaced, and every value changed since stays. The one exception is for a
signer of your own that you set in that file since the first setup, and that is still there, in
`user.signingkey`, `gpg.ssh.program`, `gpg.ssh.defaultKeyCommand`, `gpg.program`,
`gpg.openpgp.program` or `gpg.x509.program`: `gpg.format` and `commit.gpgsign` then stay as they
are, and undo prints the commands that reset them to what they were before warden. If you had set one
of those two to something else than before warden and ran setup again over it, your value comes back
instead.

No other file changes what undo does. Afterwards it names each file included from there that sets
how commits are signed, whether or not its condition holds where you run it, as signing may have
changed there: it says what `gpg.format` and `commit.gpgsign` are now, and prints for each file the
commands that turn signing on again, and where they have no effect because the including file sets
the same further down. It also says when it could not look at a file. It prints no command with a
name or value that is not safe to paste. After a global undo, a repository that names a
signer of its own but relies on the global `commit.gpgsign` no longer signs every commit: run `git
config --get commit.gpgsign` there to check.

An undo that was interrupted is finished by running it again, which also prints those commands
again. Undo changes nothing and exits 1 when
git cannot read the file that setup wrote, or refuses to run because of another, and when a global
file is there but you may not read it. When what setup recorded was edited so that it can no longer
be read, setup and undo both change nothing and exit 1: the message names the key and the file, and
the command that removes it. Where the record of the `gpg.ssh.program` that setup wrote was removed,
one that was not there before still counts as warden's if it is the only one and is called `warden`,
or is the program you run. Otherwise setup and undo change nothing and exit 1 until you say which one
setup wrote, or that it wrote none of them, with one of the commands they print. If you name one,
undo takes that one out, and any other called `warden` with it, as it always does; if you say none,
undo leaves them all. Undo leaves any other setting whose record was removed as it is, and says so,
with what it was before if that is still recorded.

Without any record, undo goes by the name `warden`, so a `gpg.ssh.program` of your own by that name
goes too, also one that an earlier undo left. A setup by warden 0.27 or older has no record. Undo
then removes `gpg.ssh.program`, `gpg.format = ssh` and `commit.gpgsign = true`, and leaves `user.signingkey`, which may be yours. If a newer
version's setup ran over it before the undo, the key goes too where it was the broker's key at that
time. What the older version replaced is lost either way: the last line of the undo lists what it
removed and says if commits are now unsigned. If you signed over SSH before warden, set all four
settings again. Any other signer in the file counts as set since, as nothing says that it was there
before.

Git reads both `~/.gitconfig` and `$XDG_CONFIG_HOME/git/config`, but `git config --global` changes
only the first where there is one, and never a file that another includes. When git still reads
warden's settings from such a file, undo names it: remove them there. Running undo twice does no
harm, unless the first one left a program of your own called `warden`, as said above.

A signature means warden signed the commit for this agent, not that anyone reviewed the
change. A commit does not say which repository or branch it is for, so warden does not ask.

With this set up, a commit needs a signature. It fails, with the reason on stderr, when:

| What git shows | What to do |
|---|---|
| The agent has no active commit signing grant (it never had one, or it ended or was revoked). | `warden request signing --goal "..."`, then commit again. If the owner revoked it, ask them why before asking again. |
| The grant has reached its limit of signatures for today, 5000 by default. | warden tries to notify the owner, so tell them too. It starts again at 00:00 UTC. If you did not mean to make this many, stop and find out why. |
| The broker cannot be reached. | As in [When the broker is unreachable](#when-the-broker-is-unreachable): tell the owner and commit again once it answers. |
| The broker signs with another key than `user.signingkey`, or says the key changed. | The owner replaced the key: run `warden setup git`, and ask for a new grant. |

Do not turn signing off to get past this. If the task needs a commit and signing is not
available, stop and tell the owner.

Tags are not signed: a tag object is refused, whatever the grant. `warden doctor` checks all
of this, and the owner sees every signature in the audit log.

### GitHub tokens

File-managed installation rules can reduce access during a session.
A broader file entry requires the owner's passkey before use.

With an [installation rule](github-app.md#installation-rules), request
only what the operation needs. For example, a client using
`warden github token --permissions pull_requests:write` can get that
permission automatically even when the owner's default includes other
writes. Only pass the token directly to the intended tool.

Use a separate request for each repository owner. The broker selects the
App automatically. Run `warden list` in the checkout to see that account's
permissions. After a repository transfer, update the Git remote and request
a new grant for the new name. A renewal cannot cross accounts.

Once, on each machine, and needing no grant: `warden setup github`. It points git's global
`credential.https://github.com.helper` at warden alone, first an empty value, which drops the
helpers configured before it, then `!<warden> git-credential`. Those helpers stay in the file,
where git ignores them. It writes `~/.local/bin/gh`, a
script that sets `GH_TOKEN` from `warden github token`, passing it `gh`'s own arguments, and runs
the real `gh`. It also sets `credential.https://github.com.useHttpPath` to `true`, so that git
sends warden the repository it is working with. It refuses to
replace a `gh` there that it did not write, and warns on stderr when `~/.local/bin` is not
before the real `gh` on `PATH`, as plain `gh` would then run without a token. With no `gh` on
`PATH` it sets git up and writes no wrapper. It prints each change. Both the helper and the
wrapper name warden by the path it was started from (Homebrew's `/opt/homebrew/bin/warden`
on macOS or Linux, not its versioned directory), under the same conditions as for
`warden setup git` above, so they survive an upgrade. Run it again if you move the binary
to another path. Run it again after upgrading from a version that did not set
`useHttpPath`: `warden doctor` fails until you do.

To undo it, run `warden setup github --undo`. It removes warden's helper and `useHttpPath` from
git's global configuration, so that the values kept before them are in force again, and the `gh`
wrapper if nothing in it was changed since. It says what it removed and what it left, and names
another global file, or an included one, that still has warden's helper. When a global file is there
but cannot be read, it changes nothing and exits 1. Warden 0.27 or older did
not keep the helper or the `useHttpPath` it replaced, and a `useHttpPath = true` of your own looks
the same as warden's, so set your own again if you had either. A setup made with `--local` is
undone with `--local --undo`, as below.

After writing, setup asks git (2.26 or later) which helpers it will use, and whether it sends
the repository. Git goes by the order it reads entries in, so one read after warden's still has
its say: a `helper`, or a `useHttpPath = false`, in a `[credential]` section or in one for some
`https://github.com` URL, such as an owner's. Setup never changes such an entry:

- When it is further down the same file, or in a file that one includes, setup moves warden's
  own section to the end of the file. The entry keeps serving other hosts.
- When warden's section also holds a comment or another setting, git cannot move it. Setup then
  names the entry and exits 1: move the entry, or the `include` that reads it, above the
  `[credential "https://github.com"]` section.
- When git reads it from `config.worktree`, its environment or its command line, which come
  after the file, setup names it and exits 1, and so does `warden doctor`: remove it. If it is
  for every host, the logins to the others may depend on it, so first set the same for each of
  those, under `credential.https://<host>`.

**One repository only.** Where git should use warden for one repository and keep the
credentials it has for the others, such as on a machine you share with a person, run this in
the repository instead (it is what `warden hook check` suggests when a `git push` would use
the owner's login):

```sh
warden setup github --local
```

It writes the same two git settings to that repository's configuration, which its worktrees
share, and nothing else: git's global configuration stays as it is and no `gh` wrapper is
written. A helper the repository already had is kept, but git ignores it. It replaces the
warden helper of an older version, or one written by hand. `gh` still uses its own login
there, so give it a token on each command, unless the wrapper above is installed too:

```sh
token=$(warden github token) && GH_TOKEN=$token gh pr list
```

Keep the `&&`: with an empty `GH_TOKEN`, `gh` falls back to its own login. To undo it, run
`warden setup github --local --undo` in the repository. That removes warden's helper and
`useHttpPath`, and git uses what is configured elsewhere again. A `useHttpPath` the repository
had of its own is kept before warden's, which says so, and is in force again after `--undo`. If
a setup or an undo is killed halfway, a `useHttpPath = true` or an empty `helper` of warden's
can stay behind. `--undo` cannot tell it from the repository's own, so it leaves it and says so.
`warden doctor`, run in the repository, checks the local setup.

**Which repository.** A token is asked for one repository, and warden works it out. For git, it is
the repository in the URL git is talking to. For `gh`, it is `-R`/`--repo` if given, else
`GH_REPO`, else the `origin` remote of the current directory. Only `github.com` repositories
count. A `gh` run outside a checkout, or in one whose `origin` is not on `github.com`, needs
`-R owner/name`.

**When warden cannot tell the repository**, `warden github token` prints nothing and exits 1, and
the `gh` wrapper stops with "cannot tell which repository; pass -R owner/name". It never runs
`gh` without a token, because `gh` would then use whatever login it has. Name the repository with
`-R` and run it again. Git-lfs is not supported through the helper: it sends paths that
warden does not take for a repository, so it gets no token.

After that `git push`, `git fetch` and `gh` work against GitHub as usual, with a token from
warden. Each token covers **one repository**, the one git or `gh` is working on, with the
permissions the owner approved (by default `contents`, `pull_requests` and `issues` write, and any extras you asked for), and
lasts an hour. It cannot push, open pull requests,
comment or edit issues on another repository the App is installed on, but it can still open
a new issue on a public repository the App is installed on, and you should assume it can open
issues and comment on any public repository, installed or not. Device logins
ask the broker to reuse tokens in memory. Other logins keep one token per
repository and permission set in `github-token.json` in its state directory, mode 0600 (an
older file is ignored and replaced), and gets a new one when less than 5 minutes of it remain. Use it only through `git` and `gh`: do not print it, write it into a
file, put it in a URL or hand it to another program.

**With no active grant for the repository**, the first call asks the owner itself, for that
repository only: a request for 30 days, or the
broker's maximum if that is shorter, with a
fixed goal that says which program asked, followed by `, in <current directory>`. It says on
stderr that it is asking and waits, as `warden request` does: up to 30 minutes by default. To word the
goal yourself or choose the window, run `warden request github` first.

When no token can be had, `git` or `gh` fails, with the reason on stderr:

| What you see | What to do |
|---|---|
| The request was denied, expired, cancelled or revoked, or the owner did not answer in time (exit 5, "do not retry … ask the owner"). | Stop. Do not retry in a loop and do not look for another way to reach GitHub: tell the owner what you need and why. |
| The broker refused the call while the request was waiting, for example because the agent was revoked (exit 5 as well). | The same: tell the owner. |
| "no active GitHub token grant for this agent and repository" although the owner approved one (exit 5). | The grant was revoked since, or it covers other repositories. Ask the owner why before asking again. |
| "an earlier grant ended because it was unused, so ask for a new one", after that text or after "the grant does not hold this GitHub permission". | Nobody took the access away: the grant ended by itself because you did not use it. If you still need it, ask again without asking the owner why. Without an active grant, `git` and `gh` do that themselves. For an extra permission, run `warden request github <owner/name> --extra-permissions <set> --goal "…"`. |
| "the GitHub App changed; request a new grant" (exit 5). | The owner changed the App or its installation. `warden request github <owner/name> --goal "…"`. |
| "more than one GitHub grant covers this repository; ask the owner to revoke one" (exit 1). | Do not retry. Tell the owner: they revoke one of the two grants. |
| "GitHub would not issue a token for this repository" (exit 1). | The App may no longer reach the repository, or it was deleted or replaced. The CLI does not retry it, and the attempt still counts against the hourly limit. Ask the owner. |
| "GitHub would not issue a token with this grant's permissions" (exit 1). | The App's installation no longer holds the permissions named in the message. Do not retry: the owner gives them back to the App, or you ask for a new grant without them. |
| "this warden CLI predates repository-scoped GitHub grants; upgrade it" (exit 1). | Upgrade warden on this machine. |
| "the broker does not support repository-scoped GitHub grants: upgrade the broker" (exit 1). | Tell the owner: the broker is upgraded before the CLI. |
| The grant ended while the token was being minted (exit 5). | If the owner has just approved a new grant, run the command once more. Otherwise tell the owner. |
| "GitHub tokens are not configured on this broker" (exit 1). | Tell the owner. |
| "this agent has reached its limit of GitHub tokens for this hour" (exit 1) | All sessions and grants of the agent share 60 new mint attempts per hour. Check for repeated `--fresh` calls. Device logins need both ends upgraded for reuse. Avoid retry loops. |
| The broker refused the request when it was made, for example because the agent is over its [request limits](configuration.md#request-limits) (exit 1, with the wait in the message). | Wait that long, or reuse the request already pending. Do not retry sooner. |
| GitHub or the broker is unavailable, or the broker cannot be reached (exit 1). | As in [When the broker is unreachable](#when-the-broker-is-unreachable): tell the owner and try again once it answers. `warden doctor` checks the connection. |

Do not turn the helper off, give git another credential or ask for a token another way to get
past this. `warden doctor` checks the setup (the `github.token` check), and the owner sees
every token minted in the audit log.

**Revoking, expiry and tokens.** A grant that is revoked or expires stops new tokens at
once, but a token already minted works until GitHub ends it, an hour after it was minted:
up to an hour past the grant's end. The broker stops reusing tokens immediately. A token
cached locally by a key or bearer login is served while it has 5 minutes left, also after
the grant expired or the owner revoked it in the approval UI. `warden
revoke <grant>` on this machine deletes it. The owner is told a few days before a GitHub
token grant ends and can renew it from the approval UI with a passkey; otherwise the next
call after it ends that needs a new token asks the owner again, and approving a new grant ends the old one.

### Nomad API grants

On a dedicated [agent-api target](1password-items.md#nomad-target), put
the sorted, comma-separated policy and role names in one path segment.
The rest of the path is the exact Nomad endpoint. For example, to dispatch
a job that accepts an empty payload, request the following grant.

```sh
path=/warden/nomad/acl/policy:build,role:runner/v1/job/worker/dispatch
warden request api scheduler --methods POST --path "$path" --for 5m --goal "Run the worker"
warden http scheduler POST "https://scheduler.example.org:4646$path" -H 'Content-Type: application/json' -d '{}'
```

The grant permits repeated calls with the approved methods, ACL names and
exact path for up to 15 minutes. Query parameters and payloads can vary.
Limit namespaces and resources in Nomad. The response may include sensitive
data. Treat a job submission grant as permission to run code. Avoid recurring
rules for powerful operations. Use a separate agent identity for each caller
that needs an independent approval boundary.

### Nomad workload counts

A configured health target appears as an API operation. Use its name and
the origin from the approved grant. For example,

```sh
warden request api scheduler --for 15m --goal "Check workload counts after the rollout"
warden http scheduler GET https://scheduler.example.org:4646/warden/nomad/health
```

The URL identifies a broker operation. Warden constructs the upstream request.
Use exactly that path without headers, a query or a body. Warden returns job names,
states and counts across the allowed namespaces. Names are 1–256 bytes
of ASCII letters, digits, underscores, periods and hyphens. A child job
may have one slash separating its parent from a nonempty `dispatch-`
or `periodic-` suffix. The broker treats these names as data only.
An invalid name fails the entire read. A running job may still
have unhealthy allocations.

The owner can approve once or save a matching rule with a passkey.
A rule applies across projects using that agent identity. Use separately
enrolled profiles to separate callers. Every grant ends within 15 minutes.
The broker keeps the Nomad client token. No standing rule ships enabled.

## Ending a grant

Revoke a grant right after use, also when the task failed, when it can do harm:

- SSH as root, or as a user that can run `sudo`;
- an API grant with any method other than `GET` or `HEAD`;
- a release grant given up before its last step (it ends by itself after the
  last one);
- a GitHub grant with a [sensitive permission](github-app.md#sensitive-permissions),
  such as `workflows` or `secrets`.

```sh
warden revoke <grant-id>
```

A revoke ends the grant for every session of the agent, so `warden revoke` refuses
one that another session asked for. See
[Telling sessions apart](#telling-sessions-apart).

Let the other grants run out on their own: SSH as a user that cannot run `sudo`,
read-only API grants, commit signing and GitHub grants with no sensitive
permission. Their window bounds them, and revoking one only makes the owner
approve the same thing again for the next task, which wears down the attention
each approval needs.

Grants belong to the agent, not to a session: every session of the agent uses the
same ones (see [Known limits](#known-limits)), and a revoke ends the grant for all
of them. A session revokes only a grant its own request printed, with two
exceptions. A grant that can do harm, that only this session used and that shows no
session label is revoked after use. Any grant used by mistake, or that someone else may
have misused, is revoked at once, whoever asked for it, and the owner is told.

This revokes the grant on the broker, stops its local `ssh-agent` and
removes the local record of an `api` grant. Relay sessions on the grant end
within seconds. If the local record of an SSH grant is missing or damaged, the CLI cannot
tell which process its `ssh-agent` is: it makes that agent forget the key instead of
stopping it, removes the rest, and exits 1 saying what may be left. It does the same when
it may not connect to the agent, as in a sandbox, except that the agent may then keep the
key until the grant's end.

- **Certificates already issued stay valid on the target** until they
  expire: the target checks them offline. Short windows limit that, so
  revoke as soon as you finish. A login already open continues even after the
  certificate expires, so end your sessions and what they started.
- **A proxied API call already in flight stops**, with none of its response, even if
  a response had started to arrive (`warden http` exits 4 for a revoke and 5 for
  expiry). The outcome upstream is unknown: the API may have acted on the call, so
  find out before you repeat one that changes something.

Every `warden` run also cleans up expired grants and stops their agents, and
removes temporary files abandoned for over ten minutes by an interrupted
write; live grants and recent files are left alone. A problem during cleanup
is reported once on stderr and never stops the command.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success: the request was approved, the command ran, the block was written, or the grant was revoked. `warden ssh` exits with ssh's own code. |
| 1 | Error. The message on stderr comes from the broker or the CLI. |
| 2 | The request was denied. Do not retry the same request. Ask the owner what to change. |
| 3 | The request expired without a decision, or `warden request` stopped waiting while it was still pending. The owner may be away. Retry later, not in a loop. If the broker could not be reached when the wait ended, the exit is 1 instead: the owner may have decided. |
| 4 | The grant was revoked: reported by `warden request`, or by `warden http` when the broker says the grant it used was revoked. `warden http` then removes the stale local record; request access again. |
| 5 | Called by git to sign a commit, with no active commit signing grant. `warden github token` or git's credential helper could not get a GitHub token without going around the owner: the request they filed ended without a grant, the grant ended or was revoked, or the App changed. `warden ssh`, `warden ssh-config` or `warden http` found no active grant (for `warden http`, none that covers the method and path; for `warden ssh-config --min-remaining`, none that stays valid that long), or the broker said the grant `warden http` used has expired, whose local record is then removed. The message gives the `warden request …` command to run if the task needs it. `warden request collect` exits 5 too, when the grant is not live or is an SSH grant whose key is lost. `warden check` exits 5 when not all it was asked about is [allowed](#checking-ahead), and `warden request --file` when not all of its list is [in the end](#asking-for-several-permissions-at-once), whatever the reason. |
| 6 | The request was cancelled before the owner decided: withdrawn with `warden request cancel` from another terminal, or ended as a caller timeout because `warden request` had lost contact with the broker for two minutes. The message says which. |
| 7 | `warden doctor --strict` found no failure, but could not check everything: see [Checking an agent machine](configuration.md#checking-an-agent-machine). Without `--strict` it exits 0 and lists those items. It exits 1 when a check failed. |
| 8 | The broker stopped a `warden http` call that was out, because it could not read the grant's state. No response came back, and the API may have acted on the call: find out before repeating one that changes something. The grant stays; if this repeats, tell the owner. |
| 22 | `warden http --fail` got an upstream status of 400 or more. The body is still written to stdout. |
| 64 | Wrong arguments: nothing ran. The message on stderr shows the usage. Fix the command and run it again. |
| 130 | Interrupted with Ctrl-C or SIGTERM while `warden request` waited; the pending request it made was cancelled, or, if the broker did not answer in time or a second interruption came, left for the broker to end; a request made elsewhere is left pending. The broker ends a left request [about two minutes after nothing waits for it, or at its expiry](#if-the-warden-request-is-gone). Also an interruption while an approved grant was being installed; the message names the grant to revoke. A closed terminal ends `warden request` without this code and without cancelling. `warden revoke` exits 130 after Ctrl-C, SIGTERM or a closed terminal, once it has removed what this machine keeps of the grant. The broker may still have the grant: run the same command again. |

Closing a command's output early, as with `| head -1`, does not change its exit
code: the command finishes its work and the rest of the output is dropped. Where
the output is the result (`warden github token`, `warden github read-token`, git's
credential helper, `warden ssh-config` and `warden http`), output that cannot be
delivered is exit 1 (22 for `warden http --fail` and a status of 400 or more). Any
other failed write, as on a full disk, turns a success into exit 1. An approved
`warden request`, `warden request collect` and the `warden release` steps then say on
stderr what was done, and under which grant: do not repeat them or ask the owner again,
and check `warden status`. `warden prime`, `warden hook check` and `warden hook
session-start` are the exceptions: they exit 0 even when nothing can be written.

A command started with its output closed (`>&-`) cannot tell that from `>/dev/null`:
its output is dropped and it exits 0, even where the output is the result.

A broker error includes being over the [request limits](configuration.md#request-limits):
an agent can have 5 requests pending and make 60 new ones per minute by
default. Requests that were cancelled, that the policy refused or that failed count
too. GitHub token calls under an automatic approval have a limit of their own, by default 10
per 10 minutes, refused and failed ones included. The message says which limit it is and
how long to wait. Do not retry sooner: reuse a grant
or a pending request where you can.

GitHub token calls under a live grant are limited too: 60 new tokens an hour, and 600 calls
a minute that the broker's device cache may answer or that name no permissions, over all
of the agent's sessions. The CLI reuses its token, so only a loop gets there.

The SSH relay lets 5 connections of one address log in at once, and all agents can share
one address. If connections keep coming without logging in, new ones wait for their turn,
at most about 4 s, and are refused if 20 of the address wait already. If `warden ssh` fails
before it logs in, for example because the host key does not match, do not run it in a
loop: that delays every agent's sessions.

An API grant has a daily limit of calls, 10000 by default. Past it, `warden http`
fails with the broker's 429, `this grant made N calls today, its limit; calls fail until
00:00 UTC, and the owner was told`, and it does not retry. Stop, do not call again before
00:00 UTC, and tell the person: a loop of calls is the usual cause, and the owner has
already been told.

`warden http` exits 0 for any upstream status unless `--fail` is given. A
refusal or failure by the broker (policy violation, other 409s, timeout, size
limit) is exit 1 with the broker's message on stderr.

## When the broker is unreachable

If `warden` cannot reach the broker (Tailscale down, broker down), do not
keep retrying. Tell the owner. The owner's own break-glass access (for
example credentials in a password manager unlocked at their workstation) is
outside warden and is meant for a person who is present. An agent must
never try to get around warden by any other route.

## Known limits

- **Grants are shared by everything that runs as the same OS user.**
  `warden ssh` and `warden http` pick any active grant of the agent for the
  target or secret, so two sessions of one agent (or one session across
  tasks) can use each other's grants, under a goal the owner approved for
  something else. Until this is fixed ([issue #49][i49]), revoke each grant
  that can do harm as soon as its task ends (see [Ending a grant](#ending-a-grant)),
  and run agents that must not share grants as different OS users with
  different agent keys.
- **Revoking a proxied call in flight cannot undo it.** The call stops, but the API
  may already have acted on it.
- **Revoking commit signing does not undo a signature.** It stops new ones.
- **Revoking a GitHub token grant, or letting it expire, does not recall a token already
  minted.** It stops new ones. A token already out works for up to an hour after the grant's
  end, for its repository, and can still open new
  issues (and, to be assumed, comment) on public repositories, installed or not.
- **Revoking does not invalidate an issued certificate** on the target
  ([issue #35][i35]).

[i49]: https://github.com/caldrin-dev/warden/issues/49
[i35]: https://github.com/caldrin-dev/warden/issues/35

## Agent hooks

Two commands are run by an agent's hooks, never by hand. Both exit 0 whatever
happens, so a broken hook never stops the agent.

- `warden hook session-start` prints what `warden prime --brief` prints, then
  the owner's rules file for this machine, `agent-rules.md` next to `config.toml`
  (first 8 KiB, with a note when it was cut), and saves what the broker offered
  in the offers cache. It keeps `prime`'s 3 second limit. Its
  output is at most 9,500 characters, so that Claude Code adds it to the
  model's context whole. It is meant for a `SessionStart` hook.
- `warden hook check` reads a `PreToolUse` event for a shell command on
  standard input and prints the hook's answer when the command goes around
  warden: a use of `ssh` or an API warden covers, the owner's SSH key, a secret
  store, a token warden holds, or the owner's GitHub login. It prints nothing
  for any other command. It makes no network call: it reads the offers cache
  that `session-start` wrote, which counts as stale after 24 hours, and answers
  within the hook's 2 second timeout. What each case does (`block`, `ask`,
  `warn` or `off`) is set in the `[hook]` table: see
  [The `[hook]` table](configuration.md#the-hook-table). The signals about
  covered SSH hosts, covered APIs, uncovered hosts and the owner's GitHub login
  need the cache: with none, or one older than 24 hours, they are not raised.

The hook catches honest mistakes. It is not a security boundary: the agent runs
as the same user and can edit the configuration or obfuscate a command, and the
hook sees only shell commands, not the agent's other tools, such as reading a
file or fetching a page. Warden's boundary stays that the agent never holds the
secret or the key.

### The Claude Code plugin

The `warden` plugin for Claude Code wires these two commands to its hooks:
`warden hook session-start` at every session start (startup, resume, clear and
compact) and `warden hook check` before every Bash tool call. It holds no
instructions or patterns of its own, so it says and checks what the installed
`warden` does. Install it on the agent's machine with:

```sh
warden setup claude
```

It first runs `claude plugin marketplace list --json`, to see where the plugin comes
from now, then the `claude plugin` commands that this calls for:

| The `warden` marketplace now | What it does |
|---|---|
| None, or the release tag of this CLI | Adds the marketplace, then installs and updates the plugin |
| Another tag, or another git repository | Removes the marketplace first, then adds it and installs the plugin |
| A local folder, such as [Homebrew's](#the-plugin-from-homebrew) or a checkout | Changes nothing, and exits with an error that names the folder. `claude plugin update warden@warden` updates the plugin from there. With `--github`, replaces it as in the row above |
| A kind of source it does not know | The same: an error, or with `--github` a replacement |

For a first install, the commands are:

```sh
claude plugin marketplace add caldrin-dev/warden#v<version> --scope user
claude plugin install warden@warden --scope user
claude plugin update warden@warden --scope user
```

To replace another source, for example after an upgrade of warden, they are:

```sh
claude plugin marketplace remove warden --scope user
claude plugin marketplace add caldrin-dev/warden#v<version> --scope user
claude plugin install warden@warden --scope user
```

Claude Code refuses to add a marketplace over one of the same name from another tag, so
the old one has to go first. That also uninstalls the plugin, and the install turns it
on. So `warden setup claude` first reads `claude plugin list --json`, and if you had
turned the plugin off for your user, it ends with `claude plugin disable warden@warden
--scope user`. When there is nothing to replace, a plugin that is off is only
updated, not installed again.

It works at user scope only. If the plugin was installed just for a project, it is
installed for your user too, or instead when the marketplace is replaced, so its hooks then run
in every project. A marketplace that only a project's
settings declare, at another tag, makes the removal fail with `not declared in user
settings`: nothing has changed then, and the tag has to be changed in that project.

If one of the two lists fails or cannot be read, it changes nothing, also with
`--github`. It runs `claude` without a shell and in `/`, so that no project's settings
count or change, and stops at the first command that fails, with its exit status. If that
is after the removal, the plugin is not installed and no hook runs until you run `warden
setup claude` again: the error says so, and says if the plugin had been off.

`<version>` is the CLI's own, so the plugin never gets ahead of the installed
`warden`. Run it from a released CLI: the tag must exist, and the plugin is in
the releases after 0.15.0. Run it again after upgrading warden: that upgrades the
plugin. `--dry-run` reads the same lists and prints the commands that would run, or
gives the same error, and changes nothing. If `claude` is not on the `PATH`, it prints the
`/plugin` commands to type in a Claude Code session instead, and exits 0. It cannot look
then, and those commands replace a local folder too and turn the plugin on. It changes
no file itself and needs no grant; Claude Code records the marketplace and the plugin in
its own user settings. [The plugin's README](../plugins/warden/README.md) says what it
holds and what happens when `warden` is missing or too old (a `warden` older than 0.9.0
blocks every Bash call, so upgrade it).

**CLIs up to 0.29.0** do not look and do not remove anything. With a current Claude Code,
their `warden setup claude` fails at its first command when the marketplace has another
tag or is a folder. Remove the marketplace by hand first, then run it:

```sh
claude plugin marketplace remove warden --scope user
warden setup claude
```

This turns the plugin on, also if it was off.

#### The plugin from Homebrew

Releases after 0.29.0 also hold the plugin in the CLI's archive, and Homebrew
installs it as a marketplace of its own, in
`$(brew --prefix warden)/share/warden/claude-plugin`. On Apple silicon that is
`/opt/homebrew/opt/warden/share/warden/claude-plugin`. The path is the same from one
release to the next. An account that loads the plugin from there runs the hooks of
the installed release, and `brew upgrade` updates them with `warden`.

Use it instead of a checkout of this repository. A plugin loaded from a checkout
changes with the checkout, so an agent that may write there could change the hooks
that run in other sessions.

First check that the folder is there. Then point the account at it:

```sh
plugin="$(brew --prefix warden)/share/warden/claude-plugin"
ls "$plugin/.claude-plugin/marketplace.json"
claude plugin marketplace add "$plugin" --scope user
claude plugin list --json |
  jq '.[] | select(.id == "warden@warden") | {readFromFolder, enabled, errors}'
```

If the last command prints nothing, the plugin is not installed yet: run
`claude plugin install warden@warden --scope user`, then check again. `readFromFolder`
must be in the Homebrew folder, with no `errors`. The new marketplace
replaces the old one, because both are named `warden`, and an installed plugin stays
turned on or off as it was: `claude plugin enable warden@warden` turns it on. For an
account with its own configuration folder, put `CLAUDE_CONFIG_DIR=<folder>` before each
`claude`. Accounts that share a `plugins` folder and a `settings.json` count as one.
Restart the sessions that are already open.

After that, `warden setup claude` leaves this account as it is: it names the folder
and exits with an error. After an upgrade there is nothing to run. Do not run the
`warden setup claude` of a CLI up to 0.29.0 there: it does not look, and depending on
the version of Claude Code it fails or points the marketplace at GitHub again.

To go back, point the marketplace at its earlier place, then restart open sessions:

- the release tag on GitHub: `warden setup claude --github` (with a CLI up to
  0.29.0, `claude plugin marketplace remove warden --scope user`, then `warden setup
  claude`)
- a checkout: `claude plugin marketplace add <checkout> --scope user`

**Go back before you uninstall `warden` or install a release without the folder**
(0.29.0 and older). When the folder is missing, warden's guard is off:

- A new session starts without the plugin. It gets no brief and no command is checked,
  and Claude Code may say nothing about it. `claude plugin list` shows an error.
- In a session that is already open, the hooks fail. Claude Code 2.1.358 warns that a
  hook gave no usable answer and runs the command unchecked, because warden's hooks
  do not set `onFailure: "block"`. Put the folder back or restart the session.

#### The key the hooks use

The session-start hook calls the broker, as `warden prime --brief` does: use a
key that signs without a prompt, or a key that prompts would prompt at every
session start.

## Instructions to give an agent

[Instructions for an agent](agent-instructions.md) says how to ask, how to write
a goal, how to choose a window, when to revoke and what to do when denied. The
CLI carries a copy of it: `warden prime` prints it with what this broker offers
the agent (as `warden list` prints it), leaving out the sections for what the
broker does not offer, and in a GitHub checkout adds what it offers for that
repository. `warden prime --brief` prints the short form: about ten lines that
name what warden covers here, say never to use other credentials or another way
in, and say to run `warden prime` before the first request. It does not ask
about the repository, so it makes one call to the broker.

```sh
warden prime
warden prime --brief
```

Give the instructions to an agent one of these ways:

- **The Claude Code plugin**, for Claude Code: `warden setup claude` installs it,
  as [The Claude Code plugin](#the-claude-code-plugin) says. It prints the
  brief at every session start, as the hook below does, and checks shell
  commands too.
- **A session-start hook** that runs `warden prime --brief`, for an agent
  with hooks but no plugin. Use it with a key that signs without a
  prompt, such as a dedicated agent socket as `warden login` sets up: every
  call is signed, and a key that prompts for each signature would prompt at
  every session start.
- **One rule** in the agent's `AGENTS.md` or `CLAUDE.md`, for an agent with no
    hooks or with a key that prompts:

    ```markdown
    Run `warden prime` before a task that needs an SSH host, an API secret, GitHub, commit signing, a release or Tailscale's API.
    ```

- **The block itself**, pasted into `AGENTS.md` or `CLAUDE.md`, for an agent
  with no shell access at session start.

Both forms exit 0 whatever the broker does, so a hook never fails because of
it, and give reading the agent's key and the broker 3 seconds in all. When the key
does not come in time (a Keychain dialog may be open), or the broker cannot be reached,
does not answer within those 3 seconds, cannot read its policy, refuses the
call, sends an answer the CLI cannot read or is too old to list what it offers,
they print the rules without the offers and one line saying which, such as "warden: the broker cannot
be reached: run `warden doctor`, and do not go around it." Before `warden login`
has been run, they print only one line saying warden is installed but not set
up.
