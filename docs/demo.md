# Local demo

`warden-demo` is a throwaway warden on one machine: an agent asks for access,
you approve with a passkey, and the audit log shows it.

**It is not secure for real use**: keep real secrets away from it.

You need a browser on the same machine that can create a passkey.
Allow about five minutes.

## Build from source

Use Rust, a C toolchain and PostgreSQL 16 or newer with `pg_config` on
your path. The script creates a private cluster and removes it on exit.
Never point the demo at a broker database. The first build takes a few minutes.

```sh
git clone https://github.com/caldrin-dev/warden && cd warden
cargo build --locked -p warden-demo -p warden-broker-cli
bash scripts/postgres-test.sh target/debug/warden-demo
```

## Run it

Copy each command from the demo's output, which has the real ports and paths.

1. **Enroll a passkey.** Open the printed `http://localhost:<port>/enroll`, keeping
    `localhost`, then enter the printed code and any name. The code lasts 10
    minutes: restart the demo if it expires. A request (step 2) expires
    after 30 minutes, or about two minutes after its command stops waiting.

    To avoid saving a real passkey, first add a virtual authenticator in Chrome's
    DevTools (More tools, WebAuthn). It works only in that tab while DevTools is
    open, so use the same tab in step 3.

2. **Be the agent.** Open a second terminal and keep it for steps 3 and 4:

    ```sh
    source '<the printed path>/agent.env'
    '<the printed path>/warden' request api demo-api --for 15m --goal "try the warden demo"
    ```

    The first terminal prints an approval link.

3. **Approve.** Open the link, check that the goal and fingerprint match what the
    agent printed, and approve with your passkey. The second terminal prints:

    ```text
    approved: grant <id> until <time>
    scope: read-only; methods GET; https://127.0.0.1:<port>/
    ```

    Call the API there:

    ```sh
    '<the printed path>/warden' http demo-api GET https://127.0.0.1:<port>/v1/hello
    ```

    The answer shows `"authorization_received":"[REDACTED]"`: the demo API
    received the token and echoed it, and the broker removed it. A `POST`, or any
    call without an approved grant, is refused.

4. **See what happened** on the approval UI's `/history` page, before stopping the demo.

5. **Stop.** Press Ctrl-C in the first terminal: it verifies the audit log and
   deletes its data. Close the second terminal, and delete the `localhost` passkey
   from your password manager.

## The second terminal

The CLI needs the system's CA certificates. On minimal Linux systems install
`ca-certificates`.
There is no Docker version: reaching a container from the browser means listening
on something other than loopback inside it, which the demo refuses.

`agent.env` points the CLI at the temporary directory, so a real warden
configuration on this machine is neither used nor changed, and the Keychain is not
touched. Those settings stay in that terminal's environment. The demo's
`/history` and `/grants` pages show the same request as the audit log.

A browser may take `localhost` to mean `127.0.0.1` or `::1`. The demo holds the
approval page's port on both, and picks another port if a program already has it on
`::1`, so your enrollment code and approval cannot reach that program. On a machine
without an IPv6 loopback address it uses `127.0.0.1` alone. The agent API and the
demo API are only ever addressed as `127.0.0.1`.

## What is real and what is not

The routers, approval pages, passkey ceremonies, request lifecycle, proxy,
redaction and audit log are the broker's own code, and the agent is the real
`warden` CLI. No check is switched off. Three things a deployment gets from its
environment are replaced, in the `warden-demo` crate only:

| In a deployment | In the demo |
|---|---|
| Tailscale Serve says who is calling. | A request addressed to the demo's own `localhost:<port>` or `127.0.0.1:<port>` is the owner. Any other `Host` has no identity, which keeps out web pages using DNS rebinding. |
| `WARDEN_PUBLIC_URL` is https, on a real name. | `http://localhost:<port>/`, which browsers treat as a secure context. |
| 1Password holds the policy and the secrets. | One API secret in memory, generated at startup, for a local HTTPS API with a throwaway pinned CA. |

Notifications are printed in the terminal instead of sent.

## What it does not show

- **SSH.** There are no SSH targets, certificates or relay sessions, only proxy
  mode.
- **The separation that makes warden safe.** In a deployment, the approval page
  is reachable only from your phone, so a prompt-injected agent cannot put an
  approval in front of you on the machine it controls. Here everything is on one
  machine, and the agent could open the page itself. It would still need your
  passkey.
- **Tailscale identity, 1Password, notification channels, key-signed agents**
  (the demo uses a bearer key), hardened containers, restarts and backups.

## Why it cannot weaken a real deployment

`warden-server` gains no setting, flag or code path for this. The crate depends
on the broker, never the reverse, and passes its stand-ins through the broker's
existing `IdentitySource`, `SecretBackend` and `Notifier` traits. The real
server still refuses `http://localhost` as `WARDEN_PUBLIC_URL`, and always uses
Tailscale Serve's identity.

`warden-demo` takes no options and reads no `WARDEN_*` variable, so it cannot be
pointed at another address. `scripts/check-demo-not-shipped.sh` runs in CI and
fails if `warden-server` or `warden` links the demo or the testkit, if the demo
enables the testkit, if the broker mentions the demo or gains another identity
source, if the Dockerfile builds or copies anything more, if the release workflow
packages the demo, or if the crate
becomes publishable to a registry. `.dockerignore` keeps the demo's sources out of
the image build, and the CI image job checks the built image for it.
