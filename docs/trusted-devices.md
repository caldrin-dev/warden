# Trusted devices

Use this mode for a dedicated machine whose **every process** can be trusted
with the same access. Tailscale Serve authenticates the peer and forwards a
capability. Warden checks its agent name against a separate broker enrolment.
No new agent key, local service, 1Password desktop session or SSH agent is
needed. The machine still holds its Tailscale identity.

To use this identity for Nomad, the operator must also
[enroll a launcher policy](postgres.md#trusted-launchers). Every process
on the machine can supply the enrolled project and repository labels. Device GET permissions do not authorize launches.

## Before enabling

- Only the trusted Serve listener may reach the agent API. A process with
  direct access to the backend can forge the capability. Keep the backend
  private and the host free of untrusted workloads. Do not expose a second
  ingress. Keep the approval listener reachable only from the owner's device.
- Use a current Serve version that strips caller-supplied
  `Tailscale-App-Capabilities` headers. See [Serve identity headers](https://tailscale.com/docs/features/tailscale-serve).
  The capability is a policy assertion, not a hardware ID. Everyone granted
  the same capability acts as the same agent. Use one source per name and
  audit who can assign tags or change tailnet policy.
- Keep personal Git and GitHub credentials outside the agent's OS account.
  The wrapper cannot prevent another tool from using a stored personal login.
  Configure GitHub branch and tag protections independently. The App identifies
  the actor, while local authorship, DCO sign-off and signing remain separate.

## Enrol one machine

1. Grant the capability to a single machine in tailnet policy. Use a unique
    source selector, such as a tag assigned only to that machine. This example
    is a grants entry. Keep the network grant for the API port separate.

    ```json
    {
      "src": ["tag:build-agent"],
      "dst": ["tag:warden-host"],
      "app": {"github.com/pecheriere/warden/device": [{"agent":"build-agent"}]}
    }
    ```

2. Add `--accept-app-caps=github.com/pecheriere/warden/device` to the
   agent API's existing Serve command. For a Service, grant the capability
   to the **host**. See [deployment](deployment.md#publish-the-services).
   Retain any other capabilities required by your gateway.
3. On the broker host, enrol a fresh agent name.

    ```sh
    warden-server agent add-device build-agent
    ```

    To pre-authorize an exact API read, use this alternative at enrolment.
    Repeat the flag for additional endpoints. The operator is authorizing
    repeated reads without a passkey. Choose only side-effect-free endpoints
    whose entire response is safe for every process on the device.

    ```sh
    warden-server agent add-device build-agent --allow-get home-api=https://home.example.com/v1/status
    ```

    The URL is public policy recorded in the audit log. Never put credentials
    in it. Use a canonical HTTPS origin and a non-root path of letters, digits,
    dots, underscores, tildes, hyphens and slashes without a trailing slash.
    Each request also needs the current secret policy to allow the read.
    The standing permission follows the named secret at this URL across
    rotations. Keep its account and data scope restricted.
4. On the machine, verify the enrolment before saving the login.

    ```sh
    warden login --device --server https://warden.example.ts.net --agent build-agent
    warden doctor
    ```

    Login checks the grants endpoint before writing configuration. It leaves
    old Keychain items and caches alone. Revoke the previous agent after
    testing. Check that a second machine without the capability cannot log
    in, including when sending its own copy of the capability header. Check
    the intended machine while locked, awake and connected after first login.
    This mode does not wake a sleeping machine or unlock a disk after reboot.

## Use and revoke

For GitHub, use [the existing helper and wrapper](github-app.md) and review
each [automatic rule](github-app.md#automatic-approvals) with a passkey.
A matching request can obtain another grant after expiry without a phone
prompt. Device mode keeps tokens off disk. With both ends upgraded, the
broker reuses tokens in memory and checks access on every call. Concurrent
calls for the same grant, repository and permissions share one mint.
Only new mint attempts count toward the 60 per agent per hour. Git
and gh receive a bearer token good for up to one hour. Check other credential
helpers, environment variables and logging separately.

For the optional read above, run the request again when its grant expires.

```sh
warden request api home-api --methods GET --path /v1/status --for 15m --goal "Check service health"
warden http home-api GET https://home.example.com/v1/status
```

A matching request reuses a live grant or gets up to 15 minutes. The proxy
requires that literal URL and GET with no extra headers, body, query or child
path. Broader requests follow the normal approval path. The daily limit is
per grant and resets with a new grant. Enforce any aggregate quota upstream.
Only grant access to responses that are safe even under repeated requests.

**Always approve** can remember any requested permission for this device, but not an
[operation of `warden launch`](proxy-operation.md#a-call-is-a-request): each one asks you.
Every process on the device shares it. The Access page lists operator-approved
GETs separately. A matching operator GET takes precedence and keeps its exact
URL restrictions. Removing a passkey rule leaves those GETs in place.
Revoking a grant ends only that grant.
To end all standing access, revoke the agent on the broker with
`warden-server agent revoke build-agent` and remove its tailnet grant.
Without the tailnet grant alone, a `warden launch` can ask for and send nothing more, and cannot renew its
lease: it lapses within 15 minutes and is then closed for good. Removing the grant does not cut a stream that
is running: [what ends a launch](threat-model.md#approval-binding).
To change the fixed GET list, revoke and enrol under a fresh name.
Revocation cannot recall an issued GitHub token. SSH, commit signing,
release signing and API writes still require their usual grants.
