# Cloudflare through warden launch

The agent runs an enrolled tool from its checkout. The broker holds an account API token
that can **create and delete other tokens**. Treat that issuer as administrative access to
the account, even when the issuer cannot read DNS or deploy a Worker directly.

## Enrollment

Use one broker-only 1Password item per account. Give the account-owned issuer
**Account API Tokens Write**. Check Cloudflare's [account token support](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/)
for the services you need. Never put the issuer in an agent's environment or checkout.

Tag the item `warden:cloudflare`, title it with the target name, and bind these fields
in the [catalog](postgres.md#catalog).

| Field | Value |
| --- | --- |
| account | Lowercase 32-digit hex account ID |
| credential | Concealed account-owned issuer token |
| zones | Optional space-separated zone IDs. No zones by default. |
| permissions | Optional lines of `METHOD /template = permission name` for ambiguous or missing schema metadata |

Templates are relative to `/client/v4`. Use the exact method and parameter names from
[the generated catalog](../crates/proto/src/cloudflare/routes.tsv). For example,
`GET /accounts/{account_id}/r2/buckets/{bucket_name} = Workers R2 Storage Read`.
A configured choice must be one of the declared alternatives where the schema supplies them.
The broker resolves the group against the live issuer account before issuing a child.

[Enroll the launcher](postgres.md#trusted-launchers) with origin `https://api.cloudflare.com`.
Add the target to [launch.toml](agent-usage.md) and enroll tools by absolute path.
For Node tools install the packages and their dependencies in a dedicated host-controlled
directory outside the checkout. Put the Node executable or a link to it at `bin/node`
under that directory. Keep secrets out of the entire runtime tree.

```toml
[tools]
cf = "/opt/cloud-tools/node_modules/cf/bin/cf"
wrangler = "/opt/cloud-tools/node_modules/wrangler/wrangler-dist/cli.js"
curl = "/usr/bin/curl"
```

## Calls and rules

The broker identifies the account and permission from the pinned catalog before
reading the issuer. A matching rule or temporary approval pays for the call
from its daily allowance, even when the agent has no room for a new request.
An unmatched call needs room in the agent's request window. The broker checks
the live account and policy against the catalog again before sending.

Use `warden list` for catalog target names and account IDs. `warden prime --brief` shows
target names. These identify enrollment, independent of issuer health or current grants.

```sh
warden launch --target cloud --goal 'List storage buckets' -- wrangler r2 bucket list
warden launch --target cloud --goal 'Deploy the bundled Worker' --input worker.js -- wrangler deploy worker.js --name example --compatibility-date 2025-01-01
warden launch --target cloud --goal 'Inspect records' -- cf dns records list --zone 22222222222222222222222222222222
warden launch --target cloud --goal 'Inspect records' -- curl -fsS https://api.cloudflare.com/client/v4/zones/22222222222222222222222222222222/dns_records
warden check cloudflare GET /client/v4/zones/22222222222222222222222222222222/dns_records --account 11111111111111111111111111111111 --group 'DNS Read' --target cloud
```

Use `request` in place of `check` with a goal and duration to ask ahead. The launcher
still proposes each HTTP request separately. Approving once binds the bytes of that request.
An automatic rule for the same account, group, method and concrete path permits **any query,
headers and body** accepted there. A rule for a database query may allow arbitrary SQL.
Token administration may grant lasting access independent of Warden. Worker uploads can
publish arbitrary code. Response data, including credentials created by the operation,
goes to the client. Review the actual target, payload and scope before approving a rule.

## Boundaries

* Only canonical account and enrolled zone paths, plus zone discovery for enrolled zones,
  are classified. A schema entry alone does not establish that a service accepts an account token.
  No fallback to a user key or a more powerful token occurs on denial.
* Tools receive placeholders and trust the launch-specific TLS listener. The Node entry point runs
  directly. Wrangler also needs the platform esbuild binary under `node_modules/@esbuild`.
  Use `--input` for one file or `warden launch --target cloud --goal 'Deploy Worker' --input-dir worker -- wrangler deploy`
  for a project under `worker/`. Wrangler resolves configuration and imports relative
  to a disposable writable copy. Select only files safe to share with the tool.
  Dotfiles and hidden directories are omitted. Links and special files are rejected.
  The copy accepts up to 64 MiB, 8192 entries and 64 directory levels. Install dependencies
  before launch. The sandbox still restricts executables to the trusted runtime and esbuild.
  Run offline builds outside Warden. Even if an offline dry run builds successfully,
  the launcher reports failure when the tool never calls the broker.
  The runtime can read its modules and the selected input, not the rest of the checkout.
* While a Wrangler API call waits for approval, the local launcher sends an
  HTTP 102 Processing response each minute. This keeps Wrangler's HTTP/1.1
  header timer from expiring. It neither sends the call to Cloudflare nor
  extends the approval window. Cancelling the command still ends the wait.
  A command with its own deadline can still time out. For unattended deploys,
  ask ahead for the operations the project needs, including the subdomain
  POST even when disabling workers.dev and the script-settings PATCH on updates.
* Large uploads follow the same approval process.
  Cloudflare POST, PUT and PATCH show the complete body through 5 MiB including
  multipart framing. For larger uploads through 5 GiB the launcher first reads the
  body into an encrypted temporary file. Allow enough free disk space. Approval
  shows the size and SHA-256 instead of the contents. Only after approval does the
  launcher stream the captured bytes to the broker, which checks each 1 MiB block
  before forwarding. The service's own limits and the remaining grant and token
  lifetime can reduce the usable size. A failure can leave a partial transfer.
  Check upstream state before retrying.
  Other requests and responses retain the 1 MiB limit.
* For [R2 S3](https://developers.cloudflare.com/r2/api/tokens/), the launcher supplies
  `AWS_ENDPOINT_URL_S3` and placeholders. Path-style object requests use the local
  `/r2-s3/<bucket>/<key>` prefix. The broker constructs the account's default-jurisdiction
  endpoint and signs with bucket-scoped credentials. A successful HEAD can report
  the full object length even above the response limit. A partial GET requires
  one valid `Content-Range`. Upgrade the broker before the CLI so that the CLI
  receives that header. Each returned body still has to fit within the response limit.
  Keys with escaped path components,
  presigned requests and streaming signatures are outside this adapter.
* The broker records an intent before issuance. The child expires after three minutes.
  Cloudflare can report a token as active before its data APIs accept it. The broker
  waits five seconds after issuance, checks the grant again, and sends the call once.
  This adds five seconds per request and cannot guarantee propagation. The broker
  never retries the approved operation after an authentication error.
  It attempts immediate deletion, retrying known IDs from PostgreSQL after interruption.
  Cloudflare may continue accepting a child briefly after confirming deletion.
  If issuance never returns an ID, the broker relies on expiry and never deletes by name.
  An overdue cleanup appears in `warden-server doctor`. Inspect the account inventory
  before removing an issuer or changing its account binding.
