# Upgrading

Upgrade the broker before clients that use live GitHub permission
discovery. Older CLIs can reject newer permission names and admin
levels. No rule or grant is added on upgrade. Before upgrading, review
`WARDEN_GITHUB_REQUEST_ALL` and installation-wide Allow all rules. They
can cover future read and write permissions reported by GitHub. Leave
request-all off for fixed item limits. Admin requires explicit inclusion
in `extra_permissions`. The broker needs outbound HTTPS to
`api.github.com` for live checks and the public permission reference.

GitHub installation rules start disabled. Existing permission lists still
apply unless the operator sets `WARDEN_GITHUB_REQUEST_ALL=1`. Before a
downgrade restore the pre-upgrade backup, since older brokers cannot
interpret installation rules.

**Only the latest release gets fixes, including security fixes.** warden does
not maintain older versions: the way to get a fix is to upgrade. See the
[security policy](../SECURITY.md).

warden uses [Semantic Versioning](https://semver.org/). Before 1.0, a release can
include breaking changes. To hear about new releases, watch the repository on
GitHub and choose **Custom**, then **Releases**.

## Stricter proxy checks

From 0.28.0, the proxy refuses some calls and items it accepted before:

- A path or `path_prefix` with a `%` not followed by two hex digits, or with
  escapes that decode to a control character (`%00` to `%1F`, `%7F`) or do not
  decode to UTF-8. Latin-1 escapes such as `%E9` are refused: an API that needs
  them in the path cannot be called through the proxy. An item whose
  `path_prefix` holds one is invalid, so fix it, writing `%C3%A9` rather than
  `%E9` where the API reads UTF-8.
- An item whose `header` reads as a reserved one once punctuation is `-`, such
  as `Proxy_Token`. Rename the header.
- A request header that differs from a refused one only in punctuation, such
  as `X_Real_IP`, and `Accept-Charset` or a `charset` other than `utf-8` (or
  `utf8`, `us-ascii`) in `Accept` or `Content-Type`.
- A response whose `Content-Type` declares a charset redaction cannot read, such
  as UTF-7, an EBCDIC code page or an unknown name. The agent gets a 502 that says
  the call may have taken effect, and the audit entry has the upstream's status.
  UTF-8, UTF-16, UTF-32 and the usual charsets that extend ASCII (ISO 8859, Windows
  125x, Shift_JIS, GB 18030, ...) still pass, as does an answer that declares none.
- The request headers `Request-Range` and `A-IM`, which can ask for a part of an answer
  as `Range` does. Leave them out.
- A response that says it is a part of one: status 206 or 226, an `IM` header, a
  `Content-Type` of `multipart/byteranges` or `multipart/x-byteranges`, or a
  `Content-Range` in bytes or in a form the proxy does not know. The agent gets a 502 as
  for a charset. A page of a listing still passes when its status is not 206 and its
  `Content-Range` has another unit (`id a..b`) or is written as PostgREST does
  (`0-14/*`). An API that answers a page with a 206 is refused: ask it for one that it
  answers with a 200. PostgREST does so without `Prefer: count=...`.

**Check your items before switching.**

- **Local backend:** one entry that is now invalid stops the whole broker, not only
  that entry: the server refuses to start, and the error names the entry and the
  field. Run the new version's `warden-server doctor` while the old version still
  serves, and fix every entry it names.
- **1Password:** the server starts, and only that item is refused and missing from
  `warden list`. Run the new version's `warden-server doctor` first here too: it reads
  the API secret items and names each invalid one, the field and the reason, never a
  value. The server's log says the same with the warning `item left out of the listing`.

## Upgrade the server

**Free text.** New requests refuse more characters. A 0.27 or earlier CLI whose
working directory name holds a newly refused one gets a 400 on automatic GitHub
requests until the CLI is upgraded too.

Migration 0017 adds [native controllers](native-controller.md) with empty
authorization tables. The ordinary client requires no change. Stop new
controller launches, close outstanding generations and revoke the
controller before a downgrade. Verify queued audit entries have drained.
Restore the matched database and server backup using the normal recovery
procedure. A restored database predating a revocation can restore access,
so isolate it from clients and reapply any subsequent cuts before reopening.

**Scheduled GitHub reads.** Upgrade the broker and CLI before switching a
worker. No existing rule becomes a scheduled rule. Enroll separate read rules
and verify the repository IDs. Remove scheduled rules and let issued tokens
expire before rolling back to a broker that cannot distinguish these grants.

**Trusted devices.** Upgrade the broker and CLI for GitHub token reuse.
Either order works. Until both are upgraded, each device call mints a
new token. A broker restart clears the cache and preserves the hourly count.

**Repository transfer.** Set the checkout remote with
`git remote set-url origin https://github.com/caldrin-dev/warden.git`.
Request new repository grants under `caldrin-dev/warden`. Keep the
`github.com/pecheriere/warden/device` capability in existing policies.
It is a protocol identifier. The release signing key is unchanged.
The [Homebrew tap](https://github.com/caldrin-dev/homebrew-tap#existing-installations)
moved to Caldrin and supports existing local tap names.
See [release verification](verifying-releases.md) for
the image and attestation owner to use for each release.

**Multiple GitHub accounts.** This feature needs no database migration.
Upgrade the broker before adding a second `warden:github-app` item. Set
`owner` on the original item first, keeping both IDs unchanged. Check
`warden-server doctor`, add the other account's item, then check again and
test `warden list` in each checkout. Existing grants stay bound to their
original installation. Older brokers refuse multiple items and ignore an
explicit owner on a single item. Restore the previous item configuration
before downgrading.

For release Apps, follow the same order separately with
`warden:github-release-app`. Check which owners the existing App serves
before restricting it to one. Keep its App ID and repository signing keys
unchanged to preserve grants for repositories that stay with that owner.
A missing mapping disables releases for that owner. A malformed mapping
disables releases for all owners.

Schema migrations run at the first start of a new version, in order, so you can
move across several releases at once. They are **one-way**: an older warden
cannot open a database that a newer one has migrated. So before every upgrade:

1. Read the [changelog](../CHANGELOG.md) for every release you are moving across,
   for breaking changes and upgrade notes.
2. Back up warden's data, with warden stopped.

Then follow the steps for your setup, which include how to roll back:

- [Docker](deployment.md#upgrades)
- [systemd](deployment-systemd.md#9-upgrades-and-rollback)

Do not let an automatic updater upgrade warden, because it would migrate the
database without a backup.

## 1Password items and signing keys

From 0.28.0, warden refuses some vault contents that it may have served before:

- **Two vaults with the configured name** that the Connect token can see: every
  request is refused.
- **A commit signing key that is also a release signing key**, or a release
  signing key that cannot be read to tell: no commit signing grant is approved
  and nothing is signed.
- **An SSH Key release signing item whose own key differs from a `private_key`
  field added to it**: all release signing is refused, and commit signing with
  it.
- **A release App that is also an agents' App**, by its App id or its private key, or
  an agents' App item whose `app_id` or `private_key` cannot be read to tell: every release
  request and step is refused. Agents' tokens keep being issued from the agents' App, so
  it must come off the tag ruleset's bypass list. Before you upgrade, create a
  [second App](github-app.md#the-release-app) for releases, put it in the
  `warden:github-release-app` item, and make it the tag ruleset's only bypass
  actor in place of the agents' App. Open release grants end with the change of App.
- **A relay target whose `password` is only spaces**: the field counts as blank, so
  the target is refused unless it has a private key. The local backend refuses to start with such a
  `password_file`.
- **An item in a state that Connect does not document**: every request that
  reads items with its tag is refused.

Run the new version's `doctor` before you switch to it:

- **Docker:** stop warden, pin the new image in your Compose file and run
  `docker compose run --rm warden doctor`. The listener checks fail because
  warden is stopped, as under [Private files](#private-files).
- **systemd:** install the new binary next to the old one, and leave warden
  running, as `doctor` reads the unit's credentials. Run the
  [`warden_doctor` function](deployment-systemd.md#doctor) with its
  `/usr/local/bin/warden-server` replaced by the new binary's versioned path.

Read the `connect.vault`, `connect.items`, `ssh-ca`, `github-app`, `commit-signing`,
`release-signing` and `release-app` lines. `release-app` now also fails when a repository
has a signing key and no release App covers its owner: its releases were already refused. A check that could not run is not a pass, even though
`doctor` exits 0. The new `doctor` also reads
every API secret item, so it shows the invalid ones before the switch.

If warden refuses after the switch, fix the item or the vault name in 1Password:
the next request reads it. A vault renamed or replaced while warden is serving it
can take up to a minute to be noticed, or five while Connect cannot answer. This
change has no database migration. Other changes in the same release may have one, so
follow the usual rollback for your setup.

## Audit entries

After 0.27.0, `request_created` has an optional `by` field and `commit_signed`
a `committer` field. Existing entries are unchanged and still verify. A 0.27.0
or older broker refuses a log that holds either field, and does not start with
it: the first commit signed or grant renewed after the upgrade is enough. To
downgrade, restore the backup, audit log included, and keep the newer log
apart: it holds what happened since the backup.

## Directories of warden's files

warden checks more directories than 0.27.0 did, and **a host that only got a
warning, or none, may now refuse to start**. The directories are those of
`WARDEN_DB_PATH`, `WARDEN_AUDIT_PATH`, `WARDEN_AUDIENCE_PATH` and, with the relay on,
`WARDEN_RELAY_HOST_KEY_PATH`. The server does not start if one of them:

- belongs to a user other than warden's and root, even with mode 0755 or 0700; or
- can be written to by its group or by others. The database's own directory is still
  corrected when it is [clearly warden's](configuration.md#the-data-directory).

The documented Docker and systemd layouts keep every file in one directory of
warden's user with mode 0700, and need no change. Check a bind mount made without
`install -d -o 65532`, a server run as root on another user's directory, and an audit
log kept elsewhere. Before upgrading, look at the owner and mode of each directory
as warden sees them. To fix one, give it to warden's user with mode 0700. The error
names the directory, and `warden-server doctor` of the new version reports it.
If the owner shown inside the container is wrong or cannot be changed, as on some
shared mounts, use a named volume.

`WARDEN_GITHUB_REQUEST_ALL` now accepts only `1`, or nothing for off. Remove any other
value: it never turned the setting on.

## Trusted devices

Migration 0015 preserves existing logins and rules. The operator must
[enrol new names](trusted-devices.md) to enable device authentication.
Upgrade the broker first and use a matching CLI. Take the backup above
before starting. Downgrading requires restoring that backup.

## Remembered permissions

Migration 0016 adds a persistent GitHub permission limit to automatic rules.
The file feature is opt-in. Back up before upgrading. Restoring an older
database can restore earlier approvals, so check the file and active rules
before returning a restored broker to service.

Existing single-repository GitHub rules keep their scope. No new access is
enabled on upgrade. Check **Access** for active grants and remembered
permissions. Restore a matching database backup when rolling back, since
older brokers cannot read newer rule formats.

## Passkeys

Migration 0014 preserves enrolled passkeys and indexes existing requests for
History. On upgrade, the owner can create rules in the approval UI. See
[Automatic approvals](github-app.md#automatic-approvals).

The broker uses WebAuthn 0.6.2 with RustCrypto. Passkeys enrolled on 0.5.5
continue to work without re-enrollment or a database migration. Source builds
no longer require OpenSSL.

## Grant durations

All grant types now share a 1-minute to 365-day range. Approvers start from the
requested duration and can change it before using their passkey. Existing pending
requests and active grants keep their recorded durations. Upgrade the broker
before using new duration values from the CLI.

Remove `WARDEN_COMMIT_SIGNING_MAX_WINDOW` and `WARDEN_GITHUB_TOKEN_MAX_WINDOW` from
the server environment. They no longer control approval. The `max_window` field on
SSH targets and API secrets is optional and is retained in offers for older
clients. If you remove it from a local policy file, reseal the policy as you would
after any edit. Anyone who relied on a previous cap now chooses the intended
duration during approval, including for SSH certificates and sensitive GitHub grants.

## Fingerprints as words

From 0.10.0, the approval pages and `warden request` write a
fingerprint as five words, with the hex form beside them. They are the same 48
bits, so there is nothing to migrate, and you can upgrade the broker and the CLI in
either order:

| Broker | CLI | What you compare |
|---|---|---|
| New | New | The words, on both |
| New | 0.9.0 or older | The CLI prints hex: compare it with the hex under the words on the page |
| 0.9.0 or older | New | The page shows hex: compare it with the hex in brackets in the CLI's line |

Every pair agrees on the hex. The CLI's own check of what the broker answers
still compares hex, so no pair refuses a request because of this. The API, an agent
that computes a fingerprint itself, stored requests and the audit log are unchanged,
and requests made before the upgrade show their words too.

A script that reads the fingerprint from `warden request`'s stderr needs checking:
the line is now `fingerprint <words> (<hex>)`. Prefer the API's `fingerprint` field.

## GitHub tokens and the repository

After upgrading the CLI past 0.12.0, run `warden setup github` again on every machine
where an agent uses it. It sets `credential.https://github.com.useHttpPath` and
rewrites the `gh` wrapper to pass `gh`'s arguments to warden. Until then `warden
doctor` fails its `github.token` check, git sends warden no repository, and an old
wrapper does not pass `-R` to warden. A `gh` run outside a checkout needs `-R
owner/name`.

## Undoing the git setup of an older version

`warden setup git --undo` and `warden setup github --undo` also take out what 0.27 or older
wrote, also when this version's setup ran over it in between. Those versions did not record what
they replaced, so it cannot be put back:

- `warden setup git --undo` lists what it removed and says if commits are now unsigned. If you
  signed over SSH before warden, set `gpg.format`, `user.signingkey`, `commit.gpgsign` and
  `gpg.ssh.program` again. If the same file has another signer, such as a `gpg.program`, it leaves
  `gpg.format` and `commit.gpgsign`, as it cannot tell whether that was there before warden, and
  prints the commands that reset them: until then, commits fail where that signer cannot sign. It
  leaves `user.signingkey` as it is, unless this version's setup found the broker's own key there:
  then it removes it. If `gpg.ssh.program` was removed or replaced since the older setup, the rest is
  not recognised as warden's: undo leaves it and says that there is nothing to undo or, where this
  version's setup ran over it, that it was there before warden.
- `warden setup github --undo` may remove a `useHttpPath = true` that was yours, as it looks the
  same as warden's. Set `credential.https://github.com.helper` and
  `credential.https://github.com.useHttpPath` again if you had them.

## The permission is actions_variables, not variables (0.18.1)

0.18.0 named the sensitive permission for a repository's Actions variables `variables`. GitHub's
key is `actions_variables`, which an installation never reported as `variables`, so every request
for it was refused. 0.18.1 renames it, with no alias: it stays sensitive (extras only, named by
the agent, `15m`, `30m` or `1h`), and `variables` is an unknown name.

Upgrade in this order:

1. Let any active or pending `variables` grant or request end, or revoke it: the broker reads a
   stored grant strictly, and after the upgrade one that names `variables` makes that agent's
   GitHub token lookups and the grants page fail until it expires (at most `1h`). None could
   mint a token under 0.18.0, so revoking one loses nothing.
2. Remove `variables` from `extra_permissions` on the `warden:github-app` item, **before**
   upgrading the broker: 0.18.1 does not know the name, and an unknown name there turns off every
   GitHub token.
3. Upgrade the broker.
4. Add `actions_variables:read` or `actions_variables:write` to `extra_permissions`. The GitHub App
   must also hold the Variables permission: see [Permissions](github-app.md#permissions).

## The sensitive permission variables (0.18.0)

`variables` (a repository's Actions variables) was a sensitive GitHub permission from this
release, but GitHub's name for it is `actions_variables`: see
[the rename in 0.18.1](#the-permission-is-actions_variables-not-variables-0181). Otherwise it
was allowed in `extra_permissions` only, named by the agent, and granted for `15m`, `30m` or
`1h`. Upgrade the broker before adding it to `extra_permissions` on the `warden:github-app`
item: an older broker does not know the name, and an unknown name there turns off every GitHub
token. The GitHub App must also hold the Variables permission: see
[Permissions](github-app.md#permissions).

## Extra GitHub permissions only when named (0.17.0, breaking)

**A GitHub token now carries an extra permission only when the request names it.** Until
now, a mint that named no permissions got the grant's whole set, extras included. After
upgrading the broker, it gets the owner's current `default_permissions`, limited to what the
grant holds, and GitHub refuses whatever needs an extra. An agent that relied on its grant's
extras by default names them on the command that needs them:

```sh
WARDEN_GITHUB_PERMISSIONS=contents:write,workflows:write git push
token=$(warden github token --repo owner/name --permissions actions:write) && GH_TOKEN=$token gh run rerun …
```

The broker mints from the least privileged grant that holds what is named. A CLI older
than this release can still name permissions with `warden github token --permissions`,
but its `git-credential` cannot, so a push that changes a workflow needs this release's
CLI. A default the owner narrowed since a grant was approved now narrows that grant's plain
tokens; a widened default never widens them. Nothing is migrated.

Approving a GitHub grant now ends only the agent's grants on the same repositories with the
same extras; the others stay live and the approval page lists them under "Also live". Upgrade
the broker first. The CLI's token cache is now version 4 (`github-token.json`): an older
file is ignored and replaced. A plain token cached before the broker's upgrade, by an older
CLI or by this one against the older broker, may still carry the grant's extras until it
expires, within the hour. A GitHub request that was pending at the upgrade is not matched by
an identical one made after it, which waits beside it until the first is decided or
expires; approving both is harmless, as the second replaces the first.

## Extra GitHub permissions (0.16.0)

`warden request github --extra-permissions` and `warden github token --permissions` send
fields that a 0.15.0 or older broker refuses, so upgrade the broker first if agents will use
them. Requests and tokens without them work with either version. The owner allows extras with
`extra_permissions` on the `warden:github-app` item, and the GitHub App must hold each
permission itself: see [Permissions](github-app.md#permissions).

## GitHub token permissions

GitHub token grants now hold a set of permissions that the owner configures
(`default_permissions` on the `warden:github-app` item, see [Permissions](github-app.md#permissions)),
instead of a constant. With no field set, nothing changes: the set is `contents`, `issues` and
`pull_requests` write and `metadata` read.

- A new migration, `0013_github_permissions`, applies at startup. As with every migration,
  rolling back means restoring the backup together with the old version.
- **Grants that exist keep the four permissions** they were approved with. A renewal takes
  the default of that moment, and the owner sees it on the approval page.
- The approval page for a GitHub request now reads the App's installation once for each view,
  begin and finish: one more App key read and one more GitHub call each. A GitHub approval page
  opened before the upgrade must be reloaded.
- The `approved` audit entry has a new optional field, `permissions`, so an older
  `warden-server audit verify` refuses a log that holds one.
- The `permissions` of a `github_token_minted` entry is now what GitHub granted, in canonical
  order (sorted by name). It was the fixed four in a fixed order.
- A bad `default_permissions` or `extra_permissions` makes GitHub tokens unusable, and `doctor`
  names the field. A sensitive permission (`workflows`, `administration` and the like) is
  allowed in `extra_permissions` and refused in `default_permissions`.

## Repository-scoped GitHub grants

GitHub token grants now cover named repositories, and a token is minted for one repository.
**Upgrade the broker before the CLI.** A new CLI refuses a broker that does not report
`scoped_github_tokens` in `/v1/info`, and an old CLI is refused by a new broker (its mint
body is `{}`). At upgrade, every GitHub grant and pending GitHub request that names no
repository ends, each recorded as `github_unscoped_ended`: the agents ask again with
`warden request github <owner/name>...`, or let the first `git` or `gh` call ask. The
owner approves each again, with the repositories shown on the page. Run `warden setup
github` again on each agent machine, as [above](#github-tokens-and-the-repository) says
after upgrading the CLI past 0.12.0. The CLI's token cache is
now per repository (`github-token.json`, version 2): an older file is ignored and replaced.
An agent may now hold several GitHub grants, and approving one ends the agent's grants that
share a repository with it (now only those with the same extras: see
[above](#extra-github-permissions-only-when-named-0170-breaking)).

## GitHub token permissions and extras

`/v1/info` has a new flag, `github_token_permissions`, which a broker sets when a request may
name `extra_permissions` and a mint may name `permissions`. **Upgrade the broker before the
CLI**: a new CLI refuses `--extra-permissions` against a broker that does not report it. Grants
and requests that exist are unchanged. An agent with a request waiting for a repository now gets
a `409` when it asks for the same repositories with other extras; it cancels the first or waits.
`warden github token --permissions` needs the flag too. The CLI's token cache is now per
repository and permission set (`github-token.json`, version 3): a version 1 or 2 file is
ignored and replaced, and the next token is minted anew.

## The Claude Code plugin

Nothing changes for a Claude Code session until `warden setup claude` is run on its
machine, from this release's CLI or later: it installs the warden plugin, pinned to the
tag of that CLI's version, which runs `warden hook session-start` and `warden hook check`
([The Claude Code plugin](agent-usage.md#the-claude-code-plugin)). A `SessionStart` hook you
wrote yourself to run `warden prime --brief` can go once the plugin is installed, since the
plugin prints the same brief. The broker needs no change.

## The audit log's last entry

After 0.27.0, the database keeps the last entry of the audit log, and warden refuses a log
that was moved, emptied, cut or replaced: access stops, and the server does not start,
until the log is put back or you accept another one.

- Migration 0018 adds the table for it, empty. The first start, or the first `warden-server`
  command that writes to the log, verifies the log as before and stores its last entry. It
  cannot tell if the log was cut earlier, so run `warden-server audit verify` before the
  upgrade and compare the number of entries with your off-host copy.
- Migration 0019 adds a table, empty, that remembers when you were told that the log was
  refused, or could not be checked or written.
- Migration 0020 adds five columns that keep whether each release publish has its outcome on
  record, whether you are still to be told of it, and when that was tried. When the server starts, it tells you of a
  publish that a stop or a crash cut. Publishes from before the upgrade are not looked at: the
  older version did not keep their outcome. So do not
  stop it for the upgrade while a release is being published.
- If the audit log has a directory of its own, warden now checks that others cannot write to
  it after it opened and migrated the database, no longer before, so that it can tell you. A
  start that stops there has already migrated the database: correct the directory and start
  the new version again, or restore the backup to go back.
- If a tool such as `logrotate` handles `audit.jsonl`, turn that off before upgrading and
  [archive the log](deployment.md#archive-the-audit-log) with warden stopped. That now takes
  one more step, `warden-server audit accept`.
- To go back to an older version, restore the backup of the database made before the upgrade,
  as for any release with a migration. Keep the current audit log only if it has no
  `audit_log_accepted` entry and none of the new fields under
  [Audit entries](#audit-entries), which older versions cannot read.

## Private files

From 0.9.0, warden keeps its files private to its user, and corrects
their permissions when it starts. Most setups need do nothing, but check these:

- **A tool reading warden's data as another non-root user**, such as a backup job
  using group permissions, loses access. Run it as warden's user or as root. The
  `rsync -a` commands in the deployment guides run as root and keep the modes, so
  their copies stay private too.
- **A symbolic link in place of the database, the audit log or the audience** is
  refused. Point the setting at the file itself.
- **A file warden cannot correct**, because another user owns it or it is on a
  read-only mount, stops it at start with a message naming the file. Change it as
  its owner or as root.
- **A data directory others can write to** stops warden at start if warden cannot
  correct it. See [which directories it corrects](configuration.md#the-data-directory).

`warden-server doctor` reports these, and it changes nothing. Older versions have
no `doctor`, so run it on the new version. For Docker, stop warden, as the documented
Compose file gives it a fixed address that a second container cannot share, then
change the image pin in your Compose file to the new version and run
`docker compose run --rm warden doctor`, which pulls it. Read the result
with care, as warden is not running and has not started on the new version yet:

- The listener checks fail because nothing is listening. That is expected here.
- A loose mode also fails, even on a file the server would correct at start. Only
  the cases above stop the server.

Run it again with `docker compose exec` once warden is up.

## Proxies and HTTP/2

From 0.14.0, the broker's clients for 1Password Connect, the
notifiers and the health probe ignore `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and
`NO_PROXY`. A deployment that reached Connect or a notifier only through a proxy
needs a direct route before it upgrades. The listeners also serve HTTP/1.1 only:
Tailscale Serve and the CLI use it, but anything else that spoke HTTP/2 to them
directly (h2c) must change.

## Plain http URLs

From 0.9.0, warden refuses to start when `WARDEN_OP_CONNECT_URL`,
`WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL` or `WARDEN_NOTIFY_NTFY_URL` is plain
`http` to a host that is not clearly local or private. The error names the
variable.

Nothing changes for `https` URLs, for private and tailnet addresses such as
`http://172.31.251.11:8080`, or for names such as `http://connect:8080` and
`http://homeassistant.local:8123`. A plain `http` URL with a `.ts.net` name is
refused: use `https`, as the documented setups do, or a tailnet address. See the
[full list](configuration.md#plain-http). `warden-server doctor` shows what a
setup uses, in its `plain-http` check, so run it on the new version before
switching over.

If yours is refused, change the URL to `https`, or to a tailnet address. If that
path really is safe, keep the URL and list the variable in
`WARDEN_ALLOW_PLAIN_HTTP`. warden then warns about it at every start.

## Upgrade the CLI

Install the new version as in [Agent usage](agent-usage.md#one-time-setup).
Upgrade the server before the agents' CLIs when a release says so.

On a machine with the Claude Code plugin, run `warden setup claude` again after the
upgrade. It points the marketplace at the new version's tag and updates the plugin, so the
plugin stays at the CLI's version. If `claude` is not on the `PATH`, the command only prints
the `/plugin` commands to type in a session, which repoint the marketplace but do not update
an installed plugin: run `claude plugin update warden@warden --scope user` once `claude` is
available.
