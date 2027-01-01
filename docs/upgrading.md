# Upgrading

**Crossing the PostgreSQL boundary requires an offline migration.** Follow
[the migration procedure](postgres.md) before launching this broker.
The SQLite backup and rollback instructions below apply only to earlier
versions. After the new broker writes, going back means restoring the backup of
PostgreSQL, with the private volume that versions up to 0.35.0 keep beside it.
Never restart an older broker against stale grants.

**Only the latest release gets fixes, including security fixes.** warden does
not maintain older versions: the way to get a fix is to upgrade. See the
[security policy](../SECURITY.md).

warden uses [Semantic Versioning](https://semver.org/). Before 1.0, a release can
include breaking changes. To hear about new releases, watch the repository on
GitHub and choose **Custom**, then **Releases**.

## Upgrading from 0.48.0

No migration is needed. [A launch to AWS](aws.md#use-the-aws-cli) needs both the broker and the CLI on the launch host to be
newer than 0.48.0: otherwise it is refused and nothing is sent. An older launcher refuses the tool's connection itself, with
`unauthorized tunnel`, and the call never reaches the broker. Upgrade the broker first.

[Calls to S3](aws.md#s3) through the AWS CLI, and [asking ahead](aws.md#ask-for-calls-ahead) with `warden check aws` and
`warden request aws`, need the same: a broker and a CLI newer than 0.48.0.

## Upgrading from 0.47.1

No database migration is needed. Upgrade the broker first, then the CLI
on the launch host to use `warden launch` with `nomad worker`.
Existing `read_nodes` permissions do not grant the new worker view.

Check the new broker before saving a rule for `read_node_status` or
AWS launch calls. An older broker can fail to start if it encounters
a rule it cannot read. The new broker puts such rules in review and
asks the owner about calls they would have covered.

## Upgrading from 0.47.0

No migration is needed. Upgrade the CLI on the launch host for the Wrangler
approval fix. The broker update also fixes the duplicate rule prompt.

## Upgrading from 0.46.0

**Stop the broker for [migration 0029](postgres.md#migration-0029).** The state version changes from 19 to 20.
The migration keeps all existing requests and reservations. **0.46.0 and earlier refuse version 20.**
Going back requires the backup made before the change.

From 0.37.0 through 0.45.0, follow the earlier upgrade steps first and apply 0029 after 0028 in the same stop,
before starting the new broker. The instructions for 0.36.0 and earlier already include 0029 and its grant.

Use the shell setup in [Upgrading from 0.36.0](#upgrading-from-0360), up to the list of migrations.
Check that `broker_identity` shows `19|`. [Verify the release](verifying-releases.md) and stage the new image
or binary. Get the file from that same tag.

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0029_request_limits.sql"
```

1. Let launches and calls finish. Stop the broker, check the audit log and back up the database and settings
   as in steps 1 and 2 of [Upgrading from 0.36.0](#upgrading-from-0360). Wait for `the backup is complete`.
2. As schema owner, apply the migration and grant the service role read access in one transaction.

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0029_request_limits.sql \
  -c "GRANT SELECT ON request_limits TO \"$runtime\""
psql -XAt -c "SELECT version FROM $schema.broker_identity"
```

The last command must print `20`. The migration waits five seconds for a broker that just lost its database
connection. If a broker still holds the lease, stop it and retry. If the version stays at `19`, the transaction
has not committed and you can restart 0.46.0. If already applied, verify the grant and keep the existing row.

3. Review the [request limits](configuration.md#request-limits). An explicit `WARDEN_REQUEST_MAX_PENDING_PER_AGENT`
   overrides `max_pending`. Explicit `WARDEN_REQUEST_MAX_NEW_PER_AGENT` and `WARDEN_REQUEST_LIMIT_WINDOW_SECS`
   override the corresponding fields for both ordinary requests and automatic GitHub token checks. To manage them
   in PostgreSQL, copy any custom values to the row, then remove those settings from the broker environment.
   **Check partial overrides.** Setting only the count to 10 now allows 10 requests per minute instead
   of 10 per ten minutes. To keep the old rate, set both the count and the window. Doctor shows the
   effective values and names the environment variables that take precedence.
4. Pin the new release and start with traffic closed. Check the broker, audit log and doctor as in steps 4 and 5
   of [Upgrading from 0.36.0](#upgrading-from-0360). Reopen traffic only after the checks pass.

**Rollback after version 20** requires [restoring the backup](#going-back-to-0360) with the old settings and
0.46.0. Verify that the restored state version is `19`. Restoring loses changes since the backup. Reconcile
revocations and any outstanding access before reopening traffic.

## Upgrading from 0.45.0

These steps reach 0.46.0. For a later release, continue with [Upgrading from 0.46.0](#upgrading-from-0460)
after step 3, before starting the new broker.

**0.46.0 needs the migrations [0027](postgres.md#migration-0027) and [0028](postgres.md#migration-0028),
applied while the broker is stopped.** Without them the new broker does not start, and says so. They delete nothing, and
change the state version from 17 to 19. **0.45.0 and earlier then refuse the database**, so the way back is the backup
that you make in step 2. From 0.37.0 to 0.44.0, follow the steps for your version below first, then these. Or do it in
one stop: apply 0027 and 0028 after 0026, before you start the new broker. From 0.36.0 or earlier, follow the steps for
your version below instead: they apply these migrations too.

**Upgrade the broker before the CLIs.** The new broker accepts `warden launch` with [launch protocol
3](agent-protocol.md#launch-routes), in which the launch has a credential of its own and goes on without the agent's
key. The CLIs of earlier releases speak the protocols 1 and 2, and work with it as before. A CLI that speaks protocol 3
cannot launch with a broker of 0.45.0 or earlier.

**If your catalog has an entry of the kind `warden:aws` or `warden:aws-target`, the new broker does not start until you
replace the catalog**, which steps 1, 4 and 5 do. warden now [logs in to AWS with its own issuer](aws.md) and no longer
uses an access key, and a target needs the new field `regions`. With such an entry, upgrade to 0.45.0 first, whatever
version you run, and start it: step 1 needs it running.

Let running `warden launch` commands and the calls of your trusted apps end first: an operation in progress is
cut off, and may have been carried out.

Work in the shell that [Upgrading from 0.36.0](#upgrading-from-0360) sets up, with the same variables and
functions, up to its list of migrations, which you do not need. There, `broker_identity` must show `17|`
instead of `2|`, and read the version that you run for 0.36.0. [Verify the new image](verifying-releases.md) and
pull it, or with systemd [install the new binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old
one without moving the link. Get the migrations at the tag of the new release, before you stop anything:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0027_dedupe_key_index.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0028_agent_launch_credentials.sql"
```

**1. Only with AWS entries: prepare, with 0.45.0.** Run each `stage-catalog` command as the schema owner, with the
settings of Connect, as for every change of the catalog.

1. **The issuer.** If the catalog has no `warden:issuer` entry, make [the item](1password-items.md#issuer) and add it with
   0.45.0: stop the broker and preview the change, which changes nothing and prints the new revision:

   ```sh
   warden-server stage-catalog --from FILE --extend OLD_DIGEST
   ```

   Then commit it:

   ```sh
   warden-server stage-catalog --from FILE --extend OLD_DIGEST --commit
   ```

   Set `WARDEN_CATALOG_REVISION` to the revision that it prints, which must be the one of the preview, and start
   0.45.0 again, as [Adding to a pinned catalog](postgres.md#adding-to-a-pinned-catalog) says. Do not leave it for
   step 4: AWS must be able to read the issuer's files before then, and `issuer files` writes them only for an issuer
   in the approved catalog. If `--extend` refuses because the catalog has a Tailscale target and no issuer, use
   `--replace` with 0.45.0, which needs what is in force to be ended, as below.
2. **Its files.** Run `warden-server issuer files <dir>` and [publish them](deployment.md#publish-the-issuers-files).
   `warden-server doctor` must pass `issuer.files`.
3. **The AWS account.** Add the [identity provider](aws.md#1-the-identity-provider). Add the statement of [the new trust
   policy](aws.md#2-the-role) to the trust policy of each role, **beside the statement for the IAM user**, with which
   0.45.0 still logs in.
4. **The new catalog.** Export the catalog with 0.45.0: `warden-server stage-catalog --verify DIGEST --export FILE`, where
   `DIGEST` is your `WARDEN_CATALOG_REVISION`. The new version cannot: it refuses the old entries. In a copy,
   remove the `warden:aws` entry and add `regions` to the `policy` of each `warden:aws-target` entry, such as
   `"regions": "eu-west-1"`. Put the `region` of the `warden:aws` entry first: that is the one that native controllers
   call. Set the same field in the 1Password item of the target.
5. **What is in force.** `--replace` refuses while anything is, for any target. Close traffic. Revoke every grant, deny every
   pending request, pause or remove every automatic rule, and let the requests of native controllers end, within 5
   minutes. The only way to end a device's read access is `warden-server agent revoke DEVICE`, which ends all that the
   device has, and its name cannot be used again. Then ask the database:

   ```sh
   psql -XAtq -c "SET search_path TO $schema" -c "SELECT
     (SELECT count(*) FROM grants WHERE revoked_at IS NULL AND not_after > extract(epoch FROM now())),
     (SELECT count(*) FROM requests WHERE status = 'pending'),
     (SELECT count(*) FROM automatic_rules WHERE state = 'enabled'),
     (SELECT count(*) FROM native_requests WHERE state IN ('pending', 'approved')),
     (SELECT count(*) FROM device_reads d JOIN agents a ON a.name = d.agent WHERE a.revoked_at IS NULL)"
   ```

   *Check:* it prints `0|0|0|0|0`: grants, requests, rules, requests of native controllers, and devices' reads.

**2. Stop the broker, check the log and back up**, as in steps 1 and 2 of [Upgrading from
0.36.0](#upgrading-from-0360). Go on only after `the backup is complete`. With AWS entries, ask the database again as in
step 1. If it does not print `0|0|0|0|0`, start 0.45.0 again and end the rest: after step 3 it does not start any more.

**3. Apply the migrations**, once, as the schema owner. The service role needs no new grant:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0027_dedupe_key_index.sql -f 0028_agent_launch_credentials.sql
```

*Check:* it prints `DO` for each migration, and `psql -XAt -c "SELECT version FROM $schema.broker_identity"` prints
`19`. Each migration first waits 5 seconds, so that a broker that just lost its connection has ended.

*If it fails:* both are applied, or neither is, also when it is interrupted, so nothing has changed while the version is
`17`. Do what the error says and run it again, or start the release that you ran again:

- `a broker … is running`: it has not stopped yet, or something started it again. A run of this migration that was
  just cut off gives the same error for a few seconds, until the server has ended its session.
- `canceling statement due to lock timeout`: another session uses a table. Close that session.
- `put the state schema … first`: `schema` is not set, or not to this installation's.
- `lacks migration 0026`: this is a database of 0.44.0 or earlier. Follow the steps for that version first.
- `already applied`: if the version is `19`, it is done. If it is `18`, run the command again with 0028 alone. Then go
  on with step 4.

**4. Pin the new release**, and for Nomad set `image` to it in your shell too, or with systemd [move the
link](deployment-systemd.md#9-upgrades-and-rollback). Change no other setting. **With AWS entries, now replace the
catalog**, with the new version, before you start it. `FILE` is the changed copy of step 1:

```sh
warden-server stage-catalog --from FILE --replace OLD_DIGEST
```

This is a preview: it changes nothing and prints the new revision. Run it again with `--commit`, and set
`WARDEN_CATALOG_REVISION` to the revision that it prints, which must be the same.

*If it fails*, the catalog has not changed:

- `the catalog cannot be used: …` says what is wrong, with the item and the field where warden can name them. Correct
  it in `FILE` or in 1Password and run it again.
- `catalog change refused or interrupted` most often says that something is still in force: ask the database as in step
  1.
- `the catalog in the database has another revision than the one given`: `OLD_DIGEST` is not your
  `WARDEN_CATALOG_REVISION`, or the change was made already.

**5. Start it with traffic closed**, then check it as in step 5 of [Upgrading from
0.36.0](#upgrading-from-0360) before you open traffic. Upgrade the CLIs after the broker.

With AWS entries, `aws.login` must pass for each target, and `connect.items` fails until the old key is gone. **Then delete
the old access key. It works until you do:**

- **delete the IAM user in AWS**, and its statement in the trust policy of each role;
- **delete the item tagged `warden:aws` in 1Password**.

Run `warden-server doctor` once more: `connect.items` must pass. It names every such item that is left in the vault. It
cannot see the IAM user.

### Going back to 0.45.0

While step 3 of the upgrade has not changed the version, start 0.45.0 again: nothing has changed. After that, 0.45.0 and
earlier say that the database `belongs to another deployment or a later version of warden`, and change nothing. The
way back is the backup of step 2, in a **new database**: follow [Going back to 0.36.0](#going-back-to-0360) with it,
and read 0.45.0 for 0.36.0 there. In its step 2, the restored database prints `17`. **You lose what happened since the
backup**, as that section says. With AWS entries, 0.45.0 starts only while the item tagged `warden:aws` exists.
Downgrade the CLIs first if they speak launch protocol 3. If you came from 0.44.0 or earlier in the same stop, follow
the way back in the steps for that version instead.

### Launches across 0.45.0 and 0.46.0

The new broker serves `warden launch` of 0.45.0 as before: the calls for Nomad, Tailscale and Cloudflare are written and
hashed as they were. `warden launch` of the new release needs a broker of the new release: with an older one it stops at
registration and says to upgrade the broker first.

## Upgrading from 0.44.0

**0.45.0 needs the migrations [0025](postgres.md#migration-0025) and [0026](postgres.md#migration-0026),
applied while the broker is stopped.** Without them the new broker does not start, and says so. They delete nothing, and
change the state version from 15 to 17. **0.44.0 and earlier then refuse the database**, so the way back is the backup that you make
in step 1. From 0.43.0, follow these steps too: 0.44.0 has no migration, so there is nothing to do in between. Read
what [Upgrading from 0.43.0](#upgrading-from-0430) says about releases that are asked for ahead. From 0.37.0 to
0.42.0, follow the steps for your version below first, then these. Or do it in one stop: apply 0025 and
0026 after 0024, with their grant, before you start the new broker. From 0.36.0 or earlier, follow the steps for your version below
instead: they apply these migrations too.

These steps are for 0.45.0. For a later release, go on with [Upgrading from 0.45.0](#upgrading-from-0450) in the
same stop, before you start the new broker.

**Update each launcher before the broker, or in the same stop**: build it with the `warden-broker-proto` crate of the
new release, which also reads every answer of 0.44.0 and 0.43.0. The answers of `POST /v1/launch/status`, `/v1/launch/cancel` and
`/v1/launch/abandon`, which is new for launchers, can now have `pass`, which says [what the approval of a call whose command stopped waiting
covers](launchers.md#when-the-command-stops-waiting). The crate refuses fields that it does not know, so with 0.44.0 or
earlier such an answer fails to parse, with ``unknown field `pass`, expected one of `status`, `request`, `rule`, `ended`,
`use_before` ``. The broker sends the field only for a call that you approved once and whose command left before the call
was sent, also when the launcher only stopped asking for two minutes. Every other answer is as before. The failure sends
nothing and approves nothing: the launcher only does not learn that this call is over. 0.44.0 and earlier refuse
`abandon` of a launcher with `403`; ignore that until the broker is updated.

**An app that you already trust in both roles can, from this upgrade on, [stop warden
notifying you](approver-devices.md#who-notifies-the-owner) of its own launches' calls**, without a new approval, and no
page told you so when you approved it. To see which apps hold both roles, open **Manage apps** on
[**Access**](trusted-apps.md#seeing-and-removing-apps). Removing one of the two roles ends it.

Let running `warden launch` commands and the calls of your trusted apps end first: an operation in progress is
cut off, and may have been carried out.

Work in the shell that [Upgrading from 0.36.0](#upgrading-from-0360) sets up, with the same variables and
functions, up to its list of migrations, which you do not need. There, `broker_identity` must show `15|`
instead of `2|`, and read the version that you run for 0.36.0. [Verify the new image](verifying-releases.md) and
pull it, or with systemd [install the new binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old
one without moving the link. Get both migrations at the tag of the new release, before you stop anything:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0025_left_calls.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0026_launch_asks.sql"
```

**1. Stop the broker, check the log and back up**, as in steps 1 and 2 of [Upgrading from
0.36.0](#upgrading-from-0360). Go on only after `the backup is complete`.

**2. Apply the migrations**, once, in this order, as the schema owner, and let the service role use the new tables:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0025_left_calls.sql -f 0026_launch_asks.sql \
  -c "GRANT SELECT, INSERT, UPDATE ON launch_passes, launch_asks TO \"$runtime\""
```

*Check:* it prints `DO` twice and ends with `GRANT`, and `psql -XAt -c "SELECT version FROM
$schema.broker_identity"` prints `17`. Each migration first waits 5 seconds, so that a broker that just lost its connection has ended.

*If it fails:* both are applied, or none is, also when it is interrupted, so nothing has changed while the
version is `15`. Do what the error says and run it again, or start the release that you ran again:

- `a broker … is running`: it has not stopped yet, or something started it again. A run of these migrations that was
  just cut off gives the same error for a few seconds, until the server has ended its session.
- `canceling statement due to lock timeout`: another session uses a table. Close that session.
- `put the state schema … first`: `schema` is not set, or not to this installation's.
- `lacks migration 0023`: this is a database of 0.42.0 or earlier. Follow the steps for that version first.
- `migration 0025 … already applied`: if the version is `16`, run the command again without `-f 0025_left_calls.sql`.
  If it is `17`, run it without both files, for the grant. Then go on with step 3.

**3. Pin the new release**, and for Nomad set `image` to it in your shell too, or with systemd [move the
link](deployment-systemd.md#9-upgrades-and-rollback). **Start it with traffic closed**, then check it as in step 5
of [Upgrading from 0.36.0](#upgrading-from-0360) before you open traffic. Change no other setting. Upgrade the
CLIs after the broker.

### Going back to 0.44.0

While step 2 of the upgrade has not succeeded, start 0.44.0 again: nothing has changed. After that, 0.44.0 and
earlier say that the database `belongs to another deployment or a later version of warden`, and change nothing. The
way back is the backup of step 1, in a **new database**: follow [Going back to 0.36.0](#going-back-to-0360) with it,
and read 0.44.0 for 0.36.0 there. In its step 2, the restored database prints `15`. **You lose what happened since the
backup**, as that section says, approvals that wait for a retry included. If you came from 0.43.0, read 0.43.0 for
0.44.0 here.

## Upgrading from 0.43.0

There is no migration: the state version stays 15. Let active operations finish. Back up the database and
configuration, replace the broker, run `warden-server doctor` and `warden-server audit verify`, then upgrade
the CLIs.

An agent can now ask for [the next releases of a repository](agent-protocol.md#post-v1requests) ahead.
Nothing is allowed until you approve such a request with your passkey. A CLI of 0.43.0 or earlier is not
shown these requests among its pending ones. Your rule approves its ordinary release requests all the same.

### Going back to 0.43.0

As long as no agent has asked for releases ahead, start 0.43.0 again. **It cannot read such a request, nor
the rule that approving one saves**, and a rule that it cannot read keeps the server from starting. Removing
the rule first is not enough, because History keeps the request, approved or not. So once an agent asked for
one, the way back is a backup made before the first such request, in a **new database**: follow [Going back to
0.36.0](#going-back-to-0360) with it, and read 0.43.0 for 0.36.0 there. In its step 2, the restored database
prints `15`. **You lose what happened since the backup**, as that section says. Keep the backup of this
upgrade, or make one before the first such request.

## Upgrading from 0.42.0

Start with state version 14. Follow the [upgrade from 0.41.0](#upgrading-from-0410)
with these changes. Skip migration 0022, which is already installed. Download and
apply 0023 and 0024 and grant the runtime role access to the cleanup table. Check
that the state version is 15 before starting the new broker. Migration 0023 waits
five seconds. A failed transaction leaves version 14 in place. To roll back after
the migration commits, restore the stopped backup before starting 0.42.0.

These steps are for 0.43.0 and 0.44.0. For a later release, go on with [Upgrading from
0.44.0](#upgrading-from-0440) in the same stop, before you start the new broker.

## Upgrading from 0.41.0

**Stop the broker before applying [migration 0022](postgres.md#migration-0022) and migration 0023.**
They raise the state version from 13 to 15 without deleting data. Migration 0024 updates the Connect
catalog where present. **0.42.0, 0.41.0 and 0.40.0 then refuse the database**, so the way back is the backup that you
make before. From 0.40.0, which has the same state version as 0.41.0, [review the launcher
permissions](#upgrading-from-0400) and follow these steps. From 0.37.0 to 0.39.0, follow the steps for your
version below first, then these. To combine the upgrades, apply 0022 through 0024 after 0021 and grant
the service role access to the new table before starting the broker.
From 0.36.0 or earlier, follow the steps for your version below instead: they apply this migration too.

Let running `warden launch` commands and the calls of your trusted apps end first: an operation in progress is
cut off, and may have been carried out.

Work in the shell that [Upgrading from 0.36.0](#upgrading-from-0360) sets up, with the same variables and
functions, up to its list of migrations, which you do not need. There, `broker_identity` must show `13|`
instead of `2|`, and read the version that you run for 0.36.0. [Verify the new image](verifying-releases.md) and
pull it, or with systemd [install the new binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old
one without moving the link. Get the migrations at the new release tag, before you stop anything:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0022_launcher_rules.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0023_cloudflare_tokens.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0024_cloudflare_catalog.sql"
```

**1. Stop the broker, check the log and back up**, as in steps 1 and 2 of [Upgrading from
0.36.0](#upgrading-from-0360). Go on only after `the backup is complete`.

**2. Apply all three in order as schema owner.** If the Connect catalog has a separate owner, have that
owner apply 0024 separately and omit its file from the state transaction.

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0022_launcher_rules.sql \
  -f 0023_cloudflare_tokens.sql -f 0024_cloudflare_catalog.sql \
  -c "GRANT SELECT, INSERT, UPDATE, DELETE ON cloudflare_tokens TO \"$runtime\""
```

*Check:* it ends with `GRANT`, and `psql -XAt -c "SELECT version FROM $schema.broker_identity"` prints `15`. The
two state migrations each wait 5 seconds so a broker that just lost its connection has ended.

*If it fails:* it is applied whole or not at all, also when it is interrupted, so nothing has changed while the
version is `13`. Do what the error says and run it again, or start the release that you ran again:

- `a broker … is running`: it has not stopped yet, or something started it again. A run of this migration that was
  just cut off gives the same error for a few seconds, until the server has ended its session.
- `canceling statement due to lock timeout`: another session uses a table. Close that session.
- `put the state schema … first`: `schema` is not set, or not to this installation's.
- `lacks migration 0021`: this is a database of 0.39.0 or earlier. Follow the steps for that version first.
- `already applied`: check the state version and service grants before going on with step 3.

**3. Pin the new release**, and for Nomad set `image` to it in your shell too, or with systemd [move the
link](deployment-systemd.md#9-upgrades-and-rollback). **Start it with traffic closed**, then check it as in step 5
of [Upgrading from 0.36.0](#upgrading-from-0360) before you open traffic. Change no other setting. Upgrade the
CLIs after the broker.

### Going back to 0.41.0

While step 2 of the upgrade has not succeeded, start the release that you ran again: nothing has changed. After
that, 0.41.0 and 0.40.0 say that the database `belongs to another deployment or a later version of warden`, and
change nothing. They cannot read a rule for the calls of an app. The way back is the backup of step 1, in a **new
database**: follow [Going back to 0.36.0](#going-back-to-0360) with it, and read the version that you ran for
0.36.0 there. In its step 2, the restored database prints `13`. **You lose what happened since the backup**, as
that section says, the rules that you saved for apps included. In its step 6, you do not have to put the CLI back to
0.41.0 if you still use the 0.42.0 CLI. Replace the 0.44.0 CLI when rolling back.

## Upgrading from 0.40.0

0.41.0 uses the same PostgreSQL state version, 13. Review [enrolled
projects](launchers.md#reading-it-back) before switching. A launcher can now
ask to use a project's API, SSH and commit signing entries. Each request
needs approval. A signature can be used in any repository, and an SSH
command may continue after the connection closes.

Let active operations finish. Back up the database and configuration, replace
the broker, run `warden-server doctor` and `warden-server audit verify`, then
upgrade the CLIs. Check [connection limits](postgres.md#isolation-and-provisioning)
if diagnostics time out. Keep the backup until verification is complete.

## Upgrading from 0.39.0

**0.40.0 needs [migration 0021](postgres.md#migration-0021), applied while the broker is
stopped.** Without it the new broker does not start, and says so. It deletes nothing, and changes the
state version from 12 to 13. **0.39.0 then refuses the database**, so the way back is the backup that you
make before. **0.40.0 also lets a trusted app with the role `launcher` get access:** the call that you
approve for it is [sent once](launchers.md#using-a-call). Check [what each one may ask
for](launchers.md#reading-it-back). From 0.37.0 or 0.38.0, follow the steps for your version below to 0.39.0 first, then these. Or do it in
one stop: apply 0021 after 0020, before you start the new broker. From 0.36.0 or earlier, follow the steps for your
version below instead: they apply this migration too.

Let running `warden launch` commands end first: an operation in progress is cut off, and may have
been carried out.

Work in the shell that [Upgrading from 0.36.0](#upgrading-from-0360) sets up, with the same variables
and functions, `runtime` included. There, `broker_identity` must show `12|` instead of `2|`, and read
0.39.0 for 0.36.0. [Verify the new image](verifying-releases.md) and pull it, or with systemd [install the
new binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old one without moving the link. Stop the
broker and back up, as in steps 1 and 2 there. Review [the new launcher
permissions](#upgrading-from-0400). Get the migration at the tag of 0.49.0, where it is the same file as in 0.40.0:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0021_launch_call_uses.sql"
```

Apply it, once, as the schema owner, with the grant that [the documents of 0.39.0
lacked](#if-you-already-run-0390). If the service role has that grant, giving it again changes nothing:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0021_launch_call_uses.sql \
  -c "GRANT UPDATE (is_open) ON $schema.proxy_launches TO \"$runtime\""
```

*Check:* it ends with `GRANT`, and `psql -XAt -c "SELECT version FROM $schema.broker_identity"` prints
`13`. The migration first waits 5 seconds, so that a broker that just lost its connection has ended. To go to
0.44.0 in the same stop, go on with step 2 of [Upgrading from 0.41.0](#upgrading-from-0410): 0.44.0 does not start
before that. Otherwise pin 0.41.0, or with systemd move the link, start it, and upgrade the CLIs after the broker.

*If it fails:* nothing has changed while the version is `12`. The errors are those of [Upgrading from
0.38.0](#upgrading-from-0380). `migration 0021 … already applied` says that it is done.

To go back to 0.39.0 after that, follow [Going back to 0.36.0](#going-back-to-0360) with the backup, and read
0.39.0 for 0.36.0 there. In its step 2, the restored database prints `12`. **You lose what happened since the
backup.**

## Upgrading from 0.38.0

**0.39.0 needs migrations [0012](postgres.md#migration-0012),
[0013](postgres.md#migration-0013), [0014](postgres.md#migration-0014),
[0015](postgres.md#migration-0015), [0016](postgres.md#migration-0016),
[0017](postgres.md#migration-0017), [0018](postgres.md#migration-0018),
[0019](postgres.md#migration-0019) and [0020](postgres.md#migration-0020), applied while the broker is
stopped.** Without all nine the new
broker does not start, and says so. They delete nothing. 0012 lets the records of operations say that a
call was never sent, 0013 lets the policy catalog hold [warden's own
issuer](1password-items.md#issuer), 0014 adds two tables for the [apps that you
trust](trusted-apps.md), 0015 one for the identities of [calls to
Tailscale](proxy-operation.md#tailscale-calls), 0016 one for your [approver
devices](approver-devices.md), 0017 lets an approval name one of those devices, 0018 lets the database
hold [what a launcher may ask for](trusted-apps.md#what-a-launcher-may-ask-for), 0019 lets it hold the
launches of such an app, and 0020 lets a request be a call of such an app. All but 0013 change the state
version, from 4 to 12 together. **0.38.0 then refuses the database**, so the way back is the backup that you make in step 1. From 0.37.0, follow [its
steps](#upgrading-from-0370) to 0.38.0 first, then these. Or do it in one stop: after 0011, run step 2
below, which applies 0012 to 0020 and lets the service role use the new tables, before you start the
new broker. The way back is then [that to 0.37.0](#going-back-to-0370). From
0.36.0 or earlier, follow the steps for your version below instead: they apply these migrations too.

0020 writes the table of requests again, so the broker stays stopped for longer the more requests are stored:
see [what it takes](postgres.md#migration-0020). There is nothing else to do for it by hand.

An agent or a device must not have the name of an app, and an app not that of an agent. Nothing has to be
renamed: no app is trusted yet.

Let running `warden launch` commands end first: an operation in progress is cut off, and may have
been carried out.

Work in the shell that [Upgrading from 0.36.0](#upgrading-from-0360) sets up, with the same variables
and functions, `runtime` included. There, `broker_identity` must show `4|` instead of `2|`, and read
0.38.0 for 0.36.0. [Verify the new image](verifying-releases.md) and pull it, or with systemd [install the
new binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old one without moving the link. Get
the nine migrations at the tag of the release that you are upgrading to, 0.39.0 or later, as the files are the
same in each:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0012_operation_not_sent.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0013_federation_kinds.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0014_approvers.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0015_tailscale_children.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0016_approver_devices.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0017_approvals_by_device.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0018_launcher_enrolment.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0019_app_launches.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0020_launch_calls.sql"
```

**1. Stop the broker and back up**, as in steps 1 and 2 of [Upgrading from
0.36.0](#upgrading-from-0360).

**2. Apply the migrations**, once, as the schema owner, and let the service role use the new tables:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0012_operation_not_sent.sql -f 0013_federation_kinds.sql \
  -f 0014_approvers.sql -f 0015_tailscale_children.sql \
  -f 0016_approver_devices.sql -f 0017_approvals_by_device.sql \
  -f 0018_launcher_enrolment.sql -f 0019_app_launches.sql -f 0020_launch_calls.sql \
  -c "GRANT SELECT, INSERT, UPDATE ON trusted_apps, trusted_app_roles, tailscale_children, approver_devices TO \"$runtime\"" \
  -c "GRANT UPDATE (is_open) ON proxy_launches TO \"$runtime\""
```

*Check:* it ends with `GRANT`, and `psql -XAt -c "SELECT version FROM $schema.broker_identity"` prints
`12`. Each migration but 0013 first waits 5 seconds, so that a broker that just lost its connection has
ended.

*If it fails:* all nine are applied, or none is, so while the version is `4`, nothing has changed. Do what
the error says and run it again, or start 0.38.0 again:

- `a broker … is running`: it has not stopped yet, or something started it again.
- `canceling statement due to lock timeout`: another session uses a table. Close that session.
- `put the state schema … first`: `schema` is not set, or not to this installation's.
- `role … does not exist`: `runtime` is not the service role.
- `lacks migration 0011`: this is a database of 0.37.0. Follow the steps for that version.
- `migration 0012 … already applied`: if the version is `5`, run the command again without
  `-f 0012_operation_not_sent.sql`. If it is `6`, 0014 is applied too: leave out both files. If it is `7`,
  so is 0015: leave out that one too. If it is `8`, so is 0016: leave out that
  one as well. If it is `9`, so is 0017: leave out that one too. If it is `10`, so is 0018: leave
  out that one too. If it is `11`, so is 0019: leave out that one too. If it is `12`, so is 0020: run the
  command again with `-f 0013_federation_kinds.sql` as its only file, which changes nothing if that one is
  applied.

**3. Pin 0.39.0**, or with systemd [move the
link](deployment-systemd.md#9-upgrades-and-rollback), **and start it**, then check it as in step 5 of
[Upgrading from 0.36.0](#upgrading-from-0360). Change no other setting. Upgrade the CLIs after the broker.

**To use the issuer or Tailscale**, add their entries to the catalog afterwards with `stage-catalog
--extend`, while the broker is stopped: see [Adding to a pinned
catalog](postgres.md#adding-to-a-pinned-catalog). Your grants, rules and pending requests stay. It takes the new
release and migration 0013, and gives a new `WARDEN_CATALOG_REVISION`. Add the issuer first, or both at once.

Before you commit, back up again: set `backup` to a new directory and repeat step 2 of [Upgrading from
0.36.0](#upgrading-from-0360). Replacing the catalog to take the new entries out again is refused while
grants or rules are in force, so this second backup is the way back that keeps the migrations.

### If you already run 0.39.0

The steps and the grants in the release 0.39.0 lacked the last `GRANT` of step 2. Run it on every database
that was upgraded or made with them: `warden-server doctor` fails `audit.access` until you do.

The broker itself is affected only if you trust an app with the role `launcher`. Without the grant it ends no
launch of such an app. Each launch stays open, also after its lease is over, so waiting does not help:

- Once an app has registered a launch, you can remove neither the app nor its role `launcher`.
- After that role ran out, you cannot give it to the app again.
- After 512 launches the app can register no more. The broker tells it to try again in a minute, which does not
  help.

As the schema owner, set the `PG` variables, `runtime`, `deployment` and `schema` as in [Upgrading from
0.36.0](#upgrading-from-0360). You need neither `backup` nor the broker's functions. There,
`psql -XAt -c "SELECT version, deployment FROM $schema.broker_identity"` must print `12|` and what is after the
colon of `WARDEN_DEPLOYMENT`. Then run this. The broker can keep running, and running it again changes nothing:

```sh
psql -X -v ON_ERROR_STOP=1 -c "GRANT UPDATE (is_open) ON $schema.proxy_launches TO \"$runtime\""
```

*Check:* it prints `GRANT`. The broker then closes the launches whose lease is over by itself, 64 at a time. If
removing an app or its role, or giving the role again, failed before, do it again.

### Going back to 0.38.0

While step 2 of the upgrade has not succeeded, start 0.38.0 again: nothing has changed. After that,
0.38.0 says that the database `belongs to another deployment or a later version of warden`, and changes
nothing. It cannot read a call that was never sent, a request to trust an app, or the entries in the
audit log of its approval, of a call to Tailscale, of an approver device and of what a launcher may ask for.
The way back is the backup of step 1, in a **new database**: follow [Going back to 0.36.0](#going-back-to-0360) with it, and read 0.38.0
for 0.36.0 there. In its step 2, the restored database prints `4`. With the local backend, take `tagger_name` and
`tagger_email` out of [`[commit_signing]`](local-backend.md#commit_signing) if you added them: 0.38.0 refuses a policy
file that has them. **You lose what happened since the
backup**, as that section says, the apps that you trusted and the approver devices that you enrolled included.

## Upgrading from 0.37.0

**0.38.0 needs [migration 0011](postgres.md#migration-0011), applied while the broker is stopped.**
Without it the new broker does not start, and says so. It deletes nothing. It prepares the tables for
permissions that an agent asks for together or ahead of a call, and changes the state version from 3 to
4. **0.37.0 then refuses the database**, so the way back is the backup that you make in step 1. From
0.36.0 or earlier, follow the steps for your version below instead: they apply this migration too.

Let running `warden launch` commands end first: an operation in progress is cut off, and may have
been carried out.

Work in the shell that [Upgrading from 0.36.0](#upgrading-from-0360) sets up, with the same variables
and functions. There, `broker_identity` must show `3|` instead of `2|`, and read 0.37.0 for 0.36.0.
[Verify the new image](verifying-releases.md) and pull it, or with systemd [install the new
binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old one without moving the link. Get
the migration at the tag of the release that you are upgrading to, 0.38.0 or later, as the file is the same
in each:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0011_request_sets.sql"
```

**1. Stop the broker and back up**, as in steps 1 and 2 of [Upgrading from
0.36.0](#upgrading-from-0360).

**2. Apply the migration**, once, as the schema owner:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0011_request_sets.sql
```

*Check:* it ends with `DO`, and `psql -XAt -c "SELECT version FROM $schema.broker_identity"` prints `4`.
It first waits 5 seconds, so that a broker that just lost its connection has ended.

*If it fails:* it is applied whole or not at all, so nothing has changed. Do what the error says and
run it again, or start 0.37.0 again:

- `a broker … is running`: it has not stopped yet, or something started it again.
- `canceling statement due to lock timeout`: another session uses the table. Close that session.
- `put the state schema … first`: `schema` is not set, or not to this installation's.
- `lacks migration 0010`: this is a database of 0.36.0. Follow the steps for that version.
- `already applied`: go on with step 3.

**3. Pin 0.38.0**, or with systemd [move the link](deployment-systemd.md#9-upgrades-and-rollback),
**and start it**, then check it as in step 5 of [Upgrading from
0.36.0](#upgrading-from-0360). Change no other setting. Upgrade the CLIs after the broker.

### Going back to 0.37.0

While step 2 of the upgrade has not succeeded, start 0.37.0 again: nothing has changed. After that,
0.37.0 says that the database `belongs to another deployment or a later version of warden`, and changes
nothing. It cannot read a permission that an agent asked for ahead, nor the entry of its approval in the
audit log. The way back is the backup, in a **new database**: follow [Going back to
0.36.0](#going-back-to-0360) with the backup of this upgrade, and read 0.37.0 for 0.36.0 there. In its
step 2, the restored database prints `3`. **You lose what happened since the backup**, as that section
says.

In its step 6, you do not have to put the CLI back: 0.37.0 takes the launches of the new CLI. Only
`warden check` and the new forms of `warden request` say that the broker is too old.

## Upgrading from 0.36.0

**0.37.0 needs [migration 0010](postgres.md#migration-0010), applied while the
broker is stopped.** Without it the new broker does not start. From 0.35.0 or earlier, follow
[The audit log moves to PostgreSQL](#the-audit-log-moves-to-postgresql) instead, which applies it
too.

**The migration deletes the saved rules for operations of `warden launch`**, and the records of
earlier operations. To replace a deleted rule, choose **Always approve…** when the operation next
asks you. Such a rule now covers [a type of
call](proxy-operation.md#always-approve-a-type-of-call), whatever its arguments, so read what
the page says it allows.

First read what changes for [GitHub permissions](#you-decide-which-github-permissions-an-agent-gets)
and [API secrets](#api-secrets-without-methods-take-any-method): some settings are better changed
before the upgrade. Then let running launches end: an operation in progress is cut off, and may have
been carried out.

Work in one shell, on a machine that reaches the database, with Compose in the directory of your
Compose file. If you open a new shell, set all of this again. You need `psql`, `pg_dump` and
`pg_restore` of the server's major version: a newer `pg_restore` can fail on an older server.

**Name your installation**, with the values of your settings. Where `PGHOST` is a directory inside the
container, give the host's directory that is mounted there. For a database over the network, also export
`PGSSLMODE=verify-full`, `PGSSLROOTCERT` and, if the schema owner logs in with a certificate,
`PGSSLCERT` and `PGSSLKEY`, with absolute paths:

```sh
export PGHOST=<PGHOST of your settings>
export PGPORT=<PGPORT of your settings, or 5432>
export PGDATABASE=<PGDATABASE of your settings>
export PGUSER=<schema owner>
runtime=<PGUSER of your settings, the service role>
deployment=<WARDEN_DEPLOYMENT of your settings>
schema=${deployment%%:*}
backup=<absolute path of a directory that does not exist yet>
psql -XAt -c "SELECT version, deployment FROM $schema.broker_identity" -c "SHOW server_version"
pg_restore --version
```

What is before the colon of `WARDEN_DEPLOYMENT` is the name of the state schema. The first line printed
must be `2|` and what is after the colon. If it is not, stop: this is not the database of this
installation, or it is not one of 0.36.0. The other two must have the same major version.

**Say how your broker runs**, with one of these three blocks. The steps use its functions.

With Docker Compose:

```sh
broker_stop() { docker compose stop warden; }
broker_start() { docker compose up -d --wait warden; }
broker_exec() { docker compose exec -T warden /warden-server "$@"; }
broker_run() { docker compose run --rm -T warden "$@"; }
broker_log() { docker compose logs --tail 20 warden; }
settings_save() { sudo cp -a compose.yaml warden.env "$backup/"; }
settings_back() {
  sudo cp -a compose.yaml compose.yaml.new && sudo cp -a warden.env warden.env.new &&
    sudo cp -a "$backup/compose.yaml" "$backup/warden.env" .
}
```

With systemd, which also needs [`warden_admin` and
`warden_doctor`](deployment-systemd.md#7-server-commands):

```sh
broker_stop() { sudo systemctl disable --now warden.service; }
broker_start() { sudo systemctl enable --now warden.service; }
broker_exec() { if [ "$1" = doctor ]; then warden_doctor; else warden_admin "$@"; fi; }
broker_run() { warden_admin "$@"; }
broker_log() { sudo journalctl -u warden.service -n 20; }
settings_save() {
  sudo cp -a /etc/warden /etc/systemd/system/warden.service* "$backup/" &&
    readlink -f /usr/local/bin/warden-server | sudo tee "$backup/old-binary"
}
settings_back() {
  sudo cp -a /etc/warden /etc/warden.new && sudo cp -a "$backup/warden/." /etc/warden/ &&
    sudo cp -a "$backup"/warden.service* /etc/systemd/system/ &&
    sudo ln -sfn "$(sudo cat "$backup/old-binary")" /usr/local/bin/warden-server &&
    sudo systemctl daemon-reload
}
```

With another orchestrator, such as Nomad. Here the job and its task are named `warden`, and its
settings are in the job file. `broker_run` runs a command while the job is stopped, on this machine and
as the schema owner, so `tls` must hold the files that the `PGSSL` variables name:

```sh
job=<the job file>
tls=<absolute path of the directory of the TLS files>
image=<the image that runs now, with its digest>
broker_stop() { nomad job stop warden; }
broker_start() { nomad job run "$job"; }
broker_exec() { nomad alloc exec -task warden -job warden /warden-server "$@"; }
broker_run() {
  docker run --rm --user "$(id -u)" -v "${tls}:${tls}:ro" \
    -e PGHOST -e PGPORT -e PGDATABASE -e PGUSER \
    -e PGSSLMODE -e PGSSLROOTCERT -e PGSSLCERT -e PGSSLKEY \
    -e WARDEN_DEPLOYMENT="$deployment" "$image" "$@"
}
broker_log() {
  local id
  id=$(nomad job allocs -t '{{range .}}{{.CreateIndex}} {{.ID}}{{"\n"}}{{end}}' warden |
    sort -n | awk 'NF { i = $2 } END { print i }')
  nomad alloc logs -tail -n 20 -task warden "$id"
  nomad alloc logs -stderr -tail -n 20 -task warden "$id"
}
settings_save() { cp -a "$job" "$backup/job"; }
settings_back() { cp -a "$job" "$job.new" && cp -a "$backup/job" "$job"; }
```

[Verify the new image](verifying-releases.md) and pull it. With systemd, [install the new
binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old one without moving the link.
Get the twenty migrations at the tag of the new release:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0010_one_approval_path.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0011_request_sets.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0012_operation_not_sent.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0013_federation_kinds.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0014_approvers.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0015_tailscale_children.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0016_approver_devices.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0017_approvals_by_device.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0018_launcher_enrolment.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0019_app_launches.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0020_launch_calls.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0021_launch_call_uses.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0022_launcher_rules.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0023_cloudflare_tokens.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0024_cloudflare_catalog.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0025_left_calls.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0026_launch_asks.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0027_dedupe_key_index.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0028_agent_launch_credentials.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0029_request_limits.sql"
```

**1. Stop, and check the log.** Close traffic. Turn off whatever starts the broker again or runs
`warden-server` commands, such as a pipeline that deploys the job. Then:

```sh
broker_exec doctor
broker_stop
broker_run audit verify
psql -XAt -c "SELECT seq, hash FROM $schema.audit_head"
```

*Check:* `audit verify` passes. Note its count, the last line, and what `doctor` says fails, if anything.

*If it fails:* `broker_start` starts 0.36.0 again. Find out why before you upgrade.

**2. Back up** the database and your settings:

```sh
mkdir -m 0700 "$backup" &&
  pg_dump --format=custom --schema="$schema" --schema=warden_catalog --file="$backup/warden.pg" &&
  pg_restore --file=/dev/null "$backup/warden.pg" &&
  pg_restore --list "$backup/warden.pg" | grep 'TABLE DATA .* audit_entries' &&
  settings_save &&
  echo "the backup is complete"
```

*Check:* the last line is `the backup is complete`. Move a copy off the host.

*If it fails:* set `backup` to a new name and run it again, or start 0.36.0 again.

**3. Apply the migrations**, once, as the schema owner:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0010_one_approval_path.sql -f 0011_request_sets.sql \
  -f 0012_operation_not_sent.sql -f 0013_federation_kinds.sql -f 0014_approvers.sql \
  -f 0015_tailscale_children.sql \
  -f 0016_approver_devices.sql -f 0017_approvals_by_device.sql \
  -f 0018_launcher_enrolment.sql -f 0019_app_launches.sql -f 0020_launch_calls.sql \
  -f 0021_launch_call_uses.sql -f 0022_launcher_rules.sql \
  -f 0023_cloudflare_tokens.sql -f 0024_cloudflare_catalog.sql -f 0025_left_calls.sql \
  -f 0026_launch_asks.sql -f 0027_dedupe_key_index.sql -f 0028_agent_launch_credentials.sql \
  -f 0029_request_limits.sql \
  -c "GRANT SELECT, INSERT, UPDATE ON trusted_apps, trusted_app_roles, tailscale_children, approver_devices TO \"$runtime\"" \
  -c "GRANT UPDATE (is_open) ON proxy_launches TO \"$runtime\"" \
  -c "GRANT SELECT, INSERT, UPDATE, DELETE ON cloudflare_tokens TO \"$runtime\"" \
  -c "GRANT SELECT, INSERT, UPDATE ON launch_passes, launch_asks TO \"$runtime\"" \
  -c "GRANT SELECT ON request_limits TO \"$runtime\""
psql -XAt -c "SELECT version FROM $schema.broker_identity"
```

*Check:* the first command prints `DO` twenty times and ends with `GRANT`, and the second prints `20`. Each
migration except 0013 and 0024 waits 5 seconds, so that a broker that just lost its connection has ended. 0010 then
locks the table `requests`, for under 2 seconds with 100,000 requests and the 5 seconds that 0011, 0012,
0014, 0015, 0016, 0017, 0018, 0019, 0020, 0021, 0022, 0023, 0025, 0026, 0027, 0028 and 0029 each wait. 0020 also [writes that
table again](postgres.md#migration-0020).

*If it fails:* all twenty are applied, or none is, so while the second command prints `2`, nothing has
changed. Do what the error says and run it again, or start 0.36.0 again:

- `a broker … is running`: it has not stopped yet, or something started it again.
- `canceling statement due to lock timeout`: another session uses the table. Close that session.
- `put the state schema … first`: `schema` is not set, or not to this installation's.
- `migration 0010 … already applied`: this database is past 0.36.0. Apply 0011 alone, as in step 2
  of [Upgrading from 0.37.0](#upgrading-from-0370), then 0012 to 0020, as in step 2 of [Upgrading
  from 0.38.0](#upgrading-from-0380), which also says what to do if 0012 is `already applied`, then 0021, as
  in [Upgrading from 0.39.0](#upgrading-from-0390), 0022, as in [Upgrading from
  0.41.0](#upgrading-from-0410), with 0023 and 0024, 0025 and 0026, as in [Upgrading from
  0.44.0](#upgrading-from-0440), 0027 and 0028 as in [Upgrading from 0.45.0](#upgrading-from-0450), and 0029 with its grant
  as in [Upgrading from 0.46.0](#upgrading-from-0460). If 0011, 0021,
  0022, 0023, 0025, 0026, 0027, 0028 or 0029 says that, it is done. Then go on with step 4.

**From here on, the database refuses 0.36.0**, whose server and commands say that it `belongs to
another deployment or a later version of warden`, and change nothing.

**4. Pin the new release** in your Compose or job file, and for Nomad set `image` to it in your shell
too. With systemd, [move the link](deployment-systemd.md#9-upgrades-and-rollback). Remove
`WARDEN_GITHUB_REQUEST_ALL` if you have it: the new broker refuses to start with it. Change nothing
else: `WARDEN_DEPLOYMENT` and `WARDEN_CATALOG_REVISION` stay the same.

**5. Start one broker with traffic closed**, and check it:

```sh
broker_start
broker_exec doctor
broker_exec audit verify
broker_exec agent list
```

*Check:* `doctor` fails nothing that it did not fail in step 1, `audit verify` counts at least the
entries of step 1, and `agent list` shows your agents. The broker takes 5 seconds to answer: if
`doctor` says that nothing listens, run it again. Look at **Access** and **Automatic approvals**, then
open traffic. Upgrade the CLIs after the broker.

*If it fails:* `broker_log` says why. Correct the settings and start it again, or go back.

### Going back to 0.36.0

While step 3 of the upgrade has not printed `20`, start 0.36.0 again: nothing has changed. After that,
the way back is the backup, in a **new database**.

**You lose what happened since the backup.**

- Requests, approvals, rules, agents and passkeys added since are gone, and the audit log ends at the
  backup.
- What you ended since is live again. **A key that you replaced works again**, also one that you
  replaced because it leaked.
- 0.36.0 does not know what was approved since. An SSH certificate or a token handed out since can work
  until it expires. So if the new broker still runs, first revoke on **Access** what you approved since
  the upgrade.

Use the shell of the upgrade, or set its variables and functions again, with the `backup` that you made
and, for Nomad, the new `image`. The upgraded database keeps its content, so if a step fails you can
also start the new release on it again: open it again if step 3 shut it, and put back the `.new`
settings if step 4 replaced them.

**1. Stop the new broker**, and turn off what starts it again. Close traffic. Save what happened since
the backup:

```sh
broker_stop
broker_run audit export > "$backup/after.jsonl"
```

*If the export fails*, go on without the file: the upgraded database still has the log.

**2. [Restore the backup into a new database](#restoring-a-backup-into-a-new-database).** Then:

```sh
psql -XAt -d "$restored" -c "SELECT version FROM $schema.broker_identity" \
  -c "SELECT seq, hash FROM $schema.audit_head"
```

*Check:* it prints `2`, then the last entry that you noted in step 1 of the upgrade.

*If it differs,* stop: this is not the backup of this upgrade.

**3. [Shut the upgraded database](#shut-the-other-database)**, then [give the restored one its settings,
and its name](#keep-the-name-and-settings-of-the-database) if something else uses them.

**4. Put back the old settings**, which also name the old image:

```sh
settings_back
export PGDATABASE="$restored"
```

**In the settings that this put back, set `PGDATABASE` to the new database's name**, the value of
`$restored`. For Nomad, set `image` to the old image in your shell too.

**5. Check and start 0.36.0**, with traffic closed:

```sh
broker_run audit verify
broker_start
broker_exec doctor
broker_exec agent list
```

*Check:* the count is that of step 1 of the upgrade, and `doctor` says what it said there.

*If it fails:* `broker_log` says why. `is not currently accepting connections` means that the settings
still name the upgraded database.

**6. End again what you had ended**, before you open traffic. `$backup/after.jsonl` says what: grants,
rules, agents, passkeys and replaced agent keys. Look at **Access**, **Automatic approvals**, the
passkeys and `agent list`. Then open traffic. Put the CLI back to 0.36.0 too on machines that use
`warden launch`: 0.36.0 refuses a launch of the new CLI.

To upgrade again, start at the first command of the upgrade, with `PGDATABASE` set to the restored
database and `backup` to a new directory.

## You decide which GitHub permissions an agent gets

**If your GitHub App's item has no `extra_permissions`, agents can ask for more after this
upgrade.** Up to 0.36.0 they could ask for nothing beyond the default, unless you had set
`WARDEN_GITHUB_REQUEST_ALL`. From 0.37.0, they can ask for any permission that the App's
installation holds, administration included. You still approve each request.

**Before you upgrade:**

1. To keep agents to the default, set `extra_permissions` to `metadata:read` on the
   `warden:github-app` item. The old version reads it the same way. With several items, check each.
2. Remove `WARDEN_GITHUB_REQUEST_ALL`. The server and `doctor` refuse to run while it has a
   value. A missing `extra_permissions` replaces it. If you had the variable and the field, the
   variable went beyond the field, and now the field limits: remove the field, or add to it what
   agents need. The variable left out admin levels, and a missing field does not.
3. Check the ceiling of each [controller](native-controller.md). Without `extra_permissions`, the
   item no longer limits it. A controller still never gets a sensitive permission.
4. Look at the live GitHub grants on Access. Revoke one whose extra permissions should not be in
   each of the agent's tokens.

**What changes at the upgrade:**

- A token request that names no permissions, such as a plain `git push`, gets everything its grant
  holds. This is also so for the grants you have: an extra that you approved before is from then on
  in the tokens of every session of that agent. No grant holds more than you approved.
- When several grants fit such a request, one that another grant exceeds is never used. Of the
  others, one that can push comes first, then one from which you left nothing out, then the newest.
- When you take a permission from the App, such a request gets what is left of its grant. It used to
  be refused.
- **Your saved rules for a whole installation do not grow**, from the web or from a permission
  file. **Allow all** and **Selected only** keep to the default permissions that are not sensitive
  and the extras that the item lists, and other requests wait for you. The rule's card on Automatic
  approvals says so. To let a rule cover everything that the App holds, or everything you selected,
  choose **Review wider access**, read the review and save it with your passkey. Any other edit of
  the rule widens it too, and its review says so.
- If you ran with `WARDEN_GITHUB_REQUEST_ALL=1`, these rules cover less after the upgrade, until you
  save them again.
- An earlier version cannot read a rule saved by the new one. To go back, restore the backup from
  before the upgrade.
- Narrowing `default_permissions` no longer narrows the tokens of live grants. Revoke the grant.
- `default_permissions` may hold a sensitive permission. The approval page marks it in red, and
  `doctor` warns.
- Rules for exact repositories and permissions mean what they meant. After you change
  `default_permissions`, such a rule stops until you review it, as before.

## Releases of any commit and tag name

**From 0.37.0, a release approval can cover more.** An agent can ask to release a commit that is not on the
default branch, under any tag name that git accepts. Existing requests, grants and rules stay as they
are. Read the red warning on such a request: if you relied on warden to refuse unreviewed code, only
[your approval and your own rulesets](threat-model.md#phone-approved-releases) do that now.

**Upgrade every CLI before an agent releases a tag that is not like `v1.2.3`.** A CLI up to 0.36.0
refuses such a tag, and cannot read a list of grants that holds one. While an agent has a grant for
such a tag, an older CLI that uses the same agent identity:

- fails `warden status`, `warden request collect`, `warden doctor` and `warden login`, whatever the
  grant they are about, also in a session that never releases;
- still ends a grant with `warden revoke`, but no longer checks that it belongs to another session.

SSH, HTTPS calls, commit signing and GitHub tokens keep working, and so do agents without such a
grant. The commands work again when the grant ends or the CLI is upgraded.

## API secrets without `methods` take any method

**Check your API secrets before you upgrade to 0.37.0.** Up to 0.36.0, an item,
or a local entry, without `methods` allowed only `GET`. It now allows a request for any
method except `CONNECT` and `TRACE`, and you decide on the approval page. To keep a
secret from ever writing, set `methods` to `GET`.

**If you run [native controllers](native-controller.md), also check their ceilings.** A
controller approves its own requests inside its ceiling: there is no approval page, no
passkey and no prompt. In your copy of each controller's policy, look for entries of
`"kind":"api"` whose `method` is not `GET` and whose secret's item sets no `methods`.
Before, warden refused what such an entry asked for. After the upgrade it sends those
calls. For each one, either remove the entry, or keep it if the controller should make
that call unprompted. To refuse it for every requester, set `methods` on the item; you can
do that before the upgrade.

Live grants and saved rules keep the methods you approved, and none of them needs a new
review. A request that names no methods still gets only `GET` on such a secret.

`max_window` on SSH targets and API secrets, which had no effect, is no longer read: you
can remove it.

## How long a request waits

From 0.37.0, a request waits for 30 minutes instead of 10. To keep 10 minutes, set
`WARDEN_REQUEST_PENDING_SECS=600`. Whatever the setting, the broker now ends a request two
minutes after it last heard the agent wait for it, and calls that a caller timeout. History
says of earlier requests what their status tells: a cancelled one was withdrawn by its agent, and
an expired one had no answer, or was a token request that named no repositories and was ended
before its time was over. A CLI up to 0.36.0 gives
up after 11 minutes, so its requests end after about 13 minutes. See
[How long a request waits](configuration.md#how-long-a-request-waits).

**Agents with a bearer key can now have automatic approval rules.** The upgrade enables none:
each needs your review and passkey. An entry of `WARDEN_GITHUB_RULES_FILE` that names such an
agent could not be enabled before and now can. Read [what a copied key then
gives](threat-model.md#automatic-approvals) first.

**Upgrade the broker before the CLI on machines that use `warden launch`.** An older broker
refuses a launch of the new CLI, which then says to upgrade the broker first. An older CLI works
with the new broker as before: its launch lasts 15 minutes at most, and its operations end with
it. With the new CLI [an operation waits](proxy-operation.md#how-long-a-call-lives) like any other
request, and must be sent within five minutes of its approval.

## The audit log moves to PostgreSQL

**0.36.0 keeps no local files.** The audit log and the audience are in
PostgreSQL, the deployment marker becomes a setting, and the relay's host key becomes a
secret that you provide. Schedule downtime. These are all the steps from 0.34.0 or 0.35.0.
From an older version, first follow [its section](#upgrading-to-0340).

| Old setting | Its file | Now |
|---|---|---|
| `WARDEN_DB_PATH` | The deployment marker | `WARDEN_DEPLOYMENT`, set to the file's content |
| `WARDEN_AUDIT_PATH` | The audit log | The table `audit_entries` |
| `WARDEN_AUDIENCE_PATH` | The audience | `broker_identity.audience`, where it already is |
| `WARDEN_RELAY_HOST_KEY_PATH` | The relay's host key | `WARDEN_RELAY_HOST_KEY_FILE`, a secret file |

**The last two had a default.** If your settings do not have them, the audience is in
`/data/audience`, and with the relay on its key is in `/data/relay_host_ed25519`. No setting
then reminds you of that key. Reuse it, as step 7 says: a new one changes the relay's host key
and ends the grants that are pinned to the old one.

Read [what this changes for the audit log](threat-model.md#what-the-audit-log-can-miss)
first: a database administrator can then rewrite the whole log.

The steps use the paths of the Docker example, and have a second form for systemd where it
differs. `warden.env` and `compose.yaml` stand for wherever your settings are. Work in one
shell, in the directory of your Compose file. If you open a new shell, set these again.

**Before you stop anything**, name your installation. Take the values from your settings, not
from this example:

```sh
cd /srv/warden
export PGHOST=/run/warden-postgresql
export PGDATABASE=<PGDATABASE of your settings>
export PGUSER=<schema owner>
runtime=<PGUSER of your settings, the service role>
data=/srv/warden/data
marker=$data/warden.marker
log=$data/audit.jsonl
audience=$data/audience
backup=/backup/warden-before
image=ghcr.io/caldrin-dev/warden:<new version>@sha256:<digest>
```

`data` is the host's directory of the old volume, and `marker`, `log` and `audience` are the
files that `WARDEN_DB_PATH`, `WARDEN_AUDIT_PATH` and `WARDEN_AUDIENCE_PATH` name in it. With
systemd, `data` is `/var/lib/warden` and the marker is `$data/warden.db`. For a database over
the network, also export the [TLS settings](postgres.md#isolation-and-provisioning).

[Verify the new image](verifying-releases.md) and pull it. With systemd,
[install the new binary](deployment-systemd.md#9-upgrades-and-rollback) beside the old one
without moving the link. Get the twenty-two migrations at the tag of the new release:

```sh
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0008_audit_entries.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0009_audit_cutover.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0010_one_approval_path.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0011_request_sets.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0012_operation_not_sent.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0013_federation_kinds.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0014_approvers.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0015_tailscale_children.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0016_approver_devices.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0017_approvals_by_device.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0018_launcher_enrolment.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0019_app_launches.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0020_launch_calls.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0021_launch_call_uses.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0022_launcher_rules.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0023_cloudflare_tokens.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0024_cloudflare_catalog.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0025_left_calls.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0026_launch_asks.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0027_dedupe_key_index.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v<new version>/crates/broker/postgres/0028_agent_launch_credentials.sql"
curl -fLO "https://raw.githubusercontent.com/caldrin-dev/warden/v0.49.0/crates/broker/postgres/0029_request_limits.sql"
```

**1. Stop, and check the old log.** Close traffic. Stop the broker and everything that
starts it again or runs `warden-server` commands. With the **old** release and settings:

```sh
docker compose stop warden
docker compose run --rm warden audit verify
sudo tail -n 1 "$log"
```

With systemd, use the `warden_admin` function of the old release's guide, which names the old
files:

```sh
sudo systemctl disable --now warden.service
warden_admin audit verify
sudo tail -n 1 "$log"
```

`audit verify` must pass. Note its count, and the `seq` and `hash` of the last line. If it
fails, stop here: start the old release again and find out why. With the relay on, note the
fingerprint of its key too:

```sh
sudo ssh-keygen -lf "$data/relay_host_ed25519"
```

**2. Back up** PostgreSQL, the volume and your settings together. The directory must be new, so
that no earlier backup is overwritten:

```sh
sudo mkdir -p "$(dirname "$backup")"
sudo mkdir -m 0700 "$backup" && sudo chown "$(id -u)" "$backup" &&
  pg_dump --format=custom --schema="$(sudo cat "$marker" | cut -d: -f1)" \
    --schema=warden_catalog --file="$backup/warden.pg" &&
  pg_restore --file=/dev/null "$backup/warden.pg" &&
  pg_restore --list "$backup/warden.pg" | grep 'TABLE DATA .* audit_head' &&
  sudo rsync -a "$data/" "$backup/data/" &&
  sudo cp -a compose.yaml warden.env "$backup/" &&
  echo "the backup is complete"
```

With systemd, replace the `cp` line. This also keeps the old unit, its drop-ins and the name of
the old binary, which the way back needs:

```sh
  sudo cp -a /etc/warden /etc/systemd/system/warden.service* "$backup/" &&
  readlink -f /usr/local/bin/warden-server | sudo tee "$backup/old-binary" &&
```

**Go on only if the last line is `the backup is complete`.** The first `pg_restore` reads the
whole archive, so it fails on one that was cut short. `PGUSER` must be a role that can read both
schemas, such as their owner. Use `pg_dump` and `pg_restore` of the server's major version: a newer
`pg_restore` can fail on an older server. After a failure, look at the error, then set `backup` to a new
name and run it again. Move a copy off the host.

**3. Read the values that move.** The marker's content is the value of `WARDEN_DEPLOYMENT`,
and what is before its colon is the state schema:

```sh
deployment=$(sudo cat "$marker")
schema=${deployment%%:*}
echo "$deployment"
sudo cat "$audience"; echo
psql -XAtc "SELECT audience FROM $schema.broker_identity"
```

The last two lines must be the same. If the second is empty, the old broker never started
with this database: step 6 stores the audience. If they differ, or `psql` fails, stop: this is
not the database of this volume.

**4. Apply migration 0008**, as the schema owner:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SET search_path TO $schema" -f 0008_audit_entries.sql \
  -c "GRANT SELECT, INSERT ON audit_entries TO $runtime" \
  -c "REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER ON audit_entries FROM $runtime"
```

**5. Import the audit log**, as the schema owner, with the **new** release:

```sh
docker run --rm --network none \
  -v "$PGHOST:/run/postgresql:ro" -v "$data:/old:ro" \
  -e PGHOST=/run/postgresql -e PGDATABASE -e PGUSER \
  -e WARDEN_DEPLOYMENT="$deployment" \
  "$image" audit import "/old/$(basename "$log")"
```

It runs as the image's user, which owns the old log. With peer authentication, map that user
to the schema owner for this step. For a database over the network, leave out `--network none`
and the socket, and pass the [TLS settings](postgres.md#isolation-and-provisioning).

With systemd, run the new binary by its full name, as the user that owns the log. If you use TLS
settings beyond these, pass them too:

```sh
sudo -u warden env PGHOST="$PGHOST" PGDATABASE="$PGDATABASE" PGUSER="$PGUSER" \
  PGSSLMODE="$PGSSLMODE" PGSSLROOTCERT="$PGSSLROOTCERT" WARDEN_DEPLOYMENT="$deployment" \
  /usr/local/lib/warden/warden-server-<new version> audit import "$log"
```

Use the schema owner, not the service role. The service role may add entries, so an import as
that role works too, but it may not run the `ANALYZE audit_entries` that ends the import, and
the command warns about it. Without it, PostgreSQL can sort a large log instead of reading it
by its index. A check of the log gives up when an entry takes more than a minute to come, and
the new broker then serves nothing. If you see that warning, run this as the owner of the table:

```sh
psql -X -v ON_ERROR_STOP=1 -c "ANALYZE $schema.audit_entries"
```

The import takes at least 5 seconds: once it has the lock that a running broker holds, it waits,
so that a broker that just lost its connection has ended.

It prints `imported <count> entries, last hash <hash>`: both must match step 1. It runs in
one transaction and does not change the file. It refuses to run beside a broker, and it
refuses a table that has entries, a file that does not verify, and a file without the last
entry the database recorded. Entries that waited in the database stay there. The new broker
writes them after the imported ones, with a note that they are late. If the old broker
stopped between writing such an entry and clearing it, the log then has the entry twice, the
second time as late. That is harmless.

**6. Apply migrations [0009](postgres.md#migration-0009), [0010](postgres.md#migration-0010),
[0011](postgres.md#migration-0011), [0012](postgres.md#migration-0012),
[0013](postgres.md#migration-0013), [0014](postgres.md#migration-0014),
[0015](postgres.md#migration-0015), [0016](postgres.md#migration-0016),
[0017](postgres.md#migration-0017), [0018](postgres.md#migration-0018),
[0019](postgres.md#migration-0019), [0020](postgres.md#migration-0020),
[0021](postgres.md#migration-0021), [0022](postgres.md#migration-0022),
[0023 and 0024](postgres.md#migrations-0023-and-0024), [0025](postgres.md#migration-0025),
[0026](postgres.md#migration-0026), [0027](postgres.md#migration-0027), [0028](postgres.md#migration-0028)
and [0029](postgres.md#migration-0029)**, in this
order, as the schema owner, and let the service role use the new tables:

```sh
psql -X -v ON_ERROR_STOP=1 --single-transaction -c "SET search_path TO $schema" \
  -f 0009_audit_cutover.sql -f 0010_one_approval_path.sql -f 0011_request_sets.sql \
  -f 0012_operation_not_sent.sql -f 0013_federation_kinds.sql -f 0014_approvers.sql \
  -f 0015_tailscale_children.sql \
  -f 0016_approver_devices.sql -f 0017_approvals_by_device.sql \
  -f 0018_launcher_enrolment.sql -f 0019_app_launches.sql -f 0020_launch_calls.sql \
  -f 0021_launch_call_uses.sql -f 0022_launcher_rules.sql \
  -f 0023_cloudflare_tokens.sql -f 0024_cloudflare_catalog.sql -f 0025_left_calls.sql \
  -f 0026_launch_asks.sql -f 0027_dedupe_key_index.sql -f 0028_agent_launch_credentials.sql \
  -f 0029_request_limits.sql \
  -c "GRANT SELECT, INSERT, UPDATE ON trusted_apps, trusted_app_roles, tailscale_children, approver_devices TO \"$runtime\"" \
  -c "GRANT UPDATE (is_open) ON proxy_launches TO \"$runtime\"" \
  -c "GRANT SELECT, INSERT, UPDATE, DELETE ON cloudflare_tokens TO \"$runtime\"" \
  -c "GRANT SELECT, INSERT, UPDATE ON launch_passes, launch_asks TO \"$runtime\"" \
  -c "GRANT SELECT ON request_limits TO \"$runtime\""
psql -XAt -c "SELECT version FROM $schema.broker_identity"
```

The second command must print `20`. All twenty-one are applied, or none is: while it prints `1`,
nothing has changed. Do what the error says and run them again.

From here on, the database refuses the old release: see [Going back](#going-back-to-0350).
[Upgrading from 0.36.0](#upgrading-from-0360) says what 0010 deletes, and what to read before.

0009 refuses to run until the import is done. If it refuses after that, the log was cut or
changed: the same section says what to do. Only if the database had no audience in step 3,
store the file's now:

```sh
psql -X -v ON_ERROR_STOP=1 \
  -c "UPDATE $schema.broker_identity SET audience = '<content>' WHERE audience IS NULL"
```

**7. With the relay on, make its key a secret.** Keep the key you have: agents have its
public half in their grants. Do not make one with `relay-key`. The new file must belong to root
or to warden's user. Its mode is 0400, or 0440 when warden reads it through its group. warden
refuses a file that others can read. For Compose:

```sh
key=/srv/warden/relay_host_ed25519
sudo test -e "$key" ||
  sudo install -o root -g 65532 -m 0440 "$data/relay_host_ed25519" "$key"
sudo cmp "$data/relay_host_ed25519" "$key" && echo "the same key"
```

It does not replace a file that is there. Go on only if it prints `the same key`.

[Giving warden the relay's host key](deployment.md#giving-warden-the-relays-host-key) has the
settings for Compose, Nomad, Kubernetes and systemd.

**8. Change the settings.** Set `WARDEN_DEPLOYMENT` to the value of step 3 and, with the
relay on, `WARDEN_RELAY_HOST_KEY_FILE`. Remove the four old settings: the new server and its
`doctor` refuse to run while one is set. Remove the `/data` volume from the service, and pin
the new image.

With systemd, add `WARDEN_DEPLOYMENT` to `/etc/warden/warden.conf`. The new unit no longer has the
old settings: remove them from your drop-ins too. In your shell, replace the functions `warden_admin`
and `warden_doctor` with [the new ones](deployment-systemd.md#7-server-commands), because the old ones
set the old settings. Then, with `warden.service` from the tag of the new release:

```sh
sudo ln -sfn /usr/local/lib/warden/warden-server-<new version> /usr/local/bin/warden-server
sudo install -m 0644 warden.service /etc/systemd/system/warden.service
sudo systemctl daemon-reload
```

**9. Start one broker with traffic closed.** It takes 5 seconds longer to answer than before, and
until then `doctor` says that nothing listens. `--wait` waits for the health check.

```sh
docker compose up -d --wait warden
docker compose exec warden /warden-server doctor
docker compose exec warden /warden-server audit verify
docker compose exec warden /warden-server agent list
```

With systemd, wait for `warden-server listening` in the journal before you run `warden_doctor`:

```sh
sudo systemctl enable --now warden.service
journalctl -u warden.service -n 20
warden_doctor
warden_admin audit verify
warden_admin agent list
```

`doctor` must pass, with `audit.log` and, with the relay on, `relay.host-key`. `audit verify`
must count at least the entries of step 5. `agent list` must show your agents. With the relay on,
`relay.host-key` must show the fingerprint of step 1. Then open traffic.

**10. Remove the old files** only when you no longer need to go back. Until then, keep the
volume and the backup where only root can read them: the volume holds the relay's private key.

If the new broker does not start, its log says why: `docker compose logs --tail 20 warden`, or the
journal. When the database does not have the deployment that `WARDEN_DEPLOYMENT` names, it stays up,
serves nothing and tries again until you correct the settings. Without one of the migrations 0008 to 0029 it names the missing file.
So do the commands that give access or change it, and `passkey remove` while 0008 is missing.
`warden-server agent revoke` and `delegate revoke` still end access: their entry waits in the
database, [as Migration 0009 says](postgres.md#migration-0009).

### Going back to 0.35.0

Before step 4, start the old release again: nothing has changed. After step 4, the way back is the
backup of step 2. Do not start the old release on this database between steps 4 and 6.

**From step 6 on, the database refuses every release up to 0.35.0.** Its server stops at once and
its commands change nothing: they say `relation "broker_identity" does not exist`. Its `doctor`
fails with `The database, audience or catalog binding cannot be verified`. Nothing is wrong with
the database then: the old release would write to its own log file, and the log in the database
would no longer verify.

These steps restore the backup into a **new database** and point the old release at it. The upgraded
database keeps its content, so you lose nothing if a step fails.

**1. Stop the new broker**, with everything that starts it again. Close traffic. In the shell of
the upgrade, or after setting its variables again, save what happened since the backup:

```sh
docker compose stop warden
docker compose run --rm -T warden audit export > "$backup/after.jsonl"
```

With systemd, stop it with `sudo systemctl disable --now warden.service` and export with
`warden_admin`. If the new broker never started, or the export fails, go on without the file: the
upgraded database still has the log.

**2. [Restore the backup into a new database](#restoring-a-backup-into-a-new-database).** Then read
the name of the state schema from the old marker:

```sh
deployment=$(sudo cat "$backup/data/$(basename "$marker")")
schema=${deployment%%:*}
```

**3. Check it before you change anything.** These must show the `seq` and `hash` of step 1 of the
upgrade, twice, and then the same audience twice:

```sh
psql -XAt -d "$restored" -c "SELECT seq, hash FROM $schema.audit_head"
sudo tail -n 1 "$backup/data/$(basename "$log")"
psql -XAt -d "$restored" -c "SELECT audience FROM $schema.broker_identity"
sudo cat "$backup/data/$(basename "$audience")"; echo
```

If they differ, stop. Nothing is lost: the new release can start again on its database.

**4. Put back the old release.** The upgrade does not change the old volume. Check that:

```sh
sudo diff -r "$backup/data" "$data" && echo "the volume is unchanged"
```

If it changed, move it aside, then copy it back with `sudo rsync -a "$backup/data/" "$data/"`.
Then keep the new settings under another name and put back the old ones:

```sh
sudo cp -a compose.yaml compose.yaml.new
sudo cp -a warden.env warden.env.new
sudo cp -a "$backup/compose.yaml" "$backup/warden.env" .
```

With systemd, put back the old unit, its drop-ins, the settings and the link, and use the old
release's `warden_admin` function again:

```sh
sudo cp -a /etc/warden /etc/warden.new
sudo cp -a "$backup/warden/." /etc/warden/
sudo cp -a "$backup"/warden.service* /etc/systemd/system/
sudo ln -sfn "$(cat "$backup/old-binary")" /usr/local/bin/warden-server
sudo systemctl daemon-reload
```

**In the old settings, set `PGDATABASE` to the new database's name**, the value of `$restored`.

**5. [Shut the upgraded database](#shut-the-other-database).**

**6. Check and start the old release**, with traffic closed:

```sh
docker compose run --rm warden audit verify
docker compose up -d --wait warden
docker compose exec warden /warden-server doctor
docker compose exec warden /warden-server agent list
```

With systemd:

```sh
warden_admin audit verify
sudo systemctl enable --now warden.service
journalctl -u warden.service -n 20
warden_doctor
warden_admin agent list
```

The count of `audit verify` must be that of step 1 of the upgrade.

**7. Check what the backup brought back** before you open traffic: **Access**, the passkeys and
`agent list`. The backup can hold a grant, a rule, an agent or a passkey that you have ended since, and
the old key of an agent whose key you replaced. `$backup/after.jsonl` says which.

Remove the upgraded database only when you are sure that you need nothing from it. To upgrade again,
start at step 1 of the upgrade, with `PGDATABASE` set to the restored database and `backup` to a new
directory. For step 8 you can use the `.new` settings again, with the restored database's name in
them.

## Restoring a backup into a new database

[Going back to 0.36.0](#going-back-to-0360) and [to 0.35.0](#going-back-to-0350) use these commands, in
the shell of their steps. `admin` is the owner of the database, who may create another one and need not
be a superuser. If they log in with a certificate, add ` sslcert=<file> sslkey=<file>` inside the
quotes. The schema owner then restores what it owns, with all rights as they were. A managed service
may have its own way to create the database.

**If your database server lists databases in its access rules**, such as `pg_hba.conf`, first allow the
new name there for the schema owner and the service role. Then:

```sh
admin="dbname=postgres user=<database administrator>"
restored=${PGDATABASE}_restored
psql "$admin" -X -v ON_ERROR_STOP=1 \
  -c "CREATE DATABASE \"$restored\" TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C'" \
  -c "REVOKE ALL ON DATABASE \"$restored\" FROM PUBLIC" \
  -c "GRANT CONNECT ON DATABASE \"$restored\" TO \"$runtime\"" \
  -c "GRANT CONNECT, CREATE ON DATABASE \"$restored\" TO \"$PGUSER\"" &&
  pg_restore --exit-on-error --single-transaction --dbname="$restored" "$backup/warden.pg" &&
  psql -X -v ON_ERROR_STOP=1 -d "$restored" \
    -c "SET client_min_messages TO error" -c "ANALYZE" &&
  psql "$admin" -X -v ON_ERROR_STOP=1 \
    -c "REVOKE CREATE ON DATABASE \"$restored\" FROM \"$PGUSER\"" &&
  echo "restored"
```

Go on only if it prints `restored`. After a failure, change the line `restored=` to another name and run
it all again: never restore over a database that exists. If `pg_restore` stops at `unrecognized configuration
parameter`, it is newer than the server: use the one of the server's version.

### Shut the other database

Do this before a broker starts on the restored one. Each database has its own lock, so two brokers
would not see each other:

```sh
psql "$admin" -X -v ON_ERROR_STOP=1 \
  -c "ALTER DATABASE \"$PGDATABASE\" WITH ALLOW_CONNECTIONS false"
```

It must print `ALTER DATABASE`. It deletes nothing, and the same command with `true` opens the database
again.

### Keep the name and settings of the database

A backup holds what is in the database, not what belongs to the database itself: settings made with
`ALTER DATABASE`, and other roles' right to connect, such as that of a role that makes nightly backups.
This shows them for the old database. Set again on the restored one what you still need:

```sh
psql "$admin" -X -c "\\l+ $PGDATABASE" -c "\\drds * $PGDATABASE"
```

If other things know the database by its name, such as a nightly backup or `pg_hba.conf`, let the
restored one take that name. Do it after the other database is shut and before a broker starts. `admin`
must own both databases, and nothing may be connected to either:

```sh
psql "$admin" -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "ALTER DATABASE \"$PGDATABASE\" RENAME TO \"${PGDATABASE}_upgraded\"" \
  -c "ALTER DATABASE \"$restored\" RENAME TO \"$PGDATABASE\"" &&
  restored=$PGDATABASE
```

Both are renamed or neither. The settings of the broker then keep the name that they have.

## Upgrading to 0.35.0

Trusted devices can use [launcher policy](postgres.md#trusted-launchers)
without another key. Upgrade the broker and CLI together. From 0.34.0
there is no schema change. From 0.33.x, first follow the
[0.34.0 migration](#upgrading-to-0340).

Enrollment alone grants no launcher access. Every process on a bound
device can use matching saved approvals. Verify the [trusted device
requirements](trusted-devices.md#before-enabling) before binding it.
To switch identities, close existing launches, revoke
their saved rules and replace the policy with a fresh revision during
maintenance. Review each new device-wide rule separately.

## Upgrading to 0.34.0

**Schedule downtime for PostgreSQL migrations 0003 through 0007.**
From 0.33.x, stop the broker and any other writers. Preserve the database,
private volume, audit log and catalog pin together. Apply the
[operation tables](postgres.md#proxy-operation-records), then the
[launcher migrations and grants](postgres.md#trusted-launchers) in the
state schema named by the deployment marker. Installations created with
the new binary and fresh SQLite imports already include these tables.
Never rerun the SQLite importer on a PostgreSQL deployment.

Start the new broker with the matching volume and pin. Verify
`warden-server doctor`, the audit chain and `warden status` before
enabling traffic. Existing health, agent API and controller access
keeps its original scope. No launcher or saved proxy rule is enabled
by the upgrade.

To use the [standalone launcher](agent-usage.md#standalone-launcher),
upgrade the macOS CLI, check the gateway's [deployment requirements](deployment.md),
and separately enroll a launcher identity and a
[Nomad management target](postgres.md#adding-to-a-pinned-catalog).
Use `stage-catalog --extend` during stopped maintenance to retain existing
grants and rules. Keep an independent recovery path available.

Earlier brokers cannot enforce proxy rules or use the management target.
Before a rollback, stop launcher traffic, revoke saved rules and close
launches. Reconcile uncertain writes with Nomad. Preserve the operation
history and retire the management binding. Follow the
[catalog replacement procedure](postgres.md#replacing-policy) to remove
the management target before returning to an earlier broker. Never
restore a backup over newer revocations or spent approvals.

## Upgrading to 0.33.0

No database migration is needed from 0.32.x. Health and controller
targets keep their existing permissions. Enroll a dedicated
[agent-api target](1password-items.md#nomad-target) to enable owner-approved
Nomad API grants.

Version 0.32.x rejects agent-api items. Before returning to 0.32.x after
enrollment, retire the associated grants and recurring rules, remove the
agent-api target and replace the catalog and its pin using the current
broker tools. Keep a matching backup of the database and private volume.

## Upgrading to 0.32.0

From 0.31.0 the existing PostgreSQL schema and catalog still work.
Filtered Nomad health requests require a dedicated [catalog entry](postgres.md)
and a separate cluster policy. No grant is created during the upgrade.
For earlier versions, complete the migration below first.

Plan rollback before enabling health. Version 0.31.0 rejects the
`health_policy` catalog field and cannot read recurring health rules with
`provider_limit`. Do not point the older broker at this state. Disable the
cluster binding and retire health grants and rules on the newer broker
before replacing the catalog. Verify compatibility offline and preserve
all revocations. Restoring a stale backup can reactivate revoked access.

## Upgrading to 0.31.0

From 0.30.0 or 0.29.0 at SQLite migration 22, use the
[offline PostgreSQL procedure](postgres.md). Rehearse on a private copy
and verify both the state and the credential catalog before switching.
Keep the original database and vault metadata intact through verification.
If coming from 0.29.0, also review the controller changes below.

## Upgrading to 0.30.0

This is what changes from 0.29.0. If you come from an older version, first read
[Upgrading to 0.29.0](#upgrading-to-0290). The steps are in [Upgrade the server](#upgrade-the-server)
and [Upgrade the CLI](#upgrade-the-cli).

- **New providers are opt-in.** Upgrade the broker before adding
  [controller scopes](native-controller.md) or AWS and Nomad items. Retire
  those scopes and finish or cancel pending operations before a downgrade.
  Older brokers cannot interpret the new fields. A development Nomad target
  with a static token needs a new [JWT configuration](1password-items.md#nomad-target).
- **Separate CLI profiles** require a distinct enrolled signing identity
  and SSH agent socket for each program. Stop profiled clients before
  downgrading. An older CLI will ignore `WARDEN_PROFILE` and select the
  shared login.
- **No SQLite migration.** 0.29.0 can open the data again, and the server and the CLI can be upgraded in either
  order. Before going back on a machine whose Claude Code plugin loads from Homebrew's folder,
  [switch the account back](agent-usage.md#the-plugin-from-homebrew): 0.29.0 has no such folder, and
  the hooks would stop without a word.
- **The Claude Code plugin needs `warden setup claude` once more**, after the CLI's upgrade, unless it
  follows a local folder. With a current Claude Code, the command of earlier versions failed and left
  the plugin at an older version. [What it does now](agent-usage.md#the-claude-code-plugin).
- **Homebrew also installs the plugin.** An account can
  [load it from there](agent-usage.md#the-plugin-from-homebrew), and `brew upgrade` then updates both.
- `warden-server doctor --check-github` asks GitHub about your Apps and release protection. It is off
  unless you give the flag. [What it checks](configuration.md#checking-a-setup).

## Upgrading to 0.29.0

This is what changes from 0.28.0. If you come from an older version, first read
[Upgrading to 0.28.0](#upgrading-to-0280). The steps are in [Upgrade the server](#upgrade-the-server)
and [Upgrade the CLI](#upgrade-the-cli).

- **GitHub token grants that nobody uses now end by themselves**, after 14 days, or 3 days with a
  sensitive permission. Every grant you have starts a full new count at the upgrade, so with
  the default none ends for this in the first 3 days. To keep grants until the end you approved, set
  `WARDEN_GITHUB_UNUSED_DAYS=0` before you start the new version.
  [How it works](github-app.md#grants-that-nobody-uses).
- **You can approve part of a GitHub token request**, and leave out repositories or permissions.
  Nothing changes for a request that you approve whole. Upgrade the CLI on your agents' machines too:
  from an older one you can leave out permissions, but not repositories.
  [How it works](github-app.md#approve-only-part-of-a-request).
- **You can also leave HTTP methods out of an API request.** An older CLI can use such a grant.
  [How it works](agent-usage.md#an-http-api).
- **Migrations 0021 and 0022 are one-way.** 0021 adds the count of unused time, and 0022 the record of what
  you left out. 0.28.0 cannot open the database after them. It also
  refuses an audit log that holds the new entry type `github_grant_unused_ended`, or the new fields
  `repository_ids`, `asked_permissions` and `asked_repository_ids` that each approval of a
  GitHub token request with your passkey writes, or the new fields `methods` and `asked_methods`
  that each such approval of an API request writes. Back up warden's
  whole data directory, with warden stopped, before the upgrade. To go back, restore all of it, as
  [Audit entries](#audit-entries) says. 0.28.0 started on the newer data stops with "migration 21 was
  previously applied but is missing in the resolved migrations". With only the database restored, it
  refuses the newer audit log and notifies you that someone may have tampered with it.
- The server and the CLI can be upgraded in either order. An older CLI also asks for a new grant,
  without saying that the earlier one went unused.

## Upgrading to 0.28.0

This is the whole upgrade from 0.27, in order. Each step links to the details. If you come from an
older version, also read the sections for the versions in between.

**While the old version still runs:**

1. Finish any release that is being published, and start no other. The new version cannot tell you
   about a publish that the upgrade cut.
2. Check the audit log: `docker compose exec warden /warden-server audit verify`, or
   `warden_admin audit verify` with systemd. Compare the number of entries with the copy you keep
   off the host. If the check fails, or entries are missing, do not upgrade until you know why.
   [Why now](#the-audit-logs-last-entry).
3. Turn off `logrotate` or any other tool that moves or empties `audit.jsonl`. The new version
   refuses a log that was rotated.
4. If `WARDEN_GITHUB_REQUEST_ALL` is set, it must be `1`. Remove any other value, such as `true` or
   `0`: it never turned the setting on, and it stops the server. Later versions have
   [no such setting](#you-decide-which-github-permissions-an-agent-gets).
5. Check the owner and mode of [each directory](#directories-of-wardens-files) that holds warden's
   files. A wrong one stops the server.
6. With 1Password, check [your vault and signing keys](#1password-items-and-signing-keys): only one
   vault has the configured name, and the commit signing key is not a release signing key.
7. If releases use the same GitHub App as your agents,
   [create a second App](#1password-items-and-signing-keys) for them. Until then, every release is
   refused.
8. Correct the API items that the [stricter proxy checks](#stricter-proxy-checks) refuse. With the
   local backend, one such entry stops the server, and so does a `password_file` that holds only
   spaces.

**Then switch.** The new version's `warden-server doctor` finds most of what steps 4 to 8 are about.
It changes nothing, so you can run it before the switch. If it fails `config`, correct that and run
it again: it checked nothing else. When you can run it depends on your setup:

- **Docker Compose:** only once warden is stopped, because the new container needs the old one's
  address. Run these, and do not start warden in between:

  ```sh
  docker compose stop warden
  sudo install -d -m 0700 /backup/warden-before-0.28
  sudo rsync -a --delete ./data/ /backup/warden-before-0.28/
  ```

  Keep that directory for this upgrade alone: a routine backup into it would replace the data that
  0.27 can read.

  Then pin the new image, run `docker compose run --rm warden doctor`, correct what it names, and
  run `docker compose up -d`. The listener checks fail while warden is stopped: that is expected.
  If you cannot correct something at once, pin the old image again and start it: `doctor` has not
  changed the database. [All the commands](deployment.md#upgrades).
- **systemd:** while the old version still runs, because `doctor` reads the secrets that systemd
  gives to the running service. Install the new binary next to the old one, run its `doctor`, correct
  what it names, then stop warden, back up its data and start the new version.
  [All the commands](deployment-systemd.md#9-upgrades-and-rollback).

Back up warden's whole data directory, with warden stopped, not only `warden.db` and `audit.jsonl`:
recent data can be in `warden.db-wal`, and a copy without it can be an empty database. The first
start of the new version changes the database (migrations 0018 to 0020), and 0.27 cannot open it
after that.

**After the switch:**

1. Run `doctor` again, now that warden runs: `docker compose exec warden /warden-server doctor`,
   or `warden_doctor` with systemd. Then check that your agents are listed:
   `docker compose exec warden /warden-server agent list`, or `warden_admin agent list`. An empty list
   means that warden opened [another database](#a-database-that-cannot-be-opened).
2. [Upgrade the CLIs](#upgrade-the-cli) and run `warden doctor` on each agent machine. Read
   [what changed for clients and scripts](#clients-and-scripts).

**To go back to 0.27:**

1. Stop warden, and copy the current `audit.jsonl` somewhere else: it holds what happened since the
   backup.
2. Replace the whole data directory with the backup, so that no newer file stays, `warden.db-wal`
   and `warden.db-shm` included. With systemd, use
   [the rollback commands](deployment-systemd.md#9-upgrades-and-rollback). With Docker Compose:

    ```sh
    sudo rsync -a --delete /backup/warden-before-0.28/ ./data/
    ```

3. Put the old version back (the old image pin or the old binary) and start it.
4. Check **Access** before agents use warden again: the backup can hold a grant or a rule that you
   have since ended. [Why the audit log too](#audit-entries).

## Upgrade the server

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

Releases through 0.30.0 applied SQLite migrations on startup.
When upgrading from SQLite follow the [offline migration](postgres.md) before starting
the broker. Follow the deployment guide for your setup.

- [Docker](deployment.md#upgrades)
- [systemd](deployment-systemd.md#9-upgrades-and-rollback)

## Upgrade the CLI

Install the new version as in [Agent usage](agent-usage.md#one-time-setup).
Upgrade the server before the agents' CLIs when a release says so.

On a machine with the Claude Code plugin, run `warden setup claude` again after the
upgrade. It replaces the marketplace with the one at the new version's tag and installs the
plugin from there, so the plugin stays at the CLI's version; a plugin that you turned off
stays off. If `claude` is not on the `PATH`, the command only prints the `/plugin` commands to
type in a session. Those also replace a local folder, and turn on a plugin that was off.

With a current Claude Code, the `warden setup claude` of CLIs up to 0.29.0 fails when the
plugin is already there from another version: `Cannot add marketplace "warden": its source
doesn't match its extraKnownMarketplaces entry`. Upgrade to a later CLI, or remove the
marketplace first, which also uninstalls the plugin, and let the command install it again,
turned on:

```sh
claude plugin marketplace remove warden --scope user
warden setup claude
```

An account that loads [the plugin from Homebrew](agent-usage.md#the-plugin-from-homebrew)
needs neither command: `brew upgrade` updates the plugin with the CLI. `warden setup
claude` changes nothing for a plugin that follows a local folder: it names the folder and
exits with an error, and `warden setup claude --github` moves the account to the release tag
on GitHub. Do not run the `warden setup claude` of a CLI up to 0.29.0 there: it does not look,
and depending on the version of Claude Code it fails or points the marketplace at GitHub
again. Before going back to 0.29.0 or older, which has no plugin folder, switch the account
back first.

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

**Check your items before switching.** [Upgrading to 0.28.0](#upgrading-to-0280) says when
you can run the new version's `doctor`: with systemd while the old version still serves, with
Docker Compose only once it is stopped.

- **Local backend:** one entry that is now invalid stops the whole broker, not only
  that entry: the server refuses to start, and the error names the entry and the
  field. Run the new version's `warden-server doctor` before you start it, and fix every
  entry it names.
- **1Password:** the server starts, and only that item is refused and missing from
  `warden list`. Run the new version's `warden-server doctor` first here too: it reads
  the API secret items and names each invalid one, the field and the reason, never a
  value. The server's log says the same with the warning `item left out of the listing`.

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
- If a tool such as `logrotate` handles `audit.jsonl`, turn that off before upgrading. To
  archive the log in this version, stop warden, move the file, and run
  `warden-server audit accept`.
- To go back to an older version, restore the whole data directory from the backup made before the
  upgrade, as [Audit entries](#audit-entries) says.

## Audit entries

0.28.0 writes entries that 0.27.0 and older cannot read:

- `request_created` has an optional `by` field, and `commit_signed` a `committer` field;
- the types `audit_log_accepted`, `release_step_failed`, `release_publish_unconfirmed` and
  `release_publish_unconfirmed_notified` are new.

Existing entries are unchanged and still verify. A 0.27.0 or older broker refuses a log that holds
any of these, and does not start with it: the first commit signed or grant renewed after the upgrade
is enough.

**To downgrade, always restore the whole data directory from one backup, database and audit log
included**, and keep the newer log apart: it holds what happened since the backup. A restored
database can hold a grant or a rule that you have since ended, so check **Access** before agents
use warden again.

## Directories of warden's files

This applies to 0.28.0 through 0.35.0. Later versions keep no files.

These versions check more directories than 0.27.0 did, and **a host that only got a
warning, or none, may refuse to start**. The directories are those of
`WARDEN_DB_PATH`, `WARDEN_AUDIT_PATH`, `WARDEN_AUDIENCE_PATH` and, with the relay on,
`WARDEN_RELAY_HOST_KEY_PATH`. The server does not start if one of them:

- belongs to a user other than warden's and root, even with mode 0755 or 0700; or
- can be written to by its group or by others. The database's own directory is still
  corrected when it holds nothing but warden's files.

The documented Docker and systemd layouts keep every file in one directory of
warden's user with mode 0700, and need no change. Check a bind mount made without
`install -d -o 65532`, a server run as root on another user's directory, and an audit
log kept elsewhere. Before upgrading, look at the owner and mode of each directory
as warden sees them. To fix one, give it to warden's user with mode 0700. The error
names the directory, and `warden-server doctor` of the new version reports it.
If the owner shown inside the container is wrong or cannot be changed, as on some
shared mounts, use a named volume.

## A database that cannot be opened

From 0.28.0, a server that cannot open its database, for example because the disk is full, no longer
exits. It stays up, tries again every 15 seconds and starts once the database opens. It notifies you
after 5 minutes, then once a day. It can also stay up, for about an hour, when it cannot open its
audit log and cannot write to its database either. Meanwhile it serves nothing, although Docker and
systemd show it as running. So **monitor `warden-server healthcheck`**, not only whether the process
runs. Some problems still end the server at once, such as a directory that others can write to.
[What to do](deployment.md#if-the-database-cannot-be-opened).

Starting a PostgreSQL broker never creates a database. For a fresh
installation use `init-database`. For existing state use the offline
importer. Either prints the `WARDEN_DEPLOYMENT` that names the database.

**A damaged entry in the database** is rare. `doctor` does not look for one.

- As before, the server does not start if what an active grant or a pending request allows is not
  readable as JSON, or if an automatic approval rule cannot be read. The error now names the entry
  and says what to do.
- New: while an active grant cannot be read, its agent gets no GitHub token, commit signature or
  release step. Revoke that grant on **Access**. Other agents are not affected.

[What to do](deployment.md#if-the-server-says-the-database-was-damaged) in each case.

## Agent keys

From 0.28.0, warden refuses two forms of an agent's public key, when you enroll or replace it and
when the CLI uses it:

- an `ecdsa-sha2-nistp256` key written in the short form called "compressed". OpenSSH never writes
  it;
- a certificate written as if it were a plain key.

Keys made by `ssh-keygen` are not affected. If an agent has a refused key, make a new one with
`ssh-keygen` and give it to warden with `warden-server agent set-key`.

## Clients and scripts

These changes in 0.28.0 can affect an agent machine, a script or a reverse proxy. The
[changelog](../CHANGELOG.md) has the others.

- **Free text.** New requests refuse more characters. A 0.27 or earlier CLI whose
  working directory name holds a newly refused one gets a 400 on automatic GitHub
  requests until the CLI is upgraded too.
- **`warden request` exits 3**, not 1, when it stops waiting for a request that is still pending.
- **`warden request` treats SIGTERM like Ctrl-C:** it withdraws the request it made and exits 130.
- **`warden revoke` refuses, with exit 1, a grant that another session asked for**, or one without a
  session label when your session has one. Pass `--session` with the label used on the request, or
  `--other-session` to revoke it all the same.
- **`warden ssh` and `warden ssh-config` accept only the host keys in the grant**, which come from the
  target's item. They no longer accept those in `/etc/ssh/ssh_known_hosts`. If a login now fails on
  the host key, correct `host_keys` in the item and request access again.
- **`warden doctor` fails if git or `gh` calls warden by a path that an upgrade replaces**, as an
  older setup did with Homebrew. It names the setup command to run again.
- **More calls have a limit.** Each agent may ask 60 times an hour what warden offers for a
  repository, and make 600 calls a minute for GitHub tokens that warden may still hold or that name
  no permission. Beyond that it gets a 429, which says when to try again.
- **A release tag** that ends in `.lock`, or that has an empty part after the version, such as
  `v1.2.3-rc..1`, is refused in new requests.
- **A reverse proxy that adds a second `Tailscale-User-Login` header** no longer works: warden
  refuses a request that has more than one. Tailscale Serve sends one.
- **Building from source**, `cargo install` included, needs Rust 1.100 or later.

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

## Live GitHub permissions (0.27.0)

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

Later versions [undo this](#you-decide-which-github-permissions-an-agent-gets): a token that names
nothing has everything its grant holds again.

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

## Private files

From 0.9.0 through 0.35.0, warden keeps its files private to its user, and corrects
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
  correct it. It corrects only one that holds nothing but its own files.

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
