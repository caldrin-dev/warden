# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `warden login --server-key <hex>` [pins the server's
  key](https://github.com/caldrin-dev/warden/blob/main/docs/agent-usage.md#pinning-the-servers-key):
  the CLI then accepts exactly that key, over TLS 1.3, and asks no public authority. Without a pin,
  certificates are checked as before. A bearer-key login now refuses to replace a configuration file that it cannot
  open, or that it cannot load and that names `server_key`.

### Changed

- `warden-server serve`, `stage-catalog` and `issuer files` refuse to run if `WARDEN_MODE`, `WARDEN_STATE_DIR`,
  `WARDEN_CONTROL_SOCKET` or `WARDEN_DATABASE_UID` is set, unless it is blank, and `doctor` reports it as a failure. With
  `WARDEN_MODE` set, every other command is refused too. They were unknown names that gave a warning at the start, and
  are now reserved for a mode that no release has yet: unset them.

- On macOS, `warden launch` and `warden doctor --proxy` check who opened a connection faster where the limit on open
  files is high: with a limit of 1,048,576, each connection of a tool waited about 100 ms longer for its answer. The
  launcher now lowers its own limit to at most 4096. The tool still gets the limit that the launcher was started with.

### Fixed

- `warden-server` no longer says that migration 0013 is missing if it starts, or runs a command, at the moment that
  migration 0024 is applied.
- `warden-server` checks that it is on the right database with one session again. Since 0.47.0 it opened a second one, so
  `stage-catalog` failed for a login limited to two sessions: after 30 seconds it said "catalog database operation failed",
  and the PostgreSQL log said "too many connections for role".
- The SSH relay sends small packets to the agent's side at once, as it already did to the target. Each echo of a keystroke,
  and each step of a login, could wait about 40 ms before.
- `warden launch` prints everything that a tool printed before it ended, also when the launch fails. The last of it could
  be missing, such as the tool's own error message.

## [0.49.0] - 2027-01-01

[Upgrade the broker first, then the CLI](https://github.com/caldrin-dev/warden/blob/v0.49.0/docs/upgrading.md#upgrading-from-0480).
No migration is needed from 0.48.0. A launch to AWS needs both the broker and
the CLI on the launch host to be newer than 0.48.0. Otherwise it is refused
and nothing is sent.

### Added

- `warden-server stage-catalog --extend` [adds an AWS target](https://github.com/caldrin-dev/warden/blob/v0.49.0/docs/aws.md#3-the-target)
  to a pinned catalog, and your grants, rules and pending requests for access stay in force. It refuses one with a field
  for native controllers, which still needs `--replace`.
- The broker tells the [calls to S3](https://github.com/caldrin-dev/warden/blob/v0.49.0/docs/aws.md#s3) apart that share a
  method and path, such as `GetObject` and `GetObjectAcl`, and refuses one that is not exactly one operation. The bucket must
  be in the path, and a call sends at most 1 MiB.
- `warden launch` [runs the stock AWS CLI](https://github.com/caldrin-dev/warden/blob/v0.49.0/docs/aws.md#use-the-aws-cli)
  without an AWS key. `--profile` or `AWS_PROFILE` names the target. `warden list` and `warden prime` show the targets
  that the owner does not hide. Uploads to S3 over 1 MiB and commands that write
  files [do not work](https://github.com/caldrin-dev/warden/blob/v0.49.0/docs/aws.md#s3).
- If AWS's answer is withheld, such as one over 1 MiB, or its connection is lost, `warden launch` says that the call was
  or may have been sent, why there is no answer and what to do next.
- `warden setup launch-links <folder>` links the tools of `launch.toml` to warden on macOS, so that an agent can type
  plain `aws`. `WARDEN_GOAL` gives the goal.
- A tool in `launch.toml` can have arguments that always come first.
- `warden check aws` and `warden request aws` [ask ahead for calls to
  AWS](https://github.com/caldrin-dev/warden/blob/v0.49.0/docs/aws.md#ask-for-calls-ahead), by operation and region. The broker
  finds out what the calls can do and what limits them, and an approval saves a rule.

## [0.48.0] - 2027-01-01

[Upgrade the broker first, then the CLI](https://github.com/caldrin-dev/warden/blob/v0.48.0/docs/upgrading.md#upgrading-from-0471).
No migration is needed from 0.47.1. Check the broker before saving new
rules. An older broker can fail to start with a rule it cannot read.

### Added

- The broker can [send approved launch calls to AWS](https://github.com/caldrin-dev/warden/blob/v0.48.0/docs/proxy-operation.md#aws-calls).
  Each call that needs a login gets its own credential limited to the actions
  the owner approved. `warden launch` cannot make such calls yet.
- [`warden launch`](https://github.com/caldrin-dev/warden/blob/v0.48.0/docs/agent-usage.md#standalone-launcher)
  can check one Nomad worker by full ID and change its
  scheduling or drain state with the corresponding approval. The new
  `read_node_status` permission covers only the named worker.

### Fixed

- Filtering history by repository now uses the index on the repository name.
- If the broker cannot read an automatic approval rule for launch calls,
  it puts the rule in review and asks the owner about the calls. An
  unreadable rule could previously prevent the broker from starting.
- `warden launch` now explains when Warden withholds a Nomad job read instead of reporting that launch state is unavailable.
- Pending and approval pages stop showing the requested release count when a request ends elsewhere.

## [0.47.1] - 2026-12-31

### Fixed

- Wrangler can wait past five minutes for a Warden approval. The launcher
  sends local HTTP 102 progress responses while the decision is pending.
- A pending launcher call no longer offers to save a duplicate rule. If another
  request saved the rule while the page was open, **Always approve…** returns to
  the call so you can approve it once or deny it.

## [0.47.0] - 2026-12-31

**Stop the broker and back up PostgreSQL before upgrading.** Apply [migration 0029](https://github.com/caldrin-dev/warden/blob/v0.47.0/docs/upgrading.md#upgrading-from-0460)
and grant read access to the service role. State version 20 requires restoring
the backup to return to 0.46.0.
Upgrade the broker first, then the CLI for R2 response metadata.

### Added

- PostgreSQL now stores separate limits for new requests and automatic GitHub token checks.
  Doctor shows the effective limits and whether each comes from the database or environment.

### Fixed

- Cloudflare R2 S3 clients under `warden launch` receive object length on HEAD
  and byte range information on partial GET responses. The new response fields
  are part of the approval, so existing read rules may need review.
- Cloudflare calls covered by a saved rule or temporary approval now use the
  rule's daily allowance even when the agent's new request window is full.

### Changed

- The schema owner can [change request limits](https://github.com/caldrin-dev/warden/blob/v0.47.0/docs/configuration.md#request-limits)
  without restarting the broker. Each agent can now make 60 new requests
  per minute by default, up from 10 in ten minutes. Five can wait at once.
  Automatic GitHub token checks retain their own 10 per ten minutes.
  Explicit environment settings still take precedence. If you set only the
  count or only the window, the other field takes its new default. Check the
  effective values with `warden-server doctor`.

## [0.46.0] - 2026-12-31

**Schedule a stopped upgrade, and upgrade the broker before the CLIs.** Stop the broker, back up the database, apply the
migrations 0027 and 0028, then start the new version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/upgrading.md#upgrading-from-0450) in order. The migrations
take the state version from 17 to 19, and 0.45.0 and earlier refuse the database once they are applied. **The backup made
before is the only way back.**

### Added

- Cloudflare uploads over 5 MiB through 5 GiB stream after approval. Review shows
  the byte count and SHA-256. The broker verifies each block before forwarding.
  Reverse proxies need to allow the new [stream route](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/deployment.md).

- The broker accepts launch protocol 3, in which a launch of an agent has [a credential of its
  own](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/agent-protocol.md#the-credential-of-an-agents-launch): the agent's
  key signs the registration, and after it at most the end of the launch. The credential makes the calls of that launch
  only, and ends with the agent's enrolment, key or policy. For a launch of a trusted device, each call also needs the
  device's Tailscale capability, but for what only ends access. Once the launch is over, the credential still tells what
  became of its calls. Launchers of the protocols 1 and 2 work as before.
- `warden-server agent set-key` closes the launches with a credential that the agent's earlier key registered, for good, and
  the broker closes such launches by itself once their lease is over.
- A call of `warden launch` can [name its host](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/proxy-operation.md#request-and-operation-hashes),
  and an approval is then bound to it. This prepares launches to AWS, which cannot be set up yet. Calls to Nomad,
  Tailscale and Cloudflare are unchanged. `GET /v1/info` has `launch_hosts`.
- A trusted app with the role `launcher` can [read its own rules and
  requests](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/launchers.md#reading-rules-and-requests-back), to show
  them in its own interface: `GET /v1/launch/rules` and `GET /v1/launch/requests`. They give no access and hold no
  query, header, body or command.
- Such a launcher can [pause or remove one of its own
  rules](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/launchers.md#a-launcher-stops-its-own-rule) that is
  enabled, with `POST /v1/launch/rules/{id}/pause` and `/remove`. This only ends access, and the audit log names the
  app. Only you remove a rule that is paused or needs review.
- `warden-server doctor` logs in to the role of each AWS target and reports the account and the role, as `aws.login`.

### Changed

- **Breaking, if you use AWS:** warden [logs in to AWS without a stored
  key](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/aws.md). It signs a pass with its own issuer, which AWS
  exchanges for a credential of 15 minutes. An AWS target needs the new field `regions` and a new trust policy on its
  role, and a catalog with an item tagged `warden:aws` is refused. The new broker does not start until the catalog is
  changed, which starts before you stop 0.45.0: follow [the upgrade
  steps](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/upgrading.md#upgrading-from-0450). **Then delete that item
  and its IAM user**: `warden-server doctor` fails while the item is in the vault.
- When the catalog cannot be used, the broker's start and `stage-catalog --from`, also with `--replace`, now say what is
  wrong, with the item and the field where warden can name them.
- `warden launch` uses the agent's key or device once, to register the launch, and makes every later call with [the
  credential of that launch](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/agent-usage.md#standalone-launcher). So
  a launch goes on when the `ssh-agent` that signed for it is gone. The tool never gets the credential. This needs a broker
  with launch protocol 3: with an older one `warden launch` stops, and says to upgrade the broker first.
- A rule for the next releases of a repository finds the earlier grants of a release by an index, added by migration
  0027, instead of reading every stored request while other writes wait.

### Fixed

- An agent that asks for several permissions at once, one of them the next releases of a repository, is told `allowed`
  when your rule allows them already, also while another request for that repository waits. If nothing else had to be
  looked up, asking no longer uses up
  [the agent's limits](https://github.com/caldrin-dev/warden/blob/v0.46.0/docs/configuration.md#request-limits).
  Because the broker now compares your rule with the release policy first, such a call gets a `429` at the agent's
  limits and a `503` if the secret backend cannot be read, where it was answered `waiting` before.
- An open approval page for the next releases of a repository no longer shows the number that was asked for beside
  "Approved" when you approved another number elsewhere.

## [0.45.0] - 2026-12-31

**Schedule a stopped upgrade.** Stop the broker, back up the database, apply the migrations 0025 and 0026, then start
the new version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.45.0/docs/upgrading.md#upgrading-from-0440) in order. The migrations
take the state version from 15 to 17, and 0.44.0 and earlier refuse the database once they are applied. **The backup made
before is the only way back.**

**Update your launchers before the broker, or with it.** A launcher built with `warden-broker-proto` 0.44.0 or earlier
cannot read the new field `pass` in an answer of `POST /v1/launch/status` or `/v1/launch/cancel`. See [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.45.0/docs/upgrading.md#upgrading-from-0440).

### Added

- `warden list` shows Cloudflare target names and account IDs from the pinned catalog.
  `warden prime` includes Cloudflare instructions when available.
- An answer to a launcher's call is no longer lost when [its command stops
  waiting](https://github.com/caldrin-dev/warden/blob/v0.45.0/docs/launchers.md#when-the-command-stops-waiting). The request
  goes on waiting and says that the command left. If you approve it once, the same call from the same session goes
  through one time within 10 minutes. **Access** shows such an approval and ends it, and **History** links it with
  the call that used it. A launcher says that its command left with `POST /v1/launch/abandon`. A page or an approver
  device that showed the request before the command left cannot approve it: load it again.
- A trusted app that is both a launcher and an approval screen can [read a stream of what its own launches ask
  for](https://github.com/caldrin-dev/warden/blob/v0.45.0/docs/approver-devices.md#the-stream-of-asks), with
  `GET /v1/approver/asks`: each call that waits, with the signed statement that an approver device needs, and how it
  ended. After a lost connection it gets everything that is still open again. While it reads that stream, warden
  [notifies you only of the calls](https://github.com/caldrin-dev/warden/blob/v0.45.0/docs/approver-devices.md#who-notifies-the-owner)
  that it did not acknowledge within 10 seconds, and the audit log has `ask_acknowledged` for the others.
- The page on which you trust an app now names the role that the app has already, when the approval gives it both, and
  says that with both it can stop warden notifying you of its own requests.
- Wrangler can build a private copy of a project with `warden launch --input-dir`.
  Cloudflare POST, PUT and PATCH now accept up to 5 MiB per request.

### Changed

- For warden's own releases, `AGENTS.md` and `docs/releasing.md` accept a rule that the owner saved for the next releases of the repository as the maintainer's yes, for a release that the maintainer asked for.

### Fixed

- Opening an approval stream while notifications arrive no longer leaves an
  immediate timer ready to bypass the delay between reads.

## [0.44.0] - 2026-12-30

**No migration.** [Upgrading from 0.43.0](https://github.com/caldrin-dev/warden/blob/v0.44.0/docs/upgrading.md#upgrading-from-0430)
keeps state version 15. Once an agent has asked for releases ahead, 0.43.0 cannot read what is stored, and
[going back](https://github.com/caldrin-dev/warden/blob/v0.44.0/docs/upgrading.md#going-back-to-0430) means
restoring a backup made before.

**Security fixes:** none in this release.

### Added

- You can approve the next releases of a repository ahead, before there is a tag or a commit: up to 20, until an end date, and only with your passkey. You then do not see a release before it is made. warden notifies you of each release that the rule approves.
- An agent asks for that with [`warden request release <owner/name> --next <n> --for <window>`](https://github.com/caldrin-dev/warden/blob/v0.44.0/docs/agent-usage.md#asking-for-releases-ahead), and `warden check release` with the
  same words says whether a rule allows it already. When a rule does not cover a release, `warden request release` says why
  before it waits for you.

## [0.43.0] - 2026-12-30

**Schedule a stopped upgrade.** [Upgrading from 0.42.0](https://github.com/caldrin-dev/warden/blob/v0.43.0/docs/upgrading.md#upgrading-from-0420)
requires a backup and migrations 0023 and 0024. The new broker needs state version 15.
Earlier releases refuse that database. Rolling back requires restoring the backup.

### Added

- [Cloudflare](https://github.com/caldrin-dev/warden/blob/v0.43.0/docs/cloudflare.md) support for standalone launches, including account and zone
  permissions, short-lived child tokens, recovery of outstanding revocations and R2 object signing.
- An approver device can [save a rule for a launcher's calls with its
  approval](https://github.com/caldrin-dev/warden/blob/v0.43.0/docs/approver-devices.md#saving-a-rule-with-an-approval) of one
  of them, for this session, this repository or this project, and never for all sessions. The rule has no end
  until you remove it, you are notified, and removing the device does not end it. While a rule of the app is paused or needs
  review, a device saves none that could approve [the same calls](https://github.com/caldrin-dev/warden/blob/v0.43.0/docs/approver-devices.md#rules-that-share-a-call). A statement about such a call now lists
  `once,session,repository,project` or fewer. A device app that knows only `once` refuses a statement that lists more, so
  until it is updated it can only deny such a call, and you approve it on the passkey page.

## [0.42.0] - 2026-12-29

**Schedule a stopped upgrade.** Stop the broker, back up the database, apply migration 0022, then start the new
version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.42.0/docs/upgrading.md#upgrading-from-0410) in order. The new
broker does not start without the migration, which takes the state version from 13 to 14, and 0.41.0 and 0.40.0
refuse the database once it is applied. **The backup made before is the only way back**, and going back loses what
happened since. The migration lets an automatic rule be for the calls of a trusted app, and changes no rule that
you have.

**Security fixes:** none in this release.

### Added

- A scheduler can [stage a replacement broker](https://github.com/caldrin-dev/warden/blob/v0.42.0/docs/deployment.md#staging-a-replacement)
  and check its database and Connect access before stopping the serving broker. This requires
  compatible versions and cannot be used for the stopped upgrade above.
- A launcher that runs with nobody at the screen can say that you are [never
  asked](https://github.com/caldrin-dev/warden/blob/v0.42.0/docs/launchers.md#calls-that-never-ask-you): with
  `"without_rule":"refuse"` a call that no rule of yours approves is refused at once, with the reason `no_rule`. It can
  also check ahead with `POST /v1/launch/check` which of up to 20 calls a rule would approve now. That asks nobody and
  changes nothing. The audit entry `calls_refused` has the new field `no_rule`.
- You can [always approve a kind of
  call](https://github.com/caldrin-dev/warden/blob/v0.42.0/docs/launchers.md#always-approving-a-kind-of-call) of a launcher: a
  rule, saved with your passkey when you approve such a call, for this session, this repository, this project or all sessions. A
  rule for a push stays in its repository. Warden then approves the calls that the rule covers without asking you, and you do not see
  them: a rule for SSH covers any command, and one for a service any query, headers and body. No rule can be saved with a call of which a
  part is not shown to you. Access and Automatic approvals list each rule by what it lets the launcher do, with Pause and
  Remove. To use a stopped one again, save it with the next call. A rule never goes beyond what the project is enrolled for, and approves as many calls a day as
  `WARDEN_LAUNCH_MAX_CALLS_PER_DAY` says. After that you are asked.

### Changed

- The field for the end date of an automatic rule says that it takes your local time.

## [0.41.0] - 2026-12-29

**Review launcher projects before upgrading.** Enrolled apps can now ask to call services, run SSH
commands and sign commits where their project permits it. Each operation needs your approval.
[Upgrading from 0.40.0](https://github.com/caldrin-dev/warden/blob/v0.41.0/docs/upgrading.md#upgrading-from-0400)
requires no database migration.

### Added

- A launcher can [call a
  service](https://github.com/caldrin-dev/warden/blob/v0.41.0/docs/launchers.md#calling-a-service) by the name of its API
  secret, if its project has an entry of the kind `api` for the method and the path. You approve each call once, with its
  query, headers and body, and see the address that the broker sends it to. The broker adds the credential and takes it
  out of the answer. If the service cannot be connected to, the launcher is told that nothing was sent. A body that the launcher does not show needs the passkey.
  `stage-catalog --remove` refuses to remove an API secret while such a call with it waits, or is approved and was not sent.
- A launcher can have the broker [run one command over
  SSH](https://github.com/caldrin-dev/warden/blob/v0.41.0/docs/launchers.md#running-a-command-over-ssh), if its project has an entry of the kind `ssh` for the target
  and the user. You approve each command once, with all of it, its input and the address that the broker connects to. The
  broker logs in for this command alone, and the launcher gets its output and its exit status. An input that the launcher
  does not show, or a command that is too long for an approver device, needs the passkey. History has the target, the
  user and the exit code, never the command. An app has 2 commands running at once, and all apps 4. Revoking one that runs
  only closes its connection: it can go on running on the target. The audit entry `proxy_operation` has the new field `exit_status`.
- A launcher can have the broker [sign one
  commit](https://github.com/caldrin-dev/warden/blob/v0.41.0/docs/launchers.md#signing-a-commit) with the commit signing key
  that agents use too, if its project has an entry of the kind `commit`. You approve each signature once. The page shows
  the message of the commit, set as paragraphs and lists, and its author, and says if it is a merge or if its committer is not the one
  for whom the key signs. The hashes, the dates, the fingerprint of the key and the whole commit are under **Details**. The broker checks that it is one commit, and not what it changes. A signature is
  valid in any repository and cannot be taken back, and the page says the first of these before anything else. A commit
  that is not shown needs the passkey, and one in another encoding than UTF-8 is refused. An app has as many
  signatures in 24 hours as `WARDEN_COMMIT_SIGNING_MAX_PER_DAY` says. The new audit entry `launch_commit_signed` has the
  SHA-256 of the commit and the fingerprint of the key, and is written before the launcher gets the signature.

### Changed

- The project page moved to [warden.caldrin.dev](https://warden.caldrin.dev/). The old address redirects to it.

### Fixed

- `warden-server doctor` can check the database with one free PostgreSQL
  connection when the broker's pool is full.

## [0.40.0] - 2026-12-29

**Schedule a stopped upgrade.** Stop the broker, back up the database, apply migration 0021, with the
grant on `proxy_launches` that its command ends with, then start the new version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/upgrading.md#upgrading-from-0390) in order. The new broker does not start without the
migration, which takes the state version from 12 to 13, and 0.39.0 refuses the database once it is applied.
**The backup made before is the only way back**, and going back loses what happened since.

**What can stop a working setup:**

- Migration 0021 is applied by the schema owner while the broker is stopped. Do not leave out the `GRANT`
  line of the command: the documented grants of 0.39.0 did not let the service role change `is_open`
  of `proxy_launches`, and `warden-server doctor` fails `audit.access` without it.
- Let running `warden launch` commands end first: stopping the broker cuts them off.
- Upgrade the CLIs after the broker.
- An enrolment is now refused if no branch that a launcher can push to starts with its `push` prefix. One
  that is stored already stays, and lets nobody push.
- A launcher that fetches with git through a reverse proxy in front of the API needs [settings for
  it](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/deployment.md#publish-the-services).

**Security-relevant changes:**

- **A trusted app with the role `launcher` now gets access**, also one that you enrolled on 0.39.0: a call
  that you approve is sent once. That covers GitHub calls, git fetches and, for the first time, pushes of
  commits to branches with an enrolled prefix. You are not shown what the commits contain, and a push can
  also remove commits from its branch. Check [what each app may ask
  for](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#reading-it-back). Without an app that has this role, none of it gives any access.
- `warden-server stage-catalog --remove` is new: it takes API secrets out of a pinned catalog and ends the
  rules and grants that name them.

**Security fixes:** none in this release.

### Added

- `warden-server stage-catalog --remove OLD_DIGEST --item ITEM_ID` [takes an API secret out of a pinned
  catalog](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/postgres.md#removing-from-a-pinned-catalog). The
  rules and grants for other entries stay, and those that name the removed secret end. It works also when the
  1Password item is archived or deleted, with which the broker does not start.
- A launcher can have the broker [describe a GitHub
  call](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#describing-a-call) from its exact bytes, with
  `POST /v1/launch/describe` and the credential of a launch: the method, path, query and body that would be sent, and the
  permissions that the broker finds it needs. It stores nothing and asks nobody.
- A launcher can [ask for such a call](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#asking-for-a-call)
  with `POST /v1/launch/create`. It waits for the owner, who is notified once. One launch can
  have 8 calls that wait, and one app can ask for 128 in a minute. `POST /v1/launch/status` and `/v1/launch/cancel` [say
  where the call stands and withdraw it](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#watching-and-withdrawing-a-call).
  It ends with its launch, and two minutes after the launcher stops asking. The audit entry `request_cancelled` has the
  new field `app_id` for the call of an app.
- You can [approve or deny a launcher's call](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#deciding-a-call):
  its page, and the text on an approver device, show what warden read and, apart from it, what the launcher wrote. Approve
  it once, with the passkey or, if the device can show all of it, on an approver device. The approval lasts 5 minutes, and
  the launcher is told `use_before`.
- A launcher can [fetch with
  git](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#fetching-with-git), if its project has an entry
  of the kind `fetch`. You approve each request of a fetch once. The page says that what it asks git for is not shown, and
  the broker checks that it only reads. Git's answer is passed on as it comes. An answer that was cut, such as by a
  revocation, breaks off with an error and never looks complete. That needs HTTP/1.1, so a fetch over an older version
  is refused with `505` `http_version` and keeps its approval. A reverse proxy in front of the API [needs settings for
  it](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/deployment.md#publish-the-services).
- A launcher can [push with git](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#pushing-with-git) to
  the branches of the prefixes that its project is enrolled for with the kind `push`. You approve the list of branches
  and then each push, once. The page names the branch, both commits and the size of the pack, and says that what the
  commits contain is not shown, and that a push can also remove commits from the branch. The broker checks that the push does only that, and that the branch is not the default
  one, not protected, has no rule and did not move. It sends the push at most once: after `502` `uncertain` or a cut
  answer the branch may have been updated. Of a push that Git answered, **History** says that warden does not read
  whether Git took it.
- A launcher can [have an approved call
  sent](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#using-a-call), once, with
  `POST /v1/launch/use/{operation}` and the exact bytes of the call. The broker reads the whole call from the bytes,
  refuses any difference from what you approved, and sends it with a GitHub token for that repository and those
  permissions, which the app never gets. One app can use 60 approvals in an hour. An answer of `502` `uncertain` says
  that nobody knows whether the call was carried out: never send it again by yourself. **History** says what became of
  each. Removing the approver device or passkey that approved such a call ends at once an approval that is still unused
  and within its time, and **History**, the audit log and the launcher are told `approver removed`. What it approved for
  agents still lasts until you end it.
- [What ends a launcher's call](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/launchers.md#watching-and-withdrawing-a-call)
  is told to the launcher and shown in **History**, with its cause. Removing an app, or its role `launcher`, cancels every
  call of it that waits. A call that waits while one of another app with the same nonce is approved is cancelled, with
  the new cause `nonce used`.

### Changed

- **A launcher now gets access**: what you enrolled it to ask for, it can have sent once you approve the call.
- An enrolment is refused if no branch that a launcher can push to starts with its `push` prefix: one of 120 bytes
  or more, one that starts with `-`, and one such as `main/` or `release/`. One that is stored already stays, and lets
  nobody push.
- **Upgrading needs a stopped broker and [migration
  0021](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/upgrading.md#upgrading-from-0390)**, which adds the
  records that count the uses of a launcher's calls. The new broker does not start without it, and 0.39.0 refuses the
  database after it. The service role needs no new privilege for it.

### Fixed

- The broker can end the launches of a trusted app with the role `launcher`. The documented grants of 0.39.0
  lacked one, so no launch of such an app was ever ended, also after its lease was over. Once an app had
  registered a launch, you could remove neither it nor its role `launcher`, and could not give the role again
  after it ran out. After 512 launches it could register no more. **Only installations that trust an app with
  the role `launcher` are affected by this.** Everyone who made or upgraded a database with the documents of
  0.39.0 should still run `GRANT UPDATE (is_open)` on `proxy_launches` for the service role, once, while the
  broker runs: see [If you already run
  0.39.0](https://github.com/caldrin-dev/warden/blob/v0.40.0/docs/upgrading.md#if-you-already-run-0390). Until
  then `warden-server doctor` fails `audit.access`, and names the statement.

## [0.39.0] - 2026-12-28

**Schedule a stopped upgrade.** Stop the broker, back up the database, apply migrations 0012 to
0020, with the grant that 0014, 0015 and 0016 need, then start the new version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380) in order. The new broker does not
start without all nine, and 0.38.0 refuses the database once 0012 is applied. **The backup made before is
the only way back**, and going back loses what happened since.

**Correction:** the upgrade steps of 0.39.0 lack a grant. After them, follow [If you already run
0.39.0](https://github.com/caldrin-dev/warden/blob/main/docs/upgrading.md#if-you-already-run-0390).

**What can stop a working setup:**

- Migrations 0012 to 0020 are applied while the broker is stopped, by the command of the upgrade
  steps, which ends with a `GRANT` line. Do not leave that line out: the service role must be allowed to use
  the new tables.
- Let running `warden launch` commands end first: stopping the broker cuts them off.
- Upgrade the CLIs after the broker.
- An [issuer](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/1password-items.md#issuer) item
  that cannot be used stops the whole broker at its next start: run `warden-server doctor` after you add or
  change it.
- Going back to 0.38.0 with the local backend: it refuses a policy file that has the new `tagger_name` or
  `tagger_email`.

**Security fixes:** none in this release.

**Tailscale, a known limit:** warden shows a call below `/api/v2/oauth/` written with an encoded path
traversal as an unknown call with the red warning, while Tailscale itself treats it as its sign-in
address; the owner is warned and nothing is bypassed.

### Added

- An agent can ask you to [trust an app](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/trusted-apps.md) by the app's own
  key, as a launcher or as an approval screen, for a time that you choose. Only your passkey can approve
  it, on a page that says in red what the role allows and shows the whole fingerprint of the key before the
  button. History says when the role ends. An approval screen can enroll a phone, and read a waiting request to
  show it there, with all that a call of `warden launch` sends. The new broker needs
  [migration 0014](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380).
- A new setting, `WARDEN_RECEIPT_KEY_FILE`, names the key that signs what warden tells an
  [approver device](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/approver-devices.md), and `warden-server receipt-key` prints a new
  one. `warden-server doctor` checks it. Without the setting, approver devices are off.
- A phone can be [enrolled as an approver device](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/approver-devices.md#enrolling),
  through an app that you trust as an approval screen. You type the code that the phone shows on the new page
  behind **Manage approver devices** on Access, and confirm with your passkey. warden then notifies you. The
  page, and `warden-server approver-device list` and `remove <id>`, show and remove the phones. The phone gets the
  [signed text](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/approver-devices.md#getting-a-statement) of a waiting request
  to show, and [approves it](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/approver-devices.md#sending-a-decision) with a
  signature of its own key, which the app only carries. The app itself can only deny. **Releases, trusting an app,
  enrolling a phone, sensitive GitHub permissions and enabling a stopped rule again keep your passkey**, and so
  does a request that is too long to show. A phone
  can save a rule, by approving a permission that was asked for ahead: warden notifies you, and the page and
  `remove` list the rules that a phone saved, as removing it does not stop them. History says what each
  request was approved with, and which app denied one. The new broker needs
  [migration 0016](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380), and 0017,
  which lets a rule, a call and a request name the phone that approved it.
- warden can have a signing identity of its own, an [issuer](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/1password-items.md#issuer)
  that other services can trust without a stored secret. It is one 1Password item. `warden-server issuer
  files <dir>` writes its two public files, for you to publish, and `warden-server doctor` checks what is
  published. An issuer item that cannot be used, such as one with a key that another
  item has, stops the whole broker at its next start: run doctor after you add or change it.
- warden can sign in to a tailnet with that issuer, by a [Tailscale
  target](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/1password-items.md#tailscale-target) that holds no secret. Doctor and
  `warden list` show the most that a call to it can be given.
- The broker can send a call to Tailscale's API that you approve, once or with a rule. Each call gets an
  identity of its own, with only the scopes and tags that it needs, which is deleted after it. History says
  if its token may still work, and the new doctor check `tailscale.children` lists what is left. The new
  broker needs [migration
  0015](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380).
- `warden launch` works for a tailnet: a single program such as `curl` calls Tailscale's API without a key, and each
  call that it makes asks you first. Shell scripts, Terraform and other tools that start programs do not work in its
  sandbox, and most programs written in Go refuse its certificate. If the tool logs in to Tailscale with
  a credential of its own, you are told that it can get a real token that warden does not limit, and nothing of warden's is sent with it. One checkout can be enrolled for several targets, with `targets` in
  `launch.toml` and `warden launch --target`. See [Tailscale's
  API](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/agent-usage.md#tailscales-api).
- `warden check tailscale` and `warden request tailscale` ask ahead for a type of call to Tailscale, as
  `nomad` does for Nomad, also in a `--file`. `warden prime` explains it where a tailnet is offered.
- Approval pages say what a call to Tailscale's API does, warn when it is dangerous and list what
  a new or changed key can do. A call that warden cannot fully read is shown as unknown, in red. See [Tailscale
  calls](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/proxy-operation.md#tailscale-calls).
- A trusted app can [sign calls](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/trusted-apps.md#calling-warden) with its key, as agents do.
  `GET /v1/apps/self` tells it which roles it holds, and until when. It is refused everywhere else.
- You can [see and remove trusted apps](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/trusted-apps.md#seeing-and-removing-apps): the page behind
  **Manage apps** on Access shows each with its key and when its roles end, and removes a role or
  the app without a passkey. `warden-server app list` and `warden-server app remove <name> [--role <role>]`
  do the same on the server.
- `warden-server launcher configure <app>` stores [what a trusted app with the role `launcher` may ask
  for](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/trusted-apps.md#what-a-launcher-may-ask-for): projects, and the
  permissions of each. `[]` ends all of it, also after the role ended. The new broker needs
  [migration 0018](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380).
- `warden-server launcher show <app>` prints [that list](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/launchers.md)
  as `launcher configure` reads it. `warden-server launcher from-delegate <delegate>` prints the ceiling of a native
  controller in the same form, and says what it leaves out and why. Neither changes anything.
- A trusted app with the role `launcher` can register a launch for a project that you enrolled for it, renew it
  every five minutes and close it, on `/v1/launch/register`, `/v1/launch/renew` and `/v1/launch/close`. It gets a
  credential for each launch, which warden keeps only as a hash. An app has at most 256 live launches and registers
  at most 1,024 in 15 minutes. A renewal within a minute of the last changes nothing. The answer to a registration has
  the origin of each service and the host and port of each SSH target that the project is enrolled for, and the name,
  email address and public key of the commit signer if the project may sign commits. Warden looks these up for at most 2
  registrations of an app at once and 4 of all apps, and at most 1,024 times in 15 minutes for one app. Removing the app
  or its launcher role ends its launches at once. A launch gives no access, and no call can ask for
  any by it yet. The envelope of an operation can name such an app as its principal, as
  [`{"launcher":"<app id>"}`](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/proxy-operation.md#canonical-encoding).
  The new broker needs
  [migration 0019](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380).
- The [commit signing item](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/1password-items.md#commit-signing-key), or
  `[commit_signing]` in a local policy, can have a `tagger_name` and a `tagger_email`: whose commits the key signs, which a
  launcher is told. Signing works without them. An older warden refuses a local policy, or a catalog, that has them.
- `warden request app` asks for a [trusted app](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/trusted-apps.md#asking) from the command line, and
  `--print-message` prints what the app has to sign. `warden status` lists such a request while it waits.

- `warden-server stage-catalog --extend` also adds the issuer and Tailscale targets, several entries at once, to
  a [catalog that is pinned already](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/postgres.md#adding-to-a-pinned-catalog).
  Your grants, rules and pending requests stay. The preview shows all that the catalog records of each new entry, and
  the ID of the issuer's key. A refused document gets the reason. An issuer is refused if the catalog has a
  Tailscale target already.
- The broker stores, lists and names a [call of a trusted
  app](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/launchers.md#calls) with the role `launcher` as a
  request: on Pending, Access and History, under the app's name, and no agent sees it. In the audit log, the
  field `agent` of its `request_created` entry is the app's name, and the new field `app_id` is its ID, which an
  agent's request does not have. No route creates one yet. The new broker needs
  [migration 0020](https://github.com/caldrin-dev/warden/blob/v0.39.0/docs/upgrading.md#upgrading-from-0380),
  which writes the table of requests again while the broker is stopped.

### Changed

- An agent or a device cannot be added under the name of a trusted app, nor get the key of one.
- Errors about the relay's host key file now name its setting, `WARDEN_RELAY_HOST_KEY_FILE`.
- An approved call that was never sent, because Nomad refused or did not answer warden's own
  login, or warden could not log in or set the call up, now says `Not sent: … Nothing was
  changed, and you can ask again.` in History, to the agent and to the launcher. It used to read as one that may
  have been carried out.

### Fixed

- `warden-server stage-catalog --extend` and `--replace` on a deployment whose broker has never started say so
  and what to do, instead of `refused or interrupted`. `--replace` also says why for a running broker or another
  revision.
- A call to Nomad whose URL warden cannot send exactly as it is written, such as one with a `'` in
  its query, is refused before you are asked, and the agent is told how to write it. Until now you were
  asked, and once you approved it the call failed as if warden could not log in to Nomad.

## [0.38.0] - 2026-12-27

**Schedule a stopped upgrade.** Stop the broker, back up the database, apply migration 0011, then
start the new version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.38.0/docs/upgrading.md#upgrading-from-0370) in order. The new broker does not start without 0011,
and 0.37.0 refuses the database once it is applied. **The backup made before is the only way back**,
and going back loses what happened since.

**What can stop a working setup:**

- Let running `warden launch` commands end first: stopping the broker cuts them off.
- Upgrade the broker before the CLI: `warden check` and the new forms of `warden request` say that an
  older broker is too old.
- Requests that an agent makes together take one place in its [request
  limits](https://github.com/caldrin-dev/warden/blob/v0.38.0/docs/configuration.md#request-limits), so up to 20 times as many can wait for you.

### Added

- `warden check` and `POST /v1/permissions/check`: an agent asks, before long work,
  which permissions it has for how long, without notifying the owner. It exits 0 only
  if everything is allowed, and 5 if not. Upgrade the broker first: an older one
  cannot answer. See [Checking ahead](https://github.com/caldrin-dev/warden/blob/v0.38.0/docs/agent-usage.md#checking-ahead).
- `warden request --file` and `POST /v1/permissions/request`: an agent asks in one go for
  what it lacks of a list of permissions. The owner is notified once and decides them on one
  page. `warden request cancel` also takes the ID of such a set. See [Asking for several
  permissions at once](https://github.com/caldrin-dev/warden/blob/v0.38.0/docs/agent-usage.md#asking-for-several-permissions-at-once). The new
  broker needs [migration 0011](https://github.com/caldrin-dev/warden/blob/v0.38.0/docs/upgrading.md#upgrading-from-0370), applied with warden
  stopped, and 0.37.0 refuses the database after it: **without the backup there is no way back**.
- `warden check nomad` and `warden request nomad`: an agent asks for a type of call of `warden
  launch`, such as deploying one job, before it makes one. You approve it for a time or always,
  which saves a rule marked **Asked ahead**, and the calls then do not wait for you. Such calls can
  also be in the list of `warden request --file`. See [Calls of `warden launch`
  ahead](https://github.com/caldrin-dev/warden/blob/v0.38.0/docs/agent-usage.md#calls-of-warden-launch-ahead).

### Changed

- A release request is answered with `503` instead of `400` when GitHub cannot be asked about
  it, as a GitHub token request is. The message is the same.
- An approval page never shows its buttons while one of its warnings is out of sight, also on a
  small screen or in large text. The buttons then follow the rest of the page.
- **Access** lists your rules under **Saved rules**, not Always approved, as some have an end date
  or are paused. When you pause or remove a rule, the page says what ends for that kind of rule, and
  what can go on, such as a GitHub token that is already issued.
- Without JavaScript, the pages that need it say so, and hide the buttons and forms that would do
  nothing.
- A page that was open when its request ended no longer says how twice, as in "Cancelled. Cancelled
  by the agent."
- `warden request cancel` prints `cancelled: <id>` instead of `cancelled: request <id>`, as the ID can
  be that of a set.

## [0.37.0] - 2026-12-26

**Schedule a stopped upgrade.** Stop the broker, back up the database, apply migration 0010, then
start the new version. Follow [the upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/upgrading.md#upgrading-from-0360)
in order. The new broker does not start without 0010, and 0.36.0 refuses the database once it is
applied. **Without the backup there is no way back**, and going back loses what happened since.

**What can stop a working setup:**

- Remove `WARDEN_GITHUB_REQUEST_ALL` when you change to the new version. The server and `doctor`
  refuse to run while it is set.
- Let running `warden launch` commands end first: the upgrade cuts them off.
- Upgrade the broker before the CLI: `warden launch` of the new CLI does not work with an older
  broker. Then upgrade every CLI before an agent releases a tag that is not like `v1.2.3`.
- Migration 0010 deletes your saved rules for `warden launch`. Those calls ask you again.
- If you ran with `WARDEN_GITHUB_REQUEST_ALL=1`, your saved GitHub rules for a whole installation
  cover less until you review them, and other requests ask you.
- A request ends two minutes after its command stops waiting for it, as a caller timeout, and can
  then no longer be approved. A command that keeps waiting has 30 minutes by default, not 10.

**What agents can now ask for. Check this before the upgrade:**

- **GitHub:** without `extra_permissions` on the GitHub App's item, any permission that the App
  holds, administration included. Set the field before the upgrade if you want a limit.
- **GitHub tokens:** a plain `git push` now has every permission that you approved for its grant,
  also for grants you have already, in every session of that agent.
- **APIs:** without `methods` on a secret's item, any method except `CONNECT` and `TRACE`, not only
  `GET`. A native controller makes such calls without asking you, if its ceiling names them.
- **Releases:** a commit that was never merged, under any tag name. The page warns you in red, and
  nothing else in warden stops it. In a public repository, such a commit can come from anyone's fork.
- **Automatic approvals:** you can now save rules for agents with a bearer key, which whoever copies
  the key can use, for types of `warden launch` calls, and for grants of more than one hour. A rule
  lasts until you end it or its end date, and one for commands (exec) or logs reaches every namespace. The upgrade
  enables none.

### Added

- `WARDEN_REQUEST_PENDING_SECS` sets [how long a request
  waits](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/configuration.md#how-long-a-request-waits), from 60 to 86400 seconds.
- The answer to `POST /v1/requests` has `expires_at`, when the pending request expires.
- `GET /v1/requests?operations=true` also lists the agent's operations of `warden launch`.
- Access lists each approved operation of `warden launch` until it is over, with Revoke, which
  also stops the steps a deployment has left. What was already sent may still take effect.
- Access links the version of the rule behind each grant and each operation of `warden launch`,
  and marks the operations that a rule approved, as it does for grants.
- **Always approve…** on an operation of `warden launch` saves a rule for [that type of
  call](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/proxy-operation.md#always-approve-a-type-of-call),
  such as deploying one job, whatever its arguments. A rule for exec, logs or another call by ID reaches every namespace, and the
  page says so. Pausing or removing the rule, or a new key for the agent, stops its calls. A Nomad
  list with a `filter` needs a rule of its own, because repeated searches can find out secrets that
  warden withholds.
- An operation that such a rule approves does not count against the agent's [request
  limits](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/configuration.md#request-limits), because it rings nobody. One rule approves up to
  100000 operations a day, which `WARDEN_LAUNCH_MAX_CALLS_PER_DAY` changes. At that limit they are
  refused until 00:00 UTC, unless another rule covers them, and warden tries once a day to notify
  you. History and Access stay quick with a million of them in the database.
- History says [how far an approved operation
  went](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/proxy-operation.md#how-long-a-call-lives):
  never sent, completed, refused by Nomad, answered with a redirect or an error, or outcome
  unknown, and for a deployment which step that was and how many reads were answered. It also
  says who or what revoked one, and when. The agent reads the same words, and the
  audit log has the HTTP status.
- The pages of an operation say in red the worst it can do, and mark one that only reads. The
  approval page, Pending, Access, History and the page of a rule say the same
  about the same call, also what only its query tells: that a stop deletes the job for good or
  reaches every region, or that a list has a filter. The notification says what the call does,
  without the warning. All of them name the job of a registration, which `nomad job run` puts in
  the body only. A plan has a warning too, because repeated plans can confirm a guess of a stored
  value.
- The approval page of an operation says what the call targets, before the call and the reason,
  which the agent writes, and says so when the call is too long to fit on a small phone.
- `POST /v1/launch/register` takes `protocol`, and `GET /v1/info` says in `launch_protocol`
  which one the broker speaks.
- The broker keeps [what ended each
  request](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/agent-protocol.md#what-ended-a-request): you, no
  answer in time, a caller timeout, its agent, its launch, a restart or a failed notification, and
  for an approved operation also the end of the rule behind it. History says it and can be
  filtered for caller timeouts, and `GET /v1/requests/{id}` has it in `ended`. Of a caller
  timeout, you and the agent read that the command stopped waiting, or lost contact with warden:
  the broker cannot tell which.
- An approval page that is open when its request ends says why, in place of **Approve once** and
  **Deny**, and takes back the passkey prompt. A card on Pending says it too, and no longer goes
  without a word when it is the last one.

### Changed

- **Breaking:** migration 0010 changes the tables of requests and operations and how a rule is tied
  to an agent's key. Without it, the commands that give access or change it refuse too. It refuses
  to run while a broker runs, when it is already applied or when the state schema is not first on the
  search path, and is applied whole or not at all. To go back to 0.36.0, [restore the backup into a new
  database](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/upgrading.md#going-back-to-0360):
  no earlier version can use the migrated one. The steps also cover a broker that Nomad or another
  orchestrator runs.
- **Breaking:** an operation of `warden launch` is [an ordinary
  request](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/proxy-operation.md#a-call-is-a-request).
  It is listed in Pending and History, is approved on the same page as the others, and counts against
  the same limits unless a rule approves it. `warden status` shows one that waits, and `warden request
  cancel` withdraws it. Its method, path, namespace, region and type of call are stored with it, and
  the ID of the job that it registers or plans. Its query, its headers and the rest of its body never
  are. The page of its own, at `/operation/`, is gone.
- **Breaking:** `warden launch` of the new CLI needs the new broker, and says so. An older `warden
  launch` works with the new broker as before.
- **Breaking:** an API secret whose item sets no `methods` lets an agent ask for any HTTP method
  except `CONNECT` and `TRACE`, and you decide. Set `methods` to `GET` to keep a secret read-only.
  Grants and rules made before keep their methods, and a request that names none still gets only
  `GET`. See [the upgrade
  note](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/upgrading.md#api-secrets-without-methods-take-any-method).
  If you run a [native
  controller](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/native-controller.md), check
  ceiling entries that name a method other than `GET` on such a secret before you upgrade.
- **Breaking:** a GitHub App item without `extra_permissions` sets no limit, which replaces
  `WARDEN_GITHUB_REQUEST_ALL`. It used to mean no extras. You decide on the approval page. A field
  that is set limits as before: [set one before the
  upgrade](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/upgrading.md#you-decide-which-github-permissions-an-agent-gets)
  if you want a limit. A permission that the installation lacks is refused by name before you are
  asked.
- **Breaking:** a GitHub token request that names no permissions gets everything its grant holds,
  so a plain `git push` has the extras you approved, in every session of that agent. The approval
  page says so. With several grants, one that another exceeds is not used; of the others, one that
  can push comes first, then one from which you left nothing out, then the newest. Narrowing
  `default_permissions` no longer narrows the tokens of live grants.
- **Breaking:** an Allow all or Selected only rule for a whole installation, saved before this
  version, keeps to the default permissions that are not sensitive and the extras that the GitHub
  App's item lists. Its card leads to a review of the wider access, which your passkey approves.
- After you take a permission from the GitHub App, a token request that names no permissions gets
  what is left of its grant. It used to be refused. One that names the missing permission still is.
  The answer lists what is lost (`lost`), and `git` and `gh` warn when a push will fail for want of
  `contents:write`.
- The approval page and the review of a rule name the sensitive permissions in red directly under
  the heading, before the repositories, and the notification names them in its first line. A long
  request could push them out of view. Both count them when there is more than one, and name
  `admin` and `write` before `read`.
- When an agent has an Allow all rule and a Selected only rule for one installation, a request uses
  the one that covers it. A rule for a repository that has reached its end date no longer keeps a
  request from the rule for the whole installation.
- The approval page says when this version of warden does not know a GitHub permission, in place of
  a general description.
- `default_permissions` may hold a sensitive permission. The approval page marks it in red, and
  `warden-server doctor` warns of it. It used to make the App unusable.
- `warden list` and `GET /v1/offers` say when an agent may ask for any permission that the App
  holds (`any_extra_permission`).
- An operation of `warden launch` [waits for the owner like any other
  request](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/proxy-operation.md#how-long-a-call-lives),
  not five minutes, and must be sent
  within five minutes of its approval. A deployment has five minutes from its approval. The
  launch lasts as long as its tool runs, not 15 minutes: the CLI renews it, and the broker ends
  it 15 minutes after the last renewal.
- `warden launch` says why an operation was not sent, such as that the owner denied it, and what
  to do next. `warden request` says what to do after a request was cancelled too.
- `warden launch` fails, whatever the tool's exit status, and takes no further call when the tool
  stopped waiting for a call that was sent. It says what became of that call, to check before a rerun.
- A `warden launch` that fails after some of its calls were sent [names those that may have changed
  something, and those without an
  answer](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/agent-usage.md#standalone-launcher), by method and
  path, so that the agent does not repeat a deployment. It no longer says that a call was refused
  when it may have been sent.
- When the answer to a call ends a deployment of `warden launch`, `POST /v1/launch/use` answers 502
  and says so, where it answered 403 as if nothing had been sent.
- `warden launch` says on stderr when a call waits for you, and for how long at most.
- When the broker refuses a call of `warden launch`, the launch ends, and its error on stderr has
  the broker's reason, and for a limit when to try again. For a call of the tool it names the call.
- When a tool stops waiting before its call is sent, `warden launch` also says that the request can
  no longer be approved, and to run the command again with a longer time limit or none.
- The approval page of a Nomad operation says that descriptions, warnings and error messages are
  withheld, such as why a deployment failed, and why a group could not be placed. `warden launch`
  tells the agent once per launch when an answer lacks one, or a plan its changed values:
  `Description = <none>` does not mean that Nomad gave no reason.
- One agent can have at most 40 operations and 12 MiB of the 128 and 16 MiB the broker holds.
  Those that were answered or cancelled no longer count, but a deployment counts until its time is
  over, unless the agent cancels it before its plan is answered.
- `POST /v1/launch/create` and `/v1/launch/deploy` answer before the owner is notified. When
  no notification can be delivered, the operation ends as `cancelled`, where they answered 503.
- When the broker starts, it cancels the operations that still wait for the owner, and ends the
  approved ones that were not sent, had no answer or have steps left.
- The audit log has [an entry for each approved
  operation](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/proxy-operation.md#how-long-a-call-lives)
  that is ended, also when its launch closes or is not renewed, or its agent is revoked, or its rule
  stops. It says `by` whom, and `stopped` instead of
  `revoked` when the operation may have been sent. An approved operation that its agent cancelled
  is `revoked` by `agent`, no longer `cancelled`.
- A request waits for the owner for 30 minutes by default, not 10.
- A request ends as a [caller
  timeout](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/configuration.md#how-long-a-request-waits) two minutes
  after the broker last heard a client wait for it with a long poll, so that the owner does not
  approve what nobody waits for. When a tool closes its connection to `warden launch` before its
  operation is sent, the operation ends that way at once. The status that the agent reads is
  `cancelled`, or `revoked` for an operation that was approved. Time in which the broker or
  its database could not answer does not count. A request that no client ever waited for this way
  stays until it expires. A request whose time is over is `expired` instead.
- Build the [local demo](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/demo.md) from source. Releases no longer include demo archives.
- `warden request`, and the `git` and `gh` helpers that ask for a token, wait until the
  request's expiry instead of giving up after 11 minutes, and never give up sooner than that.
  With a broker that sends no expiry they still wait 11 minutes. What they say when they stop,
  and about a request already pending, gives the broker's expiry.
- A native controller's GitHub or Git operation no longer asks GitHub
  what the App may do before it asks for the token. With `WARDEN_GITHUB_REQUEST_ALL=1` it did so
  six to nine times. When the App lacks the permission, GitHub refuses the token and the operation
  answers `denied`, not `unavailable`.
- An [automatic approval
  rule](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/github-app.md#automatic-approvals)
  can give grants of more than one hour. The review page warns. The default stays 15 minutes, and
  the operator's limit on a secret still applies.
- An agent with a bearer key can have automatic approval rules, GitHub rules from the file and
  scheduled reads included. The rule is bound to that key. The review and the rule warn in red:
  whoever copies the key gets what the rule allows, without asking you; to end that, remove the rule
  or revoke the agent. [What outlives
  that](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/github-app.md#if-a-plain-token-was-copied).
- A saved rule of any agent says that it gives nothing once the agent has another key, or is
  revoked. A revoked agent's rule no longer offers to be edited.
- **Always approve…** on a new request replaces the rule that needs review for the same access.
- The approval page says why when it does not offer **Always approve…**: you are approving part
  of the request, or no passkey is enrolled.
- Calls to GitHub reuse open connections.
- `warden list` shows an API secret without `methods` as `any method except CONNECT and TRACE`; an earlier
  CLI shows `*`.
- A method name may hold `-`, as in `M-SEARCH`. The pages and the notification list the
  methods warden knows first, and call any other one unknown.
- `max_window` on SSH targets and API secrets, which had no effect, is ignored: another value
  no longer makes the item unusable.
- A release of a commit that is not on the default branch can be requested, by an agent or under a
  saved rule, also when the two share no history. The approval page, the rule and the grant say so in
  red, and your passkey approves that fact too. If you approved a commit on the default branch and it
  is no longer there, the tag step still refuses. If GitHub does not answer, the request is refused.
- A release tag can have [any
  name](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/agent-usage.md#releases) that git and
  GitHub accept, such as `2026.12.1`, `cli/v1.2.0` or `nightly`. The link to compare with the release
  before uses only tags of the same form. A tag ruleset for `v*` does not cover other names: [add
  yours](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/github-app.md#the-release-app).
  [Upgrade every CLI
  first](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/upgrading.md#releases-of-any-commit-and-tag-name):
  an older one cannot list a grant for such a tag.
- A release is refused before you are asked when git cannot hold its tag beside one that exists, such
  as `cli/v1` beside `cli`, or when its manifest's name would be too long for GitHub.
- When GitHub refuses to put a signed tag in place, the message leads to [the
  steps](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/github-app.md#when-github-refuses-the-tag)
  that use the signed tag already on GitHub, with no new approval. A tag that someone else made
  meanwhile gets a message of its own.
- A tag can hold text that a shell runs. If a workflow of yours starts on release tags, [read the name
  from `$GITHUB_REF_NAME`](https://github.com/caldrin-dev/warden/blob/v0.37.0/docs/github-app.md#the-release-app).
- When an answer of GitHub's about a release is larger than the broker reads, the message no longer says
  to try again.

### Fixed

- **Review and enable** on a rule whose destination changed reads the current destination, lists
  what changed and saves it with your passkey. Before, the rule kept the old destination and
  stopped again at the next request. Where the old value was not kept, the page shows the current
  one: SSH host key fingerprints, or an API's header format, allowed methods and path and pinned
  CA; for a release, the signing key, tagger, manifest settings and release App ID; for GitHub
  access, the App and installation IDs. A release rule needs a new request instead, unless only
  the agent's key changed.
- The review of an automatic approval rule for an API shows its access as one sentence, not one
  word per line.

### Removed

- **Breaking:** the earlier saved rules for operations of `warden launch`, and the records of earlier
  operations. Migration 0010 deletes both. The audit log keeps what became of the operations. Save a
  new rule when an operation next asks you.

## [0.36.0] - 2026-12-26

**Schedule a stopped upgrade.** The broker keeps no local files any more: its state and
audit log are in PostgreSQL, and its data volume goes. Back up the database and the volume
together, then follow the [upgrade
steps](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/upgrading.md#the-audit-log-moves-to-postgresql)
in order. The new release needs migrations 0008 and 0009 and an import of the old log. It
refuses to run while `WARDEN_DB_PATH`, `WARDEN_AUDIT_PATH`, `WARDEN_AUDIENCE_PATH` or
`WARDEN_RELAY_HOST_KEY_PATH` is set. Set `WARDEN_DEPLOYMENT` and, with the relay on,
`WARDEN_RELAY_HOST_KEY_FILE` with your existing key. An earlier release cannot use the database
afterwards: to go back, restore the backup.

**The audit log has no witness outside the database.** A database administrator can rewrite
all of it, and a restored older copy brings back an older log and access that was ended
since. warden reports neither. [Export the
log](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/deployment.md#archive-the-audit-log)
regularly to somewhere those administrators cannot change.

### Added

- `warden-server doctor` has two new checks. `audit.access` fails when the server's database
  role could change or delete an audit entry, or lacks a documented grant on the audit log's
  tables, and names the statements that repair it. It also fails when the role could create
  something in the state schema, or a trigger on any table of the state or catalog schema, or
  owns one of these, because that would run with the rights of the schema's owner. A server
  that logs in as a superuser or as the schema owner fails it: [give it a role of its
  own](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/postgres.md#isolation-and-provisioning).
  `audit.size` shows how much space the log takes and how many entries it has.

### Changed

- **Breaking:** the server and `doctor` refuse to run while `WARDEN_DB_PATH`,
  `WARDEN_AUDIT_PATH`, `WARDEN_AUDIENCE_PATH` or `WARDEN_RELAY_HOST_KEY_PATH` is set, and
  name [what replaces
  it](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/configuration.md#settings-that-are-gone).
- **Breaking:** the image has no `/data` directory and declares no volume, and its user can
  write nothing in it: `/tmp`, `/var/tmp`, `/var/lock` and `/home/nonroot` are read-only too.
  CI refuses an image with a file or directory that its user could write, and
  `scripts/test-image-serving.sh` checks that the image serves with nothing writable.
- **Breaking:** the audit log is in PostgreSQL, one row per entry. Apply migration 0008, move
  the old log with `warden-server audit import FILE`, then apply migration 0009, which
  refuses to run on a log that was not imported. Without 0008 or 0009 the broker does not
  start, `doctor` fails, and the commands that give access or change it refuse: each names
  the file to apply. Revoking an agent or a delegate still works, and its entry waits for the
  log. `passkey remove` needs 0008 only.
- **Breaking:** once migration 0009 is applied, the database refuses every release up to 0.35.0:
  its server and its commands stop with `relation "broker_identity" does not exist`. To go back,
  [restore the
  backup](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/upgrading.md#going-back-to-0350).
- **Breaking:** `WARDEN_DEPLOYMENT` replaces `WARDEN_DB_PATH` and the marker file: its value
  is that file's content. `warden-server init-database` prints it, and so does the offline
  importer, which has no `--marker` any more.
- **Breaking:** `WARDEN_RELAY_HOST_KEY_FILE` replaces `WARDEN_RELAY_HOST_KEY_PATH`: a [secret
  file](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/configuration.md#the-relays-host-key)
  that warden only reads, required when the relay is on. It belongs to root or to warden's user.
  Its mode is 0400, or 0440 for a group: a file that others can read is refused. It may be a
  symbolic link, as in Kubernetes. Keep your existing key, which is in
  `/data/relay_host_ed25519` if you never set the old variable: a new one ends the grants that
  are pinned to the old one. warden no longer makes a key: `warden-server relay-key` prints a
  new one and its fingerprint.
- **Breaking:** the systemd unit has no state directory and no longer sets any path. Put
  `WARDEN_DEPLOYMENT` in `warden.conf`.
- The audience is only in the database. An existing deployment keeps the one it has.
- warden no longer writes any file, nor checks or changes a data directory. Doctor's
  `data.*` checks are gone, and `relay.host-key` checks the relay's key.
- A log that does not verify no longer stops the server, which then only serves what ends
  access and tells the owner. `warden-server audit export` writes the log as JSON lines, and
  `audit verify --from FILE` checks such a file.
- A server waits 5 seconds before it serves, so that an earlier one that lost its database
  connection has ended. That one now ends at most 4 seconds after the last answer it got was
  asked for. A second server for the same deployment is still refused at once.
  `audit import`, `audit accept` and `stage-catalog` with `--replace` or `--extend` wait as
  long.
- `warden-server stage-catalog` with `--replace` or `--extend` refuses a database that does not
  hold the deployment that `WARDEN_DEPLOYMENT` names. With that setting, its other forms refuse
  only another deployment in a schema of the same name. When there is no such schema, they print
  a note that they did not check the database, and go on. The first import does not need the
  setting.
- After a database failover, [the old primary must be stopped or cut
  off](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/deployment.md#after-a-database-failover):
  a broker that still reaches it goes on.
- A change that gives access is committed in one transaction with its audit entries. If
  the log takes no entry, nothing is changed.
- What a passkey approves, a request, an operation or a rule, is recorded only if that
  passkey is enrolled at that moment. Otherwise nothing is changed, and the page says so.
- A change that ends access is committed even when the log takes no entry: the entry
  waits in the database. Entries about what already happened, such as refusals, wait there
  too, at most 1000 of them; the rest are counted in one entry. While the database takes
  nothing, they wait in the server's memory, again at most 1000, and in the server log. A
  crash loses those in memory.
- A waiting entry is moved to the log in one transaction, so warden no longer waits 5
  minutes before it takes over an entry that another process was writing.
- When the database does not confirm a commit, warden says that the change may have been
  made, and where to look, instead of saying that it failed. API calls get a 503; the
  controller API's word for it is `unconfirmed`. Only an answer of severity ERROR counts
  as a refusal: a server that fails during a commit may have made it.
- Writes have time limits. The database ends a statement of an append after 2 s, another
  statement of a change after 10 s, and a change that sends nothing for 10 s.
- PostgreSQL ends a statement of the server after 30 s, and its wait for a lock after 10 s.
  What needed it fails with a database error instead of waiting. The `warden-server`
  commands have no such limits.
- The server exits with an error when a request, an approval, the periodic sweep or the
  writing of waiting audit entries has made no progress for about 10 minutes, as when one
  connection to the database died silently. Before, that lasted until a restart by hand.
  Run warden under a [supervisor that starts it
  again](https://github.com/caldrin-dev/warden/blob/v0.36.0/docs/deployment.md#what-restarts-warden),
  as the Compose file and the systemd unit do.

## [0.35.0] - 2026-12-25

Upgrade the broker and macOS CLI together for device login. No schema
change is needed from 0.34.0. From 0.33.x, first complete the
[PostgreSQL migrations](https://github.com/caldrin-dev/warden/blob/v0.35.0/docs/upgrading.md#upgrading-to-0340).

**Device access applies to every process on the machine.** Only enable
this mode on a dedicated host where all programs can be trusted with
matching saved approvals. Upgrading alone grants no access.

### Added

- Use the [macOS launcher](https://github.com/caldrin-dev/warden/blob/v0.35.0/docs/agent-usage.md#standalone-launcher)
  with an existing Warden device login and no extra signing key. The operator
  must first [bind the device](https://github.com/caldrin-dev/warden/blob/v0.35.0/docs/postgres.md#trusted-launchers)
  to the project, repository, target and origin. Approval pages and saved
  rules identify device-wide access.

### Fixed

- On macOS, the proxy now launches its isolated client even when a hostname
  lookup leaves a resolver socket open.

## [0.34.0] - 2026-12-25

**Schedule a stopped database upgrade.** Existing PostgreSQL installations
need migrations 0003 through 0007 and their service grants. Back up the
database and private volume together. Follow the
[upgrade steps](https://github.com/caldrin-dev/warden/blob/v0.34.0/docs/upgrading.md#upgrading-to-0340)
before starting the new broker.

The new macOS launcher lets ordinary Nomad tools request approval through
warden. Enrollment is optional. Existing host approvals and health, agent
API and controller grants keep their scope. No management access or
automatic approval is enabled by default.

### Added

- Run a tool with [`warden launch`](https://github.com/caldrin-dev/warden/blob/v0.34.0/docs/agent-usage.md#standalone-launcher)
  and approve the exact request when it arrives, or request approval up
  front with `warden request launch`. Check local isolation and HTTPS
  routing with `warden doctor --proxy`. A trusted controller can optionally
  supervise a launch with `--managed`.
- [Save a rule](https://github.com/caldrin-dev/warden/blob/v0.34.0/docs/proxy-operation.md#saved-proxy-rules)
  with a passkey for matching Nomad reads, plans or bounded deployments
  across launches. Limit the duration and number of uses. Revoke the rule
  in **Access** to stop remaining operations and deployment steps.
- [Approve a deployment](https://github.com/caldrin-dev/warden/blob/v0.34.0/docs/agent-usage.md#nomad-deployment)
  covering an exact plan, index-checked registration and monitoring of
  the resulting work. Select task logs or two revision-checked cleanup
  lookups explicitly. Deletion always needs separate approval.
- Stream logs and run [Nomad exec](https://github.com/caldrin-dev/warden/blob/v0.34.0/docs/agent-usage.md#nomad-streams)
  over signed WebSocket connections with time and byte limits. Exec always
  needs approval. Interactive input requires `--stdin` and explicit consent.
  A saved node routing check discloses only HTTP status.
- Enroll a [dedicated management target](https://github.com/caldrin-dev/warden/blob/v0.34.0/docs/postgres.md#adding-a-nomad-management-target)
  with `stage-catalog --extend` while the broker is stopped. Existing
  grants and rules survive the extension. Doctor checks key, audience
  and auth method separation. The broker keeps the management token
  and limits its lifetime to two minutes.
- Bind each launch to a registered key, project and repository. Record
  passkey decisions and single-use operations in PostgreSQL. The broker
  limits approved job responses to selected operational fields.

### Fixed

- The launcher waits for approved blocking Nomad reads beyond 30 seconds.
  Saved polling rules recognize whole-second waits expressed in milliseconds.
- A successful Nomad exec can finish when Nomad omits the zero exit code
  from its terminal result.

## [0.33.0] - 2026-12-25

### Added

- Request Nomad API calls with a combination of policies and roles on
  dedicated agent targets. The owner approves methods and an exact path
  for up to 15 minutes. Health grants keep their filtered response.

## [0.32.1] - 2026-12-24

### Fixed

- Nomad health reads now accept dispatched and periodic child job names.
  A child job with a generated slash used to make the entire read fail.

## [0.32.0] - 2026-12-24

### Added

- Request filtered Nomad job names and states through an API grant capped at
  15 minutes. Owners can save a recurring rule with a passkey. The broker
  keeps the short-lived Nomad token and returns only names, states and counts.

## [0.31.0] - 2026-12-24

### Changed

- **Breaking storage change.** The broker now requires PostgreSQL 16 or later.
  [Migrate state and credential policy](https://github.com/caldrin-dev/warden/blob/v0.31.0/docs/postgres.md)
  before startup. Stop all writers and preserve the matching audit volume.
  Once the new broker starts, restoring SQLite alone can revive stale grants.
  Connect reads exact credential IDs. Vault metadata no longer controls access.

## [0.30.0] - 2026-12-24

This release needs no SQLite migration. Before rolling back, retire any new
controller scopes and finish or cancel their requests. Older brokers cannot
interpret the new fields. See [Upgrading](https://github.com/caldrin-dev/warden/blob/v0.30.0/docs/upgrading.md).

**If you use the Claude Code plugin from GitHub,** run `warden setup claude`
after upgrading the CLI. With a current Claude Code, earlier versions of
that command failed and the plugin stayed at an older version.

### Added

- [Native controllers](https://github.com/caldrin-dev/warden/blob/v0.30.0/docs/native-controller.md)
  can preview permission combinations and bind rights to one session or
  launch in a project and repository. Access requires explicit operator policy.
- Nomad targets exchange a signed JWT over mutual TLS for a short-lived ACL
  token carrying the requested policies and roles. Choose filtered status and dispatch for one job, or API calls
  scoped by the cluster ACL. Development items with static tokens are rejected.
- AWS targets use a scoped STS session for one approved regional request.
  Doctor checks the source, roles and session policies locally. Service
  output requires explicit operator opt-in.
- GitHub operators can authorize individual ordinary App rights on an exact
  repository REST method and path for one launch.
- Use `WARDEN_PROFILE` to run separately enrolled signing agents in parallel
  on one host. Each has its own login, grant records and token cache.
- Rehearse a [PostgreSQL import](https://github.com/caldrin-dev/warden/blob/v0.30.0/docs/postgres.md)
  of broker records and 1Password policy without changing the running broker
  or editing vault items.
- `warden-server doctor --check-github` asks GitHub, with reads only, whether it accepts the Apps,
  what their installations cover, and whether each release repository lists its key and protects its tags.
  Without the flag, `doctor` says in one more line that it did not ask.
- The CLI's archive holds the Claude Code plugin, and Homebrew installs it, in
  `$(brew --prefix warden)/share/warden/claude-plugin`. An account can load its hooks from there
  rather than from a checkout, and `brew upgrade` updates them. `docs/agent-usage.md` says how to
  switch, and how to go back, which has to happen before going back to 0.29.0.

### Changed

- A server that finds a database used by a later version of warden says so, and what to do. Before,
  it only gave the number of a migration that was missing.
- On macOS, the local secret backend needs only to pass through the directories above the policy file
  and the secrets, not to read them, so it works in a sandbox that refuses to list them. Who may own
  or write those directories is checked as before.
- On macOS, a command that waits for the Keychain to give a bearer key, as after an upgrade, says so
  on stderr after 2 seconds and gives up after 2 minutes. Before, it hung without a word. A refused
  read is no longer reported as a missing key, `warden prime` and the session-start hook count the
  read in their 3 seconds, and `warden doctor` reads the key once.

### Fixed

- `warden setup claude` upgrades the plugin again. Current versions of Claude Code refuse to move a
  marketplace to another tag, so the command failed for everyone who already had the plugin. It now
  removes the old marketplace first, and a plugin that was turned off stays off. With a CLI up to
  0.29.0, run `claude plugin marketplace remove warden --scope user` before it.
- `warden setup claude` no longer moves a plugin that follows a local folder, such as Homebrew's or a
  checkout, back to GitHub: it changes nothing, names the folder and exits with an error. The new
  `--github` flag replaces the folder. `--dry-run` now looks at where the plugin comes from and prints
  the commands that would run. The command now needs a Claude Code whose `claude plugin list` and
  `claude plugin marketplace list` know `--json`, and changes nothing with an older one.
- `warden setup git` and `warden setup github` record the stable link in a Homebrew prefix below a private
  directory (mode 0700), not the versioned path behind it, which stops working at the next upgrade.
- The local demo no longer sends a browser or an agent to another program that has the same port on `::1`.

## [0.29.0] - 2026-12-23

Back up warden's whole data directory, with warden stopped, before upgrading: migrations 0021 and
0022 are one-way. Follow the steps in
[Upgrading to 0.29.0](https://github.com/caldrin-dev/warden/blob/v0.29.0/docs/upgrading.md#upgrading-to-0290).

**What changes for a working setup:** a GitHub token grant that nobody uses for 14 days, or 3 days
with a sensitive permission, now ends by itself. `WARDEN_GITHUB_UNUSED_DAYS=0` turns that off. Upgrade the
CLI on your agents' machines too: from an older one you cannot leave a repository out of a request.

**Security:** you can now grant just part of a GitHub token or API request, and forgotten GitHub access ends.
Releases verify against the broker's key only.

### Added

- Before approving a GitHub token request, the owner can leave out repositories or permissions, with
  **Choose what to allow** on the approval page. At least one repository and one permission besides
  `metadata:read` stay, and a level cannot be lowered. The CLI tells the agent what was not granted
  and uses the grant for the rest, Access and History show "Approved in part", and the audit log holds what was
  asked and granted. What is left out stays out of renewals, but it is not a ban: the
  agent can ask again. With an older CLI, only permissions can be left out. Migration 0022 is
  one-way.
- The owner can likewise leave HTTP methods out of an API request, but not change its path. At least
  one method stays, `GET` does not bring `HEAD`, and an older CLI can use the grant. An automatic
  rule that covers the API can still give a method that was left out. SSH, commit signing and
  release requests are still approved whole.
- A GitHub token grant that its agent leaves unused ends by itself, after 14 days, or 3 days
  with a sensitive permission. `WARDEN_GITHUB_UNUSED_DAYS` sets another number, and `0` turns it
  off. Only time in which the server runs counts, and existing grants get a full new count at the
  upgrade. History and the audit log say that the grant was unused, without a notification, and
  the agent is told to ask for a new one. From one day unused, Access and the ending-soon notice
  say how long the grant has been unused, and when it will end for that. Migration 0021 is one-way.

### Changed

- After an approved GitHub token request, `warden request github` checks the extra permissions
  of the grant too. It refuses one that lacks an extra it asked for, unless the broker says that the
  owner left it out, or that has an extra it did not ask for.

### Fixed

- `warden doctor` and `warden setup github` can check the GitHub setup with the git that comes with
  Apple's Xcode. 0.28.0 said that git listed its configuration in a form not known, though the
  setup itself was right.

### Security

- The maintainer's own key, which signed the releases before 0.13.0, is no longer in
  `docs/release-signers`. Only the key that warden's broker holds is trusted. Verify a release before
  0.13.0 [against the file at its tag](https://github.com/caldrin-dev/warden/blob/v0.29.0/docs/verifying-releases.md#1-get-the-release-key) (#244).

## [0.28.0] - 2026-12-23

Back up warden's whole data directory, with warden stopped, before upgrading: migrations 0018 to
0020 are one-way.
Follow the steps in [Upgrading to 0.28.0](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/upgrading.md#upgrading-to-0280).

**What can stop a working setup:** `WARDEN_GITHUB_REQUEST_ALL` set to anything but `1`, a directory
of warden's files that others own or can write to, a tool that rotates the audit log, two vaults with
the configured name, one GitHub App used for both agents and releases, one key used to sign both
commits and releases, API calls and items that the stricter proxy checks refuse, a relay password of
only spaces, a target whose host key was only in the machine's `known_hosts`, and a reverse proxy
that adds a second `Tailscale-User-Login` header. Scripts: `warden request` exits 3, not 1, when it
stops waiting for a request that is still pending, `warden revoke` refuses another session's grant,
and only starting the server creates the database. A server that cannot open its database or its
audit log can stay up while it waits: monitor `warden-server healthcheck`.

**Security:** warden refuses an audit log that was cut or replaced, and checks API calls and their
answers more strictly. Agents and releases must use separate keys and Apps. One agent's requests can
hold back the others less. `warden ssh` trusts only the host keys you gave warden. The bundled SQLite
has the fix for a known vulnerability.

### Added

- The owner gets a notification when a server has not been able to open its database for 5
  minutes, as with a full disk or a damaged file, and once a day while that lasts. Such a server
  now stays up, tries again every 15 s and starts once the database opens, where it used to exit
  at once. While it waits it never creates a new database. What waiting does not help, such as a
  database of a later version or a directory that others can write to, still ends it at once.
- `warden setup git --undo`, with or without `--local`, and `warden setup github --undo` take
  the setup out again. They put back what setup replaced, leave what was changed since and say
  what they did. `setup git` now records in the same git configuration file what it replaced,
  and `setup github` keeps the helpers and the `useHttpPath` it found, where git ignores them.
  `setup git --undo` goes by the file that setup wrote alone. It leaves `gpg.format` and
  `commit.gpgsign` as they are if you set a signer of your own there since, and prints the commands
  that reset them, also after setup ran again. It names the files included from there that set how
  commits are signed, as signing may have changed there, prints the commands that turn it on
  again, and says how to check other repositories.
  Neither undo changes anything when a global configuration file cannot be read, and neither `setup
  git` nor its undo does when what setup recorded there was damaged, or no longer says which signing
  program setup wrote and that is not certain: they print the commands that say it. Undo takes out
  any signing program called `warden`, unless you said with such a command that setup wrote none. A
  setup by 0.27 or earlier can be undone too, also after this version's setup ran over it, but what
  it replaced was not recorded: undo names what it removed and says when commits are now unsigned.
  It also names another global file, or an included one, that still holds warden's settings.
- The owner gets a notification when warden refuses the audit log because it was cut,
  replaced or changed, and another kind when the log could not be checked or written for
  5 minutes, as with a full disk or a lock that is never released: when it begins and once
  a day while it lasts, also from a server that does not start because of it. Migration
  0019 stores when each was last sent. If the database cannot store that, a server that
  cannot open its log stays up for up to an hour after the notification, so that its own
  exits do not repeat it. It tries the log again every 15 s and starts once the log opens and
  the database can be written. A stop signal ends it at once, and something that stops and
  restarts it meanwhile, such as a monitor that acts on the health check, can still repeat the
  notification at each start.
- `warden-server doctor` has a new check, `audit.log`, which fails when warden refuses the
  audit log, could not check, write or create it, or has no disk space for it, and says what
  to do.
- A running server now also refuses a symbolic link put in place of its audit log, as it
  already did when it starts.
- `warden status` shows the goal and session label of each of the agent's live
  grants, and the methods and path of an API grant. `GET /v1/grants` returns the
  `goal` and `session` for it; an older broker or CLI works without them.
- `warden setup github --local` has git take GitHub tokens from warden in the current
  repository only. It leaves git's global configuration and `gh` alone, and
  `--local --undo` removes it. `warden doctor` reports such a setup as one, and
  `warden hook check` now suggests this command (#204).
- `warden doctor` fails when git's signing program, its GitHub credential helper or the
  `gh` wrapper names a program that no longer exists, or a versioned path that running
  setup again would replace, and names the command to run (#205).
- `warden-server audit accept` takes a new audit log after the old one was archived, or
  what is left after a loss. It first says what is missing, and the log then records it.
- `warden-server doctor` has a `connect.items` check: it validates every SSH target and
  API secret item in 1Password and names each unusable item and field, never a value
  ([#249](https://github.com/caldrin-dev/warden/issues/249)).
- A release signing item can be a 1Password SSH Key item: warden reads the item's own
  private key field. A custom `private_key` field still works. An item with two
  different keys is refused ([#226](https://github.com/caldrin-dev/warden/issues/226)).
- `warden-server audit verify` also checks that the log holds the last entry the database
  knows, when `WARDEN_DB_PATH` is set. It fails if that database is missing or cannot be
  read.

### Changed

- Only starting the server creates a database. `warden-server agent`, `delegate`,
  `audit accept`, `enroll` and `passkey` now fail on a missing or empty one, where they used to
  create it: after a wrong `WARDEN_DB_PATH` or with a volume that was not mounted, a server
  waiting for its database could then open that empty one. On a new installation, start the
  server before you run them.
- Building warden from source needs Rust 1.100 or later. The builder image and CI use
  1.100.1.
- The agent instructions that `warden prime` prints say to pass on the fingerprint words
  before the person decides, and that a token, password or key found on the way, such as in
  a `.env` file, is off limits too. They were tried with Claude Sonnet and Haiku agents on a
  test broker ([#78](https://github.com/caldrin-dev/warden/issues/78)).
- The approval of a commit signing request reads the item list once each time it checks the
  key, instead of up to four times. The check is refused if it takes more than 20 seconds,
  as a signature is.
- A native controller's SSH login, and each check of its GitHub operations against the
  policy, read the item list once instead of twice.
- `warden release publish` sets the release's tag name to the approved tag. When GitHub
  does not confirm the publish, the broker reads the release again: a release that is
  public is recorded and compared with what was checked, as any other. When the broker
  cannot tell, it writes a `release_publish_unconfirmed` audit entry, tells the owner and
  answers that the release may have been published.
- A release step that fails once it is used answers `409` and says that the step is used,
  and that the tag or the files are in place when they are, instead of a `5xx` or "try again
  later". Its outcome is always written to the audit log, as a new `release_step_failed`
  entry: `release_refused` is now only for a call that did not use the step. A repeat of
  a step that is not known to have finished says so, instead of "already done". The same
  holds when the broker itself fails during a step: the outcome is recorded, the owner is
  told if it was a publish, and the answer says that the step may have taken effect.
- A release step takes the broker at most 45 seconds, and one it cannot start within 15 is
  refused with nothing used. The publish call may take 12 of them, which leaves time to
  read the release again. `warden release` waits 60 seconds, and when the answer is lost it
  says that the step may have taken effect and what to check.
- The steps of one release grant run one at a time: a call made while another runs is
  refused, with nothing used. Before, the end of one step could end the grant while
  another was still running.
- The broker reads up to 1 MiB of GitHub's answers about commits, tags and releases,
  instead of 64 KiB for most of them, so a commit with a long message can be released.
- GitHub token calls that the broker's device cache may answer, and those that name no
  permissions, are limited to 600 a minute per agent. Past that they get a `429` that
  says when to try again.
- The SSH relay paces connections that do not log in: after 100 at once from an
  address, one gets its turn every 0.2 s, and after 200 overall, one every 0.1 s. New
  connections wait for their turn, about 4 s at most. Up to 20 of an address and 40
  overall wait at once, apart from the 5 and 10 that may log in at once; more are
  refused. Connections that log in do not count.
- Every error of an agent's proxied call that may have reached the API says that the call
  may have taken effect: a timeout, a lost connection, an answer refused for its
  size, compression or charset, and an internal error of the broker. An error from
  before anything was sent does not say so. A connection lost after it was made is
  now `upstream connection failed`, not `upstream unreachable`, and a grant that
  ends while the broker is still connecting is `grant revoked` or `grant expired`,
  without `during the call`. `warden http` says the same when the broker's own
  answer is lost or unreadable, and when it cannot write the API's answer out. A
  failure to remove the local record of a revoked or expired grant is added to what
  it says about the grant, and no longer replaces it and its exit code. The
  `proxy_call` audit entry of any failed call
  has the same message, with the upstream's status and the bytes received if an
  answer had started.
- The passkey enrollment page says to enter the code from your terminal, which
  holds for the local demo as well as for `warden-server enroll`.
- The local demo guide and the README are shorter, and the commands in the
  README and `docs/` carry no shell comments, which broke them when pasted into
  zsh.
- The SSH code uses the stable `ssh-key` 0.7.1, with russh 0.66.2. The relay
  offers the same algorithms as before, and a test now fixes that list.
  `chrono`, which is unmaintained, is no longer in the build.
- The `request_created` audit entry of a renewal the owner started says
  `"by":"owner"`, so the log tells it from a request the agent made.
- The `commit_signed` audit entry records the committer as well as the author.
- The 1Password vault's id is looked up again after a minute, so a vault that was
  renamed or replaced stops serving policy without a restart.
- While 1Password Connect is failing, requests that wait for the same vault lookup share
  its outcome instead of each trying in turn.
- While Connect cannot answer the vault lookup (no connection, a cut answer or a server
  error), warden keeps using the last vault id, for up to five minutes after Connect gave
  it. Any other failed lookup drops the id at once.
- A commit signature reads the item list once and at most four release signing items at
  a time, and is refused if reading the keys takes more than 20 seconds.
- A native controller's commit requests, approvals and signatures read the item list
  once, instead of four times, each time they read the commit signing key, so they make
  fewer requests to 1Password Connect. Each of these reads is now refused if it takes
  more than 20 seconds.
- A request that carries the `Tailscale-User-Login` header more than once is
  refused as if it had none. Tailscale Serve sends it once, so only a reverse
  proxy that adds a second one is affected.
- On Linux, the sockets of per-grant agents move from the shared temporary
  directory to `sockets` in the CLI's state directory, or to
  `$XDG_RUNTIME_DIR/warden` when that path is too long for a socket. Grants
  already installed keep working with `warden ssh` and `warden ssh-config`, and
  `warden hook check` knows their sockets from the grants' own records.
- The server refuses to start when the audit log, the audience or, with the
  relay on, its host key is in a directory that others can write to. Before,
  only the database's directory was checked. `warden-server doctor` checks
  each separate directory too.
- The log line for an item left out of the listing says why, naming the field
  and never its value.
- The server refuses to start when one of those directories, or the
  database's, belongs to a user other than warden's and root.
- `warden hook check` now has one limit on the directory entries and files it
  looks at for all the `Include` lines of `~/.ssh/config`, instead of one per
  directory.
- `WARDEN_GITHUB_REQUEST_ALL` accepts only `1`, or nothing for off. Any
  other value, such as `true`, was silently off and now stops the server.
- The server warns at start about a `WARDEN_*` variable it does not know and
  about a limit that is set but blank. `warden-server doctor` reports both
  under `settings`.
- `warden request` handles SIGTERM like Ctrl-C: it withdraws the request it
  made and exits 130.
- `warden request` exits 3, not 1, when it stops waiting on a request that is
  still pending.
- Each agent may ask what warden offers for a repository 60 times an hour, not
  counting answers the broker still holds. Past that, `warden prime` leaves
  the repository out, `warden list` says it could not be read, and both still
  print everything else. The limit is separate from the one on GitHub tokens,
  and names that differ only in case now share one answer (#254).
- `warden revoke` refuses a grant that another session of the agent asked for,
  because a revoke ends it for every session, and says which session that is.
  Pass `--session` with the label used on the request, or `--other-session` to
  revoke it all the same. It spends at most 3 seconds finding out whose grant it
  is, then goes ahead.
- Ctrl-C, SIGTERM or a closed terminal during `warden revoke` still removes the
  grant from this machine, then exits 130.
- `warden revoke` removes an SSH grant whose local record is missing or damaged: it
  makes the grant's `ssh-agent` forget the key and says what may be left. When the
  broker call and the local cleanup both fail, it reports both.
- A command that is done no longer waits for work that is still blocked, such as a
  Keychain prompt or a name lookup.
- `warden status` shows a session label in quotes.
- The agent instructions let a session reuse another session's harmless grant
  only when its goal covers the work, and say that rerunning a workflow needs
  `actions:write` to be on offer.
- New requests refuse free text (goal, session label, working directory) with
  a space other than U+0020, a blank, unassigned or private-use character, more
  than 4 combining marks in a row, or a combining mark or emoji presentation
  selector that is not on a visible character. Stored requests still load.
  A CLI from 0.27 or earlier whose working directory name holds a newly refused
  character gets a 400 on automatic GitHub requests until it is upgraded too.
- A refusal of free text names the character to change and its position, such as
  `U+202F at character 9`.
- New release requests refuse a tag git would not accept: an empty
  pre-release identifier or a `.lock` suffix.

### Fixed

- The approval page of a request that cannot be approved because a grant of its agent is damaged now
  has a Deny button. Before, the request could only be denied on Pending.
- While a server waits for a database that it cannot open, it logs a warning about its data directory
  once, and again only when it changes, instead of every 15 s.
- A running server that is told to stop closes its database. Everything is then in `warden.db`, where
  recent data could stay in `warden.db-wal`, and a copy of `warden.db` alone could be empty. A
  backup should still hold the whole data directory.
- A server and a `warden-server` command that open the database at the same moment, at the first
  start or the first one after an upgrade, no longer fail with errors such as `table
  automatic_rules already exists`. One migrates the database and the other waits for it. The
  migrations of an upgrade are now applied all together or not at all.
- One damaged entry in the database no longer makes the Pending, Access, History or Automatic
  approvals page fail. It is shown as unreadable, with its id where that can be read, and the
  others as before. An unreadable grant can be revoked, a request denied and a rule removed. When
  the id of a grant or request is damaged too, the page says how else to end it. Nothing
  unreadable can be approved, and while a rule or an agent cannot be read, the Automatic
  approvals page can only pause or remove rules.
- One damaged grant or request in the database no longer stops relay logins, new SSH requests, the
  notices before a grant ends or the expiry of requests for the others. The lists an agent gets of
  its grants and pending requests leave it out, and are an error only if none can be read. Access
  also comes up with a damaged operator-approved GET.
- While a live grant of an agent cannot be read, that agent gets no GitHub token, commit signature
  or release step, from a rule or from an approval, until the owner revokes the damaged grant on
  Access. Before, a grant whose kind was damaged could be passed over for another one.
- Removing a rule, or revoking an agent, also ends a grant whose own id is damaged. An open relay
  session ends when its grant is no longer found in the database.
- A server that does not start because an automatic approval rule cannot be read says what to do.
  Revoking the rule's agent is now enough to start it.
- Removing a rule works when its revision is damaged, or the request that a grant of it names.
  The audit log then gives revision 0 for a revision that cannot be read.
- A server that does not start because a live grant or a pending request in its database is
  damaged says which one and what to do, instead of only `malformed JSON`.
- An error about a stored request, grant, waiting audit entry or passkey that cannot be read back
  as JSON no longer quotes what is stored. It gives the kind of error and where, and for a passkey
  its id.
- The notice about a release that may be public, or that differs from what was checked, is kept
  until a channel takes it: it is sent again at the next start and hourly, and not while it is
  still being sent, even if the server's clock is set back. Before, it got one try,
  and a stop, a crash or a network that was down lost it. The notice names the release only if the
  stored outcome and the grant agree on it. Otherwise, also for a cut publish whose grant cannot be
  read, it says so and names the grant to look for in the audit log.
- `warden doctor` recognizes the signing program that `warden setup git` recorded whatever its
  file is called. With one not called `warden` it said that git does not sign through warden.
- `warden setup git` checks which signing settings git goes by once it is done. When git reads
  another value after warden's, as from `config.worktree` or an included file, it names the
  setting and its file and exits 1. `warden doctor` names it too, where it suggested a command
  that changed nothing. In a repository whose own configuration keeps it from signing through a
  global setup, setup says so instead of claiming that commits are now signed, and doctor passes
  and names the setting, as that is a choice. Where warden was set up in the repository itself,
  doctor fails, also when the signing program was changed since.
- `warden doctor` and `warden setup github` no longer report that they could not check when
  `useHttpPath` for a host other than GitHub is not a boolean.
- A `warden request api`, `signing` or `release` that is approved with another grant than
  the one asked for, or with an API grant that has already ended by this machine's clock, now
  revokes that grant if the request created it. If the revoke fails, the error says that the
  grant may still be live. A grant that the broker does not say the
  request created is not revoked. In both cases the error names the grant and gives the
  command that revokes it.
- `warden request api` checks that it can record a grant on this machine before it asks the
  owner. If recording still fails after the approval, the grant is left live, and the error
  gives the commands that collect it and revoke it.
- `warden request ssh` no longer revokes a grant of another kind that its request did not
  create.
- A server that starts tells the owner of a release publish that a stop or a crash cut before
  its outcome was recorded, and records `release_publish_unconfirmed`, or
  `release_published_changed` for a release that was published and not yet compared. Before,
  only the start of the step was in the audit log and nobody was told. Migration 0020 keeps
  which publishes have an outcome; those from before the upgrade are not reported.
- A release publish that was never sent, because writing its start to the audit log took all of
  the step's time, is no longer reported as one that may have been published.
- An audit log that hangs, or refuses the entry, no longer holds back or fails a release step that
  was done. The outcome of a tag, manifest or publish step is stored in the database first and the
  log has 2 seconds to take it. The broker then goes on to compare the release, tell the owner and
  answer the agent, with success for a step that was done, and the entry is written later. Before, a
  refused entry was lost and the agent got an error.
- The warning on the grants page about audit entries that are still to be written no longer says
  that access was ended: how a release step ended can wait there too.
- When the GitHub permission file cuts several automatic approval rules, one that cannot be cut
  no longer keeps the others from being cut. If the audit log does not take the entries, the
  owner is told only of the rules whose entries are missing, and now also of rules that were
  reduced rather than stopped.
- A server that panics exits as fast as one that stops: a stuck system call gets 2 seconds. A stop
  also waits for the audit entries of changes that ended access, within its limit, so that the
  next start does not write one of them twice.
- A server that is told to stop finishes the notifications it is sending and the calls whose
  agent has left, and records how they ended. It dropped them before, and still drops a
  controller's operation once the controller has left. This shares the 10 seconds that
  requests in flight already had, and the server log says how many tasks were left if that
  was not enough. The audit log then gets up to 2 seconds, and a stuck system call, such as
  the lookup of a name, up to 2 more: that one could hold up the exit until the container
  was killed. A server that stops because a listener failed now logs the error at once.
- A device's GitHub token call that waited for another call minting the same token is told
  why that mint was refused, instead of `token cache busy`. If the mint was a forced
  refresh, it gets the token the broker still holds. `token cache busy` is now said only
  when a refresh meets a mint in progress, or too many calls wait or mint at once.
- `warden`, `warden-server` and `warden-demo` no longer panic when their output cannot be
  written. A reader that leaves, as in `warden status | head -1`, ends the output quietly
  and the command finishes as usual. Any other failed write, as on a full disk, turns a
  success into exit 1, except for `warden prime` and the `warden hook` commands, which
  always exit 0, and for the server's log, which does not change the server's exit code.
  A command whose output is its result (a token, a key, an enrollment code, an API
  response) exits 1 in both cases. An output that was already closed when the command
  started (`>&-`) counts as `/dev/null`: what is written there is lost without an error.
- An approved `warden request`, `warden request collect` and the `warden release` steps say
  what was done, and under which grant, when their output cannot be written, so that an
  agent does not ask the owner again. `warden-server agent add` says how to recover an
  agent whose key could not be written.
- `warden-server doctor` fails `release-app` when a repository has a release signing key
  but no release App covers its owner, and names the repository. It passed, though every
  release request for it was refused.
- `warden-server doctor` lists every check it did not run when the configuration is
  invalid. It left out the signing keys, the GitHub Apps, the local backend and the
  waiting audit entries. The listeners are now listed as `listener`, not `listeners`.
- The broker refuses a FIFO at `WARDEN_RELAY_HOST_KEY_PATH` instead of waiting on it
  forever at startup.
- `warden` shows the real error when it cannot reach the broker, or the broker fails,
  before a GitHub request or token. It said to upgrade the broker.
- `warden request github` no longer leaves an approved grant that is not the one it asked
  for unnamed. It revokes one that its own request created, and names any other with the
  command that revokes it.
- A relay target's `password` that holds only spaces counts as blank, like every other
  field, and the target is refused unless it has a private key.
- Pausing or deleting an automatic approval rule while warden applies a reduced GitHub
  permission file to it no longer fails the page or agent request in progress with
  "request already decided". A missing rule version or GitHub file entry is named as
  such, not as a request that is no longer pending.
- The approval and Access pages for GitHub tokens say that a token already issued also
  expires on its own, at most an hour after it was issued, and that an expired grant,
  like a revoked one, issues no new token.
- While the server's clock is wrong, the Pending, Access, History and Automatic
  approvals pages say so and what still works. Pending and Access list everything that
  has not been ended, Access the 100 grants that end last at most, so that it can be
  denied or revoked; before, both were empty. An approval link says why it cannot be
  used. Rules can be paused or removed but not added or changed, and those with an end
  date are no longer shown as expired.
- The history page says that access ended "while the server's clock was wrong"
  instead of giving a time in the year 9999.
- `warden-server passkey remove` says why a passkey cannot be removed while the
  server's clock is wrong, and that it approves nothing until then.
- Saving an edit of an automatic approval rule that was changed, paused or removed
  meanwhile says so, instead of "this request was already decided" or "this ceremony
  is not of the expected kind". Opening a rule that is gone says that it no longer
  exists.
- `warden request ssh` checks its local directories, and that `ssh-agent` can be
  run, before asking the owner, so a problem there no longer costs an approval.
- An approved SSH grant that cannot be installed is revoked and named, rather
  than left live.
- Approving or denying a request that expired meanwhile, or whose agent was
  revoked, now says so instead of "this request was already decided". So does
  approving one together with an automatic rule.
- Enabling an automatic rule, alone or with an approval, asks the owner to review
  again when the agent's key or the grants it ends changed meanwhile, instead of
  answering "internal error".
- An approval that waited behind another change checks the request's expiry
  after the wait, so an expired one no longer writes an `approved` entry.
- An enrollment code is spent only once the passkey prompt is ready. A failure
  before that leaves the code usable. Its expiry is checked after any wait for the
  database, so a code that expires during the wait is refused.
- One waiting audit entry that cannot be written, for example after a downgrade, no
  longer keeps those after it out of the audit log. The grants page still warns about it.
  Later revocations that are on record no longer report that they are not.
- Approving a commit signing or release grant ends only the grants it recorded
  in the audit log. If they change in between, the approval is refused and
  can be tried again.
- `warden ssh` and `warden ssh-config` skip a grant whose agent no longer
  answers, such as after a reboot, and exit 5. The message names the grant to
  revoke before asking again.
- `warden hook session-start` removes the temporary offers-cache files that an
  interrupted run left behind.
- `warden revoke` and the cleanup of ended grants stop a grant's `ssh-agent` also
  when its socket is gone.
- A path containing `${` is refused in ssh options, because ssh would expand it.
- When GitHub refuses a token because the App's installation no longer holds
  permissions of the grant, the refusal names them instead of saying that the
  repository may be unreachable (#284).
- A release published while the audit log cannot be written is still compared
  with what was checked, and the owner is still told when it differs. Only if
  the database cannot keep the entry either does the answer say that the release
  was published but could not be recorded.
- The approval pages clip an agent's text at its own box, so it cannot draw
  over the lines around it. This includes the calls in flight that the Access
  page refreshes.
- The commit title on the release approval page keeps only plain spaces and at
  most 4 combining marks in a row, like a goal. Tabs and every kind of line
  break in it become spaces, so words stay apart, and the page says
  "(no title)" when nothing visible is left.
- `warden setup git` and `warden setup github` record Homebrew's stable link, such as
  `/opt/homebrew/bin/warden`, on a default installation, whose directories are writable by
  the group that manages it. They recorded the versioned path there, which stopped working at
  the next upgrade. A link is now accepted when only those who can replace the binary itself
  could repoint it, and is found on `PATH` when warden was started by the versioned path. The
  directories behind each link on the way are now checked too, with their access control lists,
  and a sticky directory that a group can write, such as a shared Nix store, no longer rules a
  link out. A macOS volume mounted without ownership does. Run setup again to correct an earlier one (#205).
- `warden setup github` checks which credential helpers git will use once it is done, and that
  git sends the repository for every GitHub URL. When git reads another entry after warden's,
  setup moves its own settings to the end of the file, so that logins to other hosts keep
  working. Where that cannot help, it names the entry and its file and exits 1. `warden doctor`
  sees such entries too, in included files and `config.worktree` as well, and those for one
  owner or repository. Both need git 2.26 or later.
- `warden setup github` says which `useHttpPath` it replaces, and changes nothing when git
  cannot read the value that is there.
- `warden hook check` and the documentation suggest `token=$(warden github token …) &&
  GH_TOKEN=$token gh …`, so that `gh` does not run with its own login when warden refuses.
- The Back to Access and View rule history links on the automatic approvals
  pages are readable in dark appearance and are full-height touch targets.

### Security

- An integer overflow in a release build now stops the task it happens in instead of
  wrapping to a wrong number, as it already did in test builds. No overflow is known.
- A release App that is also the agents' GitHub App is refused, and `warden-server doctor`
  fails: warden compares the App ids and the private keys. Agents' tokens are still issued
  from that App, so take the agents' App off the tag ruleset's bypass list. See [Upgrading](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/upgrading.md#1password-items-and-signing-keys).
- The broker removes the second link to the relay's host key that a crash during its
  creation could leave next to it, at a later start.
- A change to the GitHub rules file (`WARDEN_GITHUB_RULES_FILE`) that removes or reduces
  a rule ends its grants even while the audit log is stalled, and no longer holds up the
  expiry of requests.
- Proxied calls refuse an answer that says it is partial (status 206 or 226, a
  `Content-Range` in bytes or an unknown form, an `IM` header, `multipart/byteranges`)
  with a 502, and the request headers `Request-Range` and `A-IM`, so that redaction sees
  whole answers. See [Upgrading](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/upgrading.md#stricter-proxy-checks).
- A relay session that is revoked, stopped or fails while it is being set up always cuts
  its connection to the target. It could stay open until its keepalives failed.
- A relay login refused by the limit on sessions writes a `relay_session_refused` audit
  entry, within the limit on such entries.
- The broker reads at most 32 request bodies at once with one agent's key
  before their signatures are verified, and answers 503 beyond that, so that
  slow bodies sent with one key cannot hold all of the agent API's connections.
- The broker finds the agent of a signed request by the public key in its
  signature. A request whose key is not enrolled gets a 401 before its body is
  read, and the answer no longer depends on whether the agent it names exists.
  The log line of a refused signed request adds the key's fingerprint.
- Enrollment refuses an `ecdsa-sha2-nistp256` public key whose point is not in
  the uncompressed form OpenSSH writes, so a key has one fingerprint and stays
  with one agent. `warden` refuses such a line too.
- Bodies sent with one agent's key may take at most 8 MiB of the 32 MiB the
  broker reads before checking signatures, so one agent cannot use it all.
  Beyond that the agent gets a 503 and can try again (#260).
- An SSH request, or an agent's signing key, that carries a certificate under a
  plain key's type name is refused. The type check read the certificate as the
  Ed25519 key it is for.
- A request over the agent's limits is refused before the secret backend is
  read.
- Every request that makes the broker read the secret backend counts towards the
  agent's limit on new requests, including one that the policy refuses or that
  fails. A repeat of a pending request, or of a live device read, is answered
  without reading the backend and does not count; an API request must ask for the
  same methods and path in the same words. A device that repeats a read after its
  policy changed learns so when it uses the grant, and is told to revoke it and ask
  again.
- `POST /v1/github-token` calls that check an automatic approval rule have a limit
  of their own, as large as the one on new requests and apart from it: calls that
  fail do not hold back requests, nor requests such calls. A call counts before the
  broker reads the GitHub App, also when the rule does not cover it, and one that
  names no permission but `metadata:read` is refused without reading it. The `429`
  says which limit it is.
- A renewal the owner starts that a limit refuses is no longer recorded in the
  audit log as a refused request of the agent, and an agent's refused requests,
  those for a GitHub token included, do not hold a renewal back.
- Commit signing refuses a key that is also a release signing key, at approval and for
  each signature. It also refuses while a release signing key cannot be read
  ([#217](https://github.com/caldrin-dev/warden/issues/217)). Check the
  `commit-signing` line of `warden-server doctor` after upgrading.
- warden refuses every request while the Connect token sees more than one vault with
  the configured name, and `connect.vault` fails in doctor. Before upgrading, check that
  only one has it.
- An item that Connect reports as archived or deleted counts as absent, and the
  `connect.items` check of doctor says how many it ignored. An item in a state that
  Connect does not document refuses every request that reads items with its tag. See
  [upgrade notes](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/upgrading.md#1password-items-and-signing-keys) before upgrading.
- The broker answers `GET /v1/offers`, which `warden list`, `warden prime` and the
  session-start hook call, from memory for up to a minute instead of reading every
  target and API secret item for each call. When something could not be read, it
  tries again after 5 seconds. An item the owner adds, changes, hides or removes
  can take up to a minute to show in the list; requests, approvals and uses still
  read the policy each time.
- The broker answers `GET /v1/commit-signing/key` from memory for up to a
  minute instead of reading the signing key for each call. After a failed read
  it waits 5 seconds before it tries again.
- A system clock before 1970 now makes everything expired, instead of nothing.
  While it lasts, nothing is marked expired or deleted for good. Requests,
  approvals, enrollment and any use of a grant are refused with the reason.
  Revoking, denying and cancelling still work, except for an agent that signs its
  requests: `warden-server agent revoke` ends its access.
- Automatic approval checks dated ahead of a corrected clock no longer count
  towards an agent's limit.
- `warden ssh` and `warden ssh-config` accept only the host keys pinned in the
  grant, and no longer also those in the machine's global `known_hosts`. The
  `ssh` commands in the agent protocol do the same.
- Proxied calls and path prefixes refuse a `%` that is not followed by two
  hex digits, and escapes that decode to a control character or not to UTF-8.
  With the local backend, one entry this makes invalid stops the server from
  starting: run the new version's `warden-server doctor` before switching.
- Refused request headers are recognised in other punctuation spellings,
  such as `X_Forwarded_Host`, which some servers read as the dashed name.
- Agents cannot set `Accept-Charset`, or name a charset other than UTF-8 in
  `Accept` or `Content-Type`. Redaction also reads responses as UTF-16 and
  UTF-32, escaped and base64 forms of the secret included, and a response that
  declares a charset redaction cannot read is refused with a 502. See
  [upgrading](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/upgrading.md#stricter-proxy-checks).
- The Connect and ntfy tokens read from `*_FILE` settings are no longer copied
  into memory that is not wiped while the configuration is read.
- The broker no longer adds to an audit log that was cut, emptied, moved, replaced or
  restored from an older copy. The database now keeps the last entry of the log (new
  migration 0018), and the server and every `warden-server` command that writes to the log
  refuse one without it, also after a restart. What gives access is refused until the log
  is put back; revoking still works, and its entries wait in the database. Do not rotate
  the log while warden runs: the deployment guide now says how to
  [archive it](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/deployment.md#archive-the-audit-log) and
  [recover](https://github.com/caldrin-dev/warden/blob/v0.28.0/docs/deployment.md#if-the-audit-log-was-cut-or-replaced).
- The ntfy topic URL is redacted in debug output, like the webhook URL. Both
  URLs are redacted, not wiped from memory.
- The signing key fingerprint printed after a commit signing approval is
  cleaned of control and bidirectional characters.
- The documentation says not to use a bearer key with a loopback `http` URL on
  a shared machine.
- The release workflow passes image digests between jobs as job outputs
  and refuses to move the image tag of a version once it is set, whether or
  not the release is published.
  `scripts/sign-release.sh` also requires GitHub to hold the same signed
  tag object and the image to be pullable without an account.
- The broker and the demo now bundle SQLite 3.54.1, which fixes RUSTSEC-2026-0459
  (CVE-2026-119375), and `cargo deny` no longer exempts that advisory (#197). This
  change needs no database migration.
- `warden list --json` writes control and invisible characters in the broker's
  answer as `\u` escapes, so they do not reach the terminal. The data is unchanged.

## [0.27.0] - 2026-12-19

Back up the broker before upgrading. This release has no database
migration. Review any installation-wide **Allow all** rules first.
With request-all enabled, those rules can cover new GitHub permissions.
Upgrade the broker before clients that use the live picker.

### Added

- Choose GitHub permissions from a searchable list of App, installation
  and missing rights in automatic approvals. The list refreshes while
  open and approval verifies the reviewed selection again.
- Native controllers can inspect the live permissions for one enrolled
  project and repository without receiving a token.

### Changed

- GitHub determines the available permission names and levels. New names
  are sensitive and require explicit selection. With request-all enabled,
  future read and write levels can become requestable. Admin requires an
  explicit extra.
- Older clients can reject new names and admin levels. A well-formed
  permission outside a token grant now returns a refusal with status 403.
  The upgrade creates no rules or grants.

## [0.26.0] - 2026-12-18

Back up the broker database before upgrading. From 0.24.0 the broker applies
two one-way migrations. Migration 0016 preserves reductions to GitHub
installation approvals and 0017 adds native controllers. Upgrade the broker
first. Leave controllers unconfigured to keep existing workflows unchanged.

### Added

- Optional native controllers can request a single repository operation
  under an operator-defined ceiling. Warden holds the credentials and can
  stop active calls. Migration 0017 creates empty controller tables.
  Existing agent grants and passkey rules are unchanged.
- An optional TOML file controls installation approvals. Increasing access
  requires a passkey. These settings were prepared for 0.25.0 and are
  shipping for the first time here.

## [0.25.0] - 2026-12-16

Prepared on this date and first published with 0.26.0. There is no 0.25.0 tag.

### Added

- An optional broker TOML file controls GitHub installation approvals. The
  web interface asks for a passkey before increasing access. Reductions
  revoke affected grants and survive a file rollback. Migration 0016 records
  the remaining permissions separately from the original signed review.

## [0.24.0] - 2026-12-16

No new database migration. Upgrade the broker first. Installation-wide rules
start disabled and require passkey approval in the web interface.

### Added

- Web approval rules for all repositories in a GitHub App installation.
  Select permissions or allow all current and future permissions for one
  agent. The optional `WARDEN_GITHUB_REQUEST_ALL=1` setting lets agents
  request supported permissions without listing each one in 1Password.

## [0.23.0] - 2026-12-16

### Added

- Scheduled GitHub reads can use a separate automatic rule for one repository.
  Choose pull requests and checks, optionally including issues. The new
  `warden github read-token` command never prompts or uses a development grant.

### Fixed

- Linux release archives now use the same pinned compiler across runner
  updates so that rebuilding a commit gives consistent binaries.

## [0.22.1] - 2026-12-12

### Fixed

- Parallel Git and GitHub CLI calls from a trusted device now share a token
  in broker memory. Upgrade both ends to avoid spending the hourly limit
  on repeated calls. Device logins still keep tokens off disk.

### Changed

- Homebrew installs now use `caldrin-dev/tap/warden`. Existing installations
  can [keep their local tap name](https://github.com/caldrin-dev/homebrew-tap#existing-installations).

- Warden moved to [caldrin-dev/warden](https://github.com/caldrin-dev/warden).
  New releases use the Caldrin repository and image namespace. Existing
  signatures and device capabilities stay the same.

## [0.22.0] - 2026-12-12

### Added

- One broker can use a separate GitHub App and permission policy for each
  repository owner. Existing single-App configurations still work. After a
  transfer, request a new grant under the new owner.
- Release Apps can also be selected by repository owner. Repository discovery
  checks for a matching release App before reporting releases as ready.

### Changed

- Approval, Pending and Access adapt to folded and open screens. Completed
  requests show the decision and, for one-time approvals, the grant expiry
  and a link to Access.

## [0.21.0] - 2026-12-12

### Added

- Opt-in trusted devices authenticate through Tailscale Serve without a local
  Warden key. Device logins skip the GitHub token cache. Owners can review
  GitHub rules for devices and broker operators can enrol exact GET URLs.
  Migration 0015 adds device identities and read permissions. Existing
  agents and approvals keep their current behaviour. Back up the stopped
  broker before upgrading. Migration 0015 is one-way. Upgrade the broker
  before using the new CLI's `warden login --device`.

### Changed

- The mobile approval page shows the permission and reason first. Access
  brings live grants and saved rules together, with separate actions to
  revoke a grant or remove a rule and revoke its grants.
- **Always approve** can remember exact SSH, API, commit signing, GitHub
  and release requests for key-signed agents or trusted devices. Rules survive grant expiry
  and revocation. A release rule stays bound to one version and commit.
- Routine dependency updates now wait three days. CI and releases check
  the versions resolved in both Cargo lockfiles.

### Security

- Upgrade the relay to RustCrypto `rsa` 0.10.0 and remove the RUSTSEC-2023-0071
  exception. GitHub App signing continues to use AWS-LC.

## [0.20.0] - 2026-12-11

### Added

- Owners can use a passkey to enable automatic approval of routine GitHub
  grants for named key-signed agents and repositories. Each grant keeps its
  own expiry. Pausing a rule revokes the grants it issued.
- Approval History shows what was requested and granted, the automatic
  approval rule, and how the grant ended. Filter by agent, repository or
  outcome and load older entries.

### Fixed

- `warden revoke` reaches the broker even if local cleanup fails. GitHub token
  cache updates and removals use the same lock.

### Security

- Update `serde_json` to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- Use the patched P-521 and ECDSA releases for RUSTSEC-2026-0662 and replace
  yanked Serde releases with the latest releases that meet the dependency age rule.

### Upgrading

- Migration 0014 adds automatic approval rules and indexes earlier requests
  for History. Existing deployments start with no automatic approval rules.

## [0.19.0] - 2026-12-03

### Upgrading

- No new database migration or passkey re-enrollment.
- Upgrade the broker before requesting new grant durations from the CLI. Review
  retired duration limits in [Upgrading](docs/upgrading.md#grant-durations).

### Changed

- Agents can request any grant duration from 1 minute to 365 days. The approval page starts
  with the requested duration and lets the owner edit it or pick 15 minutes, 1 day or 30 days
  before approving. See [upgrading](docs/upgrading.md#grant-durations) for retired limits.
- Upgrade passkey verification to WebAuthn 0.6.2 with RustCrypto. Passkeys already enrolled
  on 0.5.5 continue to work, and source builds no longer require OpenSSL.

### Security

- Upgrade the URL parser and consolidate the SSH key dependencies on
  `curve25519-dalek` 5.1.0 to address RUSTSEC-2026-0592 and RUSTSEC-2026-0620.
- Update `pin-project-lite` to 0.2.19 after the older releases were yanked for soundness fixes.

## [0.18.1] - 2026-11-20

### Upgrading

- No new migration.
- Let any active or pending `variables` grant end, or revoke it, before upgrading: after the
  upgrade a stored grant naming it makes that agent's GitHub token lookups and the grants page
  fail until it expires (at most an hour).
- Remove `variables` from `extra_permissions` on the `warden:github-app` item **before**
  upgrading the broker: it no longer knows the name, and an unknown name there turns off every
  GitHub token. After upgrading, add `actions_variables:write` (or `:read`). See
  [docs/upgrading.md](docs/upgrading.md#the-permission-is-actions_variables-not-variables-0181).

### Fixed

- The sensitive permission for a repository's Actions variables is named `actions_variables`, GitHub's
  key. 0.18.0 named it `variables`, which an installation never reports, so every request for it
  was refused. Renamed with no alias: `variables` is now an unknown name. It stays sensitive.

## [0.18.0] - 2026-11-20

### Upgrading

- No new migration.
- Upgrade the broker before listing `variables` in `extra_permissions`: an older broker does
  not know the name, and an unknown name there turns off every GitHub token. See
  [docs/upgrading.md](docs/upgrading.md#the-sensitive-permission-variables-0180).
- The server still links OpenSSL 3.5.9. 3.5.10, not yet released, fixes eight Low advisories
  of 2026-11-10 and 2026-11-17 (AES-GCM-SIV, CMS, QUIC, a TLS 1.3 key share and
  `PEM_X509_INFO_read_bio_ex`), none of which warden reaches: it links OpenSSL only through
  webauthn-rs.

### Added

- `variables` (the repository's Actions variables, `read` or `write`) is a known GitHub
  permission, and a sensitive one: `variables:write` can inject shell into a workflow that
  expands `${{ vars.* }}` in a `run:` step, or change `runs-on`, without a pull request review,
  and the value outlives the grant. It is allowed in `extra_permissions` only, never in the
  default, and its grant lasts `15m`, `30m` or `1h`. An agent asks for it with
  `--extra-permissions` or `--permissions`.

## [0.17.0] - 2026-11-17

### Upgrading

- No new migration.
- **Breaking for agents:** a GitHub token request that names no permissions now gets the
  owner's default set, limited to what the grant holds, not the grant's whole set. An agent
  that relied on an extra permission by default names it: `WARDEN_GITHUB_PERMISSIONS=<set> git
  push`, or `warden github token --permissions <set>`. See
  [docs/upgrading.md](docs/upgrading.md#extra-github-permissions-only-when-named-0170-breaking).
- Upgrade the broker first. The CLI's GitHub token cache from an earlier version is
  discarded: the next call mints a new token.
- Approving a GitHub grant no longer ends the agent's grants with other extras: revoke the
  ones you no longer need from the grants page.
- The server still links OpenSSL 3.5.9; 3.5.10, which fixes five Low advisories warden does
  not reach, is scheduled for 2026-12-01.

### Added

- The approval page of a GitHub token request lists the agent's other live grants on its
  repositories, under Also live, with their extras and sensitive permissions marked.
- `warden git-credential` reads `WARDEN_GITHUB_PERMISSIONS`, in the syntax of `warden github token
  --permissions`, so that `WARDEN_GITHUB_PERMISSIONS=contents:write,workflows:write git push` asks
  for exactly those permissions. A plain `git push` gets the default set. An empty or invalid value
  makes the helper print an error and no token, and exit 64. The token cache file is version 4
  (an older one is ignored and replaced), and a new token drops only the cached one for the same
  repository and permission set, so tokens of other grants stay.

### Changed

- Approving a GitHub token grant ends only the agent's overlapping grants with exactly the
  same extra permissions; a grant with other extras stays, and revoking one leaves the
  others working. A request for other extras no longer waits behind another: an
  agent has one pending request per repositories and set of extras, and the `409` "a request
  for these repositories with other permissions is pending" is gone. The owner's default is
  not compared, so a renewal still ends the grant it renews after the default changes.
- **Breaking:** a GitHub token carries an extra permission only when the request names it
  (`warden github token --permissions`, or `WARDEN_GITHUB_PERMISSIONS` for git). A mint that
  names none gets the owner's current default set, limited to what the grant holds, where it
  used to get the grant's whole set. An agent that relied on its grant's extras by default,
  such as a plain `git push` of a workflow change, now names them: see
  [Upgrading](docs/upgrading.md#extra-github-permissions-only-when-named-0170-breaking). When
  several grants cover the repository, the broker mints from the least privileged one holding
  what is named (no sensitive permission first, then the fewest permissions, then the soonest
  end), and the check after GitHub answers must find that same grant still active, or the
  token is withheld. A covering grant whose permissions cannot be read refuses the mint.
  When another grant, still live, has become the one to mint from by then, the refusal is the
  `409` "another GitHub grant applies to this repository since the call began; ask again",
  not "grant revoked during the call". The `409` for two grants with the same extras now says
  to revoke one of those, after its earlier text.

### Fixed

- A relayed session ended by the broker stopping could be recorded in `relay_session_ended`
  with the reason `client closed` instead of `relay shutting down`, when the relay hung up on
  the agent before the stop reached the session. A revocation, expiry or failing closed told
  before the session ended is likewise always the reason on record.

## [0.16.0] - 2026-11-16

### Upgrading

- No new migration.
- Upgrade the broker before the CLI if agents will use the new options: `warden request github
  --extra-permissions` and `warden github token --permissions` send fields a 0.15.0 broker
  refuses. Everything else works with the broker and the CLI in either order.
- The CLI's GitHub token cache from an earlier version is discarded: the next call mints a
  new token.
- To use the Claude Code plugin, run `warden setup claude` after upgrading the CLI. If a
  session-start hook of your own already runs `warden prime --brief`, remove it, or the brief
  shows twice.
- The server still links OpenSSL 3.5.9. Five Low advisories of 2026-11-10 (AES-GCM-SIV, CMS
  and QUIC, which warden does not reach) are fixed in 3.5.10, scheduled for 2026-12-01; the
  pin moves when it is out.

### Added

- An agent can ask for extra GitHub permissions within the owner's `extra_permissions`
  allowlist, with `warden request github --extra-permissions`: `warden list` shows the default
  set and the extras allowed, and the approval page marks each extra (read, write, or
  sensitive in red) and offers only short windows for a sensitive one. A grant holding a
  sensitive extra lasts 1 hour at most (the request defaults to `1h`), and a renewal keeps
  the extras. `warden status` and the grants page list them, and a token can be minted with
  fewer permissions than its grant holds. `workflows:read` and `write` on
  `organization_copilot_requests`, `organization_events` and `organization_plan` are now
  refused in `default_permissions`, `extra_permissions` and requests, because GitHub has no
  such level.
  ([#282](https://github.com/pecheriere/warden/issues/282))
- `warden github token --permissions <set>` mints a token with only those permissions,
  within the grant's, and `--fresh` mints a new one instead of serving the cached one. The
  token cache now keeps one token per repository and permission set, so a narrowed token is
  never served for a plain request; a cache from an earlier version is discarded and the
  next token is minted anew. ([#283](https://github.com/pecheriere/warden/issues/283))
- `warden hook check` reads a Claude Code `PreToolUse` event and flags the shell commands
  that go around warden (SSH or an API that warden covers, the owner's SSH key, a secret
  store, a token warden holds). It makes no network call and exits 0 whatever happens.
  ([#199](https://github.com/pecheriere/warden/issues/199))
- `warden hook check` raises `owner-github` (default `warn`) when the broker offers GitHub
  tokens and a command uses the owner's own GitHub login: `gh` with no `GH_TOKEN` or
  `GITHUB_TOKEN` on the command and no `warden setup github` wrapper first on `PATH`, or
  `git push` to an `https://github.com` remote whose first credential helper is not warden's.
  It reads git's configuration files without running git, and its message gives the
  `warden github token` form for `gh` and the three `git config --local` lines for a checkout.
  ([#199](https://github.com/pecheriere/warden/issues/199))
- `warden hook session-start` prints `warden prime --brief` followed by the owner's rules
  file, `agent-rules.md` next to `config.toml` (first 8 KiB, whole output under 9,500
  characters), and saves the broker's offers for `warden hook check`; it exits 0 whatever
  happens.
  ([#199](https://github.com/pecheriere/warden/issues/199))
- A `[hook]` table in the CLI's `config.toml` sets what each way around warden does:
  `block`, `ask`, `warn` or `off`. An invalid table gives the defaults, never weaker
  protection, and `warden doctor` reports it.
  ([#199](https://github.com/pecheriere/warden/issues/199))
- A Claude Code plugin, `warden`, in this repository's marketplace: it runs `warden hook
  session-start` at every session start and `warden hook check` before every Bash tool call,
  and holds no instructions or patterns of its own. It catches honest mistakes and is not a
  security boundary.
  ([#199](https://github.com/pecheriere/warden/issues/199))
- `warden setup claude` installs that plugin at user scope with `claude plugin`, pinned to
  the release tag of the CLI's own version; run again after an upgrade, it moves the plugin
  to the new tag. `--dry-run` prints the commands, and without `claude` on the `PATH` it
  prints the `/plugin` commands to type instead. It changes no file itself.
  ([#199](https://github.com/pecheriere/warden/issues/199))

### Changed

- The agent instructions (`warden prime`, `docs/agent-instructions.md`) and
  `docs/agent-usage.md` no longer tell an agent to revoke every grant when its task ends.
  It runs `warden status` first and reuses a live grant instead of asking again: its own when
  the goal covers the work, another session's only when it cannot do harm. It revokes right
  after use only SSH as root or a user that can run `sudo`, API grants with a method other than
  `GET` or `HEAD`, release grants given up before their last step and grants with sensitive
  GitHub permissions, and lets the others run out. It revokes only a grant its own request
  printed, since a revoke ends the grant for every session of the agent, except one it thinks
  was misused.
- The fixed ceiling on GitHub token permissions is replaced by sensitive permissions
  (`administration`, `workflows`, `secrets`, `environments`, `dependabot_secrets`,
  `repository_hooks` and the documented `organization_*` ones). They are refused in
  `default_permissions`, which makes GitHub tokens unusable and fails doctor's `github-app`
  check as any bad field does, and allowed in `extra_permissions`; a grant holding a sensitive
  one lasts at most 1 hour.
  ([#308](https://github.com/pecheriere/warden/issues/308))

### Security

- russh 0.65.1, with the fixes for GHSA-736f-c93q-9fwx and GHSA-9264-jvgf-6w2f. Neither reaches
  warden: the relay does not use russh's agent client or `kex_done`.

## [0.15.0] - 2026-11-14

### Added

- GitHub token grants hold the permissions the owner configures instead of a constant.
  The `warden:github-app` item has two optional fields, `default_permissions` (what every request
  gets; the previous four when missing) and `extra_permissions` (read and checked, not yet
  usable by a request). A ceiling no configuration lifts keeps `administration`, `workflows`,
  `secrets`, `environments`, `dependabot_secrets`, `repository_hooks` and every `organization_*`
  out, and a field that names one, or is malformed, makes GitHub tokens unusable and fails
  doctor's `github-app` check. The approval page shows the set and refuses a request the App's
  installation does not hold, GitHub token grants in `GET /v1/grants` gain a `permissions`
  field, and `POST /v1/github-token` answers with a `permissions` field: what GitHub granted.
  ([#281](https://github.com/pecheriere/warden/issues/281))

### Upgrading

- New migration `0013_github_permissions`, applied at startup. As with every migration, rolling
  back means restoring the backup together with the old version.
- Grants that exist keep the four permissions they were approved with; a renewal takes the
  default of that moment.
- The approval page for a GitHub request reads the App's installation once for each view, begin
  and finish: one more App key read and one more GitHub call each. A GitHub approval page opened
  before the upgrade must be reloaded.
- The `approved` audit entry has a new optional field, `permissions`. An older
  `warden-server audit verify` refuses a log holding one.
- The `permissions` of a `github_token_minted` entry is now the set GitHub granted, in canonical
  order (sorted by name); it was the fixed four in a fixed order.

## [0.14.0] - 2026-11-14

### Upgrading

- New migration `0012_daily_use`, applied at startup. As with every migration, rolling back
  means restoring the backup together with the old version. **The new default limit of 10000
  proxied calls a day for each API grant can refuse a busy existing grant** with a 429 until
  00:00 UTC. Raise it with `WARDEN_PROXY_MAX_CALLS_PER_DAY` (up to 1000000) before upgrading
  if an agent makes more.
- The new default limit of 1000 relay sessions a day for each relay grant can refuse a busy
  existing grant until 00:00 UTC. Raise it with `WARDEN_RELAY_MAX_SESSIONS_PER_DAY` (up to
  1000000) before upgrading if an agent opens more.
- `warden list` and `warden prime` need a broker of this version: against an older one,
  `warden list` fails saying to upgrade it, and `warden prime` prints its instructions with
  that note in place of the offers. They need no migration and write no audit entry.
- New audit entries: `release_step_started`, `release_published_changed`,
  `release_published_changed_notified`, `local_backend_errors_held`,
  `proxy_call_limit_reached`, `proxy_call_limit_notified`, `proxy_calls_refused_held`,
  `relay_session_limit_reached`, `relay_session_limit_notified`,
  `relay_sessions_refused_held` and `relay_logins_refused_held`. An older
  `warden-server audit verify` refuses a log holding one.
- The clients for 1Password Connect, the notifiers and the health probe no longer use a proxy
  named in `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`; a deployment that reached them through
  one needs a direct route. See [Upgrading](docs/upgrading.md#proxies-and-http2).
- The listeners serve HTTP/1.1 only: a client that spoke HTTP/2 to them directly (h2c) must
  use HTTP/1.1. Tailscale Serve and the CLI already do.

### Added

- A daily call budget for each API grant: 10000 proxied calls per UTC day by default
  (`WARDEN_PROXY_MAX_CALLS_PER_DAY`, 1 to 1000000). Past it, calls fail with 429 until
  00:00 UTC, and the owner is told once a day, with the new entries `proxy_call_limit_reached`
  and `proxy_call_limit_notified`. It is counted in the database, so a restart does not reset
  it, and calls refused before they start do not use it. New migration `0012_daily_use`,
  applied at startup; as with every migration, rolling back means restoring the backup
  together with the old version. An older `warden-server audit verify` refuses a log holding
  the new entries.
- A daily session budget for each relay grant: 1000 sessions per UTC day by default
  (`WARDEN_RELAY_MAX_SESSIONS_PER_DAY`, 1 to 1000000). Past it, new sessions are refused
  until 00:00 UTC, and the owner is told once a day, with the new entries
  `relay_session_limit_reached` and `relay_session_limit_notified`. Refused sessions are
  written one by one up to 30 a minute for each grant, and counted in
  `relay_sessions_refused_held` beyond that. It uses the columns of migration `0012_daily_use`,
  and sessions refused before they start do not use it. An older `warden-server audit verify`
  refuses a log holding the new entries.
- `warden list [--json] [--repo <owner/name>]` shows what this agent may ask for: SSH
  targets with their users, longest window, mode and destination; API secrets with their
  methods, path prefix, longest window and origin; whether GitHub tokens, commit signing and
  releases are available; and, in a git checkout of a GitHub repository or with `--repo`, what
  warden offers for that repository (#246).
- `warden prime [--brief]` prints the instructions for an agent from the copy of
  `docs/agent-instructions.md` built into the CLI, with what the broker offers in place of
  the list and without the sections for what it does not offer. `--brief` prints about ten
  lines for a session-start hook. Both always exit 0, and give the broker 3 seconds (#246).
- An optional `list` field on SSH target and API secret items, and key on local backend
  entries: `full` (the default), `name` (leave out where it points) or `hidden` (leave it out
  of `warden list`). It decides listing only, never access. A 1Password item with any other
  value is not listed; the local backend refuses such a policy file (#246).
- Agent routes `GET /v1/offers`, what the agent may ask for, and
  `GET /v1/offers/repository/{owner}/{name}`, whether GitHub tokens, commit signing and
  releases work for one repository, cached for 5 minutes. Neither asks anyone, gives access
  or is audited. Any agent key can now learn the names and, by default, the destinations of
  what warden covers, and asking about a repository mints a token at GitHub that the broker
  drops, which is not limited yet: see the
  [threat model](docs/threat-model.md#what-an-agent-can-learn-about-what-warden-covers) (#246).

### Changed

- While the local secret backend's files are unusable, at most 10 `error` audit entries a
  minute are written; the rest are counted in a new `local_backend_errors_held` entry, once
  a minute, instead of one entry per failed read (#267).
- Refused relay logins are written 5 a minute per address (per /64 network for IPv6) and
  10 a minute overall; the rest are summed in one `relay_logins_refused_held` entry a
  minute, with the number of addresses, connections and attempts.
- The entries of proxied calls refused before they start (by the policy, a changed secret, or
  a limit) are limited to 30 a minute per agent; the rest are counted and written as one
  `proxy_calls_refused_held` entry per agent per minute, once the minute is over. A call
  that started always has its result entry.
- The `outcome` of a `proxy_call` entry is cut to 512 bytes, with ` (truncated)` after it. A
  refusal that quotes a header name the agent chose (up to 64 KiB) was recorded whole; the
  agent still gets the whole message.
- The reason of `commit_signing_refused`, `github_token_refused`, `release_refused` and
  `notify_failed` entries and the message of `error` entries are cut to 512 bytes as the log
  writes them, escapes counted, with ` (truncated)` after them, as a `proxy_call` outcome now is
  (#273).
- Counts of refusals beyond the per-minute allowance (`commit_signing_refusals_held`,
  `github_token_refusals_held`, `release_refusals_held`) are written as one entry per agent per
  minute, once the minute that held them is over, instead of at every sweep.
- A proxied API call may not set more routing and client-address headers: the `X-Forwarded-*`,
  `X-Original-*`, `X-Rewrite-*`, `X-Envoy-*` and `X-Override-*` families, `X-Client-IP`,
  `True-Client-IP`, `CF-Connecting-IP` and the other `*-Client-IP` and `*-Connecting-IP` names.
- The release approval page and the commit title shown from GitHub hide the same characters a
  goal may not hold, decided by one shared check.
- A new request's goal, session label and automatic GitHub request directory are refused if
  they hold a line or paragraph separator or an invisible filler (Hangul fillers, the
  variation selectors other than the emoji and text presentation selectors U+FE0E and
  U+FE0F, the blank braille pattern), as they already were for control and format
  characters. Requests stored before still load under the earlier rules, and the CLI still
  lists them.
- The broker signs a release manifest only if every plain file name in it carries the
  release's version as a component (`warden-1.2.3-x86_64.tar.gz`, `warden_1.2.3_amd64.deb`);
  a name without it is refused, as an image reference with another tag already was.
- Each listener caps its open connections (256 for the agent API, 64 for the approval UI)
  and closes those beyond it, and drops a connection whose request headers take over 120 s.
- Signed request bodies read before their signature is checked share a 32 MiB budget; a body
  that does not fit is a 503. An agent may have 16 status long-polls waiting at once; one
  more is a 429, which `warden request` retries.

### Fixed

- Opening the audit log verifies it without holding the file lock, then takes the lock
  only for what was appended meanwhile, so a `warden-server` command run on a large log
  no longer makes the running server's audit entries, and the actions that wait for them,
  fail. Opening and `audit verify` read one line at a time instead of the whole file, and
  refuse a line over 16 MiB. A log whose verified part changes before the lock is taken
  is refused. warden refuses to write an entry over 16 MiB, before writing any of it,
  so that it never writes a log it cannot open again: the action that needed the entry
  fails, and the log is not poisoned.
- A `*_FILE` secret file is checked and read through the same open file, and a FIFO in its
  place is refused without waiting on it.
- A release's commit is checked against the default branch's head by commit id, read from
  the branch's own ref, at the request, on the approval page and at the tag step.
- Each release step writes a `release_step_started` audit entry, naming what the release key
  signed, before it changes GitHub, and goes no further if the entry cannot be written.
- After publishing a release, the broker compares the manifest, its signature and the tag it
  was published with to what it checked, and records and tells the owner when they differ,
  answering the call with a 409 that says not to call again.

## [0.13.0] - 2026-11-12

### Upgrading

- New migration `0011_scoped_github_tokens`, applied at startup. As with every migration, rolling back means
  restoring the backup together with the old version.
- **Upgrade the broker before the CLI.** Every GitHub token grant and pending GitHub request
  that names no repository ends at upgrade, and the agents ask again per repository. See
  [docs/upgrading.md](docs/upgrading.md#repository-scoped-github-grants).
- New audit entries: `github_unscoped_ended`, `github_repositories_resolved` and
  `github_token_grant_replaced`, and `github_token_minted` gains optional `repository` and
  `repository_id`. An older `warden-server audit verify` refuses a log holding one of the
  new entries.

### Changed

- GitHub token grants are scoped to repositories (#230, #234). `warden request github
  <owner/name>... --goal …` names one to ten; a token is minted for one repository, by id,
  and cannot reach another repository the App is installed on, though it can still open a new
  issue on a public repository the App is installed on (measured), and is to be assumed able to open issues and comment on any public repository, installed or not. An agent can hold several grants;
  approving one ends the agent's grants that share a repository (by id or name) with it, which
  the approval page lists. The broker resolves the repositories against GitHub when the owner
  first opens the approval page. `POST /v1/github-token` takes `{"repository":"owner/name"}`
  and answers with the repository and its id; `GET /v1/info` reports `scoped_github_tokens`.
  New errors: `NO_ACTIVE_GRANT` for the repository, `AMBIGUOUS_GRANT` and
  `REPOSITORY_UNREACHABLE` (409), `OLD_CLIENT` (400). `github-token.json` is now per
  repository, and `warden doctor` checks that the broker supports it. The grants page, the
  history, the pending list, `warden status` and the notice before a grant ends name a
  GitHub grant's repositories; a grant from before scoping shows as "All repositories of the
  installation (ended at upgrade)". On the approval page the repository is the headline, the
  several-repositories notice no longer looks like the warning, and the warning icon keeps
  its size and sits on the heading's first line.
- `warden setup github` sets `credential.https://github.com.useHttpPath`, and the `gh` wrapper refuses to run when it cannot tell the repository; run `warden setup github` again after upgrading.
- `scripts/sign-release.sh vX.Y.Z` signs a release's manifest through `warden release
  sign-manifest` and no longer takes a key or uploads anything itself. It checks the tag against
  `docs/release-signers` under the identity `warden-release`, keeps its other checks, and
  verifies the manifest and signature it fetches back from the draft before it says Signed.
  `AGENTS.md` describes the release as the agent's steps (`warden request release`,
  `warden release tag`, the script, `warden release publish`) with the owner's phone
  approval as the yes. `docs/verifying-releases.md` says why the attestation check is
  required and to verify an older release against `release-signers` at its tag. The script
  requires `GH_TOKEN`, checks that the tag and the manifest were signed by the same key, and
  says not to publish when a check fails after signing; a repeat after signing needs a new
  release grant.
- Releases from 0.13.0 are signed by a key warden's broker holds,
  `SHA256:q7ezyVes9zAFsYyAtOqarJZJckRAVSikw9le8ufdSdc`, listed in `docs/release-signers` under
  the identity `warden-release` and in the Homebrew tap's copy. Earlier releases verify with
  the maintainer's key, as before.

## [0.12.0] - 2026-11-11

### Upgrading

Back up warden's data first, with warden stopped, as
[docs/upgrading.md](https://github.com/pecheriere/warden/blob/v0.12.0/docs/upgrading.md)
says. No setting has to change: release items are optional, and nothing in this release
needs them.

- New migration `0010_release`, applied at startup. As with every migration, rolling back
  means restoring the backup together with the old version.
- New audit entries: `release_tag_created`, `release_manifest_signed`,
  `release_published`, `release_refused`, `release_refusals_held` and
  `github_token_renewal_notified`. An older
  `warden-server audit verify` refuses a log holding one, and an older `warden-server` does not
  start on one, because it verifies the log when it opens it. So once warden has told you a
  GitHub token grant ends soon, or an agent has called a release route (any call can write
  `release_refused`, not only one that created a tag, signed a manifest or published), rolling
  back also means restoring the audit log from the backup.
- Only if you set up releases: the broker needs to reach `uploads.github.com` as well as
  `api.github.com`, to attach the manifest to the draft release. If you limit its egress, allow both
  ([The release App](docs/github-app.md#the-release-app)).

### Added

- Release grants, the request half. An agent runs `warden request release <owner/name> <tag>
  --commit <sha> --goal "..."` for a repository that has a `warden:release-signing` item. The
  broker asks GitHub first, and refuses a commit that is not on the default branch or a tag that
  exists under another key or on another commit. The owner's page then shows the commit, its
  date, the changelog section for the version, the steps and the key, and a link to compare with
  the previous tag, and approves with a passkey. The grant lasts one day, cannot be renewed, and
  Active grants lists its steps as open or used. New migration `0010_release`. The steps
  themselves (tag, manifest and publish) are the entries below (#212).
- Release grants, reruns. When the owner approves a new release grant for a tag an agent
  already holds a grant for (after a workflow rerun removed the manifest), the earlier grant ends
  in the same transaction and is recorded in the audit log as `grant_revoked`, so a release
  never has two active grants (#213).
- Release grants, the tag step. `POST /v1/release/tag` signs the tag with the repository's release
  key and creates it on the approved commit, once per grant. The broker computes the tag object's
  id before GitHub makes it and creates the ref only if GitHub made that object. It refuses when
  the key or the release App changed since the owner approved, the tag exists, or the commit left
  the default branch. New audit entries: `release_tag_created`, `release_refused` and
  `release_refusals_held` (#213).
- Release grants, the manifest step. `POST /v1/release/manifest` takes the manifest the agent built
  (base64), checks it, signs it with the repository's release key in the namespace its item names,
  and attaches it and its `.sig` to the draft release, replacing files of those names. A manifest is
  at most 64 KiB of lines `<64 lowercase hex digits>  <name>`, each ending in a line feed, with no
  name twice; a name is a plain file name or an image reference tagged with the release's version.
  It is refused, and the step stays unused, when the manifest fails these rules or the tag has no
  draft release; any other failure after the claim leaves the step used. New audit entry:
  `release_manifest_signed` (#213).
- Release grants, the publish step. `POST /v1/release/publish` makes the draft release public, once
  per grant. When the grant has a manifest step, the manifest must have been signed and the draft
  must still hold the manifest and its `.sig` with the digests the broker recorded; a missing
  file, a different digest or no digest from GitHub refuses the call, as does a tag with no draft
  or a release already published, and so does a tag that is not in place: the grant's tag step
  not done, or the tag missing, lightweight, on another commit or not signed by the release
  key. All of these are checked before the step is claimed, so a refusal leaves it unused. The
  grant ends when its last step is done. New audit entry: `release_published` (#213).
- `warden release tag`, `warden release sign-manifest` and `warden release publish` take the
  three steps under a release grant. `sign-manifest` reads the manifest file, refuses one over
  64 KiB before sending, and sends its base name as the manifest's name. Each prints what was
  done and exits non-zero with the broker's fixed message when refused. The docs now cover the
  release App's setup (permissions, installation per repository, the tag ruleset's bypass
  actor, egress to `uploads.github.com`), the accepted gap that the agent's routine GitHub token
  can still publish a draft early, and the risk that stays open until agents run as a separate
  user (#186, #213).
- `warden-server doctor` has two new checks, `release-signing` and `release-app`. The 1Password
  backend now loads items tagged `warden:release-signing` (one per repository) and
  `warden:github-release-app` (at most one), refuses release keys that are shared with each other,
  the commit signing key or the SSH CA key, and doctor reports them; the release
  process uses them (#187, #210).
- GitHub token grants get the end-of-grant notice and the **Renew** button that commit
  signing grants have: warden tells you 3 days before one ends, or a quarter of its window
  if that is less, and Renew on Active grants opens a request for the same window, or as
  long as the server now allows, that takes one passkey approval. The notice is recorded as
  `github_token_renewal_notified` (#190).

### Fixed

- `rustix` is updated to 1.1.6, which clears RUSTSEC-2026-0486 from the dependency tree (#222).
- `warden setup git` and `warden setup github` record the path warden was started from
  (`argv[0]`, looked up in `PATH` for a bare name), such as `/opt/homebrew/bin/warden` on
  macOS or Linux, instead of the versioned directory it links to, so git's signing program,
  the credential helper and the `gh` wrapper keep working after an upgrade. The path is
  used only when, at setup, it is the same binary and the symlink and every directory
  leading to it are owned by you or root and not writable by group or others; otherwise
  the resolved path is recorded as before, and the command says so, with the reason and
  that it must be run again after an upgrade. `warden doctor` compares the helper with this
  program by the file each names, not by the text of the path.
- Ctrl-C while `warden request` was creating a request could withdraw a request that
  another process had made, when the broker answered with one already pending in its
  place. The broker's answer to `POST /v1/requests` now carries `created`, true only when
  that call made the request, and the CLI withdraws only what it made. A CLI waiting on
  the same request made in another terminal now leaves it pending on Ctrl-C too. Older
  CLIs ignore the field; with an older broker the CLI goes by the fingerprint, as before
  (#191).
- `warden-server serve` installs its SIGTERM and Ctrl-C handlers before it opens a
  listener, so a stop signal that arrives while it is still starting shuts it down
  cleanly. Its startup lines (`warden-server listening`, `SSH relay listening`) now give
  the addresses it bound, which differ from the configured ones when a listen address
  uses port 0 (#203).

## [0.11.0] - 2026-11-09

### Upgrading

Back up warden's data first, with warden stopped, as
[docs/upgrading.md](https://github.com/pecheriere/warden/blob/v0.11.0/docs/upgrading.md)
says. Nothing in this release stops a 0.10.0 setup from starting, and no setting has to
change. GitHub tokens stay off until you add a GitHub App item.

- New migration `0009_github_token_mints`. As with every migration, rolling back means
  restoring the backup together with the old version.
- New audit entries: `github_token_minted`, `github_token_refused` and
  `github_token_refusals_held`. An older `warden-server audit verify` refuses a log holding
  any of them, and an older `warden-server` does not start on one, because it verifies the
  log when it opens it. So once an agent has minted a GitHub token, rolling back also means
  restoring the audit log from the backup.
- GitHub tokens need both the broker and the CLI on 0.11.0, and the broker needs outbound
  HTTPS to `api.github.com`: add it to your egress rules
  ([Docker](docs/deployment.md#lock-wardens-egress),
  [systemd](docs/deployment-systemd.md#5-limit-wardens-egress)) before you add the App.
- `cargo deny` exempts RUSTSEC-2026-0459, in the SQLite that `sqlx` bundles, until a
  `sqlx` release takes the fix (#197). warden opens only its own database, in a data
  directory others cannot write to, so the advisory does not reach it.

### Added

- GitHub tokens for agents, so that `git push` and `gh` work with no personal access token
  or deploy key on the agent's machine. The broker holds the private key of a GitHub App
  you create (a 1Password item tagged `warden:github-app`, with fields labelled `app_id`,
  `installation_id` and `private_key`; the local backend cannot hold one) and mints an
  installation token for an agent that has a `github_token` grant. The token lasts GitHub's
  hour, covers every repository the App is installed on, and has `contents`,
  `pull_requests` and `issues` write and `metadata` read, and nothing else. **The agent holds
  the token, and revoking a grant does not recall one already minted**: it is the first
  access where an agent holds a usable credential. A grant lasts 1, 7 or 30 days (30 by
  default), up to the new `WARDEN_GITHUB_TOKEN_MAX_WINDOW` (`1d`, `7d` or `30d`, an error if
  set but empty). Approving a new one ends the agent's previous one, and there is no renew
  button and no notice before it ends. New migration `0009_github_token_mints`, which counts each grant's tokens per hour.
  As with every migration, rolling back means restoring the backup together with the old
  version. See
  [GitHub tokens for agents](docs/github-app.md) and the
  [threat model](docs/threat-model.md#github-tokens).
  - `POST /v1/github-token` mints a token under the calling agent's grant, with an empty
    object as its body. Each token and each refusal is audited (`github_token_minted`,
    `github_token_refused`, and `github_token_refusals_held` beyond 30 refusals a minute per
    agent), never with the token. An agent gets at most 60 tokens an hour (`429` beyond).
    See [the protocol](docs/agent-protocol.md#post-v1github-token).
  - `GET /v1/info` publishes `github_token_max_window`, so that a request made by `git` or
    `gh` asks for no longer than the broker allows.
  - `warden request github [--for 1d|7d|30d] --goal …` asks for a grant. `warden setup github`
    sets git's `credential.https://github.com.helper` to warden alone and writes a `gh`
    wrapper at `~/.local/bin/gh`; `warden github token` prints a token; git runs `warden
    git-credential`. With no grant, `git` and `gh` ask the owner themselves (for 30 days, or
    the broker's maximum if shorter), wait, and exit 5 if it is not approved. The CLI caches the token in `github-token.json` in its state
    directory (mode 0600) for the rest of its hour, and `warden revoke` on that machine
    deletes it. See [Agent usage](docs/agent-usage.md#github-tokens).
  - The broker needs outbound HTTPS to `api.github.com` for this; both deployment guides'
    egress rules say so. A token can also open issues and comment on public repositories outside the
    installation, which takes only read access.
  - `warden doctor` has a `github.token` check, and `warden-server doctor` a `github-app`
    check.
- `warden ssh-config <target>` prints an `ssh_config` `Host` block for the grant
  `warden ssh` would use, with the same options, for tools that run `ssh` themselves
  (`ssh -F <file> <target>`). `--output <file>` writes it 0600 and atomically, `--json`
  adds the grant id, address, expiry and paths, and `--min-remaining <duration>` exits 5
  when the grant ends sooner. With no active grant it exits 5, as `warden ssh` does. See
  [Tools that run ssh themselves](docs/agent-usage.md#tools-that-run-ssh-themselves).
- `brew install pecheriere/tap/warden` installs the CLI on macOS (Apple silicon) and
  Linux, from the release's binaries, pinned by the checksums in its signed manifest.
  `brew upgrade` gets each new release once the tap's checks have verified it. See
  [Agent usage](docs/agent-usage.md#one-time-setup).

### Changed

- `warden ssh` passes `-o ForwardAgent=no` explicitly. It already ignored every config
  file, so forwarding was already off.

## [0.10.0] - 2026-11-07

### Upgrading

Back up warden's data first, with warden stopped, as
[docs/upgrading.md](https://github.com/pecheriere/warden/blob/v0.10.0/docs/upgrading.md)
says. Nothing in this release stops a 0.9.0 setup from starting, and no setting has to
change.

- **Upgrade soon if you run the 0.9.0 image or build it with `vendored-openssl`.** 0.9.0
  links OpenSSL 3.6.3, from a line that no longer gets fixes, security fixes included, so
  it lacks fixes released since. This release links 3.5.9, from the 3.5 long-term support
  line. Stored passkeys are unaffected.
- New migration `0008_commit_signing_renewal`. As with every migration, rolling back
  means restoring the backup together with the old version.
- New audit entries: `commit_signed`, `commit_signing_refused`,
  `commit_signing_refusals_held`, `commit_signing_renewal_notified`,
  `commit_signing_limit_reached` and `commit_signing_limit_notified`, and a `session`
  field on `request_created`. An older `warden-server audit verify` refuses a log
  holding any of them, and an older `warden-server` does not start on one, because it
  verifies the log when it opens it. So once an agent has sent a label or signed a
  commit, rolling back also means restoring the audit log from the backup.
- No exit code changes. `warden request` now writes its fingerprint line as
  `fingerprint <words> (<hex>)`, and `warden status` lists the agent's pending requests
  after its grants and marks grants waiting to be collected: a script that reads either
  output needs checking. [docs/upgrading.md](docs/upgrading.md#fingerprints-as-words)
  says what to compare when the broker and the CLI are on different versions.
- Upgrade the broker before relying on labels and links: an older broker ignores
  them, and `warden request` warns that the owner does not see them. Commit signing
  needs both on 0.10.0: an older broker refuses `warden request signing`.
- `warden setup git` changes git's own configuration (`gpg.format`, `gpg.ssh.program`,
  `user.signingkey` and `commit.gpgsign`), globally unless `--local` is given, and
  prints the values it replaced. Once it has run, every commit on that machine needs a
  `warden` of this release or later at that path, and fails without one. To go back to a
  CLI older than 0.10.0, or to stop signing through warden, restore or unset those
  values first.
- New settings, all optional, with defaults that keep 0.9.0's behaviour:
  `WARDEN_COMMIT_SIGNING_MAX_WINDOW` (`30d`), `WARDEN_COMMIT_SIGNING_MAX_PER_DAY` (5000)
  and `WARDEN_REQUEST_LINK_HOSTS` (unset: no request may carry a link) on the server,
  and `WARDEN_SESSION` for the CLI. An invalid value stops the server from starting,
  naming the variable, as for other settings. Commit signing stays off until a key is
  configured.
- With the local backend, a policy with `[commit_signing]` stops an older warden from
  loading it, and warden refuses to start if that key is also the SSH CA key.
- systemd: the unit now has `SocketBindAllow=udp:0`, which a release binary needs to
  resolve names. Take the unit from the new tag when you move to a release binary, and
  read [how its resolver differs](docs/deployment-systemd.md#name-resolution-in-a-release-binary).
- If you build the server from source: the `vendored-openssl` feature is gone. Run
  `scripts/build-openssl.sh` and set `OPENSSL_DIR`, `OPENSSL_STATIC` and
  `WARDEN_OPENSSL_PINNED`, as
  [docs/building.md](docs/building.md) shows, or link a system OpenSSL.

### Security

- The image, the server binaries and the demo now link OpenSSL 3.5.9 in place of
  3.6.3. Support for OpenSSL 3.6 has ended, and 3.6.3 lacks the fixes OpenSSL released
  in 3.6.4 and 3.6.5. 3.5.9 includes the fixes for CVE-2026-84782 (DTLS),
  CVE-2026-35189 (memory growth when processing X.509 CRL distribution points) and
  CVE-2026-35191 (QUIC). warden uses OpenSSL only through `webauthn-rs`, to verify
  passkeys: TLS, DTLS and QUIC do not go through OpenSSL in warden, and warden makes no
  signatures with it. None of these is believed reachable in that use, with one
  exception. When a passkey is enrolled, `webauthn-rs` parses any attestation
  certificate the authenticator sends, and that parsing may reach the code
  CVE-2026-35189 is in. Enrolling needs an enrollment code, which only someone on the
  host can make. The `warden` CLI does not link OpenSSL. See
  [OpenSSL's advisories](https://openssl-library.org/news/vulnerabilities/).

### Added

- `GET /v1/requests` lists an agent's own pending requests, and `warden status` shows
  them, so an agent that lost the output of `warden request` can find them again.
  Listing notifies nobody and counts against no limit, and the approval link is never
  included.
- `warden request collect <grant>` starts using an `api` grant the owner approved after
  the `warden request` that asked for it was gone. `warden status` marks such grants. An
  SSH grant cannot be collected, as its key was lost with that run: the docs say what to
  do instead. A commit signing grant needs no collecting.
- Releases attach the `warden` CLI as `.deb` and `.rpm` packages for amd64 and arm64,
  built from the same binaries, attested and listed in the signed manifest. See
  [docs/agent-usage.md](docs/agent-usage.md). There is no package repository, so nothing
  updates them automatically.
- Commit signing through the broker, so that the signing key is not on the agent's
  machine, every signature is recorded and one agent can be cut off. The broker holds
  an `ssh-ed25519` key (a 1Password item tagged `warden:commit-signing`, or
  `[commit_signing]` in a local policy) and signs only the `git` namespace, only what
  parses strictly as a commit, and only under the agent's own grant. `warden request
  signing` asks for that grant, `warden setup git` makes `warden` git's signing program,
  and `git commit` then works with no prompt. A signature means warden signed the commit
  for that agent, not that anyone reviewed the change. Tag signing is not part of this:
  a tag object is refused.
- A commit signing grant lasts 30 days by default, up to
  `WARDEN_COMMIT_SIGNING_MAX_WINDOW`. It is the only grant allowed past 4 hours, and
  [the threat model](docs/threat-model.md#commit-signing) says why. warden tells the
  owner a few days before one ends, and a new Renew button on the grants page takes one
  passkey approval. Revoking stops new signatures at once. A grant can make 5000
  signatures per UTC day by default (`WARDEN_COMMIT_SIGNING_MAX_PER_DAY`), so that a
  looping agent cannot fill the audit log's disk, and warden tries to notify the owner if it gets there.
- With a commit signing setup, a commit fails, saying why and how to ask for a grant,
  when the agent has no active grant or the broker cannot be reached. Nothing makes the
  commit unsigned instead.
- `warden doctor` and `warden-server doctor` check the commit signing setup, and the SSH CA
  key cannot also be the commit signing key.
- Releases attach `warden-server-<version>-<platform>.tar.gz` for Linux amd64 and arm64:
  a static, attested server binary for
  [running without Docker](docs/deployment-systemd.md). The signed manifest lists it, and
  `scripts/sign-release.sh` requires it on a draft. Docker stays the recommended setup.
- `warden request --session <label>`, or `WARDEN_SESSION`, says which session of an
  agent is asking. The approval page, Pending, Active grants, History, the
  notification and the audit log show it as what the agent stated, not as verified.
  It is part of the fingerprint.
- `warden request --link <url>` adds a page about the work for the owner to open:
  on the same pages and in the fingerprint, in no notification or audit entry. Off by
  default; `WARDEN_REQUEST_LINK_HOSTS` lists the hosts allowed, and a request linking
  to any other host is refused.
- `docs/agent-instructions.md` tells an agent to name its session, and says that this
  is a claim.
- The Active grants page shows how long each relay session has been idle (since
  bytes last moved either way), and when a certificate grant's certificate was
  issued and when it expires. warden still cannot see logins made with a
  certificate, and the page says it does not show whether one was used.
- Releases attach `warden-demo-<version>-<platform>.tar.gz` for macOS arm64, Linux
  amd64 and Linux arm64: the local demo as its own attested binary, so trying warden
  needs no Rust ([docs/demo.md](docs/demo.md)). It is labelled as a demo, is not secure
  for real use, and stays out of the server image. The signed manifest lists it.

### Changed

- The image, the server binaries and the demo binaries link OpenSSL 3.5.9, the current
  release of the 3.5 long-term support line, in place of 3.6.3, as support for 3.6 has
  ended. It is built from a release tarball pinned by hash, and stored passkeys are
  unaffected. A check now fails CI when the pinned line's support ends. A nightly run,
  which opens an issue, and the release workflow also fail 90 days before that or when a
  newer release of the line is out.
- Fingerprints are easier to compare: the approval pages and `warden request` now write
  one as five English words, such as `oceanic-receipt-varied-amuser-aftershave`, with the hex
  form beside them. They are the same 48 bits, so nothing about the API, the database or
  the audit log changes, and the broker and the CLI can be upgraded in either order. A
  script that reads the fingerprint from `warden request`'s stderr needs checking, as the
  hex is now in brackets after the words.
- `warden-demo` names the `warden` beside it in its printed steps, or the one on the
  `PATH`, rather than `target/debug/warden`.
- `scripts/package-cli.sh` is now `scripts/package-binary.sh`, and takes the product
  as its first argument.
- `scripts/sign-release.sh` requires the demo archives on a draft, from the next
  release on.

### Fixed

- `warden-server --version` names `warden-server`, not `warden-broker`.
- Approval UI accessibility: the selected grant window now has a border with at
  least 3:1 contrast against its track in light and dark, the two navigation
  landmarks have different labels, each card on the pending screen is a heading a
  screen reader can move to, and the text of an ended pending card keeps 4.5:1.

## [0.9.0] - 2026-11-02

### Upgrading

Read [docs/upgrading.md](https://github.com/pecheriere/warden/blob/v0.9.0/docs/upgrading.md)
and back up warden's data first. It also says how to run `warden-server doctor` on the
new version before starting it, and how to read the result.

- warden refuses to start if others can write to its data directory and it cannot
  correct that, if a file's permissions cannot be corrected, or if a symbolic link
  stands in place of the database, the audit log or the audience.
- warden refuses to start on plain `http` to a host that is not clearly local or
  private, unless the variable is listed in `WARDEN_ALLOW_PLAIN_HTTP`. This includes
  `.ts.net` names.
- New migrations `0006_requests_agent_index` and `0007_unwritten_audit`. An older
  `warden-server audit verify` refuses a log with the new entries.
- `warden` exits 64 for wrong arguments, 5 from `warden http` for an expired grant
  and 8 from it when a call's grant state cannot be read. Scripts that read these
  need checking.
- Opening a request from the new Pending page stops its notification link working.
- Each agent is limited to 5 pending requests and 10 new ones per 10 minutes by
  default, cancelled ones included. A busier agent gets `429`: raise the limits if
  yours needs more.
- A `Warden-Signature` must be the exact SSHSIG encoding, as `ssh-keygen` and
  `ssh-agent` produce it. A client that builds its own needs checking.
- A proxied call with more than 100 headers gets a 400.
- A tool reading warden's data as another non-root user, such as a backup job using
  group permissions, loses access.
- `warden-server agent revoke` can exit with an error after revoking, when its audit
  entries could not reach the log. The agent is revoked: read the message.

### Security

- warden keeps its files private to its user. The database and its `-wal` and
  `-shm` files, the audit log and the audience are created 0600 and corrected at
  start, and a symbolic link in place of one is refused. A file that cannot be
  corrected stops warden with a message naming it. The data directory is set to
  0700 when warden's non-root user owns it and nothing but warden's own files is
  in it. Otherwise warden leaves it alone: it logs a warning, or refuses to start
  if others can write to it. `warden-server doctor` fails on any of these with
  group or other permissions. See
  [docs/upgrading.md](docs/upgrading.md#private-files).
- The image's `/data` directory has mode 0700 and belongs to warden's user, and CI
  checks both in the built image.
- The approval listener refuses every request that came through Tailscale Funnel
  with `401`, as the agent API does, instead of relying on such a request carrying
  no owner login.
- warden refuses to start when `WARDEN_OP_CONNECT_URL` or a notifier URL is plain
  `http` to a host that is not clearly local or private, or uses another scheme.
  Private and tailnet addresses, names without a dot, and names such as
  `homeassistant.local` keep working unchanged. `.ts.net` names are not among them.
  List a variable in the new `WARDEN_ALLOW_PLAIN_HTTP` to keep plain `http` to
  another host; warden then warns
  at each start. A new `plain-http` check in `warden-server doctor` shows what a
  setup uses. See [docs/upgrading.md](docs/upgrading.md#plain-http-urls).
- The `warden` CLI no longer links `rsa` or `crypto-bigint` 0.5, and the broker
  no longer links `crypto-bigint` 0.5, which clears RUSTSEC-2026-0387 from the
  tree. The CLI talks to `ssh-agent` with a small client of its own instead of
  `ssh-agent-lib`, and the broker verifies ECDSA P-256 request signatures with
  `p256` 0.14 instead of through `ssh-key` 0.6. RUSTSEC-2023-0071 stays exempted
  for the `rsa` pre-release that russh pins, which only verifies targets' RSA
  host keys. Nothing changes for agents.
- Revoking a grant or an agent now stops proxied API calls already in flight, also
  while a response is still arriving: the connection to the upstream closes and
  the agent gets the same 409 as before, with nothing of the response. The end of
  the grant's window does the same, a revocation by another process is found within
  seconds, and a call whose grant state cannot be read for 10 s ends with a 503. A
  revocation waits for none of this. The upstream may still have acted on a call
  it received, so the outcome is unknown: `warden http` says to find out before
  repeating such a call, and exits 8 for the 503. The `proxy_call` audit entry of a
  stopped call gains `aborted`, with the reason, and has the status and bytes received
  so far, and it waits in the database if the log cannot take it. As with any new audit
  field, a `warden-server` older than this release refuses a log that holds one.
- A certificate is no longer given out if its `cert_issued` audit entry cannot
  be written. The entry is now written with the approval, before anything is
  committed: if it fails, nothing is approved, the owner is told so and can try
  again, and the request stays pending.
- Making a passkey enrollment code is audited as `enrollment_code_created`, and
  no code is made if that entry cannot be written. The entry holds neither the
  code nor its hash. Audit logs with these entries cannot be read by
  `warden-server audit verify` from an older release.
- A failed agent creation or key change that had already written an audit entry
  now records that it did not take effect.
- Ending access no longer depends on the audit log: stopping access matters more
  than recording it. Revoking, denying, cancelling and expiring take effect first, and
  their entries wait in the database until they reach the log. Until then the grants
  page warns, `warden-server doctor` fails and `warden-server audit verify` warns; a
  revocation also notifies the owner, and `warden-server agent revoke` prints the
  entries and exits with an error after revoking. New migration
  `0007_unwritten_audit`.
- The log is no longer written during a database write, so writing it cannot hold up
  a revocation or any other change.
- A proxied call or a relay session that waited to record its start now checks its
  grant again, and does not go out if the grant ended meanwhile.

### Added

- A **Pending** page in the approval UI lists every request waiting for a decision,
  with the agent, access, goal, fingerprint and expiry, so a notification that was
  dismissed or missed is no longer a dead end. It keeps itself current while open, as
  Active grants does. Deny works from the list. **Approve…**
  gives the request a new approval link and opens the usual approval page, where the
  passkey is still required; the link in the notification stops working, and a page
  still open on it ends in the usual "no longer pending" outcome. This is audited as
  the new `approval_link_replaced` entry, which holds no token. A `warden-server`
  older than this release refuses a log that holds one. Passkey prompts in progress
  are now limited per request, to its 4 newest, with 8 for enrollment apart and 1024
  approvals in all, in place of the shared 64. See
  [docs/notifications.md](docs/notifications.md#if-you-miss-a-notification).
- `WARDEN_SECRET_BACKEND=local`: targets, API secrets and the SSH CA key from a
  policy file and private secret files on warden's host, with no 1Password account
  or Connect ([docs/local-backend.md](docs/local-backend.md)). It is weaker: a
  compromised host gets every secret, and there is no read-only token boundary.
  1Password stays the recommended backend and the default when the setting is
  unset, so existing deployments do not change. Files with loose permissions, links
  or invalid content refuse the server's start or the request, and refusals are
  audited. A policy file ends with `[end_of_policy]` and a digest of its content,
  so that a read cut short or mixing two versions is refused; the new
  `warden-server seal-policy` writes the digest and replaces the file atomically,
  and will not seal a file in place whose digest does not match until you have seen
  what it allows and pass `--accept-unverified`. A
  policy or secret file mounted on its own is refused, because it would keep showing
  the old file after a change. `warden-server doctor` checks all of it. warden does
  not generate the CA key.
- Contributions now need a Developer Certificate of Origin sign-off
  (`git commit -s`). A new `dco` check reads every commit of a pull request, and
  `CONTRIBUTING.md` explains the rule, including merge commits and Dependabot.
- CI measures test coverage with `cargo llvm-cov`, including the Linux-only
  relay tests, and reports it in each run's summary. No threshold fails the
  build yet.
- Project documents: `CONTRIBUTING.md` (where to discuss, reporting bugs, the
  test policy), `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `docs/roadmap.md`,
  `docs/building.md` and `docs/upgrading.md`.
- Releases get a manifest of the archives' and the image's hashes, signed by the
  maintainer off GitHub (`warden-<version>-SHA256SUMS` and its `.sig`), and
  [docs/verifying-releases.md](docs/verifying-releases.md) says how to verify
  each kind of asset and the signer. It starts with this release: v0.8.1 and
  earlier have no manifest, and tags before v0.8.0 are not signed.
- Each agent is limited in how many requests it can make, so that it cannot
  flood the owner: by default 5 pending at once and 10 new ones per 10 minutes,
  cancelled ones included. Over a limit it gets `429` with `Retry-After`, the
  refusal is audited as `request_limited`, and the owner gets one notification
  per agent per hour at most. Set them with
  `WARDEN_REQUEST_MAX_PENDING_PER_AGENT`, `WARDEN_REQUEST_MAX_NEW_PER_AGENT` and
  `WARDEN_REQUEST_LIMIT_WINDOW_SECS`. New migration `0006_requests_agent_index`.
  Audit logs with these entries cannot be read by `warden-server audit verify`
  from an older release.
- Release builds are meant to be repeatable from this release:
  [docs/reproducing-builds.md](docs/reproducing-builds.md) says how to rebuild one
  and what must match, and a workflow builds each output twice and compares them.
  The CLI no longer holds the build machine's paths, the image's times come from
  the commit, BuildKit is pinned, and `rust-toolchain.toml` names an exact Rust
  version. `scripts/package-cli.sh` now needs `python3`.
- Fuzz targets for signed agent requests, agent-supplied keys and names, the
  proxy rules and redaction, run by a scheduled CI job (`fuzz/`, see "Fuzzing"
  in `AGENTS.md`). The fuzz crate is not part of the workspace or the image.
- `warden-demo`: try the approval flow on one machine with no setup
  ([docs/demo.md](docs/demo.md)). A separate, unpublished binary that is not
  part of `warden-server` or the image; a CI guard keeps it that way. It is not
  secure for real use, and it needs Rust to build.
- A hardened systemd unit (`deploy/systemd/warden.service`) and a guide to run
  warden without Docker (`docs/deployment-systemd.md`), which says what holds,
  what is replaced and what is lost compared with Docker. Docker stays the
  recommended setup, and the unit has not yet been tested on a clean host.
- `WARDEN_OP_CONNECT_TOKEN_FILE`,
  `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL_FILE`, `WARDEN_NOTIFY_NTFY_URL_FILE`
  and `WARDEN_NOTIFY_NTFY_TOKEN_FILE` read these secrets from a file, so that
  they can come from systemd credentials and stay out of the process
  environment.
- `warden-server doctor` and `warden doctor` check a setup and report each
  check as pass, fail or could-not-check, with what to do. They exit 1 when a
  check failed and otherwise 0, and the summary lists what could not be checked
  and how to check it by hand. With `--strict` those items make them exit 7.
  They are read-only: only `warden-server doctor
  --send-test-notification` sends anything, one message through each channel
  to the owner's phone.
- Releases attach `warden` CLI binaries for macOS arm64, Linux amd64 and
  Linux arm64, so the CLI installs without Rust. The Linux binaries are
  fully static. Each `.tar.gz` has a build-provenance attestation to check
  with `gh attestation verify`.
- `warden-server agent add` prints what to run on the agent's machine, on
  stderr: the exact `warden login` command, with the broker's audience for a
  key-signed agent. `--server <url>` gives it the agent API's URL. A bearer key
  is still printed once, alone on stdout, and never in these instructions.
- `docs/agent-instructions.md`, a block to paste into an agent's `AGENTS.md` or
  `CLAUDE.md`, and `docs/agent-examples.md`, with an SSH deployment and an API
  call end to end.
- A landing page in `site/`, published to GitHub Pages by
  `.github/workflows/pages.yml`. It is static, with no scripts or external
  resources.
- `docs/assurance-case.md` (trust boundaries, design principles, how common
  weaknesses are countered, cryptography, how to replace each credential, including
  a procedure for the SSH CA key), `docs/security-assessment.md` (a dated ranking
  of the most likely and most damaging problems; the project's own, not an
  independent review) and `docs/interfaces.md` (every external interface, with the
  approval UI's routes and the SSH relay).

### Changed

- A proxied call may carry at most 100 headers; more is a 400.
- `warden` now exits 64, not 2, for wrong arguments, so that a usage error
  cannot be taken for a denied request, which stays exit 2. A script that reads
  exit 2 as a usage error needs updating. `--help` and `--version` still exit 0,
  and `warden-server` keeps exit 2 for wrong arguments.
- A `Warden-Signature` must be the exact SSHSIG encoding, as `ssh-keygen` and
  `ssh-agent` produce it (`docs/agent-protocol.md`).
- README: says who warden is for and how stable it is, names Tailscale, Docker
  and 1Password as the recommended setup and what each part protects, and adds
  a table of the setups supported today with their security cost. It also lists
  the notification channel as a requirement.
- `warden request` and `warden ssh`/`warden http` say what to do next when a
  request is denied, expires or is revoked, or there is no active grant.
- `warden http` now exits 5, not 1, when the broker says the grant has expired,
  and removes its local record.
- `SECURITY.md`: a first response within 14 days (it said "a few days"), how
  reports are handled, credit for reporters, where vulnerabilities are
  published, and how to get a fix, including that a pinned Docker image does not
  change until you change the pin.
- When `warden request` stops on a pending request it is not waiting on, it prints
  that request's ID, how to withdraw it (`warden request cancel <id>`) and that it
  expires within 10 minutes of being made, not only its fingerprint.

## [0.8.1] - 2026-11-01

The `v0.8.0` tag was created by mistake, before the version bump, and was
never published. This is the first release with these changes.

### Added

- `AGENTS.md`: contributor rules for coding agents and humans (the CI
  checks to run, public-repo hygiene, changelog, docs and UI screenshot
  expectations, the release steps). `CLAUDE.md` imports it.
- `SECURITY.md`: report vulnerabilities through private GitHub security
  advisories.
- CI: a dependency age check refuses crate versions published less than 7
  days before a pull request or release adds them; zizmor audits the
  workflows on every pull request; `cargo deny check advisories` runs
  nightly; OpenSSF Scorecard runs weekly; Dependabot proposes cargo,
  action and base image updates once they are 7 days old.
- README: a "Why warden" section. Password managers keep secrets from
  agents, but only while someone approves each use on an unlocked computer.
  warden moves that approval to the phone, per goal and time window.

### Changed

- The minimum supported Rust version is now 1.99, for building both the broker
  and the `warden` CLI. The builder image and CI moved to Rust 1.99 too.
- Docs overhaul. The README is now a short introduction with a quick start.
  New guides: `docs/deployment.md`, `docs/configuration.md` and
  `docs/ssh-targets.md`.
  - `docs/deployment.md` is the recommended deployment:
    - Tailscale Services, with the policy grants and tests, Funnel kept
      off, and the approval UI reachable from the phone only;
    - who on the host can reach the listeners, and how to contain it;
    - Docker Engine 28 and Compose 2.33 as a security requirement;
    - a dedicated 1Password vault with a read-only Connect token;
    - Connect run non-root, with an explicit bus, on its own network;
    - egress rules for warden and Connect, with checks;
    - Home Assistant over the tailnet without `local_only`;
    - backups, and attested, pinned upgrades;
    - a sidecar layout for SSH relay targets (not yet tested end to end).
  - `docs/configuration.md` lists every server and CLI setting and command.
  - `docs/ssh-targets.md` covers one certificate-only user per agent,
    checking sshd's effective settings, login alerts by CA fingerprint,
    and relay targets.
  - The threat model says what warden does not protect: the host is the
    root of trust; grants shared by one agent's sessions (#49); revoke and
    calls in flight (#44).
  - Corrected: the certificate key id, the Ctrl-C cancel wait (5 s), the
    published image, what losing the database loses, warden's egress
    (relay targets) and the Linux bearer-key setup.

### Security

- russh is updated to 0.65.0. On the relay, this fixes a stack overflow an
  unauthenticated client could trigger with a crafted OpenSSH certificate
  (GHSA-3hm4-p7h4-rvwp), unbounded memory use from a target's repeated
  `EXT_INFO` messages (GHSA-4p9f-7p9m-5vfg) and channel writes that a peer
  could stall by declaring a maximum packet size of zero
  (GHSA-fw5c-8223-6h42). The release's SSH agent fixes do not affect warden,
  which does not use russh's agent server.

## [0.7.0] - 2026-10-29

### Added

- The Active grants page shows what each grant is doing right now. A relay
  grant lists its open sessions (start time, bytes to and from the target), an
  API grant its proxied calls in flight (method, path, start time), each under
  a live indicator ("2 sessions open", "1 call in flight"); a certificate
  grant says that its logins are not visible to warden. The page renders this
  server-side, so it works without script, and `warden.js` refreshes it every
  5 s from the new owner-only `GET /grants/live` while the page is visible,
  never with two requests at once, and stops when the broker no longer
  recognizes the viewer as the owner (401/403). A grant that is revoked or
  expires drops off the page, and one approved meanwhile appears (the page
  reloads once). Revoking an API grant stops new calls, but a call already in
  flight runs to completion (at most the proxy timeout) and is no longer
  listed. Times show in the viewer's local time. A path is shown as the audit
  log records it: without query string or fragment, and `invalid` when it does
  not parse or is longer than 512 bytes with its origin. Headers, bodies and
  secrets are never shown.

### Changed

- Docs: Secretive (Secure Enclave keys on macOS) is no longer suggested for
  signed requests. Such keys, like those in the 1Password SSH agent, refuse
  to sign while the Mac is locked, which is exactly when an agent needs
  warden. The docs now require a signer that works unattended with the
  screen locked (TPM, YubiKey PIV) and point an unattended Mac at a bearer
  key in the login Keychain.
- Docs: Tailscale Services (tested on Tailscale 1.104) is documented as a
  second deployment beside the dedicated sidecar node, with its policy,
  header-forwarding and trust-boundary differences.

## [0.6.0] - 2026-10-29

### Added

- Signed agent requests (protocol `warden-request-v1`, specified in
  `docs/agent-protocol.md`): an agent holds no reusable secret and proves
  itself with an SSH key, ideally one in hardware behind an `ssh-agent`
  (Secretive on the Secure Enclave, `ssh-tpm-agent`, YubiKey PIV). A captured
  request cannot be replayed, altered or sent to another broker. Bearer-key
  agents keep working unchanged.
  - CLI: `warden login --server <url> --agent <name> --ssh-key <path to .pub>
    [--ssh-agent-socket <path>] [--audience <id>]` pins the broker's audience
    from `/v1/info` (refusing one other than `--audience`, or than the one
    pinned before for that URL), checks that the agent holds the key, makes
    one signed call to confirm the enrollment and records the server, agent,
    public key, socket (default: `$SSH_AUTH_SOCK` at each run) and audience in
    the configuration. Nothing secret is stored and no Keychain is needed, so
    it also works on Linux. Every call, each long poll and retry included, is
    signed anew (fresh timestamp and nonce) over the exact method, target and
    body bytes sent; the private key is never read by the CLI. The server URL
    must have no path. A refused signed call says when the broker's audience
    has changed. `docs/agent-usage.md` covers the key setups and migrating a
    bearer-key agent.
  - Enrollment: `warden-server agent add <name> --public-key '<line>'`
    creates a key-signed agent without a bearer key; `warden-server agent
    set-key <name> '<line>'` switches an existing agent (its bearer key stops
    working at once); `agent list` shows the kind of authentication and the
    key's `SHA256:` fingerprint. Each change is audited as `agent_key_set`.
    Accepted keys are `ssh-ed25519` and `ecdsa-sha2-nistp256`; security keys,
    RSA, other curves, certificates and the published test keys of the
    protocol document are refused, by the broker and by the CLI, which share
    one policy (`warden_broker_proto::signing::SigningPublicKey`). A key
    belongs to one agent, and a revoked agent keeps its key: it can never be
    enrolled again, so make a new key after a revocation.
  - Migrating: on macOS, `warden login --ssh-key` over a bearer-key
    configuration prints the `security delete-generic-password` command that
    deletes the old key from the Keychain (it deletes nothing itself).
  - Verification: a key-signed agent sends `Warden-Agent`, `Warden-Timestamp`,
    `Warden-Nonce` and `Warden-Signature` (an SSHSIG, namespace
    `warden-request-v1`, hash `sha512` or `sha256`) on every call, including
    long polls and proxied calls. The broker refuses with 401 a missing,
    repeated or malformed header, an oversized signature, any other
    (reserved) `Warden-*` header, a `Warden-*` header together with
    `Authorization`, an unknown, revoked or bearer-key agent, a timestamp more
    than 60 seconds off, a signature by any other key or over anything else,
    and a nonce already used. An oversized body is a 413 and a body not
    received in time a 408, both before the signature is checked; the time
    scales with the route's body limit (the larger of 10 seconds and the limit
    at 128 KiB/s: 10 s, or 16 s for the 2 MiB of a proxied call).
    Nonces are recorded only once the signature verified, kept 10 minutes and
    swept with expired requests.
  - `GET /v1/info` returns the accepted signing protocols and the broker's
    audience, a random id created on first start in `WARDEN_AUDIENCE_PATH`
    (default `/data/audience`, next to the relay host key; never
    overwritten). It needs neither an agent key nor the owner's Tailscale
    login.
  - The worked shell client of the protocol document is run by the tests,
    as published, against a broker with Ed25519 and P-256 keys in an
    `ssh-agent`.

### Changed

- Security: key-signed agents do not need the owner's `Tailscale-User-Login`
  (tagged devices have none), a deliberate exemption. For them the signature
  authenticates the agent, and the tailnet policy (Serve and the gateway
  capability) alone decides which devices may reach the API, so keep that
  grant as narrow as the agents that need it. Bearer-key agents and the
  approval UI still require the owner's login. See the threat model, which
  also notes that agent names are not secret (a peer can tell an enrolled
  key-signed agent's name by the 413 or 408 its oversized or slow body gets).
- Security: the agent API is for tailnet peers only. Every route of its
  listener, `/healthz` and `/v1/info` included, refuses with 401 a request
  that came through Tailscale Funnel (`Tailscale-Funnel-Request` header),
  whatever credentials it carries. Never publish the API through Funnel.
- Upgrade note: schema migration `0005` rebuilds `agents` (and, below it,
  `requests` and `grants`, with all rows preserved) for the key columns and
  adds the nonce table; it runs on first start and is one-way. A 0.5.0 broker
  cannot open a database that 0.6.0 has migrated, so back up `/data`
  (database and audit log) before upgrading if you may need to go back.
- The approval UI follows the Sky Guard design language
  (`docs/design-language.md`): every page (approve, the finished and error
  states, Active grants, History, Enroll a passkey) shares one stylesheet with
  light and dark themes, the mascot, cards and 44 px touch targets, and works
  on phones, foldables and desktops. Active grants and History are cards on
  a phone; History is a table from 720 px.

## [0.5.0] - 2026-10-29

### Changed

- Breaking: the notification variables `WARDEN_HA_WEBHOOK_URL`,
  `WARDEN_NTFY_URL` and `WARDEN_NTFY_TOKEN` are replaced by `WARDEN_NOTIFY`
  and the `WARDEN_NOTIFY_*` settings (see Added). Startup fails, naming the
  replacement, if an old variable is set; update the broker's environment
  before upgrading.
- Schema migrations `0003` (widens the status check of `requests`, rebuilding
  it and `grants` with all rows preserved) and `0004` (the passkey counter
  column) run on first start.
- Upgrade note: the migrations are one-way. A 0.4.0 broker cannot open a
  database that 0.5.0 has migrated (it does not know migrations `0003` and
  `0004`), so back up `/data` (database and audit log) before upgrading if
  you may need to go back.

### Added

- Pluggable notification channels: `WARDEN_NOTIFY` lists the enabled channels
  (`homeassistant`, `ntfy`) in priority order and the first that accepts wins,
  the rest are fallbacks. Any single channel works alone. Settings are
  `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL`, `WARDEN_NOTIFY_NTFY_URL` and
  `WARDEN_NOTIFY_NTFY_TOKEN`. Startup refuses an empty list, unknown,
  upper-case or repeated names, missing settings, and settings for a channel
  not listed in `WARDEN_NOTIFY`. Logs, errors and the audit log call each
  channel by its `WARDEN_NOTIFY` name, and the `notified` audit entry names
  the channel that delivered the notification (it was always `fallback`).
  `docs/notifications.md` documents the built-ins and a checklist for adding
  a channel.
- An agent can cancel its own pending request: `warden request cancel <id>`
  (`POST /v1/requests/{id}/cancel`, 404 for another agent's or an unknown
  request, 409 once it is no longer pending), audited as `request_cancelled`.
  The approval page of a cancelled request says "Cancelled by the agent." and
  cannot be approved, and the history lists it as `cancelled`. Ctrl-C while
  `warden request` waits cancels the pending request (waiting at most about
  10 s) and exits 130, revoking the grant if the owner approved first; a
  second Ctrl-C, or one while the approved grant is being installed, exits
  130 at once and says what may be left behind. A request cancelled from
  another terminal ends the waiting command with exit 6. `warden request` now prints the request id, which
  `warden request cancel` takes.
- Proxied API calls in flight are limited per agent
  (`WARDEN_PROXY_MAX_CALLS_PER_AGENT`, default 4, 1 to 64) and overall
  (`WARDEN_PROXY_MAX_CALLS`, default 16, 1 to 256, at least the per-agent
  limit; the broker refuses to start otherwise). A call over a limit gets a
  429 `too many concurrent calls`, is audited as a refused `proxy_call`, and
  never reaches the upstream. A slot is released when the call ends,
  whatever the outcome, including an agent that disconnects.
- CI check (`scripts/check-no-reqwest-decompression.sh`) that fails if
  reqwest's gzip, brotli, zstd or deflate feature is enabled, which secret
  redaction relies on. Tests cover the proxy's call-time failures (item
  removed, backend down, connect timeout).

### Fixed

- `warden http` exits 4 (revoked) with a message telling to request access
  again when the broker says the grant was revoked, and removes the stale
  local record, instead of exiting 1 with the broker's raw refusal.
- Redaction drops a response header whose name carries the secret whatever
  its letter case (names arrive lowercased from the HTTP stack, so a secret
  with uppercase letters was not matched).
- A relay session whose target stopped reading its input ends about 2 s
  after the agent disconnects (reason `client closed`), instead of when the
  60 s flow-control stall watchdog fires: the relay reads the agent's
  connection ahead of the SSH library (bounded: 64 KiB counted before
  login, 4 MiB after, twice the agent's window), so the agent leaving is
  seen even while that library is held up. Input still held for the target
  when the agent leaves is dropped. The session still gets exactly one
  `relay_session_ended` entry, and a session the relay ends (shutdown,
  revocation, expiry, grant state unavailable) keeps that reason although
  the agent's side closes as a result.
- The relay's login-time grant lookup is bounded to 1.5 s, like the grant
  checks of live sessions, instead of only by the 10 s login timeout: an
  attempt whose lookup does not answer in time is refused and audited as
  `relay_login_refused`, like any other refused login.
- A relay session revoked (or expired) while it was also ending normally is
  recorded with the reason `revoked` (or `expired`) rather than `exited`, as
  long as the revocation reached it before its teardown completed. It still
  gets exactly one `relay_session_ended` entry.
- The relay no longer hangs up 2 s after a session ends on an agent still
  taking the end of its output: such an agent (on a slow link, or with a busy
  reader) lost the rest of its output and got exit code 255 instead of the
  session's exit status. An agent now has the stall timeout (60 s) to take it
  and leave, and its connection keeps its place in the session limits until
  it is gone.
- A passkey's signature counter is never stored lower than it was: it lives in
  its own column (migration `0004`, backfilled from the stored credential) and
  is raised with one conditional update, so two concurrent approvals cannot
  overwrite each other's newer value. An assertion whose counter does not
  increase (unless the authenticator always reports 0) is refused as a
  possible cloned authenticator with a fixed message, no grant is issued, and
  it is audited as `passkey_counter_regressed`. Approving a request that was
  already decided is refused as already decided before the passkey is checked,
  so a second approval finishing after the first is not taken for a clone.
- A 1Password vault that was deleted and recreated under the same name is
  picked up without restarting the broker: on a Connect 404 the vault id is
  resolved again (once, shared by concurrent callers) and the request retried
  once. A vault that is gone, or a missing item in an unchanged vault, still
  fails closed with the same error.
- The CLI's cleanup on every run also removes leftover grant-record temporary
  files (`.<name>.<id>.tmp`, from a run that crashed mid-write) once they are
  over ten minutes old, in the grants and api-grants directories; fresher ones
  and live grants are never touched. Its failures are reported in a single
  warning. A per-grant `ssh-agent` still lingers until the next `warden` run
  after its grant ends (the agent's lifetime limit covers its keys, not the
  process), but that run stops it.

## [0.4.0] - 2026-10-29

### Added

- Narrowed API requests. `warden request api <secret> [--methods GET,POST]
  [--path /prefix] --goal … --for …` asks for a scope inside the 1Password
  item's policy. The item is the ceiling: requested methods and path prefix
  can only narrow it, `CONNECT` and `TRACE` are never allowed, and anything
  outside the item is refused when the request is made.
- The broker stores the approved scope in the grant and enforces it on every
  call, in addition to the item's policy.
- The approval page shows **Read-only**, or **Can modify:** with the
  non-read-only methods, as a warning. The notification (Home Assistant and
  ntfy) and the `request_created` audit summary read `api <secret>
  (read-only)` or `api <secret> (CAN MODIFY: POST, PUT)`.
- An agent may hold several grants for one secret. `warden http` uses the
  covering active grant that stays valid longest, and otherwise exits 5
  with the `warden request api … --methods` command to run.

### Changed

- Behaviour change: a request without `--methods` is now read-only (the
  item's methods that are `GET` or `HEAD`; refused if there are none).
  Previously it received every method of the item. This also applies to
  0.3 CLIs, which send no scope: against a 0.4 broker they receive read-only
  grants and must be upgraded to ask for write access.
- Wire format: `Access::Api` has optional `methods` and `path_prefix`, and
  the API grant carries the approved methods and prefix. Requests without them
  keep their fingerprint. The CLI's local API grant record stores them;
  records from 0.3 read as `GET` and `/`, so they are never widened.
- Upgrade the broker before the CLIs. A 0.4 CLI refuses, and does not record,
  a grant from an older broker that is wider than it asked for (methods
  beyond `--methods`, or beyond `GET` and `HEAD` without it, or a path outside
  `--path`); the message says to upgrade the broker.
- Requests still pending when the broker is upgraded are approved read-only
  (they carry no scope), and may not be deduplicated with a new identical
  request, which is then a second pending request.
- A requested path prefix may be at most 512 bytes.
- The active-grants page shows **Read-only** or **Can modify:** for API grants.

## [0.3.0] - 2026-10-27

### Added

- SSH relay mode for targets that cannot trust a CA. `warden request ssh` and
  `warden ssh` work as before; the broker runs an SSH relay that
  authenticates the agent by the ephemeral public key the owner approved
  (user name = target name; a key can be bound to one live request or grant
  at a time) and logs in to the target with the item's Ed25519 private key or
  password. The target's host keys must be pinned; key exchange negotiates only
  their algorithms (Ed25519, RSA and ECDSA host keys verify, SHA-1 is never
  negotiated). Port, agent and X11 forwarding and subsystems are refused, the
  environment is filtered, and there are limits of 4 sessions per grant,
  `WARDEN_RELAY_MAX_SESSIONS` overall (default 16) and for connections not yet
  logged in.
- Sessions end at revocation, expiry, 15 minutes without traffic, a 30 s wait
  for an unstarted session, or a flow-control watchdog (2 s wedge, 60 s
  stall), and fail closed when grant state cannot be read for 10 s.
- Audit events `relay_session_started` (before any byte reaches the target),
  `relay_session_ended`, `relay_session_refused` and `relay_login_refused`.
- Configuration `WARDEN_RELAY_LISTEN`, `WARDEN_RELAY_PUBLIC_ADDR`,
  `WARDEN_RELAY_HOST_KEY_PATH` and `WARDEN_RELAY_MAX_SESSIONS`.
- Target items accept `private_key` (unencrypted Ed25519) or `password` for
  `mode=relay`.

### Changed

- Wire format: `GrantAccess` has a new `relay` kind (target, user, relay host
  and port, relay host key); the CLI's local `grant.json` records a `route`
  (`direct` or `relay`, default `direct`). Agents and brokers should both be
  0.3.0; a 0.2.x CLI cannot use a relay grant.
- A public key can be bound to one live request or grant at a time across all
  agents; reusing one is a 409.
- The SSH destination digest covers the target's mode.

## [0.2.0] - 2026-10-27

### Added

- HTTP proxy mode. An agent runs `warden request api <secret> --for <window>
  --goal "…"`, the owner approves with a passkey, and `warden http <secret>
  <METHOD> <url>` makes the call through the broker. The broker builds the
  secret header from the policy, sends the call only to the secret's origin
  under its path prefix with an allowed method, and returns the response with
  the secret redacted. No redirects, compressed responses refused, 1 MiB
  request and response limits (`WARDEN_PROXY_MAX_RESPONSE_BYTES`), 30 s total
  and 10 s connect timeouts, optional pinned CA per secret.
- 1Password API secret items (tag `warden:api-secret`).
- Audit events `proxy_call_started` (before sending) and `proxy_call`.
- `warden http --fail` exits 22 on an upstream status of 400 or more.

### Changed

- Breaking: the `GrantView` wire format replaces the `ssh` field with a
  tagged `access` field (`{"kind": "ssh" | "api", …}`). Agents and brokers
  must both be 0.2.0.
- Approval and call time check a digest of the secret's destination (origin,
  path prefix, header, format, pinned CA, methods); any change since approval
  is a 409.

## [0.1.0] - 2026-10-25

### Added

- SSH certificate mode: short-lived certificates for an ephemeral Ed25519 key
  held in a per-grant `ssh-agent`, policy in 1Password via Connect.
- Passkey (WebAuthn) approval over the tailnet, phone-only approval port,
  Home Assistant and ntfy notifications, tamper-evident audit log, SQLite
  state, agent keys, and the `warden` CLI (`login`, `request ssh`, `ssh`,
  `status`, `revoke`).
