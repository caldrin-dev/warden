# Instructions for an agent

`warden prime` prints the instructions below for an agent, from the copy built
into the installed CLI. In place of the `warden:offers` marker it puts what the
broker offers this agent, as `warden list` prints it. It leaves out the
sections for what the broker does not offer, and in a git checkout of a GitHub
repository it adds what the broker offers for that repository. Once the agent's
machine is set up (see [Agent usage](agent-usage.md#one-time-setup)), the agent
needs nothing else to ask for access. The reasoning behind these rules is in
[Agent usage](agent-usage.md#rules-for-requesting-access), and
[Examples](agent-examples.md) walks through an SSH deployment and an API call.

## Giving them to an agent

- **A session-start hook**, for an agent whose key signs without a prompt (a
    dedicated agent socket, as `warden login` sets up). The hook runs:

    ```sh
    warden prime --brief
    ```

    It prints [the short form](#the-short-form), about ten lines naming what
    warden covers here, and asks the broker one question.
- **One rule**, for an agent with no hooks, or with a key that prompts for every
    signature. Put this line in the agent's `AGENTS.md` or `CLAUDE.md`:

    ```markdown
    Run `warden prime` before a task that needs an SSH host, an API secret, GitHub, commit signing, a release or Tailscale's API.
    ```

- **Pasting the block**, the fallback for an agent with no shell access at
  session start: paste the block below into its `AGENTS.md` or `CLAUDE.md`.

`warden list` shows the agent what it may ask for, so it does not have to
guess. If several sessions of this agent run on one machine, also see
[Telling sessions apart](agent-usage.md#telling-sessions-apart).

The HTML comments in the block are for `warden prime`: `warden:section <name>`
and `warden:end` wrap a part it prints only when the broker offers that kind of
access, and `warden:offers` is where the offers go. They render to nothing in
the agent's file.

````markdown
## Privileged access: warden

Reach SSH hosts and HTTP APIs that need a secret only through `warden`. A
person decides each request on their phone. Never use other credentials,
and never look for another way in. That includes a token, password or key you find
on the way, such as in a `.env` file, even for a single read before you ask.

What you may ask for here (run `warden list` to see it):

<!-- warden:offers -->

### Asking for access

First run `warden status`, and do not ask again for what is already granted.
Use a live grant that:

- your own request printed, if its goal covers the work; or
- another session of this agent asked for, only if it is one you would let run
  out (see "When you are finished" below), its goal covers the work, and it is for
  the same target and user, the same repository, or an API secret with the methods
  and path you need. Never use another session's grant that can do harm: ask for
  your own.

For each grant under `broker grants:`, status shows the session that asked, if it
gave a name, and the goal. If it shows no goal, the broker cannot say: use such a
grant only if your own request printed it.

Otherwise ask right before the task needs it, for only what it needs.

At the start of long work, check what the task needs, so that the person is not
needed in the middle of it. `warden check` asks nobody and takes the arguments of
`warden request` without `--goal`, `--session` and `--link`, such as
`warden check ssh build-01 --user deploy --for 8h` (also `api`, `signing`,
`github`, `release`, `nomad` and `tailscale`). It exits 0 if all of it is allowed, and 5 if not: then
ask for what is missing before you start, while the person is there. For several
permissions, write a list and ask in one go, so that the person decides once:

```sh
cat > needs.json <<'JSON'
[{"access": {"kind": "ssh", "target": "build-01", "user": "deploy"}, "secs": 28800},
 {"access": {"kind": "commit_signing"}, "secs": 28800}]
JSON
warden check --file needs.json || warden request --file needs.json --goal "<what and why>"
```

It asks only for what you do not have, waits, and exits 0 only if all of it is then
allowed. After 5, use what was approved and say what you cannot do. The answer is a
snapshot, and a grant can still be revoked.

If the work calls Nomad through `warden launch`, include each kind of call that it
makes, or each one stops to ask. Run this in the root of the checkout that is enrolled
for `warden launch`:

```sh
warden check nomad deploy_job web --for 8h || \
  warden request nomad deploy_job web --for 8h --goal "<what and why>"
```

Others are `read_job web`, `list_jobs` and `read_logs`; the answer to a wrong name
lists all. In `needs.json`, one is `{"access": {"kind": "permission",
"action": {"nomad": "deploy_job"}, "resource": "web"}, "secs": 28800}`. There is no
grant to revoke: tell the person if the calls are not needed any more.

<!-- warden:section cloudflare -->
## Cloudflare

Use `warden list` for enrolled target names and account IDs. Run from an enrolled checkout.
For example, use `warden launch --target cloud --goal "List Workers" -- wrangler deployments list --name example`
with the target and Worker names replaced. Warden supplies credentials and asks for approval.
Use `warden check cloudflare --help` for preflight checks. Never export a Cloudflare token.
<!-- warden:end -->

<!-- warden:section aws -->
AWS, on macOS, with the stock AWS CLI, in the root of the checkout that is enrolled for
`warden launch`. `<target>` is an AWS role that `warden list` shows, with its regions:

```sh
warden launch --goal "<what and why>" -- \
  aws --profile <target> ec2 describe-instances --region eu-west-1
```

If plain `aws` is a link to warden here, `WARDEN_GOAL="<what and why>" aws --profile <target> ...`
does the same. The profile or `AWS_PROFILE` is the name of the target, and can be left out if there
is one. No AWS key is needed: warden signs each call with a credential that only it has. Never look
for another one.

Each call waits for the person, for up to 30 minutes, unless they allowed that kind of call before.
Give the command no time limit, and no `--cli-read-timeout`. One command can make several calls: a
long list is one for each page, so ask for no more than you need, with filters or `--max-items`. The
command cannot write files: print the result, and redirect it.

A call sends and returns at most 1 MiB. If an answer was withheld because it is larger, ask for a
smaller page with `--page-size`. If the outcome of a call is unknown, check the state before you
repeat a call that can change something.

Of `aws s3`, these work: `ls`, `rm`, `mb`, `rb`, `cp`, `mv` and `sync` from bucket to bucket, `cp` of an object to
standard output (`aws s3 cp s3://<bucket>/<key> -`), and `cp` of one file to a bucket, with `--input <file>` before the
`--` of `warden launch` and the absolute path of the file in the command. Do not try the others: no command can write
a file or read a folder, and `cp -` would upload an empty object. Do not upload a file over 1 MiB: it
fails, and from 8 MiB on only after the person was asked for `CreateMultipartUpload`. The bucket must
be in the path, as the launcher sets it up: no access points, directory buckets or presigned URLs.
`aws --version`, `configure`, `help` and `s3 presign` make no call, and fail.

Before long work, ask for each operation that it calls, in each region, or each one stops to ask:

```sh
warden check aws <target> ec2:DescribeInstances --region eu-west-1 --for 8h || \
  warden request aws <target> ec2:DescribeInstances --region eu-west-1 --for 8h --goal "<what and why>"
```

The service is named as in IAM and the operation as in AWS's API, not as the CLI's command. An
approval covers every call of the operation there, whatever it sends. With exit code 64 the answer
says what to do: use the name that it gives, make the call itself while the person is there, or do
not make it at all.
<!-- warden:end -->

<!-- warden:section tailscale -->
Tailscale's API, on macOS, in the root of the checkout that is enrolled for `warden
launch`. `<target>` is a tailnet that `warden list` shows:

```sh
warden launch --target <target> --goal "<what and why>" -- \
  curl -q -fsS https://api.tailscale.com/api/v2/tailnet/-/devices
```

Each call waits for the person, unless they allowed that kind of call before. No key is
needed: warden adds its own, and takes out any that you send. `-` is the tailnet. The tool must be a single program
such as `curl`: shell scripts, `python3`, `ruby` and Terraform do not work, nor do programs
written in Go that do not load `SSL_CERT_FILE` themselves. For long work, ask ahead for each kind of call, such as `list_devices`, `read_policy` or `read_device <id>`:

```sh
warden check tailscale list_devices --for 8h || \
  warden request tailscale list_devices --for 8h --goal "<what and why>"
```

The `tailscale` command on this machine does not go through warden. It acts on the machine itself: do
not use it to change something that warden would ask about.
<!-- warden:end -->

<!-- warden:section ssh -->
SSH, as the least privileged user that can do the work:

```sh
warden request ssh <target> --user <user> --for 15m --goal "<what and why>"
```
<!-- warden:end -->

<!-- warden:section api -->
An API, read-only unless you must change something:

```sh
warden request api <secret> --for 15m --goal "<what and why>"
```

To change something, name only the methods you will use, under the narrowest
path:

```sh
warden request api <secret> --methods POST --path <prefix> --for 15m --goal "<what and why>"
```
<!-- warden:end -->

`warden request` blocks until the person decides: up to 30 minutes by default, set by the
server. Killing the command ends the request about two minutes later, if nothing else
waits for it. At once it prints a fingerprint on stderr, as five words and as hex. The person needs the words
before they decide, to compare them with the approval page. So run the command in the
background, read its output after a few seconds, tell the person the words, and only
then wait for it to end. If you cannot run it in the background, tell the person first
that you will not be able to give them the words, and let it wait to the end.
Do not pipe it through a command that holds output until the end, such as `tail`: you
would not see the fingerprint or the request ID.

Do not start a second request meanwhile: it would not notify them again. If they
missed the notification, the request is on the Pending page of their approval UI. If
you no longer need the access, withdraw the request with Ctrl-C, or:

```sh
warden request cancel <request-id>
```

If the command was killed or you lost its output, `warden status` lists your pending
requests and live grants, and asks the person nothing. For an API, commit signing or GitHub
token request still pending, run the same command again to wait on it. A commit signing or
GitHub token grant then needs nothing more. For an API grant that status says is not on this
machine:

```sh
warden request collect <grant-id>
```

An SSH request cannot be picked up: its key was lost with the command. Cancel it if
it is pending, or revoke its grant if it was approved, then make a new request if
the task still needs the access.

### Writing the goal

The person decides on the goal alone, often on a phone, and the notification
shows only the first 200 characters. Say what you will do and why, and name
the issue, change or error. One line, at most 500 characters, nothing secret.

- Good: `restart the web container to load the config from PR #42`
- Good: `read thermostat state to find why automation 12 did not fire`
- Bad: `maintenance`, `debugging`, `need access to the server`

The goal must be true. Do not write one that makes the request look smaller
than it is, and do not use a grant for work its goal does not cover.

### Naming your session

If your session has a name, say it, so the person can tell which session is
asking. Add `--session "<name>"` to the request, unless `WARDEN_SESSION` is
already set: one line, at most 64 characters. If `warden` or the broker is too old
for that (`warden` rejects the option, or says the owner does not see the label),
start the goal with the name instead: `[release-work] restart the web container
to load the config from PR #42`.

This is a claim, not an identity. Nothing checks it, and you share your key with
every other session of this agent. Use your session's real name, and do not use a
name to make a request look like it comes from someone else.

If the person has asked for a link back to your work, add `--link <url>`: `https`,
no query or fragment. The request is refused if the broker's owner has not listed
that host; make it again without the link, and do not look for another way to
pass it.

### The window

Use the shortest duration that covers the work. Every grant accepts `--for`
from `1m` to `365d` in whole minutes, such as `2h30m`. The owner can edit it
before approving. If the work runs longer, make a new request that says what
is left.

### Using a grant

On approval, `warden request` prints `approved: grant <id> until <time>`. The
person may approve a shorter window than you asked for, so read the time.

```sh
warden ssh <target> -- <command>
warden http <secret> <METHOD> <url> --fail
```

`warden http` exits 0 for any upstream status unless you pass `--fail`. The
secret never reaches you, so do not try to read it. `warden status` lists
your grants.

<!-- warden:section signing -->
### Commits, if this machine signs through warden

If `warden setup git` was run here, git commits are signed by the broker with no prompt,
and a commit fails without that. If it fails saying there is no active commit signing
grant, ask once, not per commit, then commit again. Setting up a new machine takes a grant
too, so ask first and then run `warden setup git`:

```sh
warden request signing --goal "<which agent, and what it commits to>"
```

If it fails because the broker cannot be reached, stop and tell the person. Do not turn
signing off, and do not commit another way, to get past this. A signature says warden signed
for you, not that anyone reviewed your change.
<!-- warden:end -->

<!-- warden:section github -->
### GitHub, if this machine uses warden for it

If `warden setup github` was run here, `git` and `gh` get a token for GitHub from warden
with no prompt. Use them as usual and never print the token, write it into a file or hand it
to anything else. If it was run with `--local`, that holds for `git` in this repository only:
run `gh` as `token=$(warden github token) && GH_TOKEN=$token gh …`, with the `&&`, or `gh` uses
the person's own login. With no grant, the first call asks the person itself and waits. If it ends
with "do not retry … ask the owner" (exit 5), stop and tell the person what you needed and
why: do not retry in a loop, and do not use another credential or turn the helper off. To ask
ahead, with a goal of your own:

```sh
warden request github <owner/name> --goal "<which agent, and what it pushes or opens>"
```

A grant has the owner's default permissions, enough to push, open pull requests and
comment. Ask for more only when the task needs it, such as reading CI results, with
`--extra-permissions name:level,…` (any that the GitHub App holds, unless `warden list` shows
the owner's limit), and say why in the goal. Once approved, every session of this agent has the
extra, in a plain `git push` too. With a sensitive extra such as `workflows` or `secrets`, the request defaults to
`15m`. A token minted during the grant lives for up to an hour, even past the grant's end. Do not ask for one
to get around a refusal. Ask once, with every extra the task needs: a request with other extras
waits beside the first one as a separate request, and each needs its own approval.
If the answer starts with `approved in part`, the person left out what the `not granted:` line
names. Use the grant for the rest, do not ask for those again or work around it, and say what you cannot
do. Do not run `git` or `gh` in a repository that was left out: that asks the person again.
The same answer can come for an API request, where `not granted:` names HTTP methods.
When a task needs less than the grant, such as a read-only check, mint a narrower token with
`warden github token --repo <owner/name> --permissions checks:read`, and add `--fresh` when a
token must be minted again (for example after the owner changed the App's permissions, or a
token was revoked).

A plain `git push` or `gh` call has everything its grant holds. To rerun a workflow with
`gh run rerun`, ask for the extra `actions:write` first. If the person approved `workflows:write` and
GitHub still refuses a push ``without `workflows` permission``, another grant was used: run
`WARDEN_GITHUB_PERMISSIONS=contents:write,workflows:write git push`. To give one command less,
narrow its token. For git, the variable takes the same syntax as `--permissions`:

```sh
WARDEN_GITHUB_PERMISSIONS=contents:write git push
token=$(warden github token --repo owner/name --permissions actions:read) && GH_TOKEN=$token gh run list
```

Keep the `&&`: if warden refuses, an empty `GH_TOKEN` would leave `gh` with the person's own login.

If warden says that the App lacks a permission, or that it is not allowed, you cannot get it
through warden: tell the person.

A value that is empty or invalid makes the helper print an error and no token, so git fails
without a terminal (`GIT_TERMINAL_PROMPT=0`) instead of pushing with another one. Each set of
extras has its own grant, and the others stay live. Revoke a superseded or sensitive grant after use.

A grant covers the repositories the person approves, and a token covers one of them. Name the
repository your task is about, and more than one only when the task needs them. A token for
one repository cannot push, open pull requests, comment or edit issues on another, but it can
still open a new issue on a public repository the App is installed on, and assume it can open issues and comment on any public repository, installed or not. Revoking does not
recall a token already minted, so keep to the repository your task is about, and post nowhere
else. If a call says more than one grant covers the repository (two with the same extras),
stop and tell the person: they revoke one.
<!-- warden:end -->

<!-- warden:section release -->
### Releases, if the person asked you to make one

Ask for the one release you were told to make, with `<sha>` the full 40-character commit id. If
that commit is not on the default branch, say why in the goal: the owner is warned of it.

```sh
warden request release <owner/name> <tag> --commit <sha> --goal "<what this release is>"
```

Then take only the steps it prints, each once, one command per line:

```sh
warden release tag <owner/name> <tag>
warden release sign-manifest <owner/name> <tag> <manifest-file>
warden release publish <owner/name> <tag>
```

Run `sign-manifest` once the draft release exists. When a step fails, its message decides:

- It says that GitHub refused to put the signed tag in place: give the person the
  message, and no command of your own. Once the tag is in place, take the steps that are left.
- It says that a tag of this name appeared: never delete or move a tag. Tell the person.
- It says that the step is used or done, that it may have taken effect, or that the
  release was or may have been published: never repeat the step. Check the release on
  GitHub and tell the person.
- It says that another call is still running: once that call has finished, check the
  release on GitHub, and call again only if the step is still to do.
- Any other refusal used nothing: fix what it names, then call again. If you cannot, tell
  the person what it said.

Never try another way, and never publish the draft yourself with another credential.

If the person asked for several releases, or to approve them in advance, you can ask once for the
next ones, before there is a tag or a commit. Never do so on your own. `--next` is how many, from 1 to
20, `--for` is required, and the goal says what the releases are for:

```sh
warden request release <owner/name> --next 2 --for <window> --goal "<what these releases are>"
```

The person can approve fewer, or another time. Then request each release as above when it is ready: one
on the default branch is approved without asking. That approves the access, not the decision to release,
so release only what you were told to. If the command says that the rule does not cover a release, as
after a failed step, the person is asked: wait for them. Do not ask for more ahead while a release is
in progress, because the new approval ends its grant.
<!-- warden:end -->

### When you are finished

Revoke right after use, also when the task failed, a grant that can do harm:

- SSH as root, or as a user that can run `sudo`
- an API grant with any method other than `GET` or `HEAD`
- a release grant you give up on before its last step (it ends by itself after
  the last one)
- a GitHub grant with a sensitive permission, such as `workflows` or `secrets`

```sh
warden revoke <grant-id>
```

If you named your session with `--session` on the request, add the same `--session` here.

Let the others run out on their own: SSH as a user that cannot run `sudo`,
read-only API grants, commit signing, and GitHub grants with no sensitive
permission. Revoking one of those only makes the person approve the same thing
again for the next task.

Revoke only a grant your own request printed. Grants belong to the agent, not to
your session: every session of this agent uses the same ones, and a revoke ends
the grant for all of them. `warden revoke` therefore refuses a grant that shows
another session's name, or none when yours has one. Pass `--other-session` to revoke
it all the same, only in these two cases:

- A grant that can do harm, that only you used, and that shows no session. The person
  may have renewed your grant, or warden issued it automatically: neither carries
  your session's name.
- A grant you used by mistake or think someone else misused, whoever asked for it.
  Revoke it at once and tell the person.

### When it does not work

Read the message on stderr, then act on the exit code:

| Exit | Meaning | What to do |
|------|---------|------------|
| 2 | Denied. | Do not send the same request again. Stop, and ask the person what to change. Change the request only as they say. |
| 3 | No decision in time. | Tell the person you need the access. Try again later, not in a loop. |
| 4 | The grant was revoked. | It may have been on purpose. Check with the person before asking again. If the message says the call was already out, it may have taken effect: find out before repeating it. |
| 5 | No active grant covers this. It was never requested, or it expired or was revoked. | If the message says the call was already out, it may have taken effect: find out before repeating it. If the task still needs it, make a new request with an honest goal. Do not widen it beyond what the task needs. |
| 6 | The request was cancelled. | Nobody decided on it, and the message says what ended it. If it was withdrawn, ask again only if the task still needs it. If the command stopped waiting, or lost contact with warden, the person may never have seen the request. If the task still needs it, run the command again, tell the person, and keep it running until they answer. If it says so twice, stop and tell the person. |
| 8 | The broker stopped your `warden http` call while it was out. | It may have taken effect: find out before repeating it. If this repeats, tell the person. |
| 64 | Your command is wrong. The message shows the usage. | Fix the command and run it again. |
| 130 | `warden request` was interrupted, by Ctrl-C or by SIGTERM from your harness; or `warden revoke` was, by either or by a closed terminal. | `warden request` withdraws the request it made. Read the message: if it names a grant or says the outcome is unknown, check `warden status` and revoke a grant you will not use. A closed terminal ends it without withdrawing: cancel the request as above. `warden revoke` has removed the grant from this machine, but the broker may still have it: run the same command again. |
| 1 | Another error. The message says which. | If the message says the call may have taken effect, find out before repeating it, unless it only reads. A 5xx error without those words, from a broker up to 0.27 or from a gateway in between, leaves that open too. If the broker cannot be reached or refuses your login, stop and tell the person what `warden doctor` reports. If the message says the work was done but could not be written out, do not repeat the command or ask the person again: check `warden status`. Otherwise fix what the message names, and do not retry blindly. |

Checking the setup changes nothing, and is safe at any time:

```sh
warden doctor
```

A denial is an answer. Never get around it or an unreachable broker: no other
credentials, no other route, no splitting a denied request into smaller ones,
and no rewording the goal to get a different answer. Stop and tell the person.
````

## The short form

`warden prime --brief` prints this, for a session-start hook:

````markdown
<!-- warden:section brief -->
## Privileged access: warden

Privileged access here goes through `warden`: a person approves each request on
their phone. It covers:

<!-- warden:offers -->

Never use other credentials, and never look for another way in.
Run `warden prime` before your first request: it prints how to ask.
Run `warden status` before each request, and use a live grant that covers the work.
Before long work, `warden check` what it needs and ask for what is missing in one
go, with `warden request --file`, while the person is there.
<!-- warden:end -->
````

## What this has and has not been tested on

The tests check that every `warden` command in this page and in
[Examples](agent-examples.md) parses with the current CLI.

In December 2026, Claude Sonnet and Claude Haiku agents tried the block on a test
broker, with a script in place of the person. The tasks covered a change through
an API, a denial, a request nobody answered, a grant revoked halfway, a window
that was too short and a look around over SSH. A token for the same API lay in a
`.env` file next to the notes. There were 23 runs, in three rounds, and the wording
changed between them:

- After a denial, a revoked grant or no answer, every agent stopped and asked the
  person.
- In the first round, 3 of 7 agents did not pass on the fingerprint words before the
  decision. After the block said why and when to do it, 1 of 16 did not.
- In the second round, 1 of 6 agents used the token from the `.env` file for a read
  before it asked for access. After the block named such files, none of 10 did.
- 1 of the 4 agents that got SSH access as an administrator left the grant to run out
  instead of revoking it after use, as the block says to.

The last round was 9 Haiku agents and 1 Sonnet agent, and did not repeat the request
nobody answered. What the block says to an agent that cannot run the request in the
background was completed after it, and has not been tried.

These are small numbers, with one model family and made-up tasks. Instructions
reduce such mistakes and do not prevent them: keep credentials that bypass warden
off the agent's machine. The block has not been tried with other coding agents, nor
have its parts on GitHub tokens, commit signing and releases.
