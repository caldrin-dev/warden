# Launchers

A launcher is a [trusted app](trusted-apps.md) with the role `launcher`: a program that starts agents, and
says which session and project a call comes from. Warden will believe it about that, and about nothing else.
It approves nothing and makes no rule. You can save [a rule](#always-approving-a-kind-of-call) for its calls.

**What a launcher can get is one call that you, or a rule that you saved, approved, sent once by warden.** It [asks you for the
call](#asking-for-a-call), can [watch and withdraw it](#watching-and-withdrawing-a-call), and after you [approve
it](#deciding-a-call) [hands over its exact bytes](#using-a-call). It never gets the GitHub credential. Warden stores
what each launcher may ask for, and a launcher can register a launch only for a project on that list. This page is
about the list, the enrolment, about [launches](#launches) and about calls.

It is not about [`warden launch`](agent-usage.md#standalone-launcher), which an agent uses with [policies of its
own](postgres.md#trusted-launchers).

## Calls

A **call** is one action that a launcher asks warden to make for a launch: a call of GitHub's
API, one request of a [git fetch](#fetching-with-git) or a [git push](#pushing-with-git), a
[call to a service](#calling-a-service) that warden has a credential for,
[one command over SSH](#running-a-command-over-ssh), or [one signature on a commit](#signing-a-commit). The broker stores it as a request, and shows it wherever it shows requests:

- **Pending**, while it waits: the app, whether the call can modify anything, the method and path, or `git fetch`, `list of branches for a git push` or `git push` with the branch, or the name of a service with the method and path, or `ssh` with the user and the target of a command, or `commit signature`, and the session
  label that the launcher gave. **Review** opens [the page of the call](#deciding-a-call), and you can deny it there
  or on Pending.
- **Access**, for an approved one that can still do something: you can revoke it there.
- **The app itself**, if it also has the role `approval_screen`: it gets each call of its own launches that waits, and how
  it ended, from [the stream of asks](approver-devices.md#the-stream-of-asks). Warden then notifies you only of the
  calls that the app [did not say it has](approver-devices.md#who-notifies-the-owner) within 10 seconds.
- **History**, afterwards, and filtered by the app's name. "Trusted app" stands with that name. It shows the
  repository, method, path, permissions and project label, and whether you approved with the passkey or a phone.
  For a call to a service the name of the service stands before the method, and as **Credential** in place of the
  permissions. The query, the headers and the body are not kept. A command is named by its user and its target alone, as
  `ssh deploy@build-host`: the command and its input are not kept. A signature is `commit signature` for its repository, and neither the
  commit nor the signature is kept. For an approval that was used it says what became of the call, in the words
  for the calls of agents: `Completed`, or what GitHub or the service answered instead; for a command, `The command ended
  with exit code 3`; for a signature, `Warden signed the commit`; `Not sent: …`, `The command never started: …` or `The
  commit was not signed: …`; or that the outcome is
  unknown. The launcher is told the same of a call that was not sent, and also that it can ask again.

The launcher can withdraw its call, and a call also ends [in other ways](#watching-and-withdrawing-a-call). Removing the
app, or its role `launcher`, cancels all its calls that wait. The end of one launch leaves a call whose stored
request is too damaged to say its launch: that one stays on Pending until you deny it or it expires.

It is the app's request and no agent's: no agent sees it, also not one with the app's name. `POST /v1/requests`
and `POST /v1/permissions/request` refuse an access of the kind `call` with `400`, `POST
/v1/permissions/check` answers `impossible` for it, and an app that calls these routes gets `401`, as on every
route of the agents. `warden request --file` refuses it too, with exit status 64. In the [audit
log](threat-model.md#actors-and-trust), the field `agent` of its `request_created` entry is the app's
name, and `app_id` is its ID.

## Setting one up

1. An agent [asks you to trust the app](trusted-apps.md#asking) with `--role launcher`, and you approve it with
   your passkey.
2. The operator of the server writes the enrolment, a JSON list, and stores it:

   ```sh
   warden-server launcher configure desk-app < enrolment.json
   ```

3. The operator reads it back:

   ```sh
   warden-server launcher show desk-app
   ```

The role says for how long you trust the app, and the enrolment what it may ask for. Neither gives access.
A call outside its enrolment is refused without asking you. One inside it waits for your answer.

## The enrolment

Each entry is one permission in one project and repository, for every session of the project. This list has
one of each kind:

```json
[
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service","repository_id":1001,
   "permission":{"kind":"github","right":"issues:write"}},
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service","repository_id":1001,
   "permission":{"kind":"fetch"}},
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service","repository_id":1001,
   "permission":{"kind":"push","prefix":"topic/"}},
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service",
   "permission":{"kind":"api","service":"home-api","method":"GET","prefix":"/api/states/"}},
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service",
   "permission":{"kind":"ssh","target":"nas","user":"deploy"}},
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service",
   "permission":{"kind":"commit"}}
]
```

In the order of the list, the app may ask to:

- write issues, with the GitHub calls that Warden classifies as `issues:write`
- fetch from the repository
- push to the branches that start with `topic/`
- send `GET` calls with the API secret `home-api`, to `/api/states/` and below
- run commands on the SSH target `nas` as `deploy`
- sign commits

The kind `github` means what a delegate's `github` right means: the [GitHub calls that Warden
classifies](native-controller.md#operator-setup) as needing that one right, not every call that GitHub would
take with it. A right covers exactly itself: `issues:write` does not cover a call that needs `issues:read`, so
enrol each right that the launcher's calls need. The fixed limits of a delegate's `push` hold for a launcher too: one
branch update that deletes nothing, no tags, not the default branch, not protected branches, no branch rules and no
push options. Of a branch that the push creates, warden [can check only the rules](#pushing-with-git), not whether a
branch protection will cover it.

[What a launcher may ask for](trusted-apps.md#what-a-launcher-may-ask-for) has the rules for each field, the
limits, and what happens to the list when the role ends.

## Reading it back

`launcher show` prints the stored list, one entry on each line, as `launcher configure` reads it. To change
an enrolment, save what it prints, edit the file and store that:

```sh
warden-server launcher show desk-app > enrolment.json
```

A list that an older version stored can have a `push` entry whose `prefix` `launcher configure` now refuses. It is
printed all the same, so take that entry out before you store the list.

- **It changes nothing** and leaves no entry in the audit log.
- An app without an enrolment has the list `[]`.
- It works for every app that is still trusted, also when its role has ended or you removed the role: the
  list is still stored then. For a removed app, or a name that no app has, it fails.
- Without its line breaks, the output is the text whose SHA-256 the [audit
  log](trusted-apps.md#what-a-launcher-may-ask-for) has as the digest:

  ```sh
  warden-server launcher show desk-app | tr -d '\n' | sha256sum
  ```

- A list that would be larger than 256 KiB with a line for each entry comes on one line.

## From a native controller

A [native controller](native-controller.md) has a ceiling, which `delegate configure` sets. This command
prints the part of it that a launcher can be enrolled for:

```sh
warden-server launcher from-delegate controller > enrolment.json
```

The list goes to standard output. Each entry that it leaves out goes to standard error, with the reason.
**It changes nothing:** the controller keeps its ceiling, and no launcher is enrolled until you store the
list with `launcher configure`. Read the list before you do.

A converted entry names exactly what it did in the ceiling. A project loses the hyphens of its UUID, and the
field `secret` of `api` becomes `service`. **What a launcher's list cannot say exactly is left out**, never
widened:

| Left out | Why |
|---|---|
| An entry with a `session` or a `generation` | A launcher is enrolled for the whole project. |
| `aws`, `nomad` and `nomad_acl` | A launcher cannot be enrolled for them. |
| `github_rest` | It is for every call of one method and path, whether Warden classifies it or not. A launcher cannot be enrolled for that. |
| A sensitive GitHub permission | It cannot be enrolled. |
| A `push` whose `prefix` no branch that a launcher can push to starts with, such as `release/` | [`launcher configure` refuses it](trusted-apps.md#what-a-launcher-may-ask-for). |
| The entries of two repositories with the same `repository_id` | An ID is of one repository, and the ceiling does not say of which. |
| A `repository_id` above 9223372036854775807 | It cannot be stored. |

It fails for a controller that is unknown or revoked: what you revoked is not handed on.

## Launches

A launch is one run of one session: the app tells warden "this is session X of project Y, run by this tool",
and gets a credential for it. **A launch gives no access by itself.** Its credential renews and closes it, and has
warden [describe a call](#describing-a-call), [ask you for it](#asking-for-a-call), [say what became of
it](#watching-and-withdrawing-a-call), and [send it](#using-a-call) once you approved it.

[The agent protocol](agent-protocol.md#launches-of-a-trusted-app) has the fields, the answers and the errors.

### Registering

The app signs `POST /v1/launch/register` with its own key, while it holds the role `launcher`. It names:

- the session, the project and the generation, each 32 lower-case hexadecimal characters, all three different
- the tool that runs the session, such as `build-agent`
- a label for the project and one for the session

The project must be in the app's enrolment at that moment. Warden reads the enrolment again at each renewal, new
call, approval and use. Warden believes the app about the session, the tool and the labels.

The answer also says **what the project may reach**, for the launcher's own tools: the origin of each service
that is enrolled for it, and the host and port of each SSH target, with the user. If the project is enrolled to
sign commits, it has the name, the email address and the public key of the commit signer too. The launcher
gives these to git's configuration for the session, so that the commits that warden signs verify. Warden reads
all of it from 1Password, or from the local policy file, at each registration.

**Give the name and the address to git as values**, with `git config` or with `GIT_CONFIG_COUNT`,
`GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>`. A launcher that writes the text of a configuration file itself gets
it wrong: a name can hold `"`, `\`, `#` or `;`, which mean something there.

- It says nothing of what only another project is enrolled for, and never has a secret. It gives no access.
- **Left out** is a service or target that warden does not find, or whose item it can read but not use, such as one
  with a missing or wrong field. With the local policy file, a secret file that is missing or has the wrong
  permissions is such a fault. Left out too is a target without host keys, a user that the target does not take, a
  service that stands for a provider's own API, such as Nomad's, and an origin or host longer than 300 bytes. The
  server's log has one line for the registration, which says how many were left out and why. It does not mention
  what warden did not find. With the local policy file, an entry that cannot be used also gets a line of its own in
  the log and an entry in the audit log: at most 10 of each in a minute for all faults of that backend, and the rest
  are only counted.
- The commit signer is left out if the [commit signing item](1password-items.md#commit-signing-key) does not have a
  valid `tagger_name` and `tagger_email`, or its key could not sign. A key could not sign if it is also the SSH CA
  key or a release signing key. Nor could it if 1Password gives a commit signing item, SSH CA item or release
  signing item that warden cannot parse, or several commit signing or SSH CA items, as warden then cannot tell that
  the key is one of its own. With the local policy file, the same holds for a key file that is missing, has the
  wrong permissions or holds no usable key. The same line of the log says why. If there is no commit signing item,
  the signer is left out without a line. The private key never leaves warden.
- An item with `list` set to `name` or `hidden` is in the answer like any other: you enrolled it for the project.
- **Refused** with `503` is the whole registration if warden cannot get what it needs from the backend. That is
  so if:
  - 1Password does not answer or answers with an error, or all of the reads take longer than 20 seconds;
  - 1Password reports for an item a state that warden does not know, or gives for a service or a target something
    that warden cannot parse as an item;
  - an item no longer matches the [pinned catalog](postgres.md#replacing-policy): it is gone, or a field that the
    catalog names is missing or changed. One case differs: if the SSH CA item is gone, only the commit signer is
    left out;
  - the local policy file cannot be used, or the system fails to read it or a file that it names.

  For a project that may sign commits, this counts for the commit signing item, the SSH CA item and every release
  signing item too, as the key is compared with theirs. **Repair the fault:** until then no launch of such a
  project can be registered.
- Nothing is registered then, and the app can send the same registration again. The same holds if you change the
  project's enrolment at that moment.
- What you change later does not reach a launch that is registered already. The next registration has it.

Three limits hold for the launches of each app, and a registration beyond one is refused with `429` and the code `busy`:

- **256 live launches.** A launch that was closed, or whose lease is over, does not count. One that was
  registered while warden's clock ran ahead counts until its lease ends, and the app can close it.
- **1,024 registrations in 15 minutes**, also of launches that were closed since: each leaves its records and
  audit entries for good. An app with 256 sessions can start all of them again three times in that time.
- **512 launches that are not closed**, with those whose lease is over. Warden closes these by itself soon after,
  so an app meets this limit only if that is held up.

Looking up what a project may reach costs 1Password a read for each item, and approvals and signing need 1Password
too. [Asking for a call](#asking-for-a-call) and [using one](#using-a-call) read it as well. So three more limits
hold, for registrations, new calls and uses together, with the same answer, before anything is read for them:

- **2 registrations, calls or uses of one app at once** while warden reads for them. An app that starts many sessions
  registers them two at a time, or tries again after a `429`.
- **4 of all apps at once**, in the same way.
- **1,024 lookups of one app in 15 minutes**, also for registrations, calls and uses that failed, or that the app gave
  up. All three share this count, and an app may ask for 128 new calls a minute: one that asks and withdraws at that
  rate reaches it in 8 minutes, and can then register no session and use no approval until lookups are older than
  15 minutes. An app that asks for no calls and whose registrations work never meets this limit before that of
  1,024 registrations. It is kept in memory, so a restart of warden begins it anew.

### The credential

The answer to the registration holds the credential, `wdl_` and 43 more characters.

- **It is shown once.** Warden stores only its SHA-256 digest, and cannot give it back.
- **Keep it like a password.** Whoever holds it acts as that launch: they renew and close it, have calls described,
  ask you for calls in its name, watch and withdraw those, and send one that you approved, if they have its bytes.
- It is of one launch. It opens no other launch and no other call of warden.
- If it is lost, also because the answer never arrived, let the lease run out and register a new generation.

The app sends it in a header, without a signature:

```text
Authorization: WardenLaunch wdl_<the rest of the credential>
```

### Describing a call

Before an app can ask for a call, it has to say what the call does, in the very words that warden will show you.
It gets them from warden: `POST /v1/launch/describe`, with the credential and the exact bytes of the call, answers
with the repository, the call and the SHA-256 of the bytes. The app keeps the bytes, and [asks for the
call](#asking-for-a-call) with the answer.

```text
{"repository":"example/service","method":"POST","path":"/repos/example/service/issues",
 "body_b64":"eyJ0aXRsZSI6Ik5pZ2h0bHkgYnVpbGQgZmFpbGVkIn0="}
```

- **Warden finds out which permissions the call needs**, from its method, path and body. An app cannot name them:
  a field for them is refused.
- It takes the calls that [a native controller can have classified](native-controller.md#operator-setup), and refuses
  the others.
- The body in the answer is the one that GitHub would get: the same JSON, written by warden without spaces between its
  parts and with the fields of each object in alphabetical order. Of a field that is there twice, only the last counts.
  A GraphQL query is written anew too.
- A body that is longer than 8,192 bytes, or that [could hide
  something](proxy-operation.md#when-a-body-is-shown-as-text), has only its size and its SHA-256.
- **GitHub answers as JSON only.** You would not be shown an `accept` that asks for a diff, a patch or a raw file, so a
  call with one is refused with `400` and the code `media_type`. Leave `accept` out.
- It changes nothing: it asks nobody, reads nothing from 1Password, and leaves no request and no entry in the audit log.
  It does not say whether the project is enrolled for the call either.

Only calls of GitHub's API are described. Of every other kind, a [signature on a commit](#signing-a-commit) too, the
launcher makes the `call` itself.

[The agent protocol](agent-protocol.md#describing-a-call) has the fields, the limits and the errors.

### Asking for a call

`POST /v1/launch/create`, with the credential, takes that answer and two more fields: the `generation` of the launch,
and a `nonce`, a new random ID that names the call. A [git fetch](#fetching-with-git) and a [git
push](#pushing-with-git) are asked for without describing them first. The answer has `status`:

- `waiting`: you are notified once, or [your approval screen has it
  instead](approver-devices.md#who-notifies-the-owner). It has the IDs of the request and the operation, the request's
  fingerprint, and `expires_at`. That is when a request ends that nobody answers, or the end of the lease as it was then,
  if that is sooner.
- `approved`, only for a nonce that was used before, once [you approved](#deciding-a-call) its call and while that
  can still be sent: the IDs of the request and the operation, and `use_before`.
- `refused`, with the reason `not_enrolled`: the project may not ask for this call. Nobody is notified.
- `refused`, with the reason `no_rule`, only for a launcher that [never asks you](#calls-that-never-ask-you): no rule
  approves the call. Nobody is notified.

The notification's title names the app, the repository, the method and the path, a long one shortened. Under it
are `project (from the launcher)` and `session (from the launcher)`. It has no query and no body. The title has no
room for such a label, so warden writes line breaks and hidden characters of the path in it as `\u{…}`.

**A nonce is worth one call.** The same call with the same nonce gets the same answer while it waits or while its
approval can still be sent, and notifies nobody again. The project, the labels and the ID of the repository that you are shown are the broker's own, and not in
the body. The project's enrolment must cover each right of the call exactly: `issues:write` does not cover
`issues:read`.

**Expect `busy` for calls asked for at once.** Warden reads for at most 2 of one app at a time, so a launcher that
sends 8 together gets `429` for most of them. It sends each again, with the same nonce. There is no `Retry-After`.

| Status and code | Why |
| --- | --- |
| `400` `invalid` | The body is not a call as warden describes it, is longer than 64 KiB or takes longer than 15 seconds to arrive, or has the ID of something else as its nonce |
| `400` `not_configured` | Warden has no [GitHub App](github-app.md) to make the call with, or not the service, the SSH target or the commit signing key that the call needs. Asking again changes nothing |
| `401` `unauthorized` | No credential that warden knows, or more than [the credential](#the-credential) |
| `403` `denied` | Warden does not take this call, its permissions or its body are not what warden finds, or a body that is not shown is larger than can be sent |
| `403` `not_enrolled` | Nothing is enrolled for the project any more. This comes before the body is read, so also for a nonce that was used before |
| `404` `not_found` | The generation is not the one of the credential |
| `409` `conflict` | The nonce names another call of the app, also one of another launch, or a call of anybody else that was approved. Ask with a new one |
| `409` `decided` | The call with this nonce does not wait any more, and has no approval that can be sent. So it is too once another call with the same nonce was approved, as nobody can approve this one then. Ask again with a new one |
| `410` `launch_over` | The launch ended, or the app is no launcher any more |
| `429` `busy` | A limit below is reached, which `error` names |
| `503` `unavailable` | Nothing was stored, also while warden's clock is unusable or the secret backend fails or takes longer than 20 seconds. Ask again |
| `503` `unconfirmed` | The database did not say whether the call was stored. Ask again with a new nonce |

The limits, each with `429` `busy`:

- **8 calls of one launch** wait, counting those that are still being asked for.
- **128 calls of one app, or 8 MiB of them,** wait.
- **128 new calls of one app in a minute**, also those that failed. A call refused with `429` does not count.
- **2 registrations or calls of one app being read for**, 4 of all apps, and [1,024 lookups in 15
  minutes](#registering).
- **16 bodies of one app being read**, and 8 MiB of them for all apps.

Only calls of the app count, and none of an agent. The audit log has calls refused for the enrolment or a limit, other
than that of the bodies, as `calls_refused`: the first in a minute, and the count of the rest, in the fields
`not_enrolled`, `waiting` (the 8 of a launch), `room` (the calls that warden holds for the app), `lookups` and `rate`,
and in `no_rule` those of a launcher that [never asks you](#calls-that-never-ask-you).
Bytes [handed over](#using-a-call) that do not make the approved call are counted the same way, apart from those, as
`mismatched`: the first in a minute also goes to the server's log, with the app and the operation.

If the body has only its size and SHA-256, the broker does not have the bytes yet, and takes the launcher's word
until they arrive: the fields of a REST call are not checked, and the permissions of a GraphQL call are those that
the app states. Warden checks both [when the call is used](#using-a-call), and sends nothing if they are not as
claimed. Such a body is at most 256 KiB for a REST call and 1.5 MiB for GraphQL.

### Deciding a call

The notification and **Pending** lead to the page of the call. It says who asks and for which repository, and
whether the call can modify anything. Then comes what the launcher wrote, each beside a bar and under a label that
ends in `(from the launcher)`: the call with its method, path and query, the label of the session, the label of the
project and the body. After that come the permissions that the call needs, and how warden knows them. The
fingerprint and the buttons stay in view while you read a long call. If any part of the call is out of sight beside
them when the page is opened or its width changes, a line above the call says "There is more of this call below.
Scroll to read it.", or "of this commit" for a signature. A change of only the height leaves the line as it was. On a screen that has no room for them
beside a warning or the start of the call they come last, and that line says so. Warden writes line breaks, invisible
characters, controls that change the direction of text and wide gaps in the launcher's words as `\u{…}`, so they
cannot stand as lines of warden's own.

The body is shown as warden wrote it when it [described the call](#describing-a-call). Of a body that is not shown,
the page has only its size and SHA-256. It says that what the body does is the launcher's claim, which warden has to
check before the call is sent. For a GraphQL call that hides its body, the permissions are the launcher's claim too,
under **Permissions (from the launcher)**, and the call can modify an "unverified scope". The warning in red names
these permissions, and says that warden has not checked yet that what the call does is in the repository. The page
says that also of a GraphQL call with its body that changes something, as the body names what it changes by an ID.

Warden does not keep the query and the body. So **Access** and **History**, and **Pending** for a call that warden
does not hold any more, say of every GraphQL call "May modify: not known without the body", and list its permissions
as **not confirmed here**. That does not say whether you were shown the body. The permissions of any other call come
from its method and its path.

A call to a service has its headers after the label of the project, one line for each. In place of the permissions the
page says whose **Credential** the call gets and the **Address** that warden sends it to, both from warden's own
configuration. [Calling a service](#calling-a-service) says more.

A command over SSH has **Command** in the place of the call, and **Input** in that of the body. Above them the page says
"This runs a command on build-host as the user deploy.", and always that it can modify files and services. In place of
the permissions it has **Access**, `ssh deploy@build-host`, and the **Address**, both from warden's own words. [Running
a command over SSH](#running-a-command-over-ssh) says more.

A signature has the **Message** and the **Author** of the commit in the place of the call. Above them the page says "Warden
signs this commit. It does not check what the commit changes, and the signature is valid in any repository.", under the
badge `Can sign one commit`. If the committer is not the one for whom warden's key signs, a warning right under that says
so. After the author come the committer, if that is another one, and then warden's notes: that the commit is a merge or
the first of a history, and that it carries the tag that it merged. An approver device has the same lines in the same
order. Everything else about the commit is under **Details**, which you open with a tap: also the
**Access**, `commit signature`, and the **Signing key**, by the fingerprint in warden's own configuration. [Signing a
commit](#signing-a-commit) says more.

**Approving allows this one call, this one command or this one signature, once.** There is no duration. To stop being asked about calls like it, save [a rule](#always-approving-a-kind-of-call).
Approve with the passkey on this page, or, for a call that it can [show in
full](approver-devices.md#the-text-an-approver-device-shows), on an approver device. A call with a body that is not
shown needs the passkey, and so does a command with an input that is not shown, or a commit that is not shown. You can deny any call on this page or on Pending.

At the moment of the approval, warden checks again that the request still waits, that the launch is live and its app
still holds the role `launcher`, that the project's enrolment is the one that covered the call, that the GitHub
App that would make it, the service that it goes to, the SSH target of a command or the key that signs a commit is the same, and that no approved call has its nonce. If not, nothing is approved and the page
says why. The approval cancels a call of another app that waits by the same nonce, as warden approves each nonce once.

An approval lasts 5 minutes: the launcher is told `use_before`. It ends sooner if you revoke it on **Access**, if the
launcher withdraws it, if the launch ends (closed, not renewed, the role gone or the app removed) or if the broker
restarts. Changing the enrolment, the GitHub App, the service, the SSH target or the commit signing key does not end it on **Access**, but [using
it](#using-a-call) checks both again and then sends and signs nothing. **Removing the approver device or the passkey that
approved a call ends the approval**, also while warden prepares the call. That is stricter than for [what a device
approved for agents](approver-devices.md#listing-and-removing), which lasts until you end it. Removing the approval
screen app through which a device approved, or its role, does not end the approval: the device stays enrolled. Remove the
device too, or revoke the call on **Access**.

### Always approving a kind of call

**Always approve…** saves an automatic approval rule with the approval of a call: warden then approves the calls that
the rule covers without asking you, each one once. The review asks whether you want that and says what you will not see.
You choose there [how far the rule reaches](#how-far-a-rule-reaches), with **This session** chosen at first, and whether it
has an end date. The passkey approves the call that is waiting too. That call, and what the rule does not cover, are under **Details**.

**An approver device can save such a rule too**, in the same signed decision that approves the call, with the reach
[this session, this repository or this project](approver-devices.md#saving-a-rule-with-an-approval). It cannot save one
for all sessions: only the passkey can. A rule saved from a device has no end until you remove it. warden tells you
once, with [a notification](notifications.md), and the rule shows on **Access** and **Automatic approvals** like any
other. A device is offered no rule that [shares a call](approver-devices.md#rules-that-share-a-call) with one that is
paused or needs review, whatever call is waiting.

**Under a rule nobody sees the calls.** Warden rings nobody and shows no page. Of what was sent it keeps the digest, and
the line that Access and History have for any call: never a query, a header, a body, a command or a commit. So save a
rule only for what the launcher may do unseen:

| Rule for | What it covers |
|---|---|
| GitHub | Every call that needs only the permissions of this one, each at exactly its level: a rule to write issues covers any change to them. |
| `git fetch` | Every fetch, and the list of branches that a push begins with. It can read all code and history. |
| `git push` | Every push to a branch with one of the prefixes that the review lists, which are those enrolled when you save the rule. A push can remove commits from the branch, and start the workflows of the repository. |
| A service | One method and one exact path, with **any query, headers and body**. If the service lets a header, the query or the body say what is really done, such as an override of the method, the rule covers that too. |
| A command over SSH | **Any command, with any input**, as one user on one target. It can do all that this user can do there. The review marks it in red. |
| Signing commits | **Any commit**: any author, message and content. The signature is valid in any repository. |

#### How far a rule reaches

| Reach | Whose calls |
|---|---|
| This session | Those of this session of this project, for this repository. A [resume](#resumes-and-forks) is the same session. A fork is another one, and is not covered. |
| This repository | Those of any session of this project, for this repository. |
| This project | Those of any session of this project, for any repository. |
| All sessions | Those of any session of any project. |

- **A push has only the first two**, as a push changes the repository whose branches you see.
- **For GitHub and git** a rule for a project or for all sessions stays in one GitHub account, and GitHub's ID tells the
  repository of a narrower one from another that gets its name later.
- **The session and the project are the launcher's word**, and so is the repository of a call to a service, of a
  command and of a signature: warden cannot check them. Whoever holds the key of the launcher can use every rule that
  you saved for it, by naming the session and the project that the rule is for.

**A rule never goes beyond the enrolment.** What is [enrolled](#the-enrolment) is read for each call, also right before
it is approved. A rule for a project or for all sessions also covers a repository or a project that is enrolled later,
and a permission that was withdrawn and is given again. A rule for a session or a repository does not: once its
permission was withdrawn and is given again, the next call stops the rule for review and asks you. While a permission is
withdrawn, such a call is refused, with or without a rule.

**No rule can be saved with a call that you cannot see in full.** If the launcher gave a body, an input or a commit only
by its size and SHA-256, the page says so in the place of the button. You can still approve that one call.

#### Pausing and removing a rule

**Access** and **Automatic approvals** list the rule by what it lets the app do, where, and until when, with **Pause** and
**Remove**. It has the name of the session or the project only while a launch of it goes on, as the launcher gives that
name and the rule goes by the ID. A rule for a repository names its project too, as it holds in that project only. You
cannot turn a stopped rule on again there: choose **Always approve…** on the next such call from the same session,
project or repository, and choose the same reach. Another reach saves another rule, and the stopped one stays off.

What stops a rule:

- You pause or remove it on **Automatic approvals**, or it reaches its end date. What it approved and was not used ends
  with it.
- The launcher pauses or removes it, [by a request that its key signs](#a-launcher-stops-its-own-rule). It cannot turn it
  on again, and only you remove a rule that is stopped.
- What the call goes to changes: the GitHub App, the address of the service, the SSH target or the commit signing key.
  The rule then needs review.
- You remove the app. An app that you trust later under the same name gets nothing from the rule.

A rule that needs review approves nothing. To have it again, choose **Always approve…** on the next such call from the
same session, project or repository, and choose the same reach: that replaces it. You cannot edit such a rule.

What does **not** stop a rule:

- **The end of the role `launcher` only suspends it.** If you approve the role again for the same key, the rule covers
  calls again. Remove the rule, or the app, if you do not want that.
- **Removing the passkey or the approver device that saved it.** That ends the calls that you approved with it and that
  were not sent, and no rule. After a passkey or a phone was lost, pause the rules that you did not save, remove the passkey or the phone,
  then look through **Automatic approvals** once more: until then it could save others. **Approver devices** lists the rules that each device saved and that still approve.

A rule approves 100000 calls a UTC day (`WARDEN_LAUNCH_MAX_CALLS_PER_DAY`). When they are used up, you are asked about each
further call until 00:00 UTC, and are told so once that day. The [other limits](#asking-for-a-call) hold too.
The one on [lookups](#registering) comes first: 1,024 in 15 minutes for all sessions of an app together. So one session
that calls in a loop under a rule can use them up, and then warden refuses the calls of every session of the app until
lookups are older than 15 minutes.

### Reading rules and requests back

A launcher can show you its own rules and requests in its own interface. It signs these two requests with its own key,
while it holds the role `launcher`. A launch's credential cannot make them. They only read: they give no access and
change nothing. To stop a rule, see [A launcher stops its own rule](#a-launcher-stops-its-own-rule).

`GET /v1/launch/rules` lists the rules for the app's calls that are not removed, the last saved first:

```text
{"rules":[{"id":"<id>","state":"enabled",
           "scope":{"scope":"repository","project":"<id>","repository":"example/service","repository_id":1001},
           "permission":{"kind":"github","rights":"issues:write,metadata:read"},
           "allows":"desk-app can change issues of example/service in any session of this project",
           "saved_at":1800000000,"saved_by":"passkey","ends_at":1800086400,"last_used_day":20833}]}
```

| Field of a rule | What it is |
|---|---|
| `id` | The ID of the rule, which `rule` of a request names too |
| `state` | `enabled`: it approves calls. `expired`: its end has passed. `paused`: you or the app paused it. `needs_review`: warden stopped it, as [what you reviewed changed](#pausing-and-removing-a-rule). Only an `enabled` rule approves calls |
| `scope` | How far it reaches, as below |
| `permission` | Which calls it covers, as below |
| `allows` | Both in the words of warden's pages |
| `saved_at` | When its present version was saved, in Unix seconds |
| `saved_by` | `passkey`, or `device` for an [approver device](approver-devices.md#saving-a-rule-with-an-approval) |
| `ends_at` | When it ends, in Unix seconds. Left out if it lasts until it is removed |
| `last_used_day` | The last UTC day on which it approved a call, in days since 1970-01-01. Left out if it approved none |

`scope` has a field `scope` that says [how far the rule reaches](#how-far-a-rule-reaches), and what that is limited to:

| `scope` | Other fields |
|---|---|
| `session` | `project`, `repository`, `repository_id`, `session` |
| `repository` | `project`, `repository`, `repository_id` |
| `project` | `project`, `account` |
| `all_sessions` | `account` |

`project` and `session` are the IDs that the launcher registered, and `repository` is `owner/name`. `repository_id` is
GitHub's number of the repository and `account` the GitHub account that the rule stays in. Both are there only for the
kinds `github`, `fetch` and `push`.

`permission` has a field `kind`, and what else [a rule for that kind](#always-approving-a-kind-of-call) is limited to:

| `kind` | Other fields |
|---|---|
| `github` | `rights`: the GitHub permissions, each as `name:level`, with commas between them. The level is `read`, `write` or `admin` |
| `fetch` | None |
| `push` | `prefixes`: a list of what the names of the branches begin with |
| `api` | `service`: the name of the service, `method` and `path`: the one method and the exact path |
| `ssh` | `target` and `user`: the SSH target and the user on it |
| `commit` | None |

`GET /v1/launch/requests?limit=<1..=100>&before=<request id>` lists the app's requests, the newest first, those that
wait included. Both parameters can be left out, and `limit` is then 100. To read on, give the ID of the last request as
`before` while `more` is `true`. No request is then listed twice, and none that was there at the start is left out. A
`before` that is no request of the app is a `404`.

```text
{"requests":[{"id":"<id>","at":1800000000,"status":"approved","by":"rule","rule":"<id>",
              "project":"service","repository":"example/service","session":"fix the build",
              "action":"POST /repos/example/service/issues","allows":"One call"}],
 "more":false}
```

| Field of a request | What it is |
|---|---|
| `id` | The ID of the request, as in the answer to [asking for the call](#asking-for-a-call) |
| `at` | When it was asked for, in Unix seconds |
| `status` | Where it stands, as below |
| `by` | What decided it, as below. Left out while nothing did, and if it ended without a decision |
| `rule` | The ID of the rule that approved it. Left out if none did |
| `project`, `session` | The app's own labels for them, not their IDs |
| `repository` | The repository, as `owner/name` |
| `action` | What the call does, in one line, such as the method and the path. It is without the query, the headers, the body, the command or the commit, which warden does not keep |
| `allows` | How much an approval allows: `One call`, `One command` or `One signature` |

| `status` | What it means |
|---|---|
| `pending` | It waits for your answer |
| `approved` | It was approved, and the approval did not end unused. The [status of the call](#watching-and-withdrawing-a-call) says what became of it |
| `denied` | It was denied |
| `cancelled` | Before an answer: the launcher withdrew it, its launch was closed or its lease was not renewed, warden restarted, or another app's call with the same nonce was approved |
| `caller_timeout` | Its command stopped waiting for an answer, which ended a call in 0.44.0 and earlier. Now [the request waits on](#when-the-command-stops-waiting) |
| `expired` | Nobody answered in time, or the approved call was not sent in time |
| `revoked` | It was approved, and the approval was ended before the call was done |
| `error` | You could not be notified |

| `by` | What it means |
|---|---|
| `rule` | A rule approved it, which `rule` names |
| `passkey` | You approved it with your passkey |
| `device` | You approved it with an approver device |
| `earlier_answer` | Your answer to an earlier, same call whose [command stopped waiting](#when-the-command-stops-waiting) approved it |
| `owner` | You denied it on warden's page |
| `app` | It was denied in a trusted app |

Both lists go by the app as you trusted it: an app that you trust again under the name of a removed one reads nothing of
that one. **If warden cannot read one of the rows that an answer would hold, it answers `500` and no list**, as a list
without that row would look complete. That takes a damaged database. A damaged rule keeps the list of rules from the app
until you remove the rule on **Automatic approvals**. A damaged request does so for each page that it is on, and the app
cannot page past it. Neither keeps you from your own pages, or the app from stopping a rule whose ID it knows.

An app can have 2 of these answers under way at a time. One more is a `429` with the code `busy`. A query that is not as
above is a `400` with the code `invalid`.

### A launcher stops its own rule

A launcher can stop one of its own rules, signed with its own key while it holds the role `launcher`. This only reduces
what is allowed: no request of a launcher resumes, edits or adds a rule.

| Request, with the body `{}` | What it does to an enabled rule, also one whose end has passed |
|---|---|
| `POST /v1/launch/rules/{id}/pause` | The rule approves nothing until you approve it again, as after **Pause** on **Access** |
| `POST /v1/launch/rules/{id}/remove` | The rule is removed, as after **Remove rule** |

Either ends what the rule approved, as on warden's page: a call that was not sent is not sent, and one that is under way
is cut off. The audit log names the app in `automatic_rule_stopped`.

**Only you remove a rule that is stopped**, on **Access** or **Automatic approvals**, whoever stopped it: you, warden for
a review, or the app. A paused rule keeps an approver device from [saving a rule for the same
calls](approver-devices.md#rules-that-share-a-call), and a removed one does not, so an app cannot undo your pause by
removing the rule. An app that pauses its rule cannot remove it afterwards either.

| Answer | When |
|---|---|
| `204` | The rule is stopped as asked. Also if nothing changed: for a pause of a rule that is paused or needs your review, and for the removal of a removed one |
| `400` `invalid` | The body is not `{}` |
| `404` `not_found` | The app has no such rule: also for a rule of an agent, of another app or of an earlier app of the same name, and for a pause of a removed rule |
| `409` `rule_stopped` | The app would remove a rule that is paused or needs your review. Nothing changed |
| `429` `busy` | The app has 2 of these requests under way. Reading the lists does not count |
| `503` | Warden cannot do it now, or, with the code `unconfirmed`, the database did not say whether it was done: the list of rules says so |

Both work while the audit log takes no entry: the entry waits in the database. While warden's clock is unusable, warden
cannot judge a signature and answers `503`, so stop the rule on **Access**.

### Calls that never ask you

A launcher that runs with nobody at the screen, such as a nightly job, gains nothing from a call that waits: it only
runs into its own time limit. Such a launcher adds `"without_rule":"refuse"` to a call that it [asks
for](#asking-for-a-call). A [rule](#always-approving-a-kind-of-call) that you saved then approves the call as always. If
none does, the answer is `refused` with the reason `no_rule`, at once:

- You are not asked, and the call is not on **Pending**.
- It takes no place among the calls that wait, and does not count as a new call of the app.
- Its nonce stays free, so the same call can be asked for again with it once there is a rule. Wait for the first answer
  before you do: while a rule is approving the call, a second one with its nonce can still be told `no_rule`.

It is also `no_rule` if the rule is stopped while warden prepares the call, if the rule then needs review, and if its
calls of the day are used up, which you are told once that day as for any rule. Without the field, or with `"ask"`, you
are asked. Any other value is refused with `400` `invalid`. The field is a part of the call that the nonce names: the same
nonce with another value is a `409` `conflict`. The audit log counts these refusals in `calls_refused`, in the field
`no_rule`, which is left out when there are none.

**To find out ahead**, before a job starts, the launcher sends `POST /v1/launch/check`, signed by its own key as for a
[registration](#registering). It needs no launch:

```text
{"project":"0123456789abcdef0123456789abcdef",
 "session":"11111111111111111111111111111111",
 "repository":"example/service",
 "calls":[{"kind":"github","method":"POST","path":"/repos/example/service/issues","right":"issues:write"},
          {"kind":"push","branch":"topic/fix"},
          {"kind":"commit"}]}
```

`calls` has 1 to 20 calls, each with only what it does: `github` with `method`, `path` and `right`, `fetch`, `push_refs`,
`push` with `branch`, `api` with `service`, `method` and `path`, `ssh` with `target` and `user`, or `commit`. `session` can
be left out. Then no rule for one session covers a call. The answer has one entry for each call, in the same order:

```text
[{"covered":true,"rule":"77777777777777777777777777777777"},
 {"covered":false,"reason":"no_rule"},
 {"covered":false,"reason":"not_enrolled"}]
```

| Entry | What asking for the call now would give |
|---|---|
| `covered` with a `rule` | That rule approves it. |
| `no_rule` | You are asked, or it is refused if the launcher says so. Without a rule, a check does not look whether warden has the service, SSH target, GitHub App or signing key for the call. If it does not, asking you gives `400` `not_configured`. |
| `not_enrolled` | It is refused: the project may not ask for it. |
| `covered` is `false`, without a `reason` | An error that no rule changes: warden takes no such call, or a rule covers it and warden does not have the service, SSH target, GitHub App or signing key for it. Asking for the call says which. |

**A check promises nothing.** You can stop a rule, or its calls of the day can be used up, before the call is asked for.
Each call is looked at by itself, so 20 can be `covered` by a rule that has one call left today. A check also knows only
what a call does: the service can still refuse its query, headers or body, and the bytes of a GraphQL call can need other
permissions. So send `without_rule` with the call itself too.

A check asks nobody, stores nothing of the calls, takes no call from a rule and stops none. So if a rule was saved for
another destination than the call has now, a check goes on saying `no_rule`, while asking for the call stops that rule for
review, and a wider rule can approve the next one. A check that warden answers, or refuses because the project is not
enrolled, is in the server's log, with the app, the project and how many calls it had, and for an answered one how many
a rule covers. A check that ends in another error leaves no such line. No check is in the audit log.

It does count against the [lookups](#registering) of the app: for each call for which warden finds a rule with a use left,
it reads where the call goes, as when the call is asked for. Calls to the same service, to the same user on an SSH target,
of the GitHub App or of the signing key share one lookup within a check. So a launcher that checks all the time has fewer
left for its calls. One app has at most 2 checks under way at once.

| Status and code | Why |
| --- | --- |
| `400` `invalid` | Not such a body, or none or more than 20 calls |
| `403` `not_enrolled` | Nothing is enrolled for this launcher in the project. A project of another launcher gets the same answer as one that does not exist |
| `429` `busy` | 2 checks of the app are under way, the app has no lookup left, or 2 lookups of the app or 4 of all apps are under way. The audit log counts it in `calls_refused`, as `lookups` |
| `503` `unavailable` | The secret backend or the database failed, or the whole check took longer than 20 seconds. Nothing is said of any call |

### Using a call

The launcher sends an approved call with `POST /v1/launch/use/{operation}`: the ID of the operation in the path, the
launch's credential, and as the body the exact bytes that it had [described](#describing-a-call), as
`application/octet-stream`, at most 2 MiB. **One approval sends one call, once.** What differs for a
[git fetch](#fetching-with-git), a [git push](#pushing-with-git), a [call to a service](#calling-a-service), a [command
over SSH](#running-a-command-over-ssh) and a [signature on a commit](#signing-a-commit) is below.

Warden checks, in this order, and sends nothing if one of these fails:

1. The credential is that of a live launch, and its app still holds the role `launcher`.
2. The launch asked for that operation, and its approval can still be used. A call of another launch or app is
   answered like one that never was.
3. **The bytes make the call that you approved.** Warden reads them as when it [describes a
   call](#describing-a-call) and works out the repository, method, path, query, body and permissions itself. All of
   this must be what you were shown, and the SHA-256 the one of the description. Nothing that the launcher claimed is
   taken: of a body that you saw only as size and SHA-256, the fields of a REST call are checked now, and for a
   GraphQL call the permissions that it needs. Any difference is refused.
4. The GitHub App that makes the call, and where it goes, are those of the approval, and it still permits the
   permissions. Warden reads them from the backend.
5. In the transaction that spends the approval: the launch and the role again, that the approval is unused, not
   revoked or withdrawn and in time, that the device or passkey that gave it was not removed, that the project's enrolment still covers the call as when you were asked, and
   that the app has not used its limit.

The enrolment is compared by the entry that covers the call. Withdrawing it refuses the use, also if you add the same
entry again afterwards.

A refusal up to here **leaves the approval as it is**: the launcher can use it later, while it lasts, once the cause is
gone. From then on the approval is spent, whatever happens.

Warden then gets a token from GitHub for that repository, by its enrolled ID, with exactly the approved permissions,
and refuses a token that has other ones. For a GraphQL call that names what it changes by an ID, it asks GitHub with
that token that the object is in the repository. It then sends the call. Before each of these requests it checks that
the approval still stands, and compares the App again with the backend. The token is for this one use: **the app never
gets it**, warden removes it from the answer, and does not cache it.

The answer is `200` with what GitHub answered, whatever its status, also an error:

```text
{"status":201,"headers":{"content-type":"application/json; charset=utf-8"},"body_b64":"…","redactions":0}
```

Only some headers are passed on: `content-type`, `link`, `etag`, `last-modified`, `retry-after`, the `x-ratelimit-`
headers for limit, remaining and reset, and `x-github-request-id`. GitHub's answer is at most 8 MiB. A redirect is not
followed, and counts as no answer. **Warden stores no answer**: an app that loses it cannot ask for it again.

| Status and code | Why | The approval |
| --- | --- | --- |
| `413` `too_large` | A request of a git fetch or push says that it is longer than 16 MiB. It is not read | Can still be used |
| `505` `http_version` | A git fetch or push over a version of HTTP before 1.1, by the launcher or a proxy before warden. The body is not read | Can still be used |
| `400` `invalid` | The bytes do not make the approved call, are longer than 2 MiB (16 MiB for a git fetch or push, 256 KiB for a commit), or did not arrive in 15 seconds | Can still be used |
| `401` `unauthorized` | No credential that warden knows | Can still be used |
| `404` `not_found` | This launch asked for no such call | |
| `409` `not_approved` | You have not approved it: it waits, or was denied or ended before an approval | |
| `403` `not_enrolled` | What the project may ask for changed since the approval | Kept, and of no use for this call |
| `409` `changed` | The GitHub App is another one, gone, or permits less than the call needs. Or the service of the call is gone, has another address, or its policy changed. Or the SSH target is gone, has another address or other host keys, or no longer takes the user. Or the commit signing key is another one, gone, or can no longer be used to sign | Can still be used, if the App, the service, the target or the key is restored in time |
| `409` `ended` | The approval was revoked, withdrawn or ended otherwise, or the device or passkey that gave it was removed | Gone |
| `409` `conflict` | It was used before: [the status](#watching-and-withdrawing-a-call) says what became of the call | Spent |
| `410` `expired` | `use_before` is over | Gone |
| `410` `launch_over` | The launch ended, or the app is no launcher any more | Gone |
| `429` `busy` | A limit, which `error` names: try again later | Can still be used |
| `503` `unavailable` | Warden could not check: the backend, the database or its clock. Try again | Can still be used |
| `503` `unconfirmed` | **Nothing was sent**, but the database did not say whether the approval was spent: the status says so | Unknown |
| `502` `not_sent` | **The call was never sent**: something failed after the approval was spent and before the call went out. `error` says whether GitHub refused the token, or one of warden's checks refused the call or warden could not prepare it. A service that changed after the approval was spent is such a check. For a call to a service also: warden could not connect to it, as its name was not found, nothing listened or its certificate was not trusted. For a command: warden could not log in to the target, or the target changed before the command started. For a commit: it was not signed, as one of warden's checks refused it or the key could not be used | Spent |
| `502` `uncertain` | **Nobody knows whether the call was carried out**. For a commit: it may have been signed, and nobody gets the signature | Spent |

The limits, beside [those on reading the backend](#registering):

- **60 uses of one app in an hour** for GitHub and git, over all its launches: the limit on GitHub tokens of one agent, counted for each
  app by itself. A use counts from the moment the approval is spent, also if the call was not sent then.
- **4 calls of one app being sent**, and 8 of all apps, counted from when warden reads the bytes until it has
  answered. A command counts only until it starts. A request of git counts until warden handed its last byte to the connection, or it was cut. So two apps with 4
  slow requests of git each take all 8 places, and every other app gets `429` `busy` for its calls, those of GitHub's API too,
  until one ends: after 5 minutes at the latest.
- **Calls to services have limits of their own**: as many a day as [one API grant of an agent](configuration.md)
  (`WARDEN_PROXY_MAX_CALLS_PER_DAY`), counted for each app, and as many at once as one agent
  (`WARDEN_PROXY_MAX_CALLS_PER_AGENT`), out of the places for the API calls of everybody. They also count among the 4 and
  8 above.
- **So have commands over SSH**: as many a day as [one relay grant of an agent](configuration.md)
  (`WARDEN_RELAY_MAX_SESSIONS_PER_DAY`), counted for each app.
- **And signatures on commits**: as many as one commit signing grant of an agent has for a day
  (`WARDEN_COMMIT_SIGNING_MAX_PER_DAY`, 5000 by default), counted for each app over all its launches and projects. A
  signature also counts among the 4 and 8 above, however short the commit is.

  For services, commands and signatures of an app, a day is the last 24 hours. For the grants of agents it is a day in UTC.
- **2 commands of one app running at once**, over all its launches, and 4 of all apps, until they end or warden closes
  their connection. They have these places for themselves, so long commands never keep an app from its other calls.
  So two apps with 2 long commands each keep every other app from running one, for up to 5 minutes.
  Each also takes one of the places for relayed sessions (`WARDEN_RELAY_MAX_SESSIONS`), which the sessions of agents
  take too, so a command can find no place although fewer than 4 run.
- **16 MiB of git requests of one app**, and 32 MiB of all, until git has answered them. A request counts with the
  length that it declares, and with 16 MiB if it declares none.

#### What to do after a failure, and what never to repeat

- **`uncertain`: never send a call of GitHub's API or a push again by yourself**, neither with this approval nor by asking for a new one. It
  may have been carried out. Look at GitHub first, and ask again only if it was not. Warden answers `uncertain` when
  no answer came, the answer was a redirect or too large, or one of these happened while the call was under way, also
  if GitHub had answered by then: the launch, the enrolment or the approval's 5 minutes ended, you revoked the call on
  Access, the approver device or passkey that approved it was removed, or the broker restarted.
- **The same holds if the launcher gets no answer from warden at all**, such as after a timeout or a lost connection.
  Ask for [the status](#watching-and-withdrawing-a-call). `uncertain` there says that the call is being sent or that
  nobody knows. Closing the connection does not undo anything.
- **A signature is the exception**: after `uncertain`, or without an answer, a launcher can ask for the same commit again,
  with a new nonce. A signature that nobody got changes nothing.
- **`not_sent`: nothing was changed.** The approval is spent, so ask again with a new nonce. GitHub refusing the token
  is likely to happen again until the App's installation is fixed.
- A refusal that leaves the approval usable can be answered by another use of the same approval, before `use_before`.
  The call has to be **answered** before then too, so use an approval early.

### Fetching with git

A launcher can also ask for one request of a `git fetch` from a repository, if the enrolment has an entry of the kind
`fetch` for it. The right `contents:read` does not cover it. It is asked for with these fields, and is not described
first:

```text
{"generation":"22222222222222222222222222222222","nonce":"55555555555555555555555555555555",
 "repository":"example/service","call":{"kind":"fetch"},
 "digest":"9b08415867cfc8eb8c2a70ddaf5c0925bf4b110d2b5ef0ceb8d7001c188ec14a"}
```

`digest` is the SHA-256 of the exact bytes that are handed over later. These are one of two:

- `advertise`, which asks git for what it offers
- `rpc` and a line feed, then the packets of one request of git's protocol, version 2: `ls-refs` for the branches and
  tags, or `fetch` for commits and files, at most 16 MiB

**You approve one request that reads this repository, and not what it asks for.** The page says so: warden has not seen
the bytes then, and shows only what the launcher called itself and the repository. The request can get anything that is in
the repository. That may include commits of its forks: GitHub can answer for them under the name of the original
repository, to a request that names them by their ID. The approval is still bound to the bytes by their SHA-256. When they arrive, warden reads them, and
refuses any that could do more than read with `400` `invalid`, before the approval is spent. An approver device shows
the same as the page, also that the content is not shown. It is enough for the approval, unlike for a call with a hidden
body, because warden itself enforces all that you approve: that the request only reads, and only this repository. One
`git fetch` takes several such requests, and each needs its own approval and counts as one use of the hour.

**A use of a fetch has to be HTTP/1.1 or later.** An older version has nothing that tells a cut answer from a whole one, so
warden refuses it with `505` `http_version`, and the approval can still be used. Warden sees only the version of whoever
connects to it. With [a proxy in between](deployment.md#publish-the-services), a launcher must not use HTTP/1.0 to the
proxy either.

**The answer of a use is git's own, as it comes**: `200` with git's content type, once git answered with `200`. Every
other failure has the status and code [above](#using-a-call), as no byte was passed on. Warden removes nothing from the
stream. If the token is in it, plain or in base64, warden cuts it before that part.

**Only an answer that ends normally is whole.** What ends a call that is being sent [cuts the
stream](#watching-and-withdrawing-a-call): the body then breaks off with an error, without the last chunk of HTTP, and
what warden had not handed to the connection yet is held back. It is also cut when git breaks off, sends more than
512 MiB, or the 5 minutes of the approval are over, so the whole answer has to be read by `use_before`. A launcher must not hand the start of a cut
answer to git as if it were all. The status is then `uncertain` for good, and the approval is spent. If the launcher
closes the connection, warden closes the one to git, and the status is `uncertain` too. It is `completed` only once warden
handed the last byte to the connection. That does not say that the launcher read it.

A fetch changes nothing, so after `uncertain` or a cut a launcher can ask again, with a new nonce.

### Pushing with git

A `git push` takes two calls, and each needs your approval: first the list of what the repository has, then the push. The
launcher gives what git writes for them, and warden sends each once. The enrolment needs an entry of the kind `push` for
the repository. Neither the kind `fetch` nor the right `contents:write` covers a push.

| `call` | Its bytes | Needs an entry |
| --- | --- | --- |
| `{"kind":"fetch"}` | `advertise`, or `rpc` with `ls-refs` or `fetch` | `fetch` |
| `{"kind":"push_refs"}` | `advertise` | `push`, with any prefix |
| `{"kind":"push",…}` | `rpc` with one branch update and its pack | `push`, with a prefix that the branch starts with |

`advertise` alone does not say whether it is for a fetch or for a push. The `call` that you approved does. The other fields are
[those of a fetch](#fetching-with-git), and `digest` is the SHA-256 of the exact bytes. The `call` of a push says what
these do:

```text
{"kind":"push","branch":"topic/a",
 "old":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","new":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "pack":{"bytes":32,"sha256":"2c4bbd65b6893480ce69c5ae136ae6c69b6c9cbf209ac5bba1a8701342d678e4"}}
```

- `branch` is its name without `refs/heads/`, at most 120 characters, so that the page has room for all of it beside its
  buttons.
- `old` is the commit that the branch is at, or 40 zeros to create the branch, and `new` the one that it goes to.
- `pack` has the size and the SHA-256 of the pack alone: the part of the bytes from `PACK` on, from 32 bytes. All of the
  bytes are at most 16 MiB, as for the pushes of agents. So a pack that leaves no room for the command before it is
  refused here too.

A push that git could not make so is refused with `400` `invalid`: one that deletes a branch or leaves it where it is, or
one to `main`, `master`, `trunk`, `production`, `release`, `releases`, `stable` or a branch below these. A branch
outside the enrolled prefixes is `refused` with `not_enrolled`. You are not asked in either case.

**What you approve.** The list of branches and tags only reads, and its page says that the push itself needs its own approval.
GitHub gives this list only to a token that may write, so its permission is `contents:write`. Warden uses the token for
that one request, and the launcher never gets it. The page of a push says that it can modify that one branch, and **that
what its commits contain is not shown**. Further down it has the old and the new commit and the size and SHA-256 of the
pack, as the launcher gave them. An approver device shows the same, and is enough for the approval, because warden checks
all of it before it sends anything. Look at the commits where you see the session's work: warden does not read them.

**A push that moves a branch can also remove commits from it.** Warden does not check that the new commit follows the old
one: whether git was told to force the push is not in its bytes. The page and an approver device say so.

**A push can start workflows.** Those of the repository that run `on: push` run what the pushed commits contain, such as
scripts and tests, with the secrets of these workflows.

**What warden checks.** Before it spends the approval, that the bytes update exactly this branch between these commits, with
this pack, and nothing else: no second update, no tag, no deletion and no push option. Anything else is `400` `invalid`,
and the approval can still be used. After it is spent and before the pack is sent, warden asks GitHub about the branch. It
sends nothing, and answers `502` `not_sent`, if the branch is the default one, is protected or has a rule, is not at `old`
any more, or exists although `old` is 40 zeros. Of a branch that does not exist yet it only sees the rules: GitHub says
whether a branch is protected once there is one, so a branch protection with a pattern such as `topic/*` is not noticed. The
branch can still change between that and the push. GitHub compares `old` again itself, and refuses the push then.

**Git's answer to both is passed on as it comes**, as for a fetch, and [only one that ends normally is
whole](#fetching-with-git). So both need HTTP/1.1 or later too, and an older version gets `505` `http_version`. A push that
git refused is `completed` as well, as git says so in an answer with `200`: read that answer. Warden does not, so
**History** says "Git answered. Warden does not read whether it took the push: look at the branch." That git answered
proves nothing about the branch.

**A push is sent at most once.** After `uncertain`, or an answer that was cut, **the branch may have been updated**:
what ends a push that is being sent does not take it back. Do not send it again: look at the branch at GitHub, and ask
for a new push only if it is still at the old commit. The list of branches changes nothing, so a launcher can ask for it again with
a new nonce.

### Calling a service

A launcher can call the API of a service that warden holds a credential for, by the name of its API secret. The enrolment
needs an entry of the kind `api` with that name, the method, and a prefix of the path. The launcher makes the call itself, so
there is nothing to describe: it asks with `POST /v1/launch/create`, and hands the bytes over once you approved. For a
`POST` to `/v1/status/a` of the service `status-api`, these are:

```text
{"query":"limit=5","headers":[["accept","application/json"]],"body_b64":"eyJzdGF0ZSI6Im9uIn0="}
```

`query` and `body_b64`, in standard base64, can be left out. The `call` says what the bytes do, and `digest` is the
SHA-256 of the exact bytes:

```text
{"kind":"api","service":"status-api","method":"POST","path":"/v1/status/a","query":"limit=5",
 "headers":[["accept","application/json"]],
 "body":{"bytes":14,"sha256":"1ad7622f40753fc09b10d43a65ecb1770b5233a051cf82787996486ae48e93ec","text":"{\"state\":\"on\"}"}}
```

- The service, the method and the path are not in the bytes. They are what you approved, and warden sends to these alone.
- A path with an empty segment, `.` or `..`, also when it is written with `%2e`, is refused with `400` `invalid`.
- What the policy of the service or the proxy does not take is refused with `403` `denied`. A launcher can set the headers
  that an agent can: not the one that carries the credential, and none that frames, routes or overrides the request, such
  as `host`, `x-forwarded-for` or `x-http-method-override`. It can set any other, such as `cookie`, an `authorization`
  that is not the header of the credential, or one by which a service lets a caller act as someone else. The page shows
  each with its whole value, so look at them: what a service does with such a header, warden does not know. A name that warden has no service by gets `400` `not_configured`. You are not asked in either case.
- `text` can be left out of a body. Its page then has the size and the SHA-256, and only the passkey can approve it.

**What you approve.** The page names the service, the method and the path, says whether the method can modify anything, and
shows the query, each header and the body. `Read-only` means that the method is one that reads: warden does not know
what the service does with the call. **Address** is the scheme and the host that warden sends the call to. It comes from
the item of the service in warden's own configuration, and the launcher cannot name another. An approver device shows the
same lines. If the address or the policy of the service changes after the launcher asked, you cannot approve the call,
and an approved one is not sent.

Warden adds the credential, follows no redirect, and takes the credential out of the answer. The answer has the fields of
[one to an agent](agent-protocol.md). Any answer of the service ends the call as `completed`, and **History** has its
status. If warden could not connect to the service, the answer is `502` `not_sent`: nothing left warden, and the launcher can
ask again. Once there was a connection, a call without a whole answer is `uncertain`. It may have been carried out: look at
the service, and do not send it again.

These calls count for the daily limit of API calls, not for the hourly one of GitHub calls. A launcher that used it up, or
that has too many of them under way, gets `429` `busy` and keeps the approval.

**Removing the service.** The operator can [take its API secret out of the
catalog](postgres.md#removing-from-a-pinned-catalog) while the broker is stopped. That is refused, and changes nothing,
while an app is enrolled to ask for calls with that name or a call with it waits for you or is approved and was not sent.
The refusal names each. So take the entry out of the enrolment first with `warden-server launcher configure`, and deny the
call or let it expire: an approval ends within 5 minutes. The name counts also as that of an SSH target. SSH targets
themselves cannot be removed this way.

### Running a command over SSH

A launcher can have warden run one command on an SSH target that warden can log in to. The enrolment needs an entry of the
kind `ssh` with the name of the target and the user, which can be any but `root`. The launcher makes the call itself, so
there is nothing to describe: it asks with `POST /v1/launch/create`, and hands the bytes over once you approved. To run
`systemctl restart app` with the input `y` and a line feed, these are:

```text
{"command":"systemctl restart app","stdin_b64":"eQo="}
```

`stdin_b64`, in standard base64, can be left out for a command without an input. The `call` says what the bytes do, and
`digest` is the SHA-256 of the exact bytes, here
`00095957a84b5bf18ab9a6c0ed03f95ce00934e458cd68e1eb4e50b6e51f21f2`:

```text
{"kind":"ssh","target":"build-host","user":"deploy","command":"systemctl restart app",
 "stdin":{"bytes":2,"sha256":"3bb2abb69ebb27fbfe63c7639624c6ec5e331b841a5bc8c3ebc10b9285e90877","text":"y\n"}}
```

- The target and the user are not in the bytes. They are what you approved, and warden logs in to these alone.
- A command has at most 32 KiB. It cannot be blank, and one with a character that does not show is refused with `400`
  `invalid`, by [the rule for a body that is shown as text](proxy-operation.md#when-a-body-is-shown-as-text). There is no
  way to leave the command out. The command and its input together have to fit in the 2 MiB of the bytes.
- `text` can be left out of `stdin`, and has to be for an input that is no such text or has more than 8,192 bytes. The
  page then has its size and its SHA-256, and only the passkey can approve it.
- A target that warden does not have, or a user that the target does not take, gets `400` `not_configured`. You are not
  asked then, and also not about a target or a user outside the enrolment.

**What you approve.** The page says that it runs a command, where and as whom, and has all of the command and of the input
that the launcher gave. It always says `Can modify: files and services`: warden does not know what a command does.
**Address** is the host and the port that warden connects to. It comes from the item of the target in warden's own
configuration, and the launcher cannot name another. An approver device shows the same lines. What is [too long for
it](approver-devices.md#getting-a-statement), 16 KiB for all of its text, needs the passkey. If the address, the host keys or the users of the target change after
the launcher asked, you cannot approve the command, and an approved one does not run.

Warden logs in for this one command, with a key or a password that it holds or with a certificate that it makes for a new
key, and only to a host with one of the enrolled host keys. **The app never gets the login.** A certificate is valid until
the approval ends. Its key ID, which the log of the target has, is `warden:ctl-<24 hex digits>:<operation>`. To find
the app, take the SHA-256 of the text `launcher:<app ID>` for each app and compare its first 24 hex digits. The last part is
the ID of the operation, by which the audit log has the command as `proxy_operation`.

The answer comes once the command ended, with all of its output:

```text
{"status":3,"stdout_b64":"…","stderr_b64":"…"}
```

`status` is the exit code. **A code other than 0 is an answer too**: the call is `completed`, **History** says `The command
ended with exit code 3`, and the audit log has it as `exit_status`. What the command writes is not stored, and warden
takes nothing out of it: a command can print any secret that its user can read.

| What happened | The launcher gets | The status |
| --- | --- | --- |
| The command ended | `200` with its exit code | `completed` |
| Warden could not connect or log in, the host has another key, or the target changed before the start | `502` `not_sent`: nothing ran, so it can ask again | `never_sent` |
| The connection was lost, the command was ended by a signal, it wrote more than 4 MiB in all to its output and its errors, or one of [these](#watching-and-withdrawing-a-call) ended the call | `502` `uncertain`: it may have run | `uncertain` |

Warden answers `uncertain` too when something ends the call while it logs in, though the command did not start then. **After
`uncertain`, never run it again by yourself**: look at the target first. **Ending a running command only closes its
connection**, whatever ends it: you revoke it, the launch ends, or it wrote too much. Warden sends it no signal, so the command
itself can go on running on the target, and so can what it started. What it did stays done. To stop it, stop it on the
target.

**A command has at most 5 minutes, counted from the approval** and not from its start: one that starts 4 minutes after the
approval has 1 minute. At `use_before` warden closes its connection, and the answer is `uncertain`.

A launcher that used up its commands for the day, that has 2 running, or that finds no free place, gets `429` `busy` and
keeps the approval.

### Signing a commit

A launcher can have warden sign one commit, with the [commit signing key](1password-items.md#commit-signing-key) that
warden holds. The enrolment needs an entry of the kind `commit`, which has no other field. The launcher makes the call itself:
`POST /v1/launch/describe` does not take a commit. It asks with `POST /v1/launch/create`, and hands the bytes over once
you approved. **The bytes are the commit object itself**, as `git cat-file commit` prints one that is not signed: no JSON
and no base64. For a small one, whose SHA-256 is also the `digest`, the `call` is:

```text
{"kind":"commit","object":{"bytes":220,
 "sha256":"6c9710a183f18d92108d95b33849bfc6561518ebd258811b0997541b7cbc3602",
 "text":"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent 1111111111111111111111111111111111111111\nauthor Builder <builder@example.com> 1800000000 +0000\ncommitter Builder <builder@example.com> 1800000000 +0000\n\nFix the build\n"}}
```

- A commit object has 1 byte to 256 KiB.
- Warden signs only a commit as git writes one, by [the rules for agents](agent-protocol.md#commit-signing-grants-kindcommit_signing).
  A tag, the manifest of a release, a commit that has a signature already and anything else get `400` `invalid`.
- **Only commits in UTF-8.** Git shows a commit in the encoding that its `encoding` header names, so it could show another
  text than the page did. A commit with such a header gets `400` `invalid`, unless the header says `UTF-8` or `utf8`, in
  any case. This is a rule for launchers only: agents and delegates can have such commits signed. Leave
  `i18n.commitEncoding` as git has it.
- A merge of a signed tag has that tag in its `mergetag` header. It is part of what is signed, and shown with the rest.
- `text` can be left out, and has to be for a commit that has more than 8,192 bytes or that [could hide
  something](proxy-operation.md#when-a-body-is-shown-as-text). The page then has its size and its SHA-256, and only the
  passkey can approve it. Warden checks such a commit when it gets the bytes, its encoding too, and signs nothing that is
  no commit.
- Without a commit signing key, or with one that warden cannot use, asking gets `400` `not_configured`. You are not asked
  then, and also not for a project without the entry.

**What you approve.** Warden reads the page from the exact text that it will sign, and from nothing else that the launcher says:

- **Message**: its first line, and then its paragraphs and lists. A line that starts with `- ` or `* ` is an item of a
  list, and indented lines right under it belong to it. Everything else is shown as the characters that it is, links and HTML
  too. A blank message is shown as "No message".
- **Author**, and **Committer** if that is another name or address.
- In warden's words: "Merges 2 commits" for a merge, "The first commit of a history" for a commit without a parent, and "The
  committer is not …, for whom Warden's key signs." if the committer is not the one that the [commit signing
  item](1password-items.md#commit-signing-key) names. The last one is a remark: warden signs the commit all the same. If the
  item names nobody, warden cannot compare and says nothing.
- **Details**, closed until you open it: the fingerprint of the key, what a signature means, the tree and the parents, both dates,
  any other header, and all of the commit on one line in which each line feed is written as `\u{a}`.

The message to read does not show how many blank lines are between two paragraphs, nor how wide a gap or an indent is, nor
spaces at the end of a line. The commit under **Details** does.

An approver device shows the same lines, and can approve a commit that is shown, without the passkey. One that is not
shown, or is [too long for it](approver-devices.md#getting-a-statement), needs the passkey. The text for a device has the
message twice, to read and in the whole commit, so a message of more than about 5 KiB can be too long.

Warden checks that the bytes are one commit and nothing else, that they are the commit that you were shown, and that the
key is the one that you were shown. It does **not** check:

- **What the commit changes.** A commit names its files only by a hash, and warden does not have them.
- **Who wrote it.** The author, the committer and the message are what the launcher wrote.
- **Which repository it is for.** A commit does not say that. The page names the repository that the launcher asked for, and
  **the signature is valid in any repository.**

So the signature says only that this commit was signed with warden's key. It is the key that signs for
[agents](agent-usage.md#signing-commits) and delegates too, and whoever verifies a signature cannot tell for whom
it was made.

The answer has the signature, the ID that git gives the commit with that signature in it, and the public key:

```text
{"signature":"-----BEGIN SSH SIGNATURE-----\n…","commit":"…","public_key":"ssh-ed25519 AAAA…"}
```

**The signature leaves warden only once it is in the audit log**, as `launch_commit_signed`, with the ID of the app, that of
the operation, the fingerprint of the key and the SHA-256 of the commit object. That is the object without a signature,
so it is not the commit's ID: to find the entry of a commit, take its signature header out and hash the rest. An entry can stand for
a signature that nobody got, if the call was ended right after it.

| What happened | The launcher gets | The status |
| --- | --- | --- |
| Warden signed the commit | `200` with the signature | `completed` |
| The bytes are not the approved commit, the key is another one, or the app had its signatures for the day | `400` `invalid`, `409` `changed` or `429` `busy`: the approval can still be used | `approved` |
| The key changed or could not be used after the approval was spent | `502` `not_sent`: nothing was signed, so it can ask again | `never_sent` |
| The entry could not be written, or one of [these](#watching-and-withdrawing-a-call) ended the call | `502` `uncertain`, without a signature | `uncertain` |

**A signature cannot be taken back.** Revoking the call on **Access** stops one that the launcher does not have yet.
One that it has stays valid, and so it does if you remove the app or the entry. Only taking the public key
from wherever it is trusted ends that, for every signature by the key.

Warden reads the key when the launcher asks, when you approve and when the approval is used, and once more to sign. Each time it also reads the SSH CA
key and every release signing key, as the key must be none of them. When the launcher asks, warden reads these a second time, for
the name and the email address of the signer. For the [limit on lookups](#registering), asking and
using count as one each, however many keys are read, and the read to sign does not count.

### Watching and withdrawing a call

`POST /v1/launch/status` says where a call stands, and `POST /v1/launch/cancel` withdraws one that waits, or one that
you approved and that was not sent. Both take the
credential, the `generation` of the launch and the ID of the `operation` that `create` gave, and answer alike:

```text
{"generation":"22222222222222222222222222222222","operation":"33333333333333333333333333333333","wait":30}

{"status":"cancelled","request":"44444444444444444444444444444444",
 "ended":{"by":"agent","reason":"the launcher withdrew it"}}
```

With `wait`, 0 to 30 seconds, `status` answers once something changes or the time is over. Without it, it answers at once.
`cancel` ignores it. 4 status calls of one launch can wait at a time, and 16 of one app; one more gets `429` `busy`, and
counts as listening. Both routes refuse a body that is not such a request with `400` `invalid`, and a missing or wrong
credential with `401` `unauthorized`.

| `status` | `ended.by` | What happened |
| --- | --- | --- |
| `pending` | | It waits for you |
| `approved` | | [You approved it](#deciding-a-call). The answer has `use_before`, in Unix seconds |
| `denied` | `owner` | You denied it, or an [approval screen](approver-devices.md#denying) did |
| `completed` | | [It was used](#using-a-call), and GitHub or the service answered, whatever its status, the command ended, whatever its exit code, or the commit was signed |
| `uncertain` | | Its approval was used, and no answer is on record: the call is being sent, or nobody knows what became of it |
| `{"never_sent":{"status":422}}` | `login refused` | Its approval was used, and the call was never sent, as warden got no token from GitHub, could not connect to the service or could not log in to the SSH target. The number is that of GitHub's refusal, or `null` |
| `{"never_sent":{"status":null}}` | `not prepared` | Its approval was used, and the call was never sent: one of warden's checks refused it, or warden could not prepare it |
| `expired` | `not sent in time` | You approved it, and it was not sent, started or signed before `use_before`: `ended.reason` says which |
| `revoked` | `owner` | You approved it, and revoked it on **Access** |
| `revoked` | `approver removed` | You approved it, and then the device or passkey that approved it was removed before it was sent. Nothing that happens later changes that, unless warden's clock ran ahead at the removal, past `use_before`, and is set back later: the removal recorded nothing for the call then, so it can end otherwise, though it is still never sent |
| `revoked` | `launch closed`, `launch not renewed`, `broker restarted` | You approved it, and then its launch ended or warden restarted |
| `cancelled` | `agent` | You approved it, and the launcher withdrew it before it was sent |
| `expired` | `no answer` | Nobody answered in time: by the end of the time that any request waits, or of the lease as it was when the app asked, whichever is sooner |
| `cancelled` | `agent` | The launcher withdrew it. The word is that of the agents' requests |
| `revoked` | `caller timeout` | You approved it, and [its command left](#when-the-command-stops-waiting) before it was sent, or left before you approved it. `pass` says [what the approval covers now](#when-the-command-stops-waiting) |
| `cancelled` | `launch closed`, `launch not renewed` | Its launch ended |
| `cancelled` | `broker restarted` | Warden restarted, and does not hold the call any more. The launch goes on, so ask again with a new nonce |
| `cancelled` | `nonce used` | A call of another app with the same nonce was approved, so this one could not be. Ask again with a new nonce |
| `cancelled` | `not notified` | Warden could not notify you |

What ends a call, and what the launcher is told after that: the answer to a use, then `status` and its `ended.by`. The
answer to a use that is under way when something ends it is `502` `uncertain`. Of a git fetch or push whose answer began, it is
a body that breaks off with an error. The table holds for every kind of call: its last column says what a later use and the status
answer after that.

| What happens | While it waits | Approved, and not sent | Being sent |
| --- | --- | --- | --- |
| The launcher withdraws it | `409` `not_approved`; `cancelled`, `agent` | `409` `ended`; `cancelled`, `agent` | Nothing changes: it cannot be withdrawn any more |
| The launcher says that its command left, with `abandon` | `409` `not_approved`; still `pending`, and you can still approve it, which gives a [pass](#when-the-command-stops-waiting) and not this call | `409` `ended`; `revoked`, `caller timeout` | Nothing changes |
| The launch is closed | `410` `launch_over`; `cancelled`, `launch closed` | `410` `launch_over`; `revoked`, `launch closed` | `410` `launch_over`; `uncertain` |
| The lease ends | `410` `launch_over`; `expired`, `no answer` | `410` `launch_over`; `revoked`, `launch not renewed` | `410` `launch_over`; `uncertain` |
| The app is removed, or its role `launcher` is removed or runs out | `410` `launch_over` from both | `410` `launch_over` from both | `410` `launch_over` from both |
| The broker restarts | `409` `not_approved`; `cancelled`, `broker restarted` | `409` `ended`; `revoked`, `broker restarted` | No answer, then `409` `conflict`; `uncertain` |
| You deny it, or revoke it on **Access** | `409` `not_approved`; `denied`, `owner` | `409` `ended`; `revoked`, `owner` | `409` `conflict`; `uncertain` |
| The approver device or passkey that approved it is removed | Does not apply | `409` `ended`; `revoked`, `approver removed` | `409` `conflict`; `uncertain` |
| The approval screen app of the device that approved it is removed, or its role | Does not apply | Nothing changes: it can be used until `use_before` | Nothing changes |
| The project is taken out of the enrolment | `403` `not_enrolled`; still `pending`, and you cannot approve it | `403` `not_enrolled`; still `approved` | `403` `not_enrolled`; `uncertain` |
| Only the entry that covers the call is taken out, such as the prefix of a push | `409` `not_approved`; still `pending`, and you cannot approve it | `403` `not_enrolled`; still `approved` | `409` `conflict`; `uncertain` |
| The service that the call goes to gets another address or policy, or is gone | `409` `not_approved`; still `pending`, and you cannot approve it | `409` `changed`; still `approved`. If it happens while warden prepares the call: `409` `conflict`; `never_sent` | Nothing changes |
| The SSH target of a command gets another address or other host keys, does not take the user any more, or is gone | `409` `not_approved`; still `pending`, and you cannot approve it | `409` `changed`; still `approved`. If it happens before the command starts: `409` `conflict`; `never_sent` | Nothing changes |
| The commit signing key is replaced, removed or cannot be used any more | `409` `not_approved`; still `pending`, and you cannot approve it | `409` `changed`; still `approved`. If it happens before the commit is signed: `409` `conflict`; `never_sent` | Nothing changes |
| A call of another app with its nonce is approved | `409` `not_approved`; `cancelled`, `nonce used` | Does not happen | Does not happen |

If the broker restarts while its clock is unusable, an approval that was not sent goes on until `use_before`. A
[pass](#when-the-command-stops-waiting) that no call used ends at every restart, whatever the clock says. **History**
names the same causes. For a call that was being sent it says that the outcome is unknown, not what ended it, except for
a restart.

**A launcher that wants an answer keeps asking.** Once it has asked for the first time, warden takes [its command to have
left](#when-the-command-stops-waiting) two minutes after the last `status`, also if that waited. An approved call that can
become no [pass](#when-the-command-stops-waiting) is the exception: silence does not end it.

- Withdrawing the same call again gives the same answer. One that you denied, or whose approval is over, stays as
  it is. If the approval had become a [pass](#when-the-command-stops-waiting), withdrawing ends that.
- A call that ended gives its place back, for the limits of 8 and 128 that wait. You cannot answer it any more.
- **Both work after the launch ended**, so that the launcher learns what became of its calls, and also when the project is
  not enrolled any more. An app without the role gets `410` `launch_over` from `status`. Withdrawing works without the role
  too, and when warden's clock or audit log is unusable.
- `404` `not_found` is the one answer for a call of another launch, of another app or of an agent, and for one that never
  was.
- `503` `unconfirmed` from `cancel` means that the call may have been withdrawn: `status` says so.
- `503` `unavailable` means that warden could not tell or change anything: try again. `status` also answers it while
  warden's clock is unusable.

### When the command stops waiting

A command that asks for a call often gives up before you answer: it runs into its own time limit, or someone interrupts
it. The launcher then sends `POST /v1/launch/abandon`, with the body of `cancel`. Warden also takes a command to have
left when the launcher asked where its call stands, and then not for two minutes. If the launcher never asked, the
request waits until it expires.

- **`abandon` keeps the question open.** The request goes on waiting for you until it expires, and its page, **Pending**
  and an approver device say that the command stopped waiting and what each answer does. `cancel` takes the question
  back.
- **If you approve it once, the approval becomes a pass.** The next call that does the same goes through once without
  asking you, if the same session asks for it within 10 minutes of your answer. The same happens to an approval
  whose command leaves before the call was sent: that operation is then `revoked`, by `caller timeout`, and the 10 minutes
  still count from your answer.
- **A page or a display from before the command left approves nothing.** Warden refuses the answer and says to load the
  request again.
- Denying or ignoring it gives nothing: the next call asks you again, unless a pass from another request or a saved rule
  covers it.

A pass covers the next call of the same app and session, under the same project and repository, that is the same in this:

| Kind | What has to be the same |
| --- | --- |
| Call to GitHub | Method, path, query, permissions and body |
| Git fetch, or the list of branches for a push | Nothing more |
| Git push | The branch and both commits. The pack may differ |
| Call to a service | The service, method, path, query, headers and body |
| Command over SSH | The target, the user, the command and its input |
| Signature on a commit | The commit, to the byte |

A body, an input and a commit are compared by their size and SHA-256. The pass of a fetch covers any one fetch of the
repository, and that of a push also another pack that ends the branch at the same commit.

A call of which the launcher gave only the size and SHA-256 of a part never becomes a pass, as you did not see all of
it. Once its command left, its page has no **Approve once**, says why, and says nothing of how warden would send the
call. An answer that is sent all the same gives nothing. An approval that also saves a rule becomes none either: the
rule covers the next call.

The new call is checked as any other, and it has to go to the same place under the same enrolment as the one that you
answered. After that it is an approved call with the usual 5 minutes to [send it](#using-a-call). A pass is used once.
It ends sooner when you end it on **Access**, the launcher withdraws the answered call, the launch closes, the app or
its role is removed, the device or passkey that approved is removed, or warden restarts. While something that it rests
on has changed, **Access** says that it covers nothing. **History** links the answered request and the call that used
the answer.

If you revoke the answered request after a call used its pass, that call is stopped too, as if you had revoked it
itself. One that is being sent, or of which nobody knows what became, may still have been carried out: its launcher is
told `uncertain`. One that is finished stays as it is, and warden tells you that there was nothing left to revoke. Withdrawing the answered call does not stop
the later one: the launcher withdraws that by its own ID.

`status` of the answered call has `pass` while the pass is open, and once a call used it. `ends_at` is in Unix seconds,
and `used_by` is the request of the call that used it. Without `pass`, the approval covers nothing more. An open pass
is no promise: `status` does not look whether the enrolment or the place where the call goes has changed since your
answer. While one has, the pass covers nothing, and the next call is treated as if there were none:

```text
{"status":"revoked","request":"44444444444444444444444444444444",
 "ended":{"by":"caller timeout",
          "reason":"the launcher stopped waiting, or lost contact with warden, after it was approved"},
 "pass":{"ends_at":1790000600}}

{"status":"revoked","request":"44444444444444444444444444444444",
 "ended":{"by":"caller timeout",
          "reason":"the launcher stopped waiting, or lost contact with warden, after it was approved"},
 "pass":{"ends_at":1790000600,"used_by":"55555555555555555555555555555555"}}
```

A launcher built with `warden-broker-proto` 0.44.0 or earlier cannot read an answer that has `pass`: [update the crate
first](upgrading.md#upgrading-from-0440).

The audit log has `launch_call_left` when a command left a call that waits, with the ID of the app and of the request.
It has `launch_pass` for each step of a pass, with the ID of the app, the answered request as `request_id`, when the
pass ends, and an `outcome`: `given`, `used`, with the later request, or `revoked`, when something ended it before.

For a launcher:

- When its command gives up, send `abandon`, and tell the person that the request still waits for you, and that running
  the same command again within 10 minutes of your approval needs no second one.
- After `approved`, send the call or keep asking for its `status`. If it asked before and does neither for two minutes,
  an approval for one time becomes a pass and the operation is over: ask again with a new nonce, and the pass covers that.
  An approval by a rule or by a pass, and one of a call with a part that was not shown, stay good until `use_before`.
- A call [that never asks you](#calls-that-never-ask-you) can use a pass as well. `/v1/launch/check` uses none up.

### The lease

A launch lasts 15 minutes from its registration or its last renewal. The launcher renews it every five minutes,
with `POST /v1/launch/renew` and the credential, for as long as the session runs. Once a lease is over, the
launch cannot be renewed: **renewing a lapsed launch closes it for good**, so that a clock that is set back
later does not make it live again. Warden soon closes a lapsed launch by itself too, 64 at a time. A restart
of the broker keeps launches and their leases.

A renewal less than 60 seconds after the last one, or after the registration, changes nothing: the answer has
the end that the lease has already, and the audit log gets no entry.

A launch is also over at once when it is closed, when the app's role `launcher` ends or you remove it, or when
you remove the app. [Removing either](trusted-apps.md#seeing-and-removing-apps) closes every launch of the app in the
same step, for good. If you take its project out of the enrolment, renewing is refused. It goes on if the
project is back before the lease ends.

If you give the role `launcher` again **after a time without it**, every launch of the app that is not closed yet
is closed, also one whose lease is over. A role that you give again before it ends goes on, and so do its
launches.

`POST /v1/launch/close` ends a launch when the session is done. The launch's credential closes that launch
only, also when its lease is over, the role is gone, or the project is no longer enrolled. The app, signing as
itself and still holding the role, can close any launch of its own. Closing a launch that is closed already
answers `204` at once and writes nothing.

### Resumes and forks

- **A resume** of a session is the same `session` with a new `generation`. A generation is registered once, for
  good.
- **A fork** is a session of its own, with a new `session`.
- A session keeps its project and its tool for good. To change either, use a new session.
