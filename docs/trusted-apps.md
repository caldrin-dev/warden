# Trusted apps

A trusted app is a program that you trust for one or two roles, by a key of its own. An agent on the
app's machine asks for it, and you approve it with your passkey, for a time that you choose.

**What the roles allow now.** An app can [read its own roles](#calling-warden). An approval screen can also
[enroll an approver device](approver-devices.md#enrolling), which you confirm, and list and remove those that it enrolled.
It can also [read a waiting request](approver-devices.md#getting-a-statement) whose ID it knows, with
everything that a call of `warden launch` or of a launcher sends that a device can show, [deny
it](approver-devices.md#denying), and carry [the signed decision](approver-devices.md#sending-a-decision) of an
approver device that it enrolled. It cannot approve anything itself.
An app with both roles is also [sent each call of its own launches](approver-devices.md#the-stream-of-asks) that waits for you.
It can then tell you of the call in warden's place: **warden does not notify you of a call that the app says it
has**, and cannot check that the app shows it to you. The call is on Pending all the same. See [who notifies
you](approver-devices.md#who-notifies-the-owner).
The role `launcher` lets an app register, renew and close launches of the projects that you
[enrolled for it](#what-a-launcher-may-ask-for), and ask you for [calls](launchers.md#asking-for-a-call) of GitHub
and of the services that warden has a credential for, commands on the SSH targets that it can log in to, and signatures on commits, within that list. You can [approve or deny](launchers.md#deciding-a-call) such a call, and warden then [sends an approved
one once](launchers.md#using-a-call), with a credential that the app never gets. The app can also [read its own rules and
requests](launchers.md#reading-rules-and-requests-back), and [pause or remove a rule of its
own](launchers.md#a-launcher-stops-its-own-rule) that is enabled. See [Launchers](launchers.md). You [see and remove the
apps](#seeing-and-removing-apps) on a page of their own.

## Roles

| Role | What it is for | What it never allows |
|---|---|---|
| `launcher` | It says which session and project a call comes from, and warden believes it. It can read its own rules and requests, and pause or remove its enabled rules. If it is also an approval screen, it can stop warden notifying you of its own launches' calls. | Approving, making a rule, turning one on again, or removing a stopped one |
| `approval_screen` | It can read every waiting request, with its commands and data, deny requests, and carry the answers of your [approver devices](approver-devices.md). If it is also a launcher, it can stop warden notifying you of its own launches' calls, to tell you of them [in warden's place](approver-devices.md#who-notifies-the-owner). | Approving |

One request is for one role. For a second role, or a later end, the agent asks again. If the app has the other role as
you open the page, the page also names that role and says what both allow together: "It is already a launcher. With both
roles it can stop warden notifying you of its own requests, even ones it never shows you." (Or "an approval screen".) If it
gets the other role after that, the page approves nothing until you reload it. Approving a role that the app has replaces
its end.

## The key

The app makes an SSH key, `ed25519` or ECDSA P-256, and keeps the private half where no agent can read it.
Whoever has that key is the app.

- **Use the key for nothing else.** Warden refuses the key of an agent, also of a revoked one, and refuses
  an app's key for an agent.
- A name is one of an agent or of an app, never of both, also after a revocation.
- One name has one key. To change the key, the app has to be removed first.
- A key that was removed is never trusted again. Its name is free for a new key.

## Asking

An agent asks with the `warden` command, in three steps:

```sh
warden request app desk-app --role approval_screen --public-key app_key.pub --print-message > message
ssh-keygen -Y sign -n warden-app-enrolment-v1 -f app_key < message > proof
warden request app desk-app --role approval_screen --public-key app_key.pub --proof proof \
  --for 30d --goal "Show waiting requests at my desk"
```

The first prints what the app has to sign and asks nobody. The app does the second with its private key,
which the agent never needs. The third asks you and waits. `--proof` takes that file, or the base64 in it on
one line; anything else is refused before it leaves the machine. A broker that does not know trusted apps
gets no request: the command says that `this broker is too old`.

### The request

The command sends an ordinary [request](agent-protocol.md#post-v1requests), signed with the agent's own key:

```json
{"goal":"Show waiting requests at my desk","window":"30d",
 "access":{"kind":"trusted_app","app":"desk-app","role":"approval_screen",
           "public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…","proof":"U1NIU0lH…"}}
```

`window` is how long the app has the role, from 1 minute to 365 days. You can change it when you approve.
The request waits, counts against the agent's [limits](configuration.md#request-limits), notifies you and
shows in History like any other.

### The proof

`proof` shows that whoever asks has the key. The app signs these five lines, each with a line feed after it,
also the last:

```text
warden-app-enrolment-v1
audience:<the broker's audience, from GET /v1/info>
app:<name>
role:<launcher or approval_screen>
key:<the SHA256:… fingerprint of the public key>
```

The signature is an SSHSIG in the namespace `warden-app-enrolment-v1`, with the hash `sha512` or `sha256`.
`proof` is the standard base64 of its binary form, on one line, which is what `ssh-keygen -Y sign` writes
between its `BEGIN` and `END` lines:

```sh
ssh-keygen -Y sign -n warden-app-enrolment-v1 -f app_key < message | sed '1d;$d' | tr -d '\n'
```

A proof is good for one broker, one name and one role. Someone who copies it can only ask for the same
app again.

## Approving

The page asks, for example, "Trust desk-app as an approval screen?". It says in red what the role allows,
then shows the name and the whole fingerprint of the key. **The name proves nothing**, as the agent chose
it: compare the fingerprint with the one that the app shows you.

Only your passkey can approve it, each time. There is no **Always approve…**, no rule covers it, and an
agent cannot put it in a request for [several permissions at
once](agent-usage.md#asking-for-several-permissions-at-once).

When you approve, warden checks the proof, the name and the key again. If something changed since the page
loaded, nothing is approved. The app, its role and an entry `trusted_app_enabled` in the audit log are
stored together, or not at all.

## Calling warden

The app signs its calls like [an agent that has a signing key](agent-protocol.md#3-signing-requests), with its
own name in `Warden-Agent`. The same rules apply: a signature is good for one call, to one broker, for about
a minute. An app needs no `Tailscale-User-Login`.

An app is not an agent. Every other call of the agent API that asks who is calling answers it with
`401 {"error":"unauthorized"}` (`GET /healthz` and `GET /v1/info` ask nobody). The calls for apps answer an
agent with the same. Those under `/v1/approver/` are for an approval screen, and
[have a document of their own](approver-devices.md#enrolling): an app that does not hold that role now gets
`403 {"error":"forbidden"}`. A launcher also calls `/v1/launch/register` and `/v1/launch/close`, which agents
use for [launches of their own](agent-protocol.md#trusted-launcher-registration), and
[`/v1/launch/check`](launchers.md#calls-that-never-ask-you), which is only for launchers. The credential of its
launch calls [`/v1/launch/renew`, `close`, `describe`, `create`, `status` and
`cancel`](agent-protocol.md#launches-of-a-trusted-app). The call below is
for every app:

`GET /v1/apps/self` gives the app's name and the roles that it holds now, with their ends in Unix seconds:

```json
{"app":"desk-app","roles":[{"role":"approval_screen","ends_at":1800000000}]}
```

- `200` with `"roles":[]`: every role of the app has ended. It has to ask again.
- `401`: no app has this key, or the app was removed. The answer does not say which.
- `503`: the broker's clock is unusable, so it cannot tell which roles have ended.

## What a launcher may ask for

The operator of the server enrols what an app with the role `launcher` may ask for: a list of projects, with
the permissions of each. This is its enrolment. A launch of a project that is not on the list is refused.
**A call outside the list is refused without asking you.** An entry gives no access by itself: a call inside it waits for
your answer. For now a launcher can ask only for calls of GitHub, the kind `github`, for [git
fetches](launchers.md#fetching-with-git), the kind `fetch`, for [git pushes](launchers.md#pushing-with-git), the kind
`push`, for [calls to a service](launchers.md#calling-a-service), the kind `api`, for [commands over
SSH](launchers.md#running-a-command-over-ssh), the kind `ssh`, and for [signatures on
commits](launchers.md#signing-a-commit), the kind `commit`.

Only this command changes it, on the server and as the schema owner. No page and no API call does. It reads
the whole list from standard input, and puts it in place of the one before:

```sh
warden-server launcher configure desk-app < enrolment.json
```

With [the Compose file](deployment.md#the-compose-file), run it in a container of its own. Mount whatever
credential the owner role needs:

```sh
docker compose run --rm -T -e PGUSER=<schema owner> warden launcher configure desk-app < enrolment.json
```

The list looks like this:

```json
[
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service","repository_id":1001,
   "permission":{"kind":"push","prefix":"topic/"}},
  {"project":"0123456789abcdef0123456789abcdef","repository":"example/service",
   "permission":{"kind":"ssh","target":"nas","user":"deploy"}}
]
```

`project` is 32 lower-case hexadecimal characters, and `repository` is in lower case. An entry is for the
project, never for one session. It has one permission:

| `kind` | Other fields | What it is |
|---|---|---|
| `github` | `right` | The [GitHub calls that Warden classifies](native-controller.md#operator-setup) as needing this right, such as `issues:write`, the same as a delegate's `github`. A sensitive one is refused. |
| `fetch` | | Fetching from the repository. |
| `push` | `prefix` | Pushing to the branches that start with `prefix`, such as `topic/`, and listing the repository's branches and tags for that. |
| `api` | `service`, `method`, `prefix` | Calls of an API secret with one method, at the path `prefix` and below. |
| `ssh` | `target`, `user` | Commands on an SSH target as one user, never `root`. |
| `commit` | | Signing commits. |

- **The `prefix` of `push`** ends in `/` and does not start with it. Each segment has only ASCII letters,
  digits, `-` and `_`, and none is empty. It has at most 119 bytes, as a launcher can push to a branch of at most
  120 characters. A prefix that no such branch can have is refused: one that starts with `-`, or is `main/`, `master/`,
  `trunk/`, `production/`, `release/`, `releases/` or `stable/`, in any case, or below one of these.
- **The fixed limits of a delegate's `push` hold for a launcher too:** one branch update that deletes
  nothing, no tags, not the default branch, not protected branches, no branch rules and no push options. Of a
  branch that the push creates, warden sees the rules but not a protection: see
  [Pushing with git](launchers.md#pushing-with-git).
- **The `method` of `api`** is `GET`, `HEAD`, `POST`, `PUT`, `PATCH` or `DELETE`.
- **The `prefix` of `api`** starts with `/`. It is printable ASCII without spaces, `%`, `?`, `#`, `;` or `\`,
  and has no `//` and no segment `.` or `..`. It has at most 512 bytes.

**The `prefix` of `push` does not limit `github`.** Through `github`, `contents:write` will reach a branch only
by merging a pull request at an exact head SHA. The pull request's base can be any branch that GitHub lets the
App merge into, also one outside the `prefix`.

`github`, `fetch` and `push` need `repository_id`, the ID that GitHub gives the repository, so that another
repository that later gets the name is not meant. The others refuse it. In the whole list, one repository has
one ID, and one ID is of one repository. The list has at most 1,024 entries and 256 KiB. If anything in it is
wrong, such as an unknown field or an entry that is there twice, nothing changes and the command says where.

- **A list with entries needs an app that has the role `launcher` now.**
- **`[]` ends all of it.** It works for every app that is still trusted, also when its role has ended or you
  removed the role. It works even if the audit log cannot be written: the entry then waits in the database,
  and the command prints it and exits 1.
- **The enrolment stays stored when the role ends**, and counts again once you approve the role again. Use
  `[]` if you do not want that. That of a removed app never counts again, as its key is never trusted again.

Each change has an entry `launcher_enrolment` in the audit log, with the app, how many entries there are and
their digest: the SHA-256 of the list in compact JSON, without a line break at the end, with the entries
sorted by their text. The keys of an entry are in the order `project`, `repository`, `repository_id` (left out
if the entry has none), `permission`. Those of `permission` are `kind`, then the other fields in the order of
the table. `launcher show` prints [the list that is stored now](launchers.md#reading-it-back). Keep the files
of earlier ones: the log can confirm which list was stored, but not give it back.

[Launchers](launchers.md) has an example of each kind, and shows how to [convert the ceiling of a native
controller](launchers.md#from-a-native-controller).

## Seeing and removing apps

On **Access**, **Manage apps** opens the list. Each app shows its name, the whole fingerprint of its
key, and every role that it was given, with when the role ends, ended or was removed. Removed apps stay in
the list, after the others.

- **Remove the launcher role** or **Remove the approval screen role** ends that role. The app stays trusted with its
  key, and can ask for the role again.
- **Remove app** ends all of it: warden refuses the app's next call, and never trusts that key again.

Removing the app or its launcher role also ends every [launch](launchers.md#launches) of the app in the same step,
so the credentials of its launches are refused at once. Removing the approval screen role ends none.

Either leaves the approver devices that the app enrolled: remove those on [**Approver
devices**](approver-devices.md#listing-and-removing).

Removing asks you to confirm and needs no passkey, as it only ends access. On the server, these commands do
the same, also while the web page cannot be reached:

```sh
warden-server app list
warden-server app remove desk-app --role launcher
warden-server app remove desk-app
```

Each removal has an entry `trusted_app_removed` in the audit log, and each launch that it ended an entry
`proxy_launch_closed`. If the log cannot be written, the removal still counts and its entries wait in the
database. If they cannot be stored there either, nothing is removed and you get an error.

You can remove apps while the server's clock is wrong. The removal then has no time, and warden cannot
tell whether a role had ended before it. So the role that you remove, or every role of the app that you
remove, then reads as revoked in its status and in History, also one that expired long before: to call it
expired could say that the app had it for longer than it did. An approval that a later one had already
replaced, and a role that you had already removed, read as before.

## When it ends

A role stops at its end. **An app whose roles have all ended can still sign calls and read itself until it is
removed, and holds no role.** A removed app can do neither.

The agent that asked reads the state of the role [by the ID of its
request](agent-protocol.md#get-v1requestsid-long-poll): `allowed` with its end, `expired` after that, and
`revoked` if you removed the role or the app before its end, or a later approval of the same role replaced
it. A role that expired stays `expired` when you approve it again. It also stays so when you remove it or
its app, unless the server's clock is wrong then: warden cannot tell that the role had expired, and [says
`revoked`](#seeing-and-removing-apps). Revoking that agent does not end the role: it is the app's, not the
agent's.

History shows you the same: when the role expires or expired, or when it was revoked.
