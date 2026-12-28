# Launchers

A launcher is a [trusted app](trusted-apps.md) with the role `launcher`: a program that starts agents, and
says which session and project a call comes from. Warden will believe it about that, and about nothing else.
It approves nothing and makes no rule.

**For now a launcher can ask for no access.** Warden stores what each one may ask for, and a launcher can
register a launch only for a project on that list. This page is about the list, the enrolment, and about
[launches](#launches).

It is not about [`warden launch`](agent-usage.md#standalone-launcher), which an agent uses with [policies of its
own](postgres.md#trusted-launchers).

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
Once a launcher can ask for something, a call outside its enrolment will be refused without asking you. One
inside it will still need your approval or a rule.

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
take with it. The fixed limits of a delegate's `push` will hold for a launcher too: one branch update that
deletes nothing, no tags, not the default branch, not protected branches, no branch rules and no push options.

[What a launcher may ask for](trusted-apps.md#what-a-launcher-may-ask-for) has the rules for each field, the
limits, and what happens to the list when the role ends.

## Reading it back

`launcher show` prints the stored list, one entry on each line, as `launcher configure` reads it. To change
an enrolment, save what it prints, edit the file and store that:

```sh
warden-server launcher show desk-app > enrolment.json
```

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
| The entries of two repositories with the same `repository_id` | An ID is of one repository, and the ceiling does not say of which. |
| A `repository_id` above 9223372036854775807 | It cannot be stored. |

It fails for a controller that is unknown or revoked: what you revoked is not handed on.

## Launches

A launch is one run of one session: the app tells warden "this is session X of project Y, run by this tool",
and gets a credential for it. **A launch gives no access.** Today its credential renews and closes it, and
does nothing else. No call of a launch asks for anything yet, so none is judged.

[The agent protocol](agent-protocol.md#launches-of-a-trusted-app) has the fields, the answers and the errors.

### Registering

The app signs `POST /v1/launch/register` with its own key, while it holds the role `launcher`. It names:

- the session, the project and the generation, each 32 lower-case hexadecimal characters, all three different
- the tool that runs the session, such as `build-agent`
- a label for the project and one for the session

The project must be in the app's enrolment at that moment. This is what reads the enrolment today: the
registration, and each renewal. Warden believes the app about the session, the tool and the labels.

Three limits hold for each app, and a registration beyond one is refused with `429` and the code `busy`:

- **256 live launches.** A launch that was closed, or whose lease is over, does not count. One that was
  registered while warden's clock ran ahead counts until its lease ends, and the app can close it.
- **1,024 registrations in 15 minutes**, also of launches that were closed since: each leaves its records and
  audit entries for good. An app with 256 sessions can start all of them again three times in that time.
- **512 launches that are not closed**, with those whose lease is over. Warden closes these by itself soon after,
  so an app meets this limit only if that is held up.

### The credential

The answer to the registration holds the credential, `wdl_` and 43 more characters.

- **It is shown once.** Warden stores only its SHA-256 digest, and cannot give it back.
- **Keep it like a password.** Whoever holds it acts as that launch. Today that means renewing and closing it.
  Once a launch can ask for something, whoever holds it will make that launch's calls.
- It is of one launch. It opens no other launch and no other call of warden.
- If it is lost, also because the answer never arrived, let the lease run out and register a new generation.

The app sends it in a header, without a signature:

```text
Authorization: WardenLaunch wdl_<the rest of the credential>
```

### The lease

A launch lasts 15 minutes from its registration or its last renewal. The launcher renews it every five minutes,
with `POST /v1/launch/renew` and the credential, for as long as the session runs. Once a lease is over, the
launch cannot be renewed: **renewing a lapsed launch closes it for good**, so that a clock that is set back
later does not make it live again. Warden soon closes a lapsed launch by itself too, 64 at a time. A restart
of the broker keeps launches and their leases.

A renewal less than 60 seconds after the last one, or after the registration, changes nothing: the answer has
the end that the lease has already, and the audit log gets no entry.

A launch is also over at once when it is closed, when the app's role `launcher` ends or you remove it, or when
you remove the app. If you take its project out of the enrolment, renewing is refused. It goes on if the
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
