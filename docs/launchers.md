# Launchers

A launcher is a [trusted app](trusted-apps.md) with the role `launcher`: a program that starts agents, and
says which session and project a call comes from. Warden will believe it about that, and about nothing else.
It approves nothing and makes no rule.

**For now a launcher can ask for nothing.** Warden already stores what each one may ask for, and no call
uses that yet. This page is about that list, the enrolment.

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
