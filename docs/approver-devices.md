# Approver devices

An approver device is a phone, or another device, that holds a P-256 key in its secure chip and
can sign an approval with it. This document gives the exact bytes of what an approver device and
the broker sign, and the rules for accepting them, for whoever writes the approver device's side.

An approver device is [enrolled](#enrolling) once. Then, for each request, it shows [the
statement](#getting-a-statement), signs over [a challenge](#getting-a-challenge) for what the owner chose,
and verifies [the outcome](#sending-a-decision). An app that also starts the agents [is sent
each statement](#the-stream-of-asks) as its launches ask. A trusted app carries all of it and can approve nothing
itself. It can only [deny](#denying).

An approver device is not a [trusted device](trusted-devices.md), which is a machine that
asks for access under its Tailscale identity.

## Who signs what

| Message | First line | Signed by | With | Verified by |
|---|---|---|---|---|
| Statement: a waiting request and what may be chosen | `warden-device-display-v1` | the broker | its receipt key, Ed25519 | the approver device |
| Decision: an approval | `warden-device-decision-v1` | the approver device | its own key, ECDSA P-256 | the broker |
| Outcome: what the broker did with a decision | `warden-device-outcome-v1` | the broker | its receipt key, Ed25519 | the approver device |
| Enrolled: the broker took a new approver device | `warden-device-enrolled-v1` | the broker | its receipt key, Ed25519 | the approver device |

- A decision is signed with ECDSA P-256 over the SHA-256 of the message. The signature is
  `r || s`: 64 bytes, each number 32 bytes, big-endian and padded with zeros on the left. It is
  sent as base64 of the 64 bytes, not as DER.
- A high `s` and a low `s` are both accepted, as a secure chip does not normalize it. A second
  form of a signature gains nothing: a challenge serves once, and that is what prevents a
  replay.
- The broker signs the message itself with Ed25519 (RFC 8032). The signature is base64 of its
  64 bytes.
- Base64 is the standard alphabet with padding (RFC 4648, section 4).
- The first lines differ, so no signature serves for another message.
- There is no message for a denial, which is not signed.

## The form of a message

- A message is UTF-8 text: a first line that names it, then lines `name: value`, with one
  space after the colon. Every line ends with one line feed (`0x0A`), also the last. There is
  no byte order mark, carriage return, empty line or other space.
- The lines and their order are fixed, as shown below. A parser must refuse a message with an
  unknown, missing, repeated or reordered line, and one with a value that is not in the form
  given here.
- Digests and challenges are 64 lowercase hex characters.
- `audience`, `request`, `device` and `rule` are 32 lowercase hex characters.
- `fingerprint` is `xxxx-xxxx-xxxx`, 12 lowercase hex characters in groups of four.
- A time is Unix seconds in plain decimal: only digits, no sign, no leading zero except in the
  single digit `0`, and at most 9223372036854775807.
- A window is written as whole days, hours and minutes, largest first and without the parts
  that are zero: `15m`, `1h`, `1h30m`, `7d`. Hours are at most 23 and minutes at most 59, no
  number has a leading zero, and the whole is from `1m` to `365d`. So a window has one spelling
  only: `1d`, never `24h`, and `1h30m`, never `90m`. `none` stands in the place of a window
  when there is [none to choose](#what-the-values-mean).
- `windows` and `scopes` are lists with a comma and no space between the entries. A list is
  never empty and has no entry twice. The broker writes windows from the shortest to the
  longest, with `none` last when it is offered, and scopes in the order in which this document
  names them. `none` may follow windows in the list, so `15m,none` is valid.
- An approver device compares windows as text, never by their length, and need not check the
  order of a list.
- A scope is `once`, `session`, `repository` or `project`, listed in this order. `once` is for this
  request only. The others also [save a rule](#saving-a-rule-with-an-approval), and only a launcher's
  call offers them. The only `decision` is `approve`.
- `outcome` is `approved` or `refused`. `rule` and `until` are `none` when there is none.

## What the values mean

| Line | Value |
|---|---|
| `audience` | The broker's audience, the 32 hex characters that `GET /v1/info` gives. Not its URL. |
| `device` | The identifier that the broker gave the approver device when it was enrolled. |
| `request` | The identifier of the request. |
| `fingerprint` | The request's fingerprint, as the approval page shows it, there as words and then in this form, and as the agent gets it. The broker makes it from the first 6 bytes of a SHA-256 over the agent's name and the request. An approver device does not compute it. |
| `destination` | The destination digest that an approval of the request is bound to, the same as for an approval on the approval page: a SHA-256 over where and how the access goes, and for some kinds of request also over what is granted. What goes into it depends on the kind of request. It is opaque to the approver device, which copies it. |
| `windows` | The windows that may be chosen: how long the access lasts from the approval. `none` is for a request for one call, which is made once and has no window. |
| `scopes` | The scopes that may be chosen. |
| `display` | SHA-256 of [the text to show](#the-text-an-approver-device-shows). |
| `expires-at` | When the request expires, on the broker's clock. From that second on nothing can be approved. |
| `window`, `scope` | What the owner chose: one entry of the statement's `windows`, and one of its `scopes`. |
| `challenge` | 256 random bits from the broker, for one decision. |
| `signed-at` | When the approver device signed, on its own clock. |
| `rule` | The identifier of the automatic approval rule that the decision saved, or `none`. |
| `until` | When the access that the decision gave ends, on the broker's clock. `none` when it has no end, as for one call. |
| `at` | When the broker decided, or enrolled the approver device, on the broker's clock. |
| `key` | SHA-256 of the 65 bytes of [`K`](#enrolment-values). |

With `outcome: refused` nothing was granted, so `rule` and `until` are both `none`.

A decision copies `request`, `fingerprint`, `destination` and `display` unchanged from the
statement that the approver device verified.

The broker makes a new [challenge](#getting-a-challenge) when the owner has chosen a window and a
scope, and keeps it with that choice, the request and the approver device.

For [each decision](#sending-a-decision):

- A challenge serves once. The broker uses it up before it verifies the signature, so a challenge
  is spent also when the signature is wrong.
- The broker refuses a decision whose `signed-at` is more than 30 seconds from its own clock,
  earlier or later. Exactly 30 seconds is accepted.
- The broker does not take a decision's text. It builds the message from what it kept with the
  challenge and from `signed-at`, and verifies the signature over that.
- The broker signs an outcome only for a decision whose signature it verified.

## The text an approver device shows

A statement does not hold the text of the request, only `display`, the SHA-256 of that text as
UTF-8 bytes. The two are easy to confuse: `warden-device-display-v1` is the first line of the
statement, which is signed, and `warden-display-v1` is the first line of the text that is shown,
which is not signed itself.

The text is for the whole request, and says what the approval page says of it, in plain text without
markup. It is at most 16 KiB of UTF-8. A longer one is never shortened: that request
[needs the passkey](#getting-a-statement).

```text
warden-display-v1
title: build-agent asks to run commands on switch-01
access: ssh deploy@switch-01 (switch-01.lan:22)
can: Can modify: files and services
warning: Issued certificates stay valid until expiry. Open sessions can continue.
for: 15 min
reason (from the agent): Check the disks
session (from the agent): nightly checks
fingerprint: exquisite-nautically-cakewalk-oscillator-angelfish (ab01-cd01-ef01)
```

The first line is `warden-display-v1`. Every other one is `label: value`, and each line ends in one
line feed. A label ends at the first `: `, and a value can be empty. An approver device shows the lines
in their order and does not interpret them: labels can be added, repeated or left out, and the words can
change with any version.

| Label | Value |
|---|---|
| `title` | Who asks, and for what. |
| `access` | What the access is to. Of a launcher's calls only a command over SSH has this line, with the user and the target, and a signature on a commit, as `commit signature`: `title` names the service and the repository of the others. |
| `can` | What it allows: it begins with `Read-only` when it can change nothing. |
| `warning` | A danger, or something that approving ends. |
| `permissions`, `beyond the default` | For GitHub tokens: what they can do, and which of it is not in your default. For a launcher's call of GitHub: the permissions that it needs. |
| `credential`, `address` | For a launcher's call to a service: the service whose credential warden adds, and the scheme and host that warden sends the call to. Both are from the broker's own configuration. For a launcher's command over SSH, `address` is the host and the port that warden connects to. A `detail` says that the command can go on running after its connection is closed. |
| `signing key` | For a launcher's signature on a commit: the fingerprint of the key that signs, from the broker's own configuration. A `detail` says that warden does not check what the commit changes, and that the signature is valid in any repository. |
| `caller` | Of a launcher's call only, once [the command behind it stopped waiting](launchers.md#when-the-command-stops-waiting): that it did, and what approving once does now. |
| `then` | For a deployment: the call that follows the first one. |
| `the agent gets back` | What the agent reads of the answer to a call. |
| `detail` | Anything else that matters to the decision. |
| `for` | How long, or how often, the asker wants the access. |
| `allow for this session`, `allow for this repository`, `allow for this project` | Of a launcher's call only: what the [rule](#saving-a-rule-with-an-approval) of that scope lets the app do, in warden's words. |
| `reason`, `session`, `link`, `job`, `name`, `log`, `call`, `effects`, `sends`, `working directory`, each followed by ` (from the agent)` | What the agent wrote, or a sentence around it. `sends` has a line for each header and for the body of a call. |
| `call` or `command`, `session`, `project`, `old commit`, `new commit`, `header`, `pack`, `body` or `input`, in this order, each followed by ` (from the launcher)` | What the [launcher](launchers.md#deciding-a-call) wrote in a call of its own. `header` has a line for each header of a call to a service. `command` has all of a command over SSH, and `input` what it reads. |
| `message`, `author`, `committer`, `session`, `project`, `tree`, `parent`, `author date`, `committer date`, `encoding`, `mergetag`, `commit`, in this order, each followed by ` (from the launcher)` | A signature on a commit. `message` has a line for each line of the message that is not blank, and an item of a list begins with `- `. `committer` is there only if it is not the author, `parent` once for each, and the two after the dates only if the commit has them. `commit` has all of the commit object, with its line feeds as `\u{a}`. |
| `message` | `No message`, in the broker's words, if the message of a commit is blank. |
| `fingerprint` | The request's fingerprint, as words and as in the statement. Always the last line. |

- **No value can end its line, hide a character or leave a wide gap.** These are written as `\u{…}`, with
  the code point in hex:
    - every control character, line separator, invisible character and control that changes the
      direction of text, and a presentation selector with no visible character right before it;
    - every space other than the plain one, U+0020, and a plain space that follows another or that
      begins or ends a value, as `\u{20}`. A header or a body without a value ends at its colon;
    - a backslash, as `\u{5c}`, so a `\u{…}` always stands for one character.
- **A `message` line of a commit is to be read.** Each gap in it is one plain space, and a backslash stays as it is: a
  commit with a character that would have to be written as `\u{…}` there is not shown at all. So a `\u{…}` in that line is
  what the launcher wrote. The `commit` line has every gap and line feed.
- **A `sends` line has another form for its bytes.** In a header or a body, a quote, a backslash and each
  byte that is not printable ASCII have a backslash before them or in their place, such as `\\`, `\n` or
  `\xe2`. On top of that, spaces are written as in every other value. There `\\u{20}` is what the agent
  wrote, and `\u{20}` is a space.
- **A value can still hold words that look like a line**, such as `can: Read-only`, after a single space. A
  screen that wraps a long value can put them where a line begins. What tells them apart is how the
  approver device [shows each line](#what-an-approver-device-must-do).
- **What the agent wrote freely stands only under a label that ends in ` (from the agent)`.** Other lines
  hold only names whose form the broker checked, such as the agent's, a target, a repository, a
  namespace, HTTP methods or a path prefix. Where the broker's own sentence is about something that the
  agent named freely, such as a job, it says `(named below)`.
- **A launcher's call** has the labels that end in ` (from the launcher)` instead, and no line that the launcher
  wrote has another. `title`, `can`, `access`, `permissions`, `credential`, `address`, `signing key`, `detail`, `for` and the `allow for …` lines are the broker's. `for` is `One call`,
  `One command` for a command over SSH, or `One signature` for a commit. A body
  of a call of GitHub is shown as the JSON that the broker wrote when it read the call, so its backslashes stay as they
  are. That of a call to a service is shown as the launcher wrote it, with a backslash as in every other value,
  and so are a command over SSH, its input and a commit. A call
  with a body, a command with an input, or a commit, that has only a size and a hash is not shown at all: it [needs the
  passkey](#getting-a-statement). An approver device can approve a signature on a commit that it shows whole.
  A git push is the exception. Its text has the branch, the commits and the size and hash of the pack, which warden
  checks before it sends the push, and says that the content is not shown. The approval page does not show it either.
  The approval page has the same values under the same labels, and those of the launcher in the same order. Warden's
  own lines do not all stand where they do here: the page has the `warning` right after the call, and the permissions
  that warden read, with their `detail` lines, after the body. For a git fetch the first `detail`, right after `can`,
  says that what it asks for is not shown, as the page does under its badge. For a git push it says that of the commits, and
  `can` names the branch. The two commits and the pack, by its size and hash, come after the project. The text has the label of the project and not its ID.
  For a commit, a `detail` line right after the first one says that its committer is not the one for whom the key signs. After
  the launcher's `author` and `committer`, and before `session`, `detail` lines say that it is a merge or the first of a
  history, and that it carries the tag that it merged: these lines of warden's stand among the launcher's, where the page has
  them. The page has `access`, `signing key`, the other `detail` lines and the launcher's lines after `project` only under
  **Details**.
  Under **Technical details**, or **Details** for a commit, the page also has the ID of the project, the digest of the operation, the SHA-256 of
  the bytes of the call, and the IDs of the session and of the launch.
- The text has no time that passes, so it is the same bytes until the request or its destination
  changes. For GitHub tokens it also changes with the grants of the agent that approving would end.
  It does not name the agent's other grants, which approving leaves as they are.

### When the command stops waiting

The command behind a launcher's call can [stop waiting](launchers.md#when-the-command-stops-waiting) before you answer.
The request goes on waiting, and its text then says so and what an approval for one time gives: the same call once
more, if the same session asks for it within 10 minutes. For a call that is not shown whole there is no text, as before.

- **The text and its hash change.** A statement from before the command left is not taken any more: a challenge for it
  is refused with `display_changed`, and a decision gets a signed `outcome: refused`. Nothing is approved. Get the
  statement again, show the new text and ask for a new signature.
- **A device is not told beforehand.** While the command waits, the text does not say that an approval can outlive it.
  If you approve and the command leaves before the call is sent, that approval lets the same call from the same
  session through once, until 10 minutes after your answer. The approval page says this under **Details**, and an
  approver device does not. You can end such an approval on **Access**.

## Saving a rule with an approval

With its approval of a launcher's call, an approver device can save an [automatic approval
rule](launchers.md#always-approving-a-kind-of-call): warden then approves the calls that the rule
covers without asking. The statement's `scopes` lists what the owner can choose.

| Scope | Line in the text | What it saves |
|---|---|---|
| `once` | none | Nothing. The call is approved once. |
| `session` | `allow for this session` | A rule for the calls of this session of the project, for this repository. |
| `repository` | `allow for this repository` | A rule for the calls of any session of the project, for this repository. |
| `project` | `allow for this project` | A rule for the calls of any session of the project, for any repository. |

The line says in words what the rule lets the app do, that it has no end until it is removed, and
what goes unseen under it. When a rule for the same calls is on already, the line also says that the
new one replaces it. **Show every line, offer the owner the scopes of the statement, and sign the one
that the owner chose.** Do not choose a scope for the owner, and do not write your own words for one.
[How far a rule reaches](launchers.md#how-far-a-rule-reaches) has more on each.

A device is never offered:

- **All sessions** of the app. Only the passkey saves such a rule, on the approval page.
- **A rule that could approve a call which a stopped rule of the app is for.** A stopped rule is one that
  is paused or needs review, also after its end date. Each scope is compared by itself with all of
  them, by [what the two rules have in common](#rules-that-share-a-call), and not by the call that
  waits. A stopped rule that cannot be read keeps every scope but `once` off the list. The owner gets
  the scope back by removing the stopped rule, or saves over it with the passkey.
- **A rule, when the text has no room for the lines:** if the text with every `allow for …` line would
  be over 16 KiB, it has none of them and the list is `once`.
- **Anything at all for a call that it cannot show whole.** There is no statement:
  [`needs_passkey`](#getting-a-statement).
- **Project for a git push.** The list is at most `once,session,repository`.

Requests of agents and delegates still list only `once`.

The rule and the approval are saved together, or neither is. The outcome then has `scope` as signed,
the `rule` that was saved and `until: none`, and `message` says `Approved, and the rule is saved.` The
owner is [notified](notifications.md).

If what was shown no longer matches, such as after a rule of the app was stopped, nothing is saved and
nothing approved, and the call still waits: a challenge is refused with `display_changed`, and a
decision gets a signed `outcome: refused`. A scope that the statement does not list gets no challenge:
`unsupported_scope`.

**An app that knows only `once`** follows [the rule to refuse a statement with an entry that it does
not know](#what-an-approver-device-must-do), so it refuses a launcher's call that lists more scopes.
It can still [deny](#denying) it, and the owner can approve it on the passkey page. To approve such
calls on the device, teach the app all four scopes.

### Rules that share a call

A new rule and a stopped one share a call if both of these hold:

- **They can be about the same launch.** They cannot if both are for one project, one repository or one
  session, and it is another one. So a stopped rule for one session is in the way of `repository` in every other
  session of that repository and project, of `project` there and in the project's other repositories, and not of
  `session` in another session. One for all sessions is in the way everywhere. Repositories count as the same if the
  name or GitHub's ID is the same.
- **They can be about the same kind of call:**

| Call | Shared if |
|---|---|
| GitHub | They have a right in common, at the same level, other than `metadata:read`. Or both have only that. |
| `git fetch`, `git push` | Always: each of them covers the list of branches that a push begins with, whatever the prefixes are. |
| Service | The service, the method and the path are the same. |
| SSH | The target and the user are the same. |
| Commit signature | Always. |

Where the calls go makes no difference: a rule that needs review because that changed is still in the way, once
warden has found the change, which it does at the next call that the rule covers.

## Getting a statement

`GET /v1/approver/requests/{id}/display`, a call that [the app signs](trusted-apps.md#calling-warden), with
the ID of a waiting request. Only an app that holds the role `approval_screen` gets an answer:

```json
{"display":"warden-display-v1\n…","statement":"warden-device-display-v1\n…","signature":"<base64>"}
```

`display` is the text to show, `statement` the exact bytes of the message, and `signature` the receipt
key's signature over them. The app passes all three on unchanged. The statement names no approver device,
so any that trusts the receipt key can use it.

- `windows` has the longest that the approval can give, which is what the agent asked for or the
  shorter limit of the provider. Before it come those of `15m`, `1h`, `4h` and `1d` that are shorter. For
  a call through `warden launch` and for a launcher's call it is `none`: each is made once.
- `scopes` is `once`, except for a launcher's call, which can also offer to [save a
  rule](#saving-a-rule-with-an-approval).

Reading a statement decides nothing and changes nothing.

| `code` | Status | Meaning |
|---|---|---|
| `needs_passkey` | 409 | Only the passkey can approve this request, on the approval page: a release, the next releases of a repository asked for ahead, trusting an app, a sensitive GitHub permission, a permission that would enable again a rule that was paused or needs review, a launcher's call with a body, its command over SSH with an input, or its commit to sign, that the device cannot show (over 8,192 bytes, or one that [could hide something](proxy-operation.md#when-a-body-is-shown-as-text)), or a text over 16 KiB. A git push does not need it for its pack, which no page shows. It can still be [denied](#denying). |
| `not_approvable` | 409 | The approval page would not approve it whole either (of a GitHub request it can approve a part): the policy no longer allows it, GitHub did not confirm every repository that it names, the GitHub App's installation lacks a permission that it asks for, or the launch of the call ran out or changed. For a launcher's call, also what its project may ask for, or the GitHub App that would make it, the service that it goes to or the key that would sign its commit, changed, or another call was approved by its nonce. This comes before `needs_passkey`. |
| `not_found` | 404 | No such request is waiting. It was decided, withdrawn or expired, or never existed. |
| `unavailable` | 503 | The broker has no [receipt key](#the-receipt-key), so approver devices are off. |

These are `{"error","code"}`. Any other refusal has only `error`, [as for an enrolment](#errors), and
`503` without a `code` while the broker cannot read its policy, which includes a target that was removed from it, or
the GitHub App that would make a launcher's call, or while GitHub does not answer. The request still waits then. A
call whose bytes the broker no longer holds is a `400`.

## The stream of asks

`GET /v1/approver/asks`, a call that [the app signs](trusted-apps.md#calling-warden), needs the role `approval_screen`, and
is useful only to an app that is also a [launcher](launchers.md): another gets a stream without events. It answers with a stream of server-sent events (`text/event-stream`) about
each call of its **own launches** that has to wait for the owner. A call that [a rule approves](launchers.md#always-approving-a-kind-of-call)
is not among them, and neither is a request of an agent, a call through `warden launch` or a call of another app.

First come all calls that are open now, then what changes:

```text
event: waiting
data: {"request":"…","launch":{"session":"…","generation":"…","project":"…","provider":"claude"},"expires_at":1800000600,"left":false,"display":"warden-display-v1\n…","statement":"warden-device-display-v1\n…","signature":"<base64>"}

event: ended
data: {"request":"…","status":"approved","by":"owner","rule":"…","scope":"session"}
```

- **`waiting`**: the stream tells of this call for the first time. `launch` says which launch asked, and its `provider`
  is the tool that runs the session, as the launcher registered it. `expires_at` is in Unix seconds, and `left` says whether [the command stopped waiting](launchers.md#when-the-command-stops-waiting). `display`,
  `statement` and `signature` are what [getting a statement](#getting-a-statement) gives, so the approver device can go on
  with [a challenge](#getting-a-challenge). In their place there is `needs_passkey` if only the passkey can approve the call.
- **`changed`**: the same fields, with what they are now. The text differs once the command stopped waiting, or once the
  rules that can be saved are others. A statement from before is refused where its text differs.
- **`ended`**: how the call ended. It can come for a `request` that the stream never sent as `waiting`: the call ended
  before the app connected, or it could not be shown. `scope` comes only with `approved` and `revoked`, and `rule` only if
  a rule was saved too. `status` is one of these:

| `status` | Meaning |
|---|---|
| `approved` | The owner approved it. `scope` is `once`, or how far the rule reaches that was saved with the approval: `session`, `repository`, `project`, or `all_sessions`, which only the passkey page can save. `rule` is the ID of that rule. |
| `denied` | The owner denied it, on a page of warden or in an app. |
| `expired` | Nobody answered in time. |
| `cancelled` | The launcher withdrew it, or its launch, the app or the broker stopped. |
| `revoked` | It was approved, and the approval was taken back before the call was sent, as warden stored it. `rule` and `scope` are as for `approved`. It does not come if the `ended` with `approved` was already acknowledged. |
| `error` | Warden could not notify the owner, and gave the call up. `by` is `not notified`. |

`by` says what ended the call, in warden's words for people. Do not decide anything by it. The signed proof of a decision is
[the outcome](#sending-a-decision), not this event, which is not signed. Neither is `needs_passkey`, which has one of these
words:

| `needs_passkey` | Why |
|---|---|
| `not_shown` | The call has a part that the device cannot show |
| `too_long` | Its text is over 16 KiB |
| `release`, `release_rule`, `trusted_app`, `sensitive_github`, `stopped_rule` | For requests of agents, which this stream does not have |

**`revoked` comes only once warden has stored that the approval was taken back.** A
revocation, a removal, the launcher's cancel and the close of a launch are stored as they happen. A lease that ran out or a role
whose time is over is stored by a sweep, which runs every 15 seconds, so that **History** says it earlier than the stream. An
end that warden could not store, such as the close of a launch while its clock could not be used, never comes: the stream then
still says `approved`. So it does of a call that was sent, of one that warden refused to send right before, and of an approval
whose time ran out unused. So `approved` does not say that the call can still be sent.

**Every event can come again, and there is no history.** What is open is all that the broker keeps, so a new
connection starts with every call that waits, as `waiting`, and every `ended` that was not [acknowledged](#acknowledging).
Changes in between are not told one by one: only how the call stands now. Key everything by `request`, and let a later
event replace an earlier one. The order of events about different calls means nothing. An `ended` that nobody
acknowledges is dropped 7 days after the end.

**Acknowledge every `ended`.** The stream has every call that waits, but only the 256 newest calls whose `ended` was not
acknowledged. An older end comes once enough of those are acknowledged, if that is within its 7 days.

A new call, a command that stopped waiting and an end can take about a second to arrive, and a taken back approval or other
rules up to 15 seconds. A comment, a line that starts with `:`, comes every 15 seconds. If none comes for a minute,
connect again. The stream also ends when the app loses the role, when the broker stops, when its
clock cannot be used, and when it cannot read its database. After the loss of the role that takes at most 15 seconds if you
read the stream. One that nobody reads stays open and keeps its place until its connection ends, but is sent nothing more. An app has at most 2 streams at once: a third is refused with `429` and the code `busy`.
Close a stream that you do not read: one whose connection broke unnoticed keeps its place until the broker's system gives
the connection up. If `busy` stays while the app has no stream open, someone else may have its key. Without a [receipt
key](#the-receipt-key) the answer is `503` with the code `unavailable`.

A statement in the stream can be one that the owner cannot approve any more, such as after a change of the policy: the
broker looks at that when the device asks for the challenge, and again at the decision.

### Who notifies the owner

While a stream of the app is open, warden does not [notify](notifications.md) the owner of a new call of the app's
launches at once. It gives the app 10 seconds to [acknowledge](#acknowledging) it with `waiting`, and notifies the owner
of each call that nobody acknowledged, also of one that the stream could not show and so never sent. warden looks for
those every 15 seconds, so such a notification can come up to 25 seconds after the call. Without an open stream, without
the role, or if the call can wait for less than 60 seconds, warden notifies the owner right away, as for any request. A
call is notified of once at most, and one that is over by then not at all.

So **acknowledge a call only once you have put it where the owner will see it.** After the acknowledgement warden does
not notify the owner of that call, and its audit log has `ask_acknowledged` with the request and the name of the app in
the place of `notified`. The call is on **Pending** all the same, and waits as long as any other. Warden does not check
whether the stream sent the call before it was acknowledged, or what the app did with it.

An acknowledgement counts only while the app has the role. Once the role is over or removed, warden also notifies the owner
of the calls that were acknowledged and still wait. While warden's clock cannot be used, it cannot tell who has the role
and ends each stream, so it notifies the owner of every call that waits.

### Acknowledging

`POST /v1/approver/asks/{request}/ack`, also signed by the app, says that it has an event:

```json
{"event":"waiting"}
```

`event` is `waiting`, also for a `changed`, or `ended`. The answer is `204`, the same when it is repeated. **It approves,
denies and prolongs nothing.** An acknowledged `ended` does not come again, so send that once the app has stored the
end. `waiting` after the end is answered with `204` too, and changes nothing. A `waiting` that comes after warden has
notified the owner is stored, and does not take the notification back.

| `code` | Status | Meaning |
|---|---|---|
| `not_found` | 404 | No launch of this app has such a call |
| `waiting` | 409 | `ended` for a call that still waits. Nothing was stored, so its end will come |

## Getting a challenge

When the owner has chosen on the approver device, the app that enrolled it asks for a challenge.
`POST /v1/approver/challenges`, a call that [the app signs](trusted-apps.md#calling-warden):

```json
{"device":"00112233445566778899aabbccddeeff","request":"ffeeddccbbaa99887766554433221100","window":"15m","scope":"once","display":"58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda"}
```

`window` and `scope` are each one entry of the statement's lists, spelled as there, and `display` is the
statement's `display`. `201`:

```json
{"id":"8899aabbccddeeff0011223344556677","challenge":"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef","expires_at":1800000120}
```

- `challenge` is the 256 bits as 64 lowercase hex characters, here as in the message that is signed. It is
  not base64. `id` names the challenge to the broker, and is not signed.
- **It is valid for 120 seconds.** `expires_at`, in Unix seconds on the broker's clock, is the first second
  in which it is over. The app passes it on, and it is the only way in which the approver device learns
  it. It is not signed: the broker goes by its own clock, whatever the approver device was told. The
  request can expire earlier, at the statement's `expires-at`.
- An approver device has at most four challenges. A fifth ends its oldest. There are at most 64 over all
  approver devices. When all are taken, a new one ends the oldest of the same approver device, and one
  that has none of its own to replace waits.
- A challenge cannot be used while the broker's clock is before the time that it was given at.
- Only the app that asked for a challenge can use it. To any other it does not exist, and stays usable.
- Challenges are only in memory, so a restart of the broker ends them.

A challenge decides nothing. The broker looks at the request again to give one, and refuses what it would
refuse [a statement](#getting-a-statement) for, with the same codes. It also answers:

| `code` | Status | Meaning |
|---|---|---|
| `display_changed` | 409 | The request reads differently now, such as after a change of the policy. Get the statement again, and show it to the owner again. |
| `unknown_device` | 403 | This app enrolled no such approver device, or it was removed, or it learned another [receipt key](#the-receipt-key). |
| `unsupported_scope` | 400 | The statement does not offer this scope. |
| `busy` | 429 | All 64 places are taken, none of them by this approver device. One is free within 120 seconds. |

A window that the statement does not offer is a `400` without a `code`, as a malformed body is.

## Sending a decision

When the approver device has signed, the app that asked for the challenge sends the signature.
`POST /v1/approver/decisions`, a call that [the app signs](trusted-apps.md#calling-warden):

```json
{"challenge":"8899aabbccddeeff0011223344556677","signed_at":1800000000,"signature":"<base64>"}
```

`challenge` is the `id` that came with the challenge, not its value. `signed_at` is the number in the line
`signed-at`, and `signature` the approver device's, of the 64 bytes `r || s`. Nothing else is sent: the
broker makes the message itself. `200`, for an approval and for a refusal:

```json
{"receipt":"warden-device-outcome-v1\n…","signature":"<base64>","message":"Approved for 15m."}
```

`receipt` is the exact bytes of the outcome, and `signature` the receipt key's signature over them. The app
passes both on unchanged. **Only the receipt says whether the request was approved.** `message` says it in
words, with the reason of a refusal. It is not signed and its text can change.

The broker checks in this order, and stops at the first that fails:

1. It uses up the challenge. Whatever follows, it is gone, also when the signature is malformed.
2. The approver device is still enrolled by this app, and learned the receipt key in use.
3. `signed_at` is at most 30 seconds from the broker's clock.
4. The signature is the approver device's, over the message that the broker makes.
5. The request still waits, and all that the approval page checks still holds. A new link for the owner
   does not matter.
6. The text to show is still the one that was signed, and its window and scope are still offered.
7. It approves, in one commit with the audit entries. The commit fails if the approver device was removed
   until then, or its app is no approval screen any more.

A failure in steps 1 to 4 is an error without a receipt:

| `code` | Status | Meaning |
|---|---|---|
| `not_found` | 404 | No such challenge: used, over, of another app, or never given. |
| `unknown_device` | 403 | The approver device was removed since, or learned another [receipt key](#the-receipt-key). |
| `stale` | 403 | `signed_at` is more than 30 seconds from the broker's clock, earlier or later. |
| `bad_signature` | 403 | Not the approver device's signature of this decision, or not base64 of 64 bytes. |
| `unavailable` | 503 | The broker has no [receipt key](#the-receipt-key). The challenge is not used up. |

A malformed body is a `400` without a `code`, and uses up nothing.

A failure in steps 5 to 7 is a `200` with a signed `outcome: refused`, and nothing was approved. The
request was decided, withdrawn or expired, the policy or the destination changed, the broker could not read
them just then, or only the passkey can approve it. A destination can change while the text stays the
same, as with a new host key of a server: the decision holds the earlier `destination`, so it is refused
too. If the request still waits, get the statement again.

**`503` or `500` without a `code` can mean that the broker does not know** what became of the approval, such
as when the database did not confirm the commit. There is no receipt then. The approver device says that the
decision is not confirmed, and the owner sees on **Pending**, **Access** and **History** whether it was
approved. The broker gives an outcome once: one that was lost on the way cannot be asked for again.

One `503` without a `code` means that nothing happened: the broker's clock is wrong, and `error` says so.
While the clock is wrong, the broker refuses a decision before it reads it, and the challenge is not used up.

An approval has the same audit entries as one with the passkey, but names the approver device and the
app in its place. When it saves a rule, [a notification](notifications.md) tells the owner, as a rule
lasts. The rule stays if the notification fails. **History** names
the approver device and the app.

## Denying

`POST /v1/approver/requests/{id}/deny` with the body `{}`, a call that [the app
signs](trusted-apps.md#calling-warden), denies one waiting request:

```json
{"message":"Denied."}
```

A denial gives no access, so no approver device signs it, there is no receipt, and it works while the
broker has no receipt key. The audit entry `denied` and **History** name the app. If the audit log cannot be written, the
request is denied all the same and `message` says so. The answer is `404` with the code `not_pending` when
no such request waits. The identifier of several requests that were made together denies none of them.

While the broker's clock is wrong, the answer is `503` without a `code`, `error` says so, and nothing was
denied. **Any other `503` or `500` without a `code` can mean that the broker does not know** whether the
request was denied, such as when the database did not confirm the commit. The owner sees on **Pending** and
**History** what became of it.

## How an approver device gets the messages

- **Statement:** as the exact bytes of the message, with the signature and the text to show. The
  approver device verifies the signature over those bytes as received, and only then parses
  them.
- **Decision:** the approver device builds this message itself, from the statement it verified,
  the owner's choice, the challenge and its clock. It sends the signature and `signed-at`.
- **Challenge:** no message, only [a value](#getting-a-challenge) that the decision holds.
- **Outcome:** as the exact bytes of the message, with the signature, like a statement.
- **Enrolled:** as the values `audience`, `device` and `at`, with the signature. The approver
  device builds the message from them and from the SHA-256 of its own key, and verifies the
  signature over that.

## What an approver device must do

Before it shows anything of a request:

1. Verify the statement's signature, over the bytes received, with the receipt key that it
   enrolled with.
2. Refuse a statement with an unknown, missing, repeated or reordered line, or with a value that
   is not in [its form](#the-form-of-a-message). That includes an empty list, a repeated entry
   and an entry that it does not know.
3. Check that `audience` is the one that it enrolled with.
4. Check that the SHA-256 of the text to show is the statement's `display`. Show that text, all
   of it and unchanged. Show each line as its own block, with its label set apart from its value and with left to right as its base
   direction, as letters of a right-to-left script are not escaped. Never show them as run-on wrapped text: a value of the agent can hold words that look like a line.
5. Refuse the statement when its clock is at `expires-at` or later.

Before it signs:

6. Check `expires-at` again.
7. Sign only a window and a scope that are in the statement's lists.
8. Use a challenge for one signature only, and never one that was used or has expired: its clock is
   at the `expires_at` that [came with it](#getting-a-challenge), or later.

With an answer from the broker:

9. In an outcome, verify the signature with the receipt key that it enrolled with, over the
   bytes received, and refuse a wrong form as in step 2. Then check that `audience` is the one
   that it enrolled with, `device` is its own, and `request`, `challenge` and `scope` are those
   of the decision that it signed. Say that a request was approved only after all of this, and
   only for `outcome: approved`.
10. After [the enrolled answer](#3-the-answer), rebuild the enrolled message from the `audience`,
    the `device` and the `at` of that answer and the SHA-256 of its own key, and verify the
    signature over it with the receipt key that went into its check code. The approver device
    learns its identifier and the broker's audience from these answers and has nothing else to
    compare them with: it is the signature that makes them the broker's. Refuse if the
    `audience` is not the one in the first answer. It is enrolled only after all of this, and
    then keeps the receipt key, the audience and its identifier.

When any check fails, show an error, sign nothing, and offer only to deny. When it is the
outcome that fails, the decision is already sent: say that it is not confirmed, never that it
was approved.

## Enrolling

An approver device never calls the broker itself. A [trusted app](trusted-apps.md) that holds the
role `approval_screen` carries its messages, in calls [that the app signs](trusted-apps.md#calling-warden).
The app is not trusted with what it carries:

- The check code covers the approver device's key, the broker's receipt key and the two nonces. If
  the app changes one of these, the approver device shows another code than the one the broker works
  out, and nothing is enrolled.
- The code does not cover the label. It is the app's claim, and the owner sees it as what "the app
  calls it" before confirming.
- The code does not cover `audience` or `expires_at` either. The approver device catches a changed
  `audience` after the enrolment, by the signature that [it verifies](#what-an-approver-device-must-do).
  The broker ends an enrolment by its own clock, whatever `expires_at` the approver device was told.

Each step gives away only what the other side can no longer use against it:

1. The approver device makes its key `K` and a nonce `Nd`, and sends only their
   [commitment](#enrolment-values).
2. The broker stores the commitment, and only then gives its receipt key `R` and its nonce `Nb`.
   So neither the approver device nor the app can choose a key or a nonce for the code that it gives.
3. The approver device shows its check code, worked out from its own `K` and `Nd` and from the `R`
   and `Nb` that it was told, and sends `K` and `Nd`. The broker checks them against the
   commitment, and works out the code from its own values.
4. **The owner types the code** on the broker's page **Approver devices** (`/devices`), and
   confirms with the passkey. The page never shows a code, so it cannot be confirmed without
   reading it on the approver device.

### 1. Starting

`POST /v1/approver/enrolments`

```json
{"kind":"phone","label":"Test phone","commitment":"d01fbe3f7d7a424c4f4ddb40c4d596bad111fd919d16196fde4ff935f9791baf"}
```

`kind` is always `phone`. `label` is what the owner sees as the app's name for it: 1 to 64
characters without the spaces around it, none of them invisible. `201`, with `receipt_key` and `broker_nonce` in base64 and
`expires_at` in Unix seconds:

```json
{"id":"00112233445566778899aabbccddeeff","audience":"0123456789abcdef0123456789abcdef","receipt_key":"11l5…","broker_nonce":"MzMz…","expires_at":1800000600}
```

### 2. Revealing

`POST /v1/approver/enrolments/{id}/reveal`, with `K` and `Nd` in base64:

```json
{"public_key":"BGsX…","device_nonce":"IiIi…"}
```

`200 {"state":"waiting"}`: the owner can type the code. The broker takes this once. Values that do
not match the commitment, or a `K` that is no point on the curve, end the enrolment. A body that is
malformed ends nothing.

### 3. The answer

`GET /v1/approver/enrolments/{id}`

| Answer | Meaning |
|---|---|
| `{"state":"committed"}` | The broker waits for the key. |
| `{"state":"waiting"}` | The broker waits for the owner, or is storing what the owner confirmed. |
| `{"state":"enrolled","device","audience","at","signature"}` | Enrolled. `signature` is over the [enrolled message](#messages), and `at` is when it was enrolled. |
| `404`, `not_found` | Never started by this app, over, ended, or removed. |

`enrolled` is answered for as long as the broker trusts the approver device, also after a restart,
and only while the app holds the role `approval_screen`: without it, the answer is `403`. It
becomes `404` when the approver device is removed, and while the broker has another receipt key. The
`device` is the `id` of the enrolment.

While the broker stores an enrolment, the answer stays `waiting`, also when the 600 seconds end in
that time. What follows depends on how it went:

- **Stored:** `enrolled`.
- **Refused,** because the app lost its role or the key was enrolled before: `404`.
- **Failed, and certainly not stored:** still `waiting`, until the 600 seconds are over. The owner can
  type the same code again.
- **Not confirmed by the database:** the approver device may be stored or not, and the owner's page says
  so. The answer is `enrolled` if it is stored, and `404` if not. A `404` can still become `enrolled`
  here, if the database finishes late. The code is not taken again. The owner sees on **Approver
  devices** whether it was stored, and removes it there if the phone gave up.

### Listing and removing

- `GET /v1/approver/devices` gives those that this app enrolled, removed ones too:
  `{"devices":[{"id","kind","label","created_at","removed_at"}]}`. `removed_at` is `null` for one that
  is not removed.
- `POST /v1/approver/devices/{id}/remove` with the body `{}` removes one of them, and answers `{}`.
  `404` if this app enrolled none with that identifier, or it is removed already.

The owner sees all of them on **Approver devices**, which **Access** links to, and removes any
without the passkey, also while the server's clock is wrong. On the server,
`warden-server approver-device list` and `warden-server approver-device remove <id>` do the same. A removed key is
never enrolled again: to come back, an approver device needs a new key. Removing an app, or its role, does
not remove the approver devices that it enrolled.

**Removing a phone ends neither the rules it saved nor the access it approved for agents. End those on Access.** An
agent's operation that it approved can still be used until its time is over. Only the [call of a
launcher](launchers.md#using-a-call) that it approved ends with it, unless it was sent already: **History** and the
audit log say `approver removed`. Removing the app that enrolled the phone does not end such a call.
**Approver devices** lists the rules that still approve requests, also for a phone that was removed, and
the command prints them. Stop each under Saved rules on **Access**, and revoke there the access that is
still live.

### Errors

These answers are `{"error","code"}`. The text of `error` can change.

| `code` | Status | Meaning |
|---|---|---|
| `unavailable` | 503 | The broker has no [receipt key](#the-receipt-key), so approver devices are off. |
| `busy` | 429 | Four enrolments are under way. |
| `not_found` | 404 | No such enrolment or approver device for this app. |
| `not_pending` | 404 | The key was revealed already. The enrolment goes on with the first one. |
| `mismatch` | 400 | The key or the nonce is not what was committed to, or the key is no point on the curve. The enrolment ended. |

Any other refusal has only `error`: `400` for a malformed body, `401` for whoever is not a trusted app,
`403` for an app without the role, `413` for a body that is too large, `500` for an error inside the
broker, and `503` while the broker's clock is unusable or when it cannot tell whether a removal was
stored.

### Limits

- A body is at most 16 KiB.
- An enrolment lasts 600 seconds, from its start until the broker begins to store it. One that expires or
  ends while the passkey is being checked is not stored. It is only in memory, so a restart of the broker
  ends it. A [store that failed](#3-the-answer) does not make it last longer.
- Four can be under way at once, over all apps. One that ended without being enrolled keeps its
  place until its 600 seconds are over, so an app cannot try one code after another. One that
  was enrolled gives it up.
- After five codes that belong to no enrolment, typed within 600 seconds, the page takes no code,
  not even the right one, until the oldest of them is 600 seconds old. Text that cannot be a code
  does not count.
- If two enrolments had the same code, both end.
- The passkey must follow within 120 seconds of the code. The app must hold its role when the code
  is typed and when the passkey confirms: otherwise the enrolment ends.
- A key is enrolled once, ever.

Each enrolment has an entry `approver_device_enrolled` in the audit log, with the label, the
SHA-256 of the key, the app and the passkey. It is one commit with the approver device, and
[a notification](notifications.md) follows. A removal has an entry `approver_device_removed`, with the
app if an app removed it.

## Enrolment values

`K` is the approver device's public key: 65 bytes, `0x04 || X || Y`, a point on P-256 (SEC1
uncompressed), base64 on the wire. X and Y are 32 bytes each, big-endian and padded with zeros
on the left. A compressed point is refused, and so are 65 bytes that are no point on the curve.
`R` is the broker's receipt key, the 32 bytes of the Ed25519 public key. `Nd` (from the approver
device) and `Nb` (from the broker) are 32 random bytes each.

```text
commitment  = SHA-256("warden-device-commitment-v1\n" || K || Nd)
check code  = first 5 bytes of SHA-256("warden-device-check-code-v1\n" || K || R || Nd || Nb),
              in RFC 4648 base32 without padding: 8 characters, shown 4-4
```

Each `\n` is one line feed byte, and `||` joins bytes. When a person types a check code, case,
spaces and hyphens do not matter.

## Test vectors

All inputs are made up and serve only to test. The P-256 point `K` of the vectors is the
curve's generator:

```text
046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
```

As on the wire:

```text
BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=
```

### Commitment and check code

`R` is 32 bytes `0x11`, `Nd` 32 bytes `0x22`, `Nb` 32 bytes `0x33`.

| Value | Result |
|---|---|
| commitment | `d01fbe3f7d7a424c4f4ddb40c4d596bad111fd919d16196fde4ff935f9791baf` |
| check code | `PBLK-4HCC` |

### Messages

Each message below is its block's content, with a line feed after the last line too.

| Field | Value |
|---|---|
| audience | `0123456789abcdef0123456789abcdef` |
| device | `00112233445566778899aabbccddeeff` |
| request | `ffeeddccbbaa99887766554433221100` |
| fingerprint | `0123-4567-89ab` |
| destination | `ab` 32 times |
| challenge | `ef` 32 times |

The display text:

```text
warden-display-v1
title: build-agent asks to run commands on pi
access: ssh alice@pi (192.0.2.10:22)
```

Its SHA-256 is `58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda`.

Statement, with SHA-256
`7e47281e4fc786cf4117b8f80ea886da4b56531632fafb6273017b7373d8e00e`:

```text
warden-device-display-v1
audience: 0123456789abcdef0123456789abcdef
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
windows: 15m,1h
scopes: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
expires-at: 1800000600
```

Decision, with SHA-256
`29ec7d9cae99211f3f633330e5b847c4cdda68d822ea5dc856ba9a82700fe897`:

```text
warden-device-decision-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
decision: approve
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
window: 15m
scope: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
signed-at: 1800000000
```

Outcome, with SHA-256
`0c594f49068807ebd38a178325c8c39efa14d59e2fc2dd7d86913dc7689a2e32`:

```text
warden-device-outcome-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
request: ffeeddccbbaa99887766554433221100
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
outcome: approved
scope: once
rule: none
until: 1800000900
at: 1800000001
```

Enrolled, where `key` is the SHA-256 of the 65 bytes of `K`, with SHA-256
`5ff2e893993205d3483ac23e65c2e84bc1a44232bd2c11f51b44d00cc4872545`:

```text
warden-device-enrolled-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
key: 698bea63dc44a344663ff1429aea10842df27b6b991ef25866b2c6c02cdcc5be
at: 1800000000
```

### More messages

The same values, with the other words that a line can hold. The rule is
`8899aabbccddeeff0011223344556677`.

Statement of a request for one call, which has no window, with SHA-256
`00fed66655a24ee35be37af5d9647831912cd0b60260ab28d819f99a36b1540d`:

```text
warden-device-display-v1
audience: 0123456789abcdef0123456789abcdef
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
windows: none
scopes: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
expires-at: 1800000600
```

Decision on it, with SHA-256
`dcb1296e101413cc2ab4729ffac939c04092d1f3bfa01d4c698b575696c3f8e3`:

```text
warden-device-decision-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
decision: approve
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
window: none
scope: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
signed-at: 1800000000
```

Outcome of a decision that saved a rule, with SHA-256
`7c63e6368a5512fc6bf201b94a26c2bbb7676277a84cc7d840cc9b33b3a3bf73`:

```text
warden-device-outcome-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
request: ffeeddccbbaa99887766554433221100
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
outcome: approved
scope: once
rule: 8899aabbccddeeff0011223344556677
until: 1800000900
at: 1800000001
```

Outcome of a decision that the broker refused, with SHA-256
`f8cc919a1d10e5c8179ef7c998fbe6ea5d89bb27bcff1549d55be3c93490e86d`:

```text
warden-device-outcome-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
request: ffeeddccbbaa99887766554433221100
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
outcome: refused
scope: once
rule: none
until: none
at: 1800000001
```

### A call with four scopes

A launcher's command over SSH for which the device can [save a rule](#saving-a-rule-with-an-approval).
The values are those above. The text to show, with SHA-256
`750e4eefae24e885826df3ff7ed73c8d63140b2d55ea765e11ff87748eebe16e`:

```text
warden-display-v1
title: desk-app asks to run one command on build-host for example/service
can: Can modify: files and services
detail: This runs a command on build-host as the user deploy.
access: ssh deploy@build-host
address: build.example.com:22
detail: Warden connects once, only to this address, and only if the host has a key that Warden’s own configuration has for it. Warden logs in for this command alone. The launcher never gets the login.
detail: The command can do all that this user may do there. It can go on running on the target after its connection is closed, and what it starts can go on after it ends.
detail: The command gets no input.
for: One command
allow for this session: desk-app can run any command on build-host as deploy in this session. Until you remove it. Any command, not only this one. It can do all that deploy can do there. You will not see the commands.
allow for this repository: desk-app can run any command on build-host as deploy in any session of this project that works on example/service. Until you remove it. Any command, not only this one. It can do all that deploy can do there. You will not see the commands.
allow for this project: desk-app can run any command on build-host as deploy in any session of this project, also for repositories added later. Until you remove it. Any command, not only this one. It can do all that deploy can do there. You will not see the commands.
command (from the launcher): systemctl restart app
session (from the launcher): Fix the build
project (from the launcher): service
fingerprint: upcountry-also-pry-idiocy-aardvark (0123-4567-89ab)
```

Statement, with SHA-256
`01b8e45afd7d46e1232303a8183ad99427f6c3bd057c5587af2d013349521712`:

```text
warden-device-display-v1
audience: 0123456789abcdef0123456789abcdef
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
windows: none
scopes: once,session,repository,project
display: 750e4eefae24e885826df3ff7ed73c8d63140b2d55ea765e11ff87748eebe16e
expires-at: 1800000600
```

Decision for `session`, with SHA-256
`17b8f5912ee57056a1437650c03be39020b62404e7477a7f4ff2267d58655675`:

```text
warden-device-decision-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
decision: approve
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
window: none
scope: session
display: 750e4eefae24e885826df3ff7ed73c8d63140b2d55ea765e11ff87748eebe16e
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
signed-at: 1800000000
```

The decision for another scope differs only in the line `scope`. Its SHA-256 is then:

| `scope` | SHA-256 of the decision |
|---|---|
| `once` | `e0ddb7641c65614250165607dfa4dde4993ffd25305ceb1f4c527c23c75a4213` |
| `session` | `17b8f5912ee57056a1437650c03be39020b62404e7477a7f4ff2267d58655675` |
| `repository` | `c7d60126c6f7c205972c4e0386b370ecdf6b9e102f456f9a8cfb685521507996` |
| `project` | `10c46935566c6216a217b54dec2edd8b5d02bde6bbad33bd53bc8b6680b1a160` |

The broker's tests hold these: `crates/proto/src/approver/tests/scopes.rs` the digests, with the text in
`four-scopes.txt` beside it, and `crates/broker/src/approval/pages/tests/call_page/on_offer.rs` that
warden shows this text.

### The broker's signatures

The test receipt key is the Ed25519 key with the seed of 32 bytes `0x44`. Everybody knows it:
it is only for tests. The signatures are over the first statement, the first outcome and the
enrolled message above. Its public key, in hex and in base64:

```text
d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48
11l5O7wTooGagnx2rbb7qKSa7gB/SfLQmS2ZuCWtLEg=
```

Ed25519 gives one signature for a key and a message, so a signer must produce exactly these:

| Message | Signature |
|---|---|
| Statement | `3ad1ILpueDN7zMGStQ+Y3jewEfXE0WLoBO706eNEWck8XJASqulpmrxOpxfwmhpz7pUxBFiCVqNZKa0DVTMzAg==` |
| Outcome | `v0xbNW6QR5RvOxLiQCTVn8e5pRaW7c9pWqDr0SEFpRcZ/zgUJu/hGpkCuD6ecf0SiGAcUnwvhNh8oSna0JacCg==` |
| Enrolled | `FFto2rffqLZ1Ox4fyvWExUtNCFx4eNzlO+ilod8Z72DIB3WkCcda7BKdKL87ZajdHuMPzyrM3WLyLuX7gBd6Aw==` |

### An approver device's signature

A test key of an approver device (only for tests), with its public key:

```text
BFfpd/bbfjPD/nrPKELtmHAJyvVtRYaC/KRHt9PXYqs0xas3cLpXO9/1QUBlZA/7WzRt+oTexNtNaOX1nMRxwuw=
```

and one signature by it of the first decision above, which must verify:

```text
gcX+5xHWnhWHqduUsGH03pi4pyt80kBWGsMoxs74BQ9lJzXX8Zkpc9BAqzwpDEDMkHFhRCFUlpVdvsQr9hWaYw==
```

ECDSA signatures differ from one run or library to the next, so test that this one verifies,
not that your signer produces it.

## The receipt key

The broker's receipt key is a key of its own: an unencrypted OpenSSH Ed25519 key in the file that
`WARDEN_RECEIPT_KEY_FILE` names. See [the setting](configuration.md#the-receipt-key). Without it,
approver devices are off.

An approver device learns the public key when it is enrolled, and trusts only that one. The broker
keeps the fingerprint of the key that each one learned. With another receipt key, an approver
device ends: **Approver devices** says that warden accepts nothing that it signs, and it has to be
removed and enrolled again with a new key. With the earlier receipt key back in place, it is trusted again,
unless it was removed.
