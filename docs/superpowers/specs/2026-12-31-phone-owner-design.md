# Standalone mode: the owner is a phone

Bead: `warden-t6ea.9`. Status: design, revised after a security review and a builder's review, with the
[four decisions](#decisions) that the owner made on 2027-01-01.

This is the second part of the [first-time setup design](2026-12-31-first-time-setup-design.md),
"the overall design" below. It builds on the [core](2026-12-31-standalone-core-design.md), "the core"
below, and follows the rules the core wrote for it. The
[plan](../plans/2026-12-31-phone-owner.md) says how it is built.

## Intent

In standalone mode there is no Tailscale login, no web page and no passkey. The owner is whoever
holds a linked phone. This part makes that true: it links the first phone, links and removes later
ones, lets a phone do what the owner does on the web pages today, gives agents and phones a listener
whose key they check, and brings the owner back when a phone is lost.

The danger is the computer itself. Agents run on it as the owner's own user. So each step below was
designed from the attack: **a program running as the owner that wants to become the owner's phone.**

## Goals

1. The first phone is linked with a QR code, a code that the owner types, and two system prompts. A
   program running as the owner cannot link its own through anything that warden offers. It can still
   [deceive the owner](#a-false-mac-app), who gets a chance to notice.
2. A later phone is linked only with the approval of a linked one.
3. A linked phone can approve and deny, end access, stop rules, and read everything that the web
   pages list. No Tailscale and no passkey is needed.
4. Agents and phones know the service by its key, on every connection. The service knows them by theirs.
5. A recovery key links a new phone when the old one is lost. The iPhone app makes it. Neither the service
   nor the Mac app ever holds its private half.
6. After starting over, or with a restored database, no phone of before has any power.
7. The deployments of today do not change.

## Non-goals

Each belongs to another part. Where this part needs something from it,
[Interfaces for the other parts](#interfaces-for-the-other-parts) says what.

- The iPhone app's code, and its screens.
- The push relay, and the channel that calls it.
- The 1Password backend, and changing what warden holds while it runs.
- The Mac app: its screens, its root helper, its calls to 1Password.
- Saving the recovery key into 1Password from the iPhone, and reading it back there.
- Tailscale, the home network and local discovery.
- Pairing an agent by code, and `warden-server setup`.

Also out of the first version: creating or resuming a rule from a list, choosing part of the
permissions of a GitHub request, and approving on a phone the kinds listed under
[What a phone cannot approve](#what-a-phone-cannot-approve).

## Anti-goals

- A link that is complete before the owner compared something that only the real phone shows.
- A phone that accepts a new key for a service that it knows.
- A program on the computer that can approve, or that can use up the room of the owner's answers.
- A recovery that nobody could have noticed, or could have refused.
- A second way to approve a request, beside the one that checks everything today.
- A private recovery key, or any part of it, in a message to the service or to the Mac app.

## What exists today

- **Approver devices.** [approver-devices.md](../../approver-devices.md) has phones that approve with a
  P-256 key. A trusted app carries their messages and signs the calls. The owner confirms a new phone with
  the passkey, by typing a check code. `approver/enrolment.rs` holds the exchange,
  `approver/challenge.rs` the challenges, `approver/proof.rs` the proof of a decision,
  `approval/by_device.rs` the approval, and `requests/approver_device.rs` the storing and removing.
- **The messages.** `crates/proto/src/approver.rs` has the texts that are signed: the statement of a
  request, the decision and the outcome. None names the app.
- **The table.** `approver_devices` requires an `app_id` and a `passkey_id`. A row is never deleted.
- **Signed calls.** `signed.rs` checks `warden-request-v1` for agents and trusted apps: an SSHSIG over the
  audience, the caller, the method, the target, the time, a nonce and the body's hash. P-256 keys are
  accepted.
- **State.** `AppState` holds the whole hosted `Config` and the passkeys, though only the approval pages
  use most of them.
- **Identity.** `identity::device_of` reads a Tailscale header without going through `IdentitySource`.
- **TLS.** The service speaks plain HTTP behind Tailscale. `rcgen` and `tokio-rustls` are in the
  workspace for tests only.
- **The `warden` command** checks a server's certificate against the public authorities. It cannot pin a
  key.
- **From the core:** the control socket, the administrator's statements, `listener.key`, the receipt key,
  the setup facts and the mark. Tasks 3 to 11 of its plan are not all merged.

## Approaches

### What a phone is to the service

1. **A new kind of caller, with two keys (chosen).** The approval key signs decisions and asks for Face
   ID. The call key signs calls and does not. Both live in the phone's secure chip. The approval path of
   today is reused, with "a phone" where it has "an app and its device".
2. **A built-in trusted app that carries for the phone.** Less new code at first. But a trusted app gets
   its role by a request that a passkey approved, and neither exists here. Both would have to be invented in
   the database, and the audit log would say that something happened which did not.
3. **Client certificates in TLS.** The connection would authenticate the phone. A new check of
   certificates would be needed in both directions, and the body would no longer be bound to a signature
   that the project already tests and fuzzes.

### Where phones are stored

1. **In the deployment's schema, by files of the standalone series (chosen).** The hosted deployments get
   no migration. Starting over forgets the phones, as it makes a new schema.
2. **A migration in the shared series.** Every hosted deployment would be stopped and migrated for tables it
   never uses.
3. **In `warden_standalone`.** That schema survives starting over, so a phone could too.

### One listener or two

1. **Two, with one key (chosen).** One for agents, one for phones, each with its own connections. An agent
   that opens every connection does not shut out the owner. On each, only its own kind of caller exists.
2. **One.** One port to explain. An agent could then keep a phone from revoking its access.

### How the first link is protected against the computer

1. **Two statements of the administrator, and a code over both ends' keys (chosen).** See
   [The first phone](#the-first-phone).
2. **The QR code alone.** Whoever reads the screen first owns warden.
3. **The code of today, unchanged.** It covers the phone's key and the receipt key, but not the key of the
   connection. A program that swaps the QR code and passes everything on would show the right code, and the
   phone would then trust that program's connection for ever.

### What happens to a recovery that nobody can answer

1. **It waits 24 hours, also when no phone is linked (chosen).** Otherwise whoever can remove the phones on
   the host first, and then recover, skips the wait.
2. **It takes effect at once when no phone is linked.** Faster for an owner whose only phone was removed.

### What the 24 hours count

1. **Time in which the service ran and phones could reach it, by a clock that nobody sets (chosen by the
   owner).** The evidence is that the service itself connects the way a phone does, every few seconds, and is
   answered (my choice). See [the 24 hours](#the-24-hours). On a Mac that sleeps, a recovery takes longer than a
   day.
2. **As 1, but the evidence is a call from a real phone in every stretch of time.** The only full proof that
   another device can come. But an iPhone app calls only while it is open, so a recovery would take 24 hours of an
   open app, and the lost phone never calls.
3. **The time of day.** Simple to explain. But a Mac that sleeps, a service that is off, a port that another
   program holds or a clock set forward would end the wait with no phone able to refuse.
4. **As 1, and only once the push relay has accepted the alert.** Stronger, and for the part that builds the
   relay: see [what it leaves open](#what-it-leaves-open).

## Design

### The listeners

Two settings, each a list of up to 8 addresses with ports, separated by commas:

| Setting | Who connects | Unset |
|---|---|---|
| `WARDEN_AGENT_LISTEN` | Agents, with the `warden` command | No agent can connect |
| `WARDEN_PHONE_LISTEN` | Phones | No phone can be linked |

- **TLS 1.3 only, with `listener.key`.** There is no plain HTTP. The certificate is self-signed and made in
  memory at each start. Its name and dates mean nothing. **Clients compare the SHA-256 of its public key**
  (the DER `SubjectPublicKeyInfo`), and TLS proves that the service holds the private half.
- **An address that means "every network" (`0.0.0.0`, `::`) is refused.** Warden could not say where it
  listens, and the QR code could not name an address.
- **They open once the service is `running`**, after the keys and the mark were checked, and close when it
  stops. While it waits or refuses, nothing listens and the status lists no listener.
- **An address that is taken does not stop the service.** The status names it, and the service tries again
  every 5 seconds. It is never reported as listening.
- **Limits for agents.** 256 connections over all its addresses together, those in the handshake included. A
  handshake has 10 seconds, and at most 64 are under way at one address: while that many are, no further connection
  is accepted there.
- **Open files.** A Mac gives a process 256 open files unless it asks for more, and agents alone could use those up:
  no phone would then get in. So the service raises its own limit to 1024 before it does anything else, and does not
  start if the system refuses. That is enough for every connection that it allows at once: 256 of agents and as many
  to where their calls go, 64 of phones, 20 on the control socket, and 256 for everything else. So the places of
  phones are really there, whatever agents do.
- **Limits for phones.** 64 connections over all its addresses together, in two groups. A **newcomer** takes one of 48 places, and one of 8 for
  its source, from the moment it is accepted. An IPv4 address is one source, an IPv6 `/64` is one, and so is all
  of loopback. Without a free place it is closed at once. It has 10 seconds for the handshake and 10 more to
  prove itself, or it is closed. What proves it: a call with a linked phone's signature that verified, the
  secret of a live link, or a call about a live link by its ID. A link proves one connection at a time, so whoever
  read a QR code cannot take all the places with it. The ID of a recovery that waits proves nothing, as the lists
  show it. A connection that proved itself moves to one of
  **16 places of its own** and gives back the other two. If all 16 are taken it stays where it is, without the
  10 seconds.
- **What that is worth.** A program on the Mac, or a device on the same network, can fill the newcomers' places
  from several addresses, and again every few seconds. A phone that is connected keeps its place. One that
  connects anew competes, and may be shut out for as long as that lasts. The owner can then still end access by
  the commands on the host, and a recovery [does not run on](#the-24-hours).

**What a program that takes the port can do:** answer nothing useful. Its key is not the pinned one, so
`warden` and the phone end the connection before they send a request. It can keep the service off that
address, and the status says so. It gets no credential, no request and no secret.

#### What agents can call

The agent API of today, behind the core's gate: 503 with the reason unless an owner and a secret store
exist, both read each time. Let through are `GET /healthz`, `GET /v1/info` and what only ends something, by
the core's list. The routes for trusted apps answer as for a caller that is no app.

No header says who calls. The identity source of this mode always answers "nobody", for the owner's login
and for a trusted device alike. So a bearer key and a delegate token are refused too: agents sign their calls.

The `warden` command gains `server_key` in its configuration, set by
`warden login --server-key <64 hex characters>`. With it, the command accepts exactly that key and asks no
public authority. A later login to the same server without the option keeps the stored key and uses it. With
the option, the given key takes its place. For a server that has none, nothing changes. The part for agents
puts the key into its pairing code.

**Secrets from local files.** `WARDEN_SECRET_BACKEND=local`, with `WARDEN_LOCAL_POLICY_FILE` and
`WARDEN_LOCAL_SECRETS_DIR`, is accepted again. That sets the fact `secret_store`. If the files cannot be used the
service is `waiting`, with `secret_store_unusable`, and tries again. Everything else stops the start:

| Settings | Answer |
|---|---|
| None of the three, or blank | Accepted: there is no secret store |
| `local`, and one of the other two missing or blank | Refused: that one is missing |
| `local`, and one of the other two not an absolute path | Refused, as today |
| `1password`, or any other value | Refused: this mode takes `local` alone. It names `WARDEN_MODE` |
| One of the other two without `local` | Refused as a setting that this mode does not have, as the core does |

#### What phones can call

Only `/v1/phone/…`. A phone's call is a `warden-request-v1` call signed with its call key, with the phone's ID
as the caller's name. So it has the replay protection of today: the audience, a nonce that is good once, 60
seconds of difference between the clocks, and the hash of the body. A key of a phone means nothing on the
listener for agents, and an agent's nothing on this one.

A phone that was removed gets 401, with `phone_removed`, and only once its signature verified: whoever merely
knows a public key learns nothing. While the computer's clock cannot be used at all, a signed call is refused, as an
agent's is today. The commands on the host can still end access then.

**A clock that is wrong does not stop a phone.** Otherwise whoever sets the computer's clock locks every phone out.
The phone reckons in the service's time. Whatever it signs with a time of its own that is too far off is answered
with `stale` and `now`, the service's time: a call (only once its signature verified), a decision, a recovery, a
withdrawal. The phone keeps the difference to its own clock for this service, signs again with a new nonce, and uses
that time for everything here, the end times that it shows included. It tries again once for each thing that it
sends. A decision that was `stale` has used up its challenge, so the phone takes a new one. `now` needs no signature, as the pinned key authenticates the connection, and the nonce and the challenge keep
each signed message good once.

**An answer that says access was ended** is sent only once the [mark](2026-12-31-standalone-core-design.md)
is on the disk, by the core's rule 3, for agents too. Otherwise a restored database could bring the access back
unnoticed. If the mark cannot be written, the answer is 503 `not_yet_certain` and says that the access was ended
and that this is not yet recorded outside the database. Asking again is safe. This holds for:

- what ends something: denying, revoking, pausing and deleting, and the agents' own routes of that sort;
- **every way to read that a change is done**: the answer to the decision, and the change's state on the phone
  listener and on the control socket, which is `not_yet_certain` until the mark is written;
- **refusing or withdrawing a recovery, and every way to read that one ended**, the state of its link included.
  Otherwise a restored database could bring the recovery back, with its key, and it would run on;
- the lists: each has `certain`, which is false while the mark cannot be written. Then what the list shows as
  ended may come back.

An approval that was committed is answered as such, whatever the mark: nothing ended.

### The first phone

#### What the owner sees

1. The Mac app asks to link a phone. The system asks for the password or Touch ID.
2. The Mac shows a QR code. The phone scans it and shows a check code of 8 characters.
3. The owner types the code on the Mac. The system asks again, and its prompt repeats the code. The phone says
   meanwhile: "The Mac's password prompt must show `<code>`. If it shows another code, or none, press Cancel."
4. The phone and the Mac both say that the phone is linked.

#### What the QR code holds

Text, one value on each line, and no web address, so that no other app opens it:

```text
warden-link-v1
<addresses of the phone listener, separated by commas>
<SHA-256 of the listener's public key, hex>
<secret of 16 random bytes, hex>
<unix time when it ends>
```

The secret works once and for 10 minutes. The QR code never holds the check code, the receipt key, a name,
or anything that is of use afterwards. The addresses are those where the service listens, loopback last.

#### The exchange

| Step | Who | What |
|---|---|---|
| 1 | Helper, as root | `POST /v1/ticket`: a one-time ID, good for 2 minutes. A newer one replaces it |
| 2 | Helper | Asks the system. Signs `begin_first_phone` about that ID |
| 3 | Helper | `POST /v1/begin/first_phone` with the statement. The answer has the text of the QR code. The ID is now the link's |
| 4 | Phone | Connects, and stops unless the key of the connection is the one in the QR code |
| 5 | Phone | `POST /v1/phone/links` with the secret, a label, and a commitment to its two keys and a nonce |
| 6 | Service | Answers with the audience, the receipt key and its own nonce |
| 7 | Phone | `POST /v1/phone/links/{id}/reveal` with the keys and the nonce. Shows the check code |
| 8 | Helper | `POST /v1/first-phone/{id}/code` with what the owner typed. If it is right, the answer has the SHA-256 of the phone's approval key |
| 9 | Helper | Asks the system, with the typed code in the prompt. Signs `confirm_first_phone` about the ID, a space and that SHA-256 |
| 10 | Helper | `POST /v1/first-phone/{id}/confirm` with the code and the statement |
| 11 | Service | Stores the phone, moves the mark, then says "linked" to both |

The commitment and the code, with `K` the approval key and `P` the call key (65 bytes each), `R` the receipt
key, `L` the SHA-256 of the listener's key, `Np` and `Ns` the two nonces (32 bytes each):

```text
commitment = SHA-256("warden-phone-commitment-v1\n" || K || P || Np)
check code = first 5 bytes of SHA-256("warden-phone-check-code-v1\n" || K || P || R || L || Np || Ns)
```

The code is written as today, in 8 characters. The phone computes it with the key of its own connection as
`L`, the service with its own.

What says "linked" is signed by the receipt key:

```text
warden-phone-linked-v1
<audience>
<phone id>
<SHA-256 of the approval key>
<SHA-256 of the call key>
<SHA-256 of the listener's key>
<administrator, phone or recovery>
<unix time>
```

**What the phone checks and keeps.** The key of the connection against the QR code. The signature of that
text, and that each value in it is its own. Then it keeps the listener's key, the receipt key, the audience and
its ID, and replaces none of them, ever. Before "linked" it calls itself waiting, not linked.

#### The rules

- **Only in the state `no_owner`**, read again in the transaction that adds the phone.
- **A second device that uses the secret ends the link**, whoever came first. Both devices and the Mac are
  told that two devices used the code. The same message sent twice by the same phone is not a second device.
- **Five wrong codes end the link.** So does its end time, a cancel by the helper, or a restart.
- **The phone is stored only when the link is complete.** Nothing in the database says that a link was begun
  but the audit log.
- **The answer "linked" waits for the mark.** Until then the phone and the helper read "not yet certain".
  Asking again is safe.
- **A key that was ever linked is refused.** The phone makes new ones for each link.
- **At most 10 begin in 10 minutes**, first phones and recoveries together, counted apart from what users begin.
- **The label** that a phone gives itself follows the rule of today (`label_shown`): 1 to 64 characters, none of
  them hidden or a line feed. Another is refused. It is signed and shown, so it must not look like a line of its own.

#### Why a program running as the owner cannot link its own phone

| It tries to | What stops it |
|---|---|
| Begin a link | It has no statement, and cannot be root through anything warden offers |
| Read the QR code from the screen and link first | The owner's phone is the second device, which ends the link. If the owner's phone never came, no code was typed |
| Make its keys give the code that the owner's phone shows | It must commit before it learns the service's nonce, so it has one try in 2^40, and at most five codes |
| Swap the QR code for its own and pass everything on | The phone's code covers the key of the connection, so it differs from the service's |
| Answer the phone in the service's place | It lacks the pinned key |
| Answer the service in the phone's place | The code differs |
| Use the first statement again, or for the confirmation | Each names its stage, and the ID is good once |
| Confirm another phone with the second | It names the phone's key |
| Bring back a database from before the link | It is refused as `database_restored` |

#### A false Mac app

This remains. A program can show a window that looks like the Mac app. It shows a QR code of its own, takes the
code that the owner types, and at the same time gets the genuine app and helper to link *its* phone, with that
phone's code. The owner then sees two genuine prompts and answers them. Two rules for the Mac app's part stand
against this:

- The helper serves only the genuine app, by its code signature.
- **The second prompt repeats the code that is being confirmed, and the phone says which code that must be.** In
  the attack the two differ. This is the [owner's decision](#decisions).

**It is a chance to notice, and does not prevent it.** The owner has just typed a code and expects a match, so the
phone says to press Cancel rather than only showing the code. Any program can also ask the system for a prompt of
its own with any text, and show the right code next to the genuine prompt with the other one.

The Mac shows the code only after it was typed. It is then worth nothing to whoever reads it: it fits one link and
one key, and completing the link takes root and a statement.

**It rests on something that nobody has tried**: that the system's prompt shows an added text, with a password and
with Touch ID, when a launch daemon asks. The [core](2026-12-31-standalone-core-design.md) says how the helper does
it while the right's own text stays fixed. The Mac app's part tries it on a real Mac before it builds on it. If it
does not work, the second prompt has its fixed text only, a false Mac app then goes unnoticed, and the Mac app's part takes that back
to the owner before any release. The service's side is the same in both cases.

A program that the owner allowed to control the computer (macOS calls it Accessibility) can press buttons in the
genuine app, but cannot answer the prompt.

#### Without the Mac app

`warden-server standalone link-phone`, as root, on a warden prepared with `--administrator root`. It does
steps 1 to 10 without statements: it prints the text of the QR code, waits, asks for the code, and says how it
ended. It draws no QR code: `warden-server setup`, in the part for agents, does. On a warden with a helper it
is refused and names the app.

### Later phones

1. A linked phone, or anyone on the control socket, begins `phone_code`. A linked phone approves it with Face
   ID. Only then is there a QR code, and only whoever began it gets it: the phone that did, or on the socket the
   caller that shows the random token which the begin answered. Another program could otherwise read the secret
   and end each link by using it.
2. The new phone does steps 4 to 7 above and shows its check code.
3. **The owner types that code on a linked phone**, not on the Mac.
4. That phone shows the new one's label, the fingerprint of its key and what it will be able to do. The owner
   approves with Face ID. The service stores the new phone.

Two approvals, because they say two things: that a phone may be linked now, and that it is this one. The code
is typed on the phone because the phone has the authority here. A program on the Mac that reads the QR code from
the screen can only end the link, as before.

A new phone has the same power as the first: there is one owner. Every linked phone sees who linked it and when.

**Removing a phone.** Any linked phone can remove any phone, itself included, with Face ID. If it is the last,
the text says what links another: the recovery key or starting over if a recovery key is registered and recoveries are
offered, and otherwise starting over alone, which empties warden. On the host, `warden-server approver-device remove` does it
too, by the core. What the phone approved but was not yet sent ends, as today. The rules it saved and the grants
it approved stay, and the lists show which phone gave them.

A removal ends access, so like every such change it does not depend on the audit log: if the log takes no entry,
the phone is removed and the entries wait, the decision first.

### What needs a phone's signature: changes

A change is anything about warden itself that a linked phone must confirm. Kinds in this part:

| Kind | What it does | Who begins it |
|---|---|---|
| `phone_code` | Makes the QR code for one more phone | Control socket, phone |
| `add_phone` | Links the phone whose code was typed | A phone, by typing the code |
| `remove_phone` | Removes a phone | Control socket, phone |
| `recovery_key` | Registers the recovery key, or replaces it | The phone that made the key. It alone can approve it |
| `recovery` | Lets a new phone in by the recovery key, at once or not at all | The administrator, then a new phone with the recovery key |

Later parts add their own kinds: an agent, the secret store, a tailnet.

The core's eight rules hold for what is begun on the control socket: nothing is granted, one of each kind and at
most 3 wait, at most 10 begin in 10 minutes, a new one replaces none, each ends after 10 minutes, the text says
"from the computer that runs warden", the entry in the audit log comes first, and none begins without an owner.
A `recovery` has rules of its own, [below](#using-it). What phones begin has the same limits. They are counted
apart from the socket's, and over all phones together, as there is one owner.

What became of a change can be read for 10 minutes after its end. After a restart nothing of it is left but the
audit log.

**The short word.** Each change has one word of warden's list: the first 8 bytes of the SHA-256 of its ID's 32
characters, as a big-endian number, modulo the length of the list. The Mac and the phone both show it.

**The texts.** The service signs what the phone shows, with the receipt key:

```text
warden-change-display-v1
<audience>
<change id>
<kind>
<SHA-256 of the subject>
<SHA-256 of the display text>
<unix time when it ends>
```

The phone signs what the owner decided, with the approval key:

```text
warden-change-decision-v1
<audience>
<phone id>
<change id>
<kind>
<approve or refuse>
<SHA-256 of the subject>
<SHA-256 of the display text>
<challenge, 32 bytes in hex>
<unix time>
```

The service signs what became of it:

```text
warden-change-outcome-v1
<audience>
<phone id>
<change id>
<kind>
<done, refused or nothing>
<challenge>
<unix time>
```

Every line ends with a line feed. The subject is what the change is about, so that no other can take its
place. It is `warden-change-subject-v1`, the kind, and these values, one on each line:

| Kind | Values |
|---|---|
| `phone_code` | None |
| `add_phone` | The link's ID, the SHA-256 of the approval key, the SHA-256 of the call key, the label: four lines |
| `remove_phone` | The phone's ID |
| `recovery_key` | The SHA-256 of the new key, then that of the one it replaces, or `none`: two lines |
| `recovery` | The recovery's ID, the SHA-256 of the new phone's approval key, that of its call key, the label: four lines |

Here and in every other text, the SHA-256 of a key is over the 65 bytes of its uncompressed point, one key at a time,
in lowercase hex. The listener's key alone is hashed as a DER `SubjectPublicKeyInfo`.

A `recovery` has no end by the clock, so its `warden-change-display-v1` ends 10 minutes after it was made. Its text
never says how much time is left: that changes with each look, and would make every decision `display_changed`. The
list `now` says it.

A challenge is good once, for 120 seconds, for one phone, one change and one verb. The time that the phone
signs may differ by 30 seconds from [the service's](#what-phones-can-call). This is today's rule for
a request. The service builds the signed text itself and takes only the time and the signature. The decision is kept
whole in the audit log, before what it caused, in the same commit.
If the display text changed since the phone showed it, the answer is `display_changed` and nothing happens.

**Refusing.** Cancelling a change needs no Face ID, as it only prevents something. Refusing a recovery needs
Face ID, by the owner's decision.

### What the owner does, on a phone

#### Approving a request

The exchange of today, without an app: the phone reads the display text and its signed statement, chooses a
window and a scope, asks for a challenge, signs `warden-device-decision-v1` with the approval key, and gets a
signed outcome. The forms do not change, so what an approval binds to is what it binds to today: the audience,
the phone, the request, its fingerprint, the destination, the window, the scope, the text shown and the
challenge. The routes are `/v1/phone/requests/{id}/display`, `/v1/phone/challenges`, `/v1/phone/decisions` and
`/v1/phone/requests/{id}/deny`.

The service records it the one way that approves a request, `approval::checked`. Only what stands behind the
phone differs: no app that must still be an approval screen, but a phone that must still be linked, checked in
the same transaction.

An approval can save a rule, as on an approver device today. The scopes that a request offers say so.

#### What a phone cannot approve

Today an approver device leaves these to the passkey. This mode has none, so until a text exists they cannot be
approved at all:

- **Refused when an agent asks, with the reason:** a release, releases ahead of time, trusting an app.
- **Shown on the phone as "cannot be approved here", with the reason and with Deny:** a sensitive GitHub
  permission, a call that would enable a stopped rule again, a call with bytes that warden cannot show, and a
  request whose text is over 16 KiB. Whether one is of this sort is known only from its content.

The words name the phone, not a passkey.

#### Ending access

With the call key alone, as it only takes access away: deny a request, revoke a grant, pause or delete a rule,
revoke an agent. So whoever holds an unlocked phone can end access and read the lists, but cannot approve.

#### The lists

| Route | What it lists |
|---|---|
| `GET /v1/phone/now` | What waits: requests, changes, a recovery. See below |
| `GET /v1/phone/access` | Grants that are live |
| `GET /v1/phone/rules` | Saved rules, stopped ones too |
| `GET /v1/phone/history` | The last requests and how each ended |
| `GET /v1/phone/agents` | Agents, revoked ones too |
| `GET /v1/phone/phones` | Phones, removed ones too, with who linked each, and the recovery key's fingerprint |

[Their fields](#the-lists-in-json) are below. Each entry has the ID that ends it, a line that says what it is,
and which phone or rule gave it. A record that cannot be read is listed as such and can still be ended, as on the
pages. What an agent wrote is in fields of its own, never inside warden's sentences. The connection authenticates the
lists. They are not signed: nothing is approved from a list.

**`now` tells a phone of news without a question every second.** It answers with a tag. With `?seen=<tag>` it
waits up to 30 seconds for a state that has another tag. A wait looks at the database every 2 seconds, and at
once when something rings. The tag also covers the list of phones, so a phone that is open learns that another
was linked or removed. It does not cover how much time a recovery has left, which changes all the time.

**The control socket has the same lists**, under `/v1/lists/…`, for the Mac app and the command line. They are
read only there. A program running as the owner can read them. It could read the same through the agent's own
history, but for other agents: the app's introduction says so.

#### Notifications

Something that waits rings, as today. In this mode the ring wakes the phones that wait on `now`, and carries
nothing. If no phone waits there, the audit log names the channel `no_phone_waiting`. Today a ring that fails ends
the request. Here one that reaches nobody does not: the request waits until a phone looks, or its time is over.

**Without the push relay** a phone sees requests only while its app is open. The Mac app can show that one waits,
from the control socket. A recovery could then pass unseen, so [none is offered](#not-offered-without-an-alert).

**What the push channel must be:** another `Notifier`, that gives the relay a device token and a random
identifier and nothing of the doorbell's text. A recovery must go to every phone by every channel, not to the
first that accepts, and again each day that it waits. Registering a phone's token is that part's.

### The recovery key

#### Making and keeping it

By the [owner's decision](#decisions), **the iPhone app makes it, on a linked phone**, and the Mac has no part in
it. This replaces what the overall design says of the Mac app.

1. The app makes a P-256 key pair in memory.
2. It saves the private half in **the owner's own 1Password**, on the phone, with what the phone keeps of the
   service: the audience, the SHA-256 of the listener's key, and the receipt key. It reads the item back and
   compares. Then it wipes the private half from its memory.
3. It begins `recovery_key` with the public half and a signature by the private half over:

   ```text
   warden-recovery-key-v1
   <audience>
   <SHA-256 of the public key, hex>
   ```

   The service checks the signature before it shows or stores anything.
4. The owner approves with Face ID. **Only the phone that began it can approve it.** Another linked phone sees it
   and can cancel it. The text shows the key's fingerprint in five words (the first 48 bits of the SHA-256), the
   words of the key that it replaces if there is one, and what the key can do.

Nothing on the control socket begins this, so no program on the Mac can offer a key of its own.

**The guarantee, and who gives it:**

| Promise | Given by |
|---|---|
| The service never sees the private half | The service: no message has a field for it, and a message with an unknown field is refused whole |
| Nothing on the Mac can put its own key in place | The service: only a linked phone begins it, and the same phone approves it |
| The private half is in the owner's own 1Password and nowhere else | The iPhone app: it wipes its memory, writes no file and logs nothing. The service cannot check this |
| The warden vault never holds it | The owner picks the vault on the phone. The app says which one not to pick, and the service cannot check this |

One key at a time. A new one replaces it, with a phone's approval, and the old one is then worthless. A key that is or
was registered, one that is a phone's, and one whose five words are those of the present key are refused. While a
recovery waits no key can be registered: the owner answers the recovery first.

#### Using it

1. The owner asks the Mac app to let a new phone in. The helper gets a one-time ID with `POST /v1/ticket`. **The
   system asks for the password or Touch ID**, with "Let a new phone take over warden". The helper signs
   `begin_recovery` about the ID.
2. The helper sends `POST /v1/begin/recovery` with the statement. The Mac shows a QR code, as for the first phone. It
   is refused without a registered recovery key, and while a recovery waits.
3. The new phone scans it, commits and reveals, as in steps 4 to 7 of [the exchange](#the-exchange). No check code is
   typed: what the recovery key signs says more.
4. The new phone reads the item from the owner's 1Password, on the phone. **It compares the audience, the listener's
   key and the receipt key in it with those of this connection, and signs nothing if one differs.** So a QR code of a
   false Mac app gets no signature.
5. It signs its own link with the recovery key, wipes the key, and sends the signature with
   `POST /v1/phone/links/{id}/recover`:

   ```text
   warden-recovery-link-v1
   <audience>
   <link id>
   <SHA-256 of the approval key, hex>
   <SHA-256 of the call key, hex>
   <SHA-256 of the listener's key, hex>
   <receipt key, base64>
   <unix time when this signature ends, at most 10 minutes ahead>
   ```

   The link's ID is random and good once, so it is the nonce that the overall design asks for. The service builds the
   text from its own values and takes only the time and the signature.
6. The recovery now waits. It is stored under the link's ID, so a restart does not lose it. Every linked phone is rung.
7. **A linked phone approves, with Face ID:** the new phone is linked at once, and the other phones stay.
8. **A linked phone refuses, with Face ID:** the recovery ends, and **the recovery key ends with it**. Somebody
   used it whom the owner did not want. The phone says to make a new one. Like a removal, a refusal does not depend on
   the audit log, and is answered as done [only with the mark](#what-phones-can-call). But while the log takes no
   entry, the refusal's entry waits and the mark has not moved past it: a database put back from before could undo
   the refusal. The same holds for a removal.
9. **Nobody answers for [24 hours](#the-24-hours):** in one transaction every earlier phone is removed and the new one
   is linked. The recovery key stays registered. The rules and the access stay, and the new phone shows them for review.

So a recovery needs both: **the Mac's administrator, and the recovery key.** The recovery key alone is not enough on
this Mac, by the [owner's decision](#decisions). The statement is one more condition. It gives the administrator no new
power: without the recovery key's signature the link runs out, and nothing was stored.

More rules:

- One recovery at a time. A second is refused, and the phones are not rung again.
- **It waits the 24 hours also when no phone is linked.**
- **If a phone is removed while a recovery waits, the recovery ends**, also when the host's command removed it.
  Otherwise whoever is root could remove the phone that is about to refuse. The recovery stores how many phones
  were removed when it began, and the service compares that number, so no command has to know of recoveries and no
  clock matters.
- If a key of the new phone was linked in another way meanwhile, the recovery ends, with a reason of its own. It must
  not keep the only place for ever.
- The new phone has no power while it waits. It sees how much time is left, whether it counts now, and nothing else.
- The new phone can withdraw it, with its approval key's signature over `warden-recovery-withdraw-v1`, the audience, the
  recovery's ID and the time, each on a line. The time may differ by 30 seconds.
- Starting over ends it and forgets the key.
- After a restart `GET /v1/phone/links/{id}` answers from the stored recovery.

**Without the Mac app:** `warden-server standalone link-phone --recovery`, as root, on a warden prepared with
`--administrator root`. It prints the text of the QR code, waits for the new phone's signature, and says that the
recovery waits.

#### The 24 hours

By the [owner's decision](#decisions), they count only time in which **the service ran and phones could reach it**.
The service keeps the seconds counted so far with the recovery. It takes effect at 86,400.

**One principle: time counts only on evidence that a phone could have come and been answered.** Without the evidence
the count stands still, whatever the reason. The full evidence would be a phone that calls, which cannot be had: the lost one never
does, and the new one only while its app is open. So the service takes the strictest evidence that it can make by
itself: **it connects to its own phone listener as a phone that comes anew, and is answered.**

While a recovery waits, the loop that moves the mark takes a turn every 5 seconds. In each turn:

1. It lists the addresses of the phone listener that are on a network: `listening`, and on an interface of this
   computer that is up and running and is neither loopback nor point-to-point. A tunnel that carries IP, such as the
   Mac's own Tailscale, is point-to-point: it keeps its address with no network behind it. Such an address counts only once the
   part [Reaching the service](#interfaces-for-the-other-parts) reports that its way is up, and until then never.
2. It connects to these addresses, each time with a new connection, over TLS with the pinned key, and asks for the
   state of the waiting recovery by its ID, as the new phone does. It takes a newcomer's place like anybody, and has no
   way around the limits. **At least one must answer within 3 seconds that this recovery waits.** That shows in one
   step that the port is the service's, that it can accept and has places and open files left, and that the database
   answers.
3. **No connection to the phone listener was turned away since the last turn for want of a place**, be it one of the 48
   or one of its source's 8, **and neither the 48 nor the 8 of any source are all taken now.** The service's own
   question comes from one source and cannot see that another is full.
4. The computer's clock can be used. If it is merely wrong, a phone
   [signs with the service's time](#what-phones-can-call) and can refuse all the same.

**The time between two turns counts only if all this held at both, the two are at most 30 seconds apart, and the time
of day moved by as much as the clock of the process, within 30 seconds.** What is counted is the clock of the process
(`Instant`), which nobody can set and which stands still while the computer sleeps. The time of day adds nothing: a jump
only shows that the computer slept or that somebody set the clock, and costs that one stretch. So nothing counts for
the first turn after a start, a wake or a pause, and a recovery never takes effect in such a turn: it does so only in
one that counted. The count is written at least once for each minute counted, so a crash can lose a minute and never
add one. It belongs to one recovery: another begins at nothing, and while none waits nothing of it is kept.

| What happens | The count |
|---|---|
| The Mac sleeps, or the service is off | Stands still |
| Another program holds the phone port, or takes the places of one source or of all | Stands still |
| The service cannot accept, or the database does not answer | Stands still |
| The Mac is on no network, or only a tunnel's address is left | Stands still |
| Somebody sets the clock | Loses a few seconds and goes on. Phones can still refuse |

**The cost:** a recovery takes at least 24 hours, and as long as it takes the Mac to be awake and on a network for that
time. A Mac that is awake 8 hours a day needs three days. A Mac that phones reach only through its own Tailscale never
gets there until the part Reaching the service reports that way. A program on the Mac or a device on its network can
stall it for as long as it fills the listener. The Mac app should offer to keep the Mac awake meanwhile, and starting
over remains.

**What the owner sees:** on the new phone, on each linked phone and in the status on the Mac, the time that is left,
whether it counts now, and if not, why: `starting`, `no_phone_address`, `places_full`, `no_answer` or `clock_wrong`.

**What the service cannot measure** is whether a given phone can come to that address. Its own question never leaves
the computer. So it does not notice a firewall on the Mac that turns other devices away, a Wi-Fi network that keeps its
devices apart, an address on a network that exists only inside the Mac, as virtual machines have, or one on a tunnel
that works as a local network (layer 2, such as a tap or ZeroTier's interface), which is not point-to-point: such an
address must not be given to the phone listener.

#### Not offered without an alert

By the [owner's decision](#decisions), no recovery is offered until phones can be alerted. Registering a recovery key and
beginning a recovery are refused with `recovery_not_offered` in every build without the `testkit` feature. This refusal is
apart from that of [the whole part](#not-in-a-release-until-it-is-complete), and stays when that one goes. **The part that
builds the push relay replaces it**, with a check at each of the two requests that a channel which reaches every linked
phone is set up. Until then an owner who lost every phone can only start over, and the status and the texts say so.

#### What it leaves open

- **A program running as the owner can perhaps read the recovery key.** 1Password syncs the owner's vault to the Mac.
  The `op` command asks once for each terminal session, and the approval then holds for 10 minutes after each use and 12
  hours at most ([tried here](../../design/standalone-prototypes/onepassword.md)). So an agent in a terminal where the
  owner approved `op` for something else can read the key without a new question. What it lacks is the administrator's
  prompt. That is why a recovery needs both.
- **Such a program can also delete or spoil the item in 1Password.** The owner would learn of it only at a recovery. The
  iPhone app should read the item again from time to time and say when it is gone.
- **A thief with the unlocked Mac** needs the password or Touch ID, and the recovery key. With both, the thief can put the
  Mac on a network of their own, or turn on a firewall, so that the owner's phones cannot come, and wait for 24 counted
  hours. Then the thief has
  an owner's phone. What the owner can do: revoke warden's token on 1Password's website, which the lost-Mac page of the
  app must say.
- **For the owner, when the relay is built:** should the 24 hours also start only once the relay accepted the alert? A
  thief would then have to let the alert out. Recommended: yes. Nothing here depends on the answer.

#### If the iPhone cannot save into 1Password

Not built, and described only so that the choice is clear. It is taken only if the iPhone app's part shows, on a real
iPhone, that there is no supported way to save such an item into the owner's 1Password and to read it back on a new phone.

The Mac app then makes the key and gives the private half to 1Password's `op` command by standard input, never as an
argument, in the environment or in a file. It puts the key's five words into the title of the item. The change is begun
on the control socket, and the phone says: "Only if you are setting up the recovery key now: open 1Password on this phone,
find the item, and compare these words with its title." The owner must compare there and not with the Mac's screen, which
a false Mac app controls. That does not stop a false Mac app that got the same approval for `op`: it can write an item with
its own key's words in the title. The private half is also on the Mac for a moment. The design above avoids both. The
decision is the owner's again at that point.

### Starting over, and a database that was restored

The core does both. From the phone's side:

- **After starting over** the service has a new listener key, a new receipt key and a new audience. The phone's pin
  does not match, so it sends nothing. It says first that something else answers at this address, which any program that
  holds the port can cause, and then that a warden that was started over must be linked anew. **It never offers to accept
  the new key, or to delete the link there.** Only a scan of a new QR code links, as for any warden. The same telephone can
  be linked again, with new keys.
- **A copy of the database from before a link** is refused at the start, so nobody can link a "first" phone in it.
- **A copy from before a phone was removed** is refused too, so the removed phone gets no answer. This holds for a
  removal that was answered as done, as that answer waits for the mark.

### Every request, in one place

On the control socket. A body has at most 16 KiB, and an unknown field refuses it whole. "Statement" is
`signed_at` and `signature`: required with a helper, refused with `--administrator root`.

| Request | Who | Body | Answer |
|---|---|---|---|
| `POST /v1/ticket` | root | | `{id, ends_at}` |
| `POST /v1/begin/first_phone` | root | `{id}` and the statement | `{id, link, ends_at}`, `link` being the text of the QR code |
| `POST /v1/begin/recovery` | root | the same | the same |
| `POST /v1/first-phone/{id}/code` | root | `{code}` | `{label, approval_key_sha256}` |
| `POST /v1/first-phone/{id}/confirm` | root | `{code}` and the statement | `{phone}` |
| `GET /v1/links/{id}` | root | | `{state, why}`, as the phone reads it, without the signed values. For a first phone and a recovery |
| `POST /v1/links/{id}/cancel` | root | | `{}` |
| `POST /v1/begin/phone_code` | anyone | | `{id, word, ends_at, token}` |
| `POST /v1/begin/remove_phone` | anyone | `{phone}` | `{id, word, ends_at}` |
| `GET /v1/changes/{id}` | anyone | | `{state, kind, word, ends_at, why}`: `state` is `waiting`, `done`, `not_yet_certain`, `refused` or `ended` |
| `POST /v1/changes/{id}/link` | the token | `{token}` | `{link, ends_at}`, once the `phone_code` is `done` |
| `POST /v1/changes/{id}/cancel` | anyone | | `{}` |
| `GET /v1/lists/{waiting,access,rules,history,agents,phones}` | anyone | | the lists |

`token` is 32 random bytes in hex, compared in constant time.

`GET /v1/status` gains:

- `listeners`, one entry for each address with `for` (`agents` or `phones`), `address` and `state` (`listening` or
  `taken`);
- `link`: `null`, or `{purpose, state}` of a link under way, `purpose` being `first`, `later` or `recovery`. It holds
  neither the link's secret nor its ID: with the ID, another program could use up the five tries for the code;
- `recovery`: `null`, or `{remaining_secs, counting, paused}` of one that waits.

On the phone listener. All but the first five need a signed call of a linked phone.

| Request | Body | Answer |
|---|---|---|
| `POST /v1/phone/links` | `{secret, label, commitment}` | 201 `{id, audience, receipt_key, service_nonce, ends_at}` |
| `POST /v1/phone/links/{id}/reveal` | `{approval_key, call_key, phone_nonce}` | the state |
| `GET /v1/phone/links/{id}` | | the state, [below](#the-state-of-a-link) |
| `POST /v1/phone/links/{id}/recover` | `{ends_at, signature}` by the recovery key | the state |
| `POST /v1/phone/links/{id}/withdraw` | `{signed_at, signature}` by the new phone's approval key | the state |
| `POST /v1/phone/links/{id}/code` | `{code}` | `{change}`, the ID of the `add_phone` that now waits |
| `GET /v1/phone/now`, and the lists | | as [above](#the-lists) |
| `GET /v1/phone/requests/{id}/display` | | as today |
| `POST /v1/phone/challenges`, `/v1/phone/decisions` | as today, without the app | as today |
| `POST /v1/phone/requests/{id}/deny` | `{}` | as today |
| `POST /v1/phone/grants/{id}/revoke`, `/v1/phone/agents/{name}/revoke` | `{}` | `{message}` |
| `POST /v1/phone/rules/{id}/pause`, `/v1/phone/rules/{id}/delete` | `{}` | `{message}` |
| `POST /v1/phone/changes` | `{kind}`, with `phone` for `remove_phone`, and with `public_key` and `signature` for `recovery_key` | `{id, word, ends_at}` |
| `GET /v1/phone/changes/{id}` | | `{kind, display, statement, signature, word, ends_at, state, why, link}` |
| `POST /v1/phone/changes/{id}/challenge` | `{verb, display}`: `approve` or `refuse`, and the SHA-256 of the display text in hex | `{id, challenge, expires_at}` |
| `POST /v1/phone/changes/{id}/decide` | `{challenge, signed_at, signature}`, `challenge` being its ID | `{receipt, signature, message}` |
| `POST /v1/phone/changes/{id}/cancel` | `{}` | `{}` |

A recovery that waits is a change here, under the recovery's ID, and `cancel` is refused for it. `link` is there only
for a `phone_code` that is `done`, and only for the phone that began it. `display`, `statement` and `signature` are there
only while the change waits.

Keys, nonces and signatures are base64 with padding. A public key is the 65 bytes of its uncompressed point. A signature
by a phone's approval key or a recovery key, and one of the receipt key, has the form of the approver devices today.
Secrets, tokens, commitments, challenges in texts and hashes are lowercase hex. Times are Unix seconds. A body has at most
16 KiB, and an unknown field refuses it whole. A field that has no value is left out. An ID of a link is unguessable, and
its state holds nothing secret, so reading it needs no signature.

#### The state of a link

```json
{"state": "committed"}
{"state": "waiting"}
{"state": "not_yet_certain"}
{"state": "recovering", "remaining_secs": 61200, "counting": false, "paused": "no_phone_address"}
{"state": "linked", "audience": "…", "phone": "…", "approval_key_sha256": "…", "call_key_sha256": "…",
 "listener_key_sha256": "…", "linked_by": "administrator", "at": 1798761600, "signature": "…"}
{"state": "ended", "why": "two_devices"}
```

`committed` is before the reveal and `waiting` after it. `at` is the time at which the phone was stored, so the signed
text is the same at each question. `why` is one of `time_over`, `two_devices`, `wrong_codes`, `cancelled`, `refused`,
`withdrawn`, `phone_removed` (another phone, while a recovery waited), `key_linked` (a key of the new phone was linked in
another way) or `removed` (this phone was linked and is removed since). A link that ended can be read for 10 minutes, and
one of a recovery or of a stored phone for ever.

#### The errors

`{"error": "…", "code": "…"}`, the form of the approver devices. Those of a request and its approval are today's. These
are new, on the phone listener and the socket:

| Status | `code` | When |
|---|---|---|
| 400 | `bad_request` | A body that is not as above, a label that is not allowed, a key that is none |
| 400 | `mismatch` | A wrong check code, or a reveal that does not open its commitment |
| 401 | `phone_removed` | A signed call of a phone that was removed, or that knows another receipt key |
| 403 | `needs_root`, `needs_statement` | As named. The second also for a statement that is not good, and for one sent where none is expected |
| 401 | `stale` | A signed call whose time is over 60 seconds off. With `now`, the service's time |
| 403 | `bad_signature` | A signature in a body that does not verify |
| 403 | `stale` | A time in a body that is too far off. With `now` on the phone listener |
| 404 | `not_found` | No such link, ticket, change, challenge or phone, or a token that is not the one |
| 404 | `not_pending` | A change that is over |
| 409 | `has_owner`, `no_owner` | As named, for a first phone and for a change |
| 409 | `no_phone_address` | No phone listener listens |
| 409 | `one_waits` | One of this kind waits already, from the same origin |
| 409 | `three_wait` | Three changes from the same origin wait |
| 409 | `link_ended` | With `why` |
| 409 | `key_known` | A key that is or was linked or registered, or whose words are those of the present key |
| 409 | `display_changed` | The text changed since it was shown |
| 409 | `not_yours` | Another phone began it, and only that one approves it |
| 409 | `not_refusable`, `not_cancellable` | Refusing what is cancelled, cancelling a recovery |
| 409 | `no_recovery_key`, `recovery_waits`, `recovery_not_offered` | As named |
| 409 | `cannot_show` | A request that a phone [cannot approve](#what-a-phone-cannot-approve) |
| 429 | `busy` | Too many began. `retry_after_secs` says when to try again |
| 503 | `not_yet_certain` | Done, and not yet recorded outside the database |
| 503 | `unavailable` | The database or the audit log does not answer. Nothing was done |

#### The lists in JSON

Each list is an object with `certain` and `entries`. Each entry has `id` and `readable`. An entry that cannot be read has
`readable: false` and whichever of the other fields are left. `what` is warden's sentence, `goal` and `session` are the
agent's own words, and `given_by` is `{"phone": "<id>", "label": "…"}`, `{"rule": "<id>"}` or left out.

| List | Fields of an entry |
|---|---|
| `access` | `id` (the grant), `agent`, `what`, `goal`, `session`, `not_before`, `not_after`, `given_by`, `unused` |
| `rules` | `id`, `agent`, `what`, `state` (`enabled`, or why it is not, as stored), `given_by` |
| `history`, the last 100 | `id`, `agent`, `what`, `goal`, `session`, `created_at`, `status` (as stored), `decided_at`, `granted_secs`, `given_by`, `revoked_at` |
| `agents` | `id` and `name`, both the agent's name, `created_at`, `revoked_at`, `auth`, `fingerprint` |
| `phones` | `id`, `label`, `approval_key_sha256`, `call_key_sha256`, `linked_at`, `linked_by`, `vouched_by`, `removed_at` |

`phones` also has `recovery_key`: `null`, or `{words, sha256, approved_by, registered_at}`.

`now` and `waiting` have this form. `waiting` has no `tag` and no `addresses`.

```json
{"tag": "…", "certain": true, "clock_wrong": false, "addresses": ["192.0.2.10:7443"],
 "requests": [{"id": "…", "readable": true, "agent": "build-agent", "set": "…", "what": "…", "goal": "…",
               "session": "…", "ends_at": 1798761600, "approvable": true}],
 "changes": [{"id": "…", "kind": "remove_phone", "word": "…", "begun_by": "computer", "ends_at": 1798761600}],
 "recovery": {"id": "…", "label": "…", "began_at": 1798761600, "remaining_secs": 61200, "counting": true}}
```

`set` is there for requests that an agent made together. Each is approved by itself. `approvable: false` comes with
`why_not`. `begun_by` is `computer` or the ID of a phone. `recovery` is `null` if none waits.

### What is stored

The file `crates/broker/postgres/standalone/0002_phones.sql`, applied in the deployment's schema by
`prepare-database` and by `start-over`. With it the version of the layout is 2, which the command stores.

- `approver_devices`: `app_id` and `passkey_id` may be missing, both or neither. A phone here has neither.
- `phone_keys`: for each phone its call key, who vouched for it (`administrator`, `phone`, `recovery`), and which
  phone, if one did.
- `recovery_keys`: the public key, which phone approved it, when, and when and why it ended. One is in use.
- `recoveries`: the new phone's label and keys, when it began, how many seconds were counted, how many phones were
  removed when it began, and how it ended. One waits.

The service's role may not delete from any of them. The links and the changes that wait are in memory only.

### What is audited

| Entry | When | Holds |
|---|---|---|
| `phone_link_begun` | Before a QR code is given out | The ID, and what allows it: `administrator`, `phone`, `recovery` |
| `phone_link_ended` | A link ends without a phone and without a recovery | The ID and why |
| `approver_device_enrolled` | A phone is linked | As today, with the call key's fingerprint and who vouched, and no app and no passkey |
| `approver_device_removed` | A phone is removed | As today, and by which phone or recovery |
| `change_begun` | Before a change is shown | The ID, the kind, and the phone or the caller's user ID |
| `phone_decision` | A phone approved or refused a change | The phone, the change, the text and its signature |
| `change_ended` | A change is cancelled or runs out | The ID and why |
| `recovery_key_registered`, `recovery_key_ended` | As named | The fingerprint, and why it ended |
| `recovery_waiting`, `recovery_ended` | As named | The ID, the new keys' fingerprints, how it ended |
| `agent_revoked`, `automatic_rule_stopped`, `denied`, `grant_revoked` | As today | As today, and the phone that did it |

Refusals on the socket and wrong secrets go through `audit_throttle`: the first is written, and then one entry a minute
with how many. Hosted entries keep their form: each new field is left out when it has no value.

### Interfaces for the other parts

**The Mac app and its helper.** The control socket's requests above. The helper: serves only the genuine app,
shows the typed code in the second prompt, gives the app the text of the QR code but never a statement, and says
"linked" only when the service does. To be proven on a real Mac first: that the prompt shows the code, with a password and
with Touch ID, when a launch daemon asks. The app never holds a recovery key.

**The iPhone app.** Two P-256 keys in the secure chip for each warden. The approval key needs Face ID with the
present set of faces and no passcode instead, so a new face destroys it. The call key can be used after the first
unlock since the phone started, so that a push can fetch a request while the phone is locked. The app checks the
pinned key on each connection, and each signature of the receipt key before it shows or keeps anything. It
[signs with the service's time](#what-phones-can-call). It shows the service's text whole.
It names the code that the Mac's prompt must show. It makes, saves, reads back and wipes the recovery key.

To be proven on a real iPhone, each before the app's part relies on it:

- **saving into 1Password from the iPhone app**, and reading the item back there and on another iPhone. If it cannot be
  done, the [fallback](#if-the-iphone-cannot-save-into-1password) goes to the owner;
- that a signature of the secure chip fits `warden-request-v1`.

**The push relay.** It alerts every linked phone of a recovery, and replaces the refusal under
[Not offered without an alert](#not-offered-without-an-alert). To be proven on a real Mac before it lifts that refusal:
that an interface which lost its network loses its address, also a fixed address with the cable out.

**Reaching the service.** It brings TCP to the phone listener without ending TLS, and adds or removes addresses.
A phone gets the present addresses in each answer of `now`. It may try any address, as the key decides. It must pass on
where a connection really comes from, or have places of its own: otherwise every phone that comes that way is one source
with each local program, and shares its 8 places. It also says when such a way is up, for [the 24 hours](#the-24-hours):
by evidence that the tailnet can be reached now, not by the tunnel's address being there. Until it does, a tunnel's
address counts for nothing.

**Agents.** The pairing code carries the address of the agent listener and the SHA-256 of its key. Adding an agent is
a new kind of change.

**Secrets.** The backend sets the fact `secret_store`. Its changes are new kinds.

### Not in a release until it is complete

The core's last task puts the mode into releases, perhaps before this part is done. So this part has a refusal of
its own: until its last task, a build without the `testkit` feature refuses `WARDEN_AGENT_LISTEN`,
`WARDEN_PHONE_LISTEN` and `WARDEN_SECRET_BACKEND` in this mode, and `link-phone`. Without those settings no phone
can be linked and no agent can connect.

The last task ends this refusal. It does not end the one for recoveries, which
[waits for the push relay](#not-offered-without-an-alert).

`warden-server doctor` gains two checks with it: `listeners`, a warning for an address that is taken, and `recovery_key`,
which says that none is registered, or that none can be yet.

### What does not change

- **The deployments of today:** no setting, no route, no answer, no migration. Their approver devices keep their
  messages. Entries in their audit logs keep their form.
- **The demo**, but for how it builds its state.

## The threat model

"Standalone mode" in `docs/threat-model.md` gains:

1. **Who the owner is:** a linked phone, by its approval key. What the call key can do without Face ID: read, and end
   access.
2. **The first link**, with the table of attacks above and the false Mac app, which the owner can notice and nothing
   prevents.
3. **The pinned listener**, and what a program that takes the port can do. It replaces the core's "nothing listens".
4. **The control socket** can now begin changes and read the lists. It cannot end access. What a program running as the
   owner, or whoever sits at the unlocked Mac, learns from it: what every agent asked for and has.
5. **The recovery key:** where each half is, the administrator's part, what the 24 hours count, a refusal, and
   [what it leaves open](#what-it-leaves-open). Until the relay exists: that no recovery is offered.
6. **Later phones** and removing them. One stolen phone that can be unlocked with the owner's face is the owner.
7. **Denial of service:** a program on the Mac can hold a port, end a link by using its QR code, and use up the
   changes of the control socket. It, or a device on the same network, can fill the places for new connections to the phone
   listener. None gives access, and a recovery stands still meanwhile. A phone that is connected stays so. One that connects
   anew may be shut out, and then the commands on the host still end access.
8. **The lists are not signed.** They are as true as the service.

Also: `docs/standalone.md` (the listeners, linking, lists, recovery, the control channel), `docs/configuration.md`,
`docs/approver-devices.md` (a pointer), a new `docs/phone-protocol.md` (every message and route here, with test
vectors), `docs/agent-usage.md` and `docs/agent-protocol.md` (the pinned key), `docs/interfaces.md`,
`docs/assurance-case.md`, `docs/security-assessment.md` with its date, and `CHANGELOG.md`.

## Decisions

**The owner's, of 2027-01-01, decided:**

1. **The 24 hours count only hours in which the service ran and phones could reach it**, and no recovery is offered at
   all until phones can be alerted. On a Mac that sleeps, a recovery takes longer than a day.
   [How it is counted](#the-24-hours), and [what is refused until then](#not-offered-without-an-alert).
2. **Beginning a recovery also needs the Mac's administrator**, with a fresh system authentication. It is an extra
   condition and not a new power of the administrator. The recovery key alone is not enough on this Mac.
   [How it is used](#using-it).
3. **The iPhone app creates the recovery key and saves its private half to the owner's own 1Password on the phone.** The
   private half never touches the Mac, the service or the warden vault, and recoveries are signed on the new phone. The
   [fallback](#if-the-iphone-cannot-save-into-1password), only if the iPhone proves unable: the Mac app makes it, with
   confirmation words that the owner compares in 1Password on the phone.
4. **The Mac's second system prompt shows the check code that the owner typed, and the phone names the code that the prompt
   must show**, so that the owner can notice a [false Mac app](#a-false-mac-app). It rests on an assumption that was not
   tried, and a trial on a real Mac comes before the Mac app's part relies on it.

**Still for the owner**, when the push relay is built: whether the 24 hours also start only once the relay accepted the
alert. Recommended: yes. See [what it leaves open](#what-it-leaves-open).

The owner's, from the overall design, which bind this part:

- The phone is linked first, by QR code, before 1Password. One phone per code; any later code needs the first phone's
  approval.
- A recovery key links a new phone when a phone is lost. It is stored in the owner's own 1Password vault, never the
  warden vault, with their approval.
- A recovery that no linked phone answers takes effect after 24 hours.
- The Mac's administrator can start over, which empties warden, as the last resort.
- Linking the first phone needs the Mac's administrator.
- Warden has its own iPhone app. The app assumes a 1Password user.

The overall design's author's and the core's, which this part follows: a check code that the phone shows and the owner
types on the Mac, trust from pinned keys, a recovery that removes every earlier phone, no web pages, and the rules for
the first listener and for beginning a change.

Mine, open to override:

- A phone is a new kind of caller with two keys, not a trusted app.
- Two listeners with one key and separate connections.
- The check code also covers the listener's key and the call key, so its form is new.
- A second device that uses a QR code ends the link.
- The code of a later phone is typed on a linked phone, and two approvals are asked.
- All phones are equal, and any can remove any, the last one too.
- Denying, revoking and stopping need no Face ID.
- A recovery waits 24 hours also when no phone is linked. A refusal ends the recovery key. Removing any phone ends a
  recovery that waits.
- The evidence that phones could reach the service is that the service, connecting as a phone does, is answered on a
  network address every few seconds. A tunnel's address does not count until the part that reaches the service reports it.
- A recovery needs no check code, as the recovery key signs the new phone's keys and the service's.
- Only the phone that made a recovery key can approve it.
- The phone listener keeps 16 places for connections that proved themselves.
- Requests for a release or for trusting an app are refused at once in this mode.
- The lists are not signed.
- This part has its own refusal in releases until it is complete.

Assumptions, not tried: that the system's prompt can show the typed code, that the iPhone app can save into 1Password and
read from it, that the secure chip's signature fits the signed-call form without a change, that the clock of the process
stands still while a Mac sleeps (if it did not, the limit of 30 seconds between two turns would still keep the time from
counting), that the interface of a tunnel that carries IP is always marked point-to-point (seen on one Mac while it was online), that a Mac takes the address away from an interface that lost its network (macOS keeps it "up and running"; seen for an address by DHCP, not tried for a fixed one, and "on no network the count stands still" relies on it), and that Tailscale and the home network carry a long wait of 30 seconds.

## Left to the builder

- The exact sentences, within the rule that what an agent or a phone wrote stands in a field of its own.
- The line that describes a grant or a rule in a list, if every value goes through `approver::display::plain`.
- The split of files, within the plan's limits on their size.
