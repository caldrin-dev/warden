# Standalone mode: the owner is a phone

Bead: `warden-t6ea.9`. Status: design. Its author read it again as a builder, as a program on the same Mac and as a
thief with the unlocked Mac. The two outside reviews are still to come.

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
   program running as the owner cannot link its own.
2. A later phone is linked only with the approval of a linked one.
3. A linked phone can approve and deny, end access, stop rules, and read everything that the web
   pages list. No Tailscale and no passkey is needed.
4. Agents and phones know the service by its key, on every connection. The service knows them by theirs.
5. A recovery key links a new phone when the old one is lost. The service never holds its private half.
6. After starting over, or with a restored database, no phone of before has any power.
7. The deployments of today do not change.

## Non-goals

Each belongs to another part. Where this part needs something from it,
[Interfaces for the other parts](#interfaces-for-the-other-parts) says what.

- The iPhone app's code, and its screens.
- The push relay, and the channel that calls it.
- The 1Password backend, and changing what warden holds while it runs.
- The Mac app: its screens, its root helper, its calls to 1Password.
- Tailscale, the home network and local discovery.
- Pairing an agent by code, and `warden-server setup`.

Also out of the first version: creating or resuming a rule from a list, choosing part of the
permissions of a GitHub request, and approving on a phone the kinds listed under
[What a phone cannot approve](#what-a-phone-cannot-approve).

## Anti-goals

- A link that is complete before the owner compared something that only the real phone shows.
- A phone that accepts a new key for a service that it knows.
- A program on the computer that can approve, or that can use up the room of the owner's answers.
- A recovery that nobody could have noticed.
- A second way to approve a request, beside the one that checks everything today.
- A private recovery key, or any part of it, in a message to the service.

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
- **An address that is taken does not stop the service.** The status names it, and the service tries again
  every 5 seconds. It is never reported as listening.
- **Limits.** Agents: 256 connections. Phones: 64, and 8 from one source. An IPv6 `/64` is one source, and so
  is all of loopback. A handshake has 10 seconds, and at most 64 are under way on each listener.

**What a program that takes the port can do:** answer nothing useful. Its key is not the pinned one, so
`warden` and the phone end the connection before they send a request. It can keep the service off that
address, and the status says so. It gets no credential, no request and no secret.

#### What agents can call

The agent API of today, behind the core's gate: 503 with the reason unless an owner and a secret store
exist, both read each time. Let through are `GET /healthz`, `GET /v1/info` and what only ends something, by
the core's list. The routes for trusted apps answer as for a caller that is no app.

No header says who calls. The identity source of this mode always answers "nobody", for the owner's login
and for a trusted device alike.

The `warden` command gains `server_key` in its configuration, set by
`warden login --server-key <64 hex characters>`. With it, the command accepts exactly that key and asks no
public authority. Without it nothing changes. The part for agents puts the key into its pairing code.

**Secrets from local files.** `WARDEN_SECRET_BACKEND=local` and its two settings are accepted again. That
sets the fact `secret_store`. If the files cannot be used the service is `waiting`, with
`secret_store_unusable`, and tries again.

#### What phones can call

Only `/v1/phone/…`. A phone's call is a `warden-request-v1` call signed with its call key, with the phone's ID
as the caller's name. So it has the replay protection of today: the audience, a nonce that is good once, 60
seconds of difference between the clocks, and the hash of the body. A key of a phone means nothing on the
listener for agents, and an agent's nothing on this one.

A phone that was removed gets 401, with `phone_removed`. While the computer's clock cannot be used, a signed call is
refused, as an agent's is today. The commands on the host can still end access then.

**An answer that says access was ended** is sent only once the [mark](2026-12-31-standalone-core-design.md)
is on the disk, by the core's rule 3, for agents too. If the mark cannot be written, the answer is 503 and
says that the access was ended and that this is not yet recorded outside the database.

### The first phone

#### What the owner sees

1. The Mac app asks to link a phone. The system asks for the password or Touch ID.
2. The Mac shows a QR code. The phone scans it and shows a check code of 8 characters.
3. The owner types the code on the Mac. The system asks again.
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
| 1 | Helper, as root | `POST /v1/first-phone/id`: a one-time ID, good for 2 minutes |
| 2 | Helper | Asks the system. Signs `begin_first_phone` about that ID |
| 3 | Helper | `POST /v1/begin/first_phone` with the statement. The answer has the text of the QR code. The ID is now the link's |
| 4 | Phone | Connects, and stops unless the key of the connection is the one in the QR code |
| 5 | Phone | `POST /v1/phone/links` with the secret, a label, and a commitment to its two keys and a nonce |
| 6 | Service | Answers with the audience, the receipt key and its own nonce |
| 7 | Phone | `POST /v1/phone/links/{id}/reveal` with the keys and the nonce. Shows the check code |
| 8 | Helper | `POST /v1/first-phone/{id}/code` with what the owner typed. If it is right, the answer has the SHA-256 of the phone's approval key |
| 9 | Helper | Asks the system. Signs `confirm_first_phone` about the ID, a space and that SHA-256 |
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
- **At most 10 begin in 10 minutes**, counted apart from what users begin.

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

**What remains: a false Mac app.** A program can show a window that looks like the Mac app. It shows a QR code
of its own, takes the code that the owner types, and at the same time asks the real helper to link *its*
phone, with that phone's code. The owner then sees two genuine prompts and answers them. Two rules for the
Mac app's part close this as far as it can be:

- The helper serves only the genuine app, by its code signature.
- **The second prompt repeats the code that is being confirmed.** The owner compares it with the phone. In the
  attack the two differ.

The overall design says that the Mac never shows the code. Here it shows it only after it was typed. This is a
[decision for the owner](#decisions). A program that the owner allowed to control the computer (macOS calls it
Accessibility) can press buttons in the genuine app, but cannot answer the prompt.

#### Without the Mac app

`warden-server standalone link-phone`, as root, on a warden prepared with `--administrator root`. It does
steps 1 to 10 without statements: it prints the text of the QR code, waits, asks for the code, and says how it
ended. It draws no QR code: `warden-server setup`, in the part for agents, does. On a warden with a helper it
is refused and names the app.

### Later phones

1. A linked phone, or anyone on the control socket, begins `phone_code`. A linked phone approves it with Face
   ID. Only then is there a QR code, shown where it was begun.
2. The new phone does steps 4 to 7 above and shows its check code.
3. **The owner types that code on a linked phone**, not on the Mac.
4. That phone shows the new one's label, the fingerprint of its key and what it will be able to do. The owner
   approves with Face ID. The service stores the new phone.

Two approvals, because they say two things: that a phone may be linked now, and that it is this one. The code
is typed on the phone because the phone has the authority here. A program on the Mac that reads the QR code can
only end the link, as before.

A new phone has the same power as the first: there is one owner. Every linked phone sees who linked it and when.

**Removing a phone.** Any linked phone can remove any phone, itself included, with Face ID. If it is the last,
the text says that only the recovery key or starting over links another. On the host,
`warden-server approver-device remove` does it too, by the core. What the phone approved but was not yet sent
ends, as today. The rules it saved and the grants it approved stay, and the lists show which phone gave them.

### What needs a phone's signature: changes

A change is anything about warden itself that a linked phone must confirm. Kinds in this part:

| Kind | What it does | Who begins it |
|---|---|---|
| `phone_code` | Makes the QR code for one more phone | Control socket, phone |
| `add_phone` | Links the phone whose code was typed | A phone, by typing the code |
| `remove_phone` | Removes a phone | Control socket, phone |
| `recovery_key` | Registers the recovery key, or replaces it | Control socket |
| `recovery` | Lets a new phone in by the recovery key, at once or not at all | The recovery key |

Later parts add their own kinds: an agent, the secret store, a tailnet.

The core's eight rules hold for what is begun on the control socket: nothing is granted, one of each kind and at
most 3 wait, at most 10 begin in 10 minutes, a new one replaces none, each ends after 10 minutes, the text says
"from the computer that runs warden", the entry in the audit log comes first, and none begins without an owner.
A `recovery` has rules of its own, [below](#using-it). What a phone begins has the same limits, counted apart.

**The short word.** Each change has one word of warden's list, made from its ID. The Mac and the phone both
show it.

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
| `add_phone` | The link's ID, the SHA-256 of both keys, the label |
| `remove_phone` | The phone's ID |
| `recovery_key` | The SHA-256 of the new key, and of the one it replaces, or `none` |
| `recovery` | The recovery's ID, the SHA-256 of both keys of the new phone, when it takes effect |

A challenge is good once, for 120 seconds, for one phone, one change and one verb. The phone's clock may differ
by 30 seconds. This is today's rule for a request. The service builds the signed text itself and takes only the
time and the signature. The decision is kept whole in the audit log, before what it caused, in the same commit.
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
| `GET /v1/phone/access` | Grants that are live, and calls under way |
| `GET /v1/phone/rules` | Saved rules, stopped ones too |
| `GET /v1/phone/history` | The last requests and how each ended |
| `GET /v1/phone/agents` | Agents, revoked ones too |
| `GET /v1/phone/phones` | Phones, removed ones too, with who linked each, and the recovery key's fingerprint |

Each entry has the ID that ends it, a line that says what it is, and which phone or rule gave it. A record that
cannot be read is listed as such and can still be ended, as on the pages. What an agent wrote is in fields of
its own, never inside warden's sentences. The connection authenticates the lists. They are not signed: nothing
is approved from a list.

**`now` tells a phone of news without a question every second.** It answers with a tag. With `?seen=<tag>` it
waits up to 30 seconds for a state that has another tag. A wait looks at the database every 2 seconds, and at
once when something rings. The tag also covers the list of phones, so a phone that is open learns that another
was linked or removed.

**The control socket has the same lists**, under `/v1/lists/…`, for the Mac app and the command line. They are
read only there. A program running as the owner can read them. It could read the same through the agent's own
history, but for other agents: the app's introduction says so.

#### Notifications

Something that waits rings, as today. In this mode the ring wakes the phones that wait on `now`, and carries
nothing. If no phone waits there, the audit log names the channel `no_phone_waiting`. Today a ring that fails ends
the request. Here one that reaches nobody does not: the request waits until a phone looks, or its time is over.

**Without the push relay** a phone sees requests only while its app is open. The Mac app can show that one waits,
from the control socket. A recovery may then pass unseen: the overall design releases the Mac app only with the
relay.

**What the push channel must be:** another `Notifier`, that gives the relay a device token and a random
identifier and nothing of the doorbell's text. A recovery must go to every phone by every channel, not to the
first that accepts. Registering a phone's token is that part's.

### The recovery key

#### Making and keeping it

The Mac app does this, after the first phone and 1Password:

1. It makes a P-256 key pair in memory.
2. With the owner's approval in 1Password, it stores the private half in **the owner's own vault**, never the
   warden vault. It reads it back and compares.
3. It begins `recovery_key` on the control socket, with the public half and a signature by the private half over:

   ```text
   warden-recovery-key-v1
   <audience>
   <SHA-256 of the public key>
   ```

4. The phone shows the key's fingerprint in five words, and so does the Mac. The owner compares and approves with
   Face ID. The text says what the key can do.
5. The app reads the registered fingerprint from the control socket and compares it again. If it differs, it says
   so and offers to replace it.

**The guarantee, and who gives it:**

| Promise | Given by |
|---|---|
| The service never sees the private half | The service: no message has a field for it, and a message with an unknown field is refused whole |
| Nothing on the Mac can put its own key in place | The phone: the owner compares the five words |
| The private half is in the owner's own vault and nowhere else | The Mac app: it wipes its memory, writes no file and logs nothing. The service cannot check this |
| The warden vault never holds it | The Mac app picks the vault, and the token of the service cannot read it |

One key at a time. A new one replaces it, with a phone's approval, and the old one is then worthless.

#### Using it

1. The owner asks the Mac app to link a new phone with the recovery key. 1Password asks for approval. The app
   keeps the key in memory for this one recovery, 10 minutes at most.
2. The app begins with `POST /v1/begin/recovery`, signed by the recovery key over `warden-recovery-begin-v1`, the
   audience, a nonce and the time. Nobody without the key can use up its place.
3. A QR code, the exchange, and the check code typed on the Mac, as for the first phone.
4. The app signs the new phone's link with the recovery key:

   ```text
   warden-recovery-link-v1
   <audience>
   <link id>
   <SHA-256 of the approval key>
   <SHA-256 of the call key>
   <unix time when this signature ends>
   ```

   The link's ID is random and good once, so it is the nonce that the overall design asks for.
5. The recovery now waits. It is stored, so a restart does not lose it. Every linked phone is rung.
6. **A linked phone approves, with Face ID:** the new phone is linked at once, and the other phones stay.
7. **A linked phone refuses, with Face ID:** the recovery ends, and **the recovery key ends with it**. Somebody
   used it whom the owner did not want. The phone says to make a new one.
8. **Nobody answers for 24 hours:** in one transaction every earlier phone is removed and the new one is linked.
   The recovery key stays registered. The rules and the access stay, and the new phone shows them for review.

More rules:

- One recovery at a time. A second is refused, and the phones are not rung again.
- **It waits the 24 hours also when no phone is linked.**
- **If a phone is removed while a recovery waits, the recovery ends**, also when the host's command removed it.
  Otherwise whoever is root could remove the phone that is about to refuse. The recovery stores how many phones
  were removed when it began, and the service compares that number, so no command has to know of recoveries and no
  clock matters.
- The new phone has no power while it waits. It sees when the recovery takes effect, and nothing else.
- The app can withdraw it, with the recovery key's signature over `warden-recovery-withdraw-v1`, the audience, the
  recovery's ID and the time.
- By a clock that cannot be used, nothing takes effect.
- Starting over ends it and forgets the key.

#### What it leaves open

- **A program running as the owner that gets one approval in 1Password** can begin a recovery. The 24 hours and the
  ring are the defence. The overall design accepted this.
- **A thief with the unlocked Mac** needs an approval in 1Password too. With one, the thief can take the Mac off
  every network, so that no phone is reached, and wait. Then the thief has an owner's phone. What the owner can do:
  revoke warden's token on 1Password's website, which the lost-Mac page of the app must say.
- **Whoever can set the Mac's clock** can shorten the wait. That takes the administrator.

### Starting over, and a database that was restored

The core does both. From the phone's side:

- **After starting over** the service has a new listener key, a new receipt key and a new audience. The phone's pin
  does not match, so it sends nothing. It says that this is not the warden it was linked to, and that a warden that
  was started over must be linked anew. **It never offers to accept the new key.** Only a scan of a new QR code
  does, as for any warden. The same telephone can be linked again, with new keys.
- **A copy of the database from before a link** is refused at the start, so nobody can link a "first" phone in it.
- **A copy from before a phone was removed** is refused too, so the removed phone gets no answer. This holds for a
  removal that was answered as done, as that answer waits for the mark.

### Every request, in one place

On the control socket. A body has at most 16 KiB, and an unknown field refuses it whole. "Statement" is
`signed_at` and `signature`: required with a helper, refused with `--administrator root`.

| Request | Who | Body | Answer |
|---|---|---|---|
| `POST /v1/first-phone/id` | root | | `{id, ends_at}` |
| `POST /v1/begin/first_phone` | root | `{id}` and the statement | `{id, link, ends_at}`, `link` being the text of the QR code |
| `POST /v1/first-phone/{id}/code` | root | `{code}` | `{label, approval_key_sha256}` |
| `POST /v1/first-phone/{id}/confirm` | root | `{code}` and the statement | `{phone}` |
| `POST /v1/first-phone/{id}/cancel` | root | | `{}` |
| `POST /v1/begin/phone_code` | anyone | | `{id, word, ends_at}` |
| `POST /v1/begin/remove_phone` | anyone | `{phone}` | the same |
| `POST /v1/begin/recovery_key` | anyone | `{public_key, signature}` | the same |
| `GET /v1/changes/{id}` | anyone | | `{state, kind, word, ends_at, link}`: `state` is `waiting`, `done`, `refused` or `ended`, and `link` is there only for a `phone_code` that was approved |
| `POST /v1/changes/{id}/cancel` | anyone | | `{}` |
| `POST /v1/begin/recovery` | the key | `{nonce, signed_at, signature}` | `{id, link, ends_at}` |
| `POST /v1/recovery/{id}/code` | anyone | `{code}` | `{label, approval_key_sha256, call_key_sha256}` |
| `POST /v1/recovery/{id}/confirm` | the key | `{code, ends_at, signature}` | `{effective_at}` |
| `POST /v1/recovery/{id}/withdraw` | the key | `{signed_at, signature}` | `{}` |
| `GET /v1/lists/{waiting,access,rules,history,agents,phones}` | anyone | | the lists |

`GET /v1/status` gains `listeners`, one entry for each address with `for`, `address` and `state` (`listening` or
`taken`), and `link`, the state of a link under way, or `null`. It holds neither the link's secret nor its ID: with
the ID, another program could use up the five tries for the code.

On the phone listener. All but the first three need a signed call of a linked phone.

| Request | Body | Answer |
|---|---|---|
| `POST /v1/phone/links` | `{secret, label, commitment}` | 201 `{id, audience, receipt_key, service_nonce, ends_at}` |
| `POST /v1/phone/links/{id}/reveal` | `{approval_key, call_key, phone_nonce}` | the state |
| `GET /v1/phone/links/{id}` | | `{state}`: `committed`, `waiting`, `not_yet_certain`, `recovering` with `effective_at`, `linked` with the signed text's values and `signature`, or `ended` with `why` |
| `POST /v1/phone/links/{id}/code` | `{code}` | `{change}`, the `add_phone` that now waits |
| `GET /v1/phone/now`, and the lists | | as [above](#the-lists) |
| `GET /v1/phone/requests/{id}/display` | | as today |
| `POST /v1/phone/challenges`, `/v1/phone/decisions` | as today, without the app | as today |
| `POST /v1/phone/requests/{id}/deny` | `{}` | as today |
| `POST /v1/phone/grants/{id}/revoke`, `/v1/phone/agents/{name}/revoke` | `{}` | `{message}` |
| `POST /v1/phone/rules/{id}/pause`, `/v1/phone/rules/{id}/delete` | `{}` | `{message}` |
| `POST /v1/phone/changes` | `{kind, phone}`: `phone_code`, or `remove_phone` with `phone` | `{id, word, ends_at}` |
| `GET /v1/phone/changes/{id}` | | `{display, statement, signature, word, state, link}` |
| `POST /v1/phone/changes/{id}/challenge` | `{verb, display}` | `{id, challenge, expires_at}` |
| `POST /v1/phone/changes/{id}/decide` | `{challenge, signed_at, signature}` | `{receipt, signature, message}` |
| `POST /v1/phone/changes/{id}/cancel` | `{}` | `{}` |

A recovery that waits is a change here, under the recovery's ID, and `cancel` is refused for it. Errors have the
form of the approver devices, `{"error": "…", "code": "…"}`. A link whose phone was removed since reads `ended`, with
`phone_removed`. Keys, nonces and signatures are base64. Secrets,
commitments, challenges in texts and hashes are lowercase hex. An ID of a link is unguessable, and its state holds
nothing secret, so reading it needs no signature.

### What is stored

The file `crates/broker/postgres/standalone/0002_phones.sql`, applied in the deployment's schema by
`prepare-database` and by `start-over`. It raises the version of the layout to 2.

- `approver_devices`: `app_id` and `passkey_id` may be missing, both or neither. A phone here has neither.
- `phone_keys`: for each phone its call key, who vouched for it (`administrator`, `phone`, `recovery`), and which
  phone, if one did.
- `recovery_keys`: the public key, which phone approved it, when, and when and why it ended. One is in use.
- `recoveries`: the new phone's label and keys, when it began, when it takes effect, how many phones were removed by
  then, and how it ended. One waits.

The service's role may not delete from any of them. The links and the changes that wait are in memory only.

### What is audited

| Entry | When | Holds |
|---|---|---|
| `phone_link_begun` | Before a QR code is given out | The ID, and what allows it: `administrator`, `phone`, `recovery` |
| `phone_link_ended` | A link ends without a phone | The ID and why |
| `approver_device_enrolled` | A phone is linked | As today, with the call key's fingerprint and who vouched, and no app and no passkey |
| `approver_device_removed` | A phone is removed | As today, and by which phone or recovery |
| `change_begun` | Before a change is shown | The ID, the kind, and the phone or the caller's user ID |
| `phone_decision` | A phone approved or refused a change | The phone, the change, the text and its signature |
| `change_ended` | A change is cancelled or runs out | The ID and why |
| `recovery_key_registered`, `recovery_key_ended` | As named | The fingerprint, and why it ended |
| `recovery_waiting`, `recovery_ended` | As named | The ID, the new keys' fingerprints, when it takes effect, how it ended |

Refusals on the socket and wrong secrets are counted, not written one by one. Hosted entries keep their form.

### Interfaces for the other parts

**The Mac app and its helper.** The control socket's requests above. The helper: serves only the genuine app,
shows the typed code in the second prompt, gives the app the text of the QR code but never a statement, and says
"linked" only when the service does. The app: makes, stores, checks and wipes the recovery key.

**The iPhone app.** Two P-256 keys in the secure chip for each warden. The approval key needs Face ID with the
present set of faces and no passcode instead, so a new face destroys it. The call key can be used after the first
unlock since the phone started, so that a push can fetch a request while the phone is locked. The app checks the
pinned key on each connection, and each signature of the receipt key before it shows or keeps anything. It shows
the service's text whole.

**Reaching the service.** It brings TCP to the phone listener without ending TLS, and adds or removes addresses.
A phone gets the present addresses in each answer of `now`. It may try any address, as the key decides.

**Agents.** The pairing code carries the address of the agent listener and the SHA-256 of its key. Adding an agent is
a new kind of change.

**Secrets.** The backend sets the fact `secret_store`. Its changes are new kinds.

### Not in a release until it is complete

The core's last task puts the mode into releases, perhaps before this part is done. So this part has a refusal of
its own: until its last task, a build without the `testkit` feature refuses `WARDEN_AGENT_LISTEN`,
`WARDEN_PHONE_LISTEN` and `WARDEN_SECRET_BACKEND` in this mode, and `link-phone`. Without those settings no phone
can be linked and no agent can connect.

### What does not change

- **The deployments of today:** no setting, no route, no answer, no migration. Their approver devices keep their
  messages. Entries in their audit logs keep their form.
- **The demo**, but for how it builds its state.

## The threat model

"Standalone mode" in `docs/threat-model.md` gains:

1. **Who the owner is:** a linked phone, by its approval key. What the call key can do without Face ID: read, and end
   access.
2. **The first link**, with the table of attacks above and the false Mac app.
3. **The pinned listener**, and what a program that takes the port can do. It replaces the core's "nothing listens".
4. **The control socket** can now begin changes and read the lists. It cannot end access. What a program running as the
   owner, or whoever sits at the unlocked Mac, learns from it: what every agent asked for and has.
5. **The recovery key:** where each half is, the 24 hours, a refusal, and
   [what it leaves open](#what-it-leaves-open).
6. **Later phones** and removing them. One stolen phone that can be unlocked with the owner's face is the owner.
7. **Denial of service:** a program on the Mac can hold a port, end a link by using its QR code, and use up the
   changes of the control socket. None gives access, and none keeps a linked phone from ending access.
8. **The lists are not signed.** They are as true as the service.

Also: `docs/standalone.md` (the listeners, linking, lists, recovery, the control channel), `docs/configuration.md`,
`docs/approver-devices.md` (a pointer), a new `docs/phone-protocol.md` (every message and route here, with test
vectors), `docs/agent-usage.md` and `docs/agent-protocol.md` (the pinned key), `docs/interfaces.md`,
`docs/assurance-case.md`, `docs/security-assessment.md` with its date, and `CHANGELOG.md`.

## Decisions

**For the owner:**

- **Should the second system prompt repeat the code that was typed?** Recommended: yes. It is what lets the owner
  notice a false Mac app. The cost is that the Mac shows the code for a moment, which the overall design avoided. The
  code is worthless by then: it was typed, and it fits one phone only.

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
- Requests for a release or for trusting an app are refused at once in this mode.
- The lists are not signed.
- This part has its own refusal in releases until it is complete.

Assumptions, not tried: that the system's prompt can show the typed code, that the secure chip's signature fits the
signed-call form without a change, and that Tailscale and the home network carry a long wait of 30 seconds.

## Left to the builder

- The exact sentences, within the rule that what an agent or a phone wrote stands in a field of its own.
- The line that describes a grant or a rule in a list, if every value goes through `approver::display::plain`.
- The split of files, within the plan's limits on their size.
