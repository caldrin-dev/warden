# Standalone mode: secrets from the owner's 1Password

Bead: `warden-t6ea.11`. Status: design, revised after two rounds of review. The owner answered its
[eight open decisions](#decisions) on 2027-01-01, and the text follows the answers.

This is the third part of the [first-time setup design](2026-12-31-first-time-setup-design.md), "the overall
design" below. It builds on the [core](2026-12-31-standalone-core-design.md) and on
[the phone as the owner](2026-12-31-phone-owner-design.md), "the phone part", and follows the rules both wrote
for it. The [plan](../plans/2026-12-31-secrets.md) says how it is built.

## Intent

In standalone mode warden hands out secrets from the owner's own 1Password, from one vault made for it. This part
builds the reading, and lets the owner change what warden can hand out while it runs, with a phone as the only
authority.

Two things shape it. Agents run on the same computer as the owner's own user, so each step is designed from the
attack: **a program running as the owner that wants the token, another vault, or an entry that the owner did not
choose.** And a personal 1Password account allows 1,000 requests a day, so each request has to be worth it.

## Goals

1. The owner links one 1Password vault. The service checks for itself that the token reaches that vault and no other.
2. An agent's call gets the secret as it is in 1Password at that moment, or is refused. No secret is cached.
3. The owner adds, changes and removes what warden can hand out without a restart, and an honest service changes nothing
   without a linked phone's signature over exactly that change.
4. No agent can spend the account's day or hour alone. At a limit warden refuses and says why.
5. The service never puts the token in a log, an argument, an environment or a file that the owner's user can read.
6. 1Password's closed code runs where it cannot read the service's keys or enter its database as the service.
7. Each sentence that the app shows about what warden can and cannot do is true, and says what was not checked.
8. The deployments of today do not change, and above all not how their catalog digest is pinned.

## Non-goals

- The Mac app's screens, and its guidance to install 1Password's tool. What that part owes is under
  [Interfaces](#interfaces-for-the-other-parts).
- The recovery key. This part only guarantees that the service and the warden vault
  [never need it](#the-recovery-key-stays-out).
- The iPhone app, reaching the service, and pairing agents.
- Other secret stores. `local` stays as the phone part left it, without changes from a phone.
- GitHub Apps, releases, SSH relay targets, the issuer and the cloud providers. An item with one of their tags is
  named as not usable yet.
- Writing to 1Password. The service never does.
- Making the reader's macOS user, and signing, notarizing and installing the reader, which the Mac app's part does.

## Anti-goals

- **No path that takes a token typed or pasted by hand.** The overall design rules it out.
- **No second service account to get more requests.** 1Password's terms forbid getting around its limits.
- **No cache of a secret,** however short, and no "last known value" when 1Password does not answer.
- **No statement to the owner that warden did not check,** such as "the token can only read". What the app is doing may be
  said, as that and not as a result: "Warden is asking 1Password for a token that is limited to reading this one vault".
- **No release in which the reader runs as the service's user,** not even behind a setting.

## What exists today

| What | Where | Used here |
|---|---|---|
| `SecretBackend`, the trait of every store | `crates/broker/src/policy/mod.rs` | A third implementation |
| 1Password through Connect, with its pinned catalog | `policy/onepassword.rs`, `policy/onepassword/catalog.rs` | Unchanged. Its list of public fields for each kind is reused |
| The validators of an item | `policy/onepassword/items.rs`, `policy/release_signing.rs` (`parse_tagger`) | Reused, as `policy/local.rs` does |
| The pin of the hosted catalog: `WARDEN_CATALOG_REVISION` and `broker_identity.catalog`, changed offline by `stage-catalog` | `policy/onepassword/catalog/edit.rs`, `main/startup.rs` | Not used and not changed |
| Ending what names a removed entry | `requests/removed_secret.rs` (`what_names`, `end_access_to`) | Reused in a running service |
| Each use compares the grant's destination with today's policy | `api/proxy_call.rs`, `api/commit_signing.rs`, `upstream/` | Unchanged. It does not notice that another item has the name, so a change [ends access itself](#what-happens-to-access) |
| Opening files safely | `policy/local/files.rs` | For the token |
| Who can have put a socket into a directory | The core's `store/standalone/directory.rs` | For the reader's socket |
| The control socket, `/v1/begin/…`, the state directory, the mark | The core | The ways in, and the place of the token |
| Changes that a phone signs | The phone part: `Changes`, `ChangeKind`, the three signed texts | Three new kinds |

Facts that the [prototype](../../design/standalone-prototypes/onepassword.md) measured, and that this design rests on:
a read by IDs costs 1 request in a client that stays open, and the first use of a vault 1 more. Listing the vault's
items then costs 0 and is fresh. Listing vaults costs 1. A read that failed because the vault was gone cost 2. A value is not
cached. The access of a service account cannot be changed after it is made. Revoking and rotating happen only on
1Password's website.

## Approaches

### Where 1Password's SDK runs

There is no official Rust library. The SDK is a closed core, compiled to WebAssembly, that a small host program loads. So
the question is which process runs code that warden's authors cannot read, next to what.

| | A Go helper with a system user of its own | The core inside the service | The tool that the user installed |
|---|---|---|---|
| **What the core can reach if it is taken over** | The token and the secrets being read | All of it: the receipt key, the listener's key, the database, every session | The token and one secret |
| **Entitlement** | `allow-unsigned-executable-memory` on the helper alone | The same on the service, or an interpreter that was never tried with a token | None of ours |
| **Supply chain** | The Go toolchain and about ten Go modules, in a program of its own. 1Password's documented functions | About 104 crates more in the service, to pass `cargo deny` and the 3-day rule at each update. An undocumented interface, and the service has to call itself the Go SDK | 1Password's own binary. A Homebrew copy can be replaced by the owner's user |
| **Can the owner's user change it** | No, root owns it | No | Yes |
| **Token on the way** | A socket that only the service can open | Memory | An environment variable of a process, for each read |
| **A crash** | The next question starts another. Nothing else stops | Takes the service down | One read fails |
| **An ordinary day** | About 202 requests | About 202 | 403 |
| **SDK update** | One version in `go.mod` | A new core file by hand, with an interface that may have changed | The user's own updates |
| **What it costs** | One more system user and daemon | Nothing to install | Nothing to install |

**Chosen: the Go helper, with a system user of its own.** The separate user is what makes the difference. A helper
that ran as the service's user could open `receipt.key`, `listener.key` and the token. PostgreSQL knows the service by its
system user alone, so such a helper could also log in as the service and add a phone of its own. That form is no option
here: [the service refuses it](#what-the-service-checks-about-the-reader).

**What the helper does not give.** Taken over, it has the token, so it can read the whole warden vault and send it
away. It can give the service false values, and false items when the owner changes the catalog, which the phone shows.

The tool is out: the overall design excludes it, and it costs twice the requests. The overall design did not
settle the rest. It is a security trade-off, and [the owner chose the helper](#decisions).

### Where the approved catalog lives

The **catalog** is the list of entries that warden may hand out: for each, the item and field it comes from and its rules.

| | For | Against |
|---|---|---|
| **A row in the database with the phone's signature, and its number and digest in a file of the service's** (chosen) | One transaction applies it. Each start checks the signature, and the file refuses an older list that was put back into the database | A service that was taken over can write all of it, and can add a phone of its own and sign |
| A file of root's, written by the Mac app's helper after it checked the phone's signature | The service cannot write it | Every change needs the helper, which exists on a Mac only. It protects little: the same service holds the token and can read the whole vault |
| A digest in the configuration, as hosted | Outside the service | A change needs the administrator and a restart, which this part exists to remove |

**So nothing outside the service pins the list.** The overall design asked for a place that the service cannot write, and for
plain words if there is none. There is none, and [the owner is told](#what-the-app-can-truthfully-say). The owner
[accepted it for this first version](#decisions), open to being looked at again.

The hosted tables `warden_catalog.*` stay empty in this mode. The service keeps only `SELECT` on them, so nothing about
hosted pinning moves, not even a grant.

### Who says what the new entry is

- **The caller sends the policy, the phone approves it.** Any program on the computer could then write text and values for
  the owner to approve.
- **The caller only asks warden to look at the vault** (chosen). The service reads the vault itself, compares it with the
  catalog and proposes the difference. A program on the computer can start that and nothing else: it cannot name an
  item, a field or a word of the text. What is in the vault was written through the owner's 1Password.

### Who may offer a token

- **Anyone who may use the control socket.** A program running as the owner could then hold the one place for such a change
  with a token of its own, again and again, and so keep the owner from renewing a token that ends.
- **Root alone** (chosen). On a Mac the app gives the token to its root helper, which passes it on. On Linux the command
  runs as root. A program of the owner's user can then neither begin such a change, nor cancel one, nor use up its places. No
  administrator's prompt is added: the phone is the authority.

### How the owner knows that the vault is theirs

A program that gets past that, by a `sudo` that asks nothing or by deceiving the helper, can offer a token of its own, for a
vault in another account with the same name. The harm is real: the SSH authority key and the signing key in that vault are
then the attacker's, and the owner would install them on servers.

- **Show the vault's name and ID on the phone.** The name can be copied and 1Password's app does not show the ID.
- **Random words from warden, seen in the owner's own 1Password** (chosen). The service makes three words for this
  link. The Mac app writes an item with them as its title into the vault. The service checks that the token's vault has it,
  and the owner looks for it in 1Password on the phone. An attacker's vault can hold the words, but the owner's
  1Password does not show that vault.

**This raises the bar. It is not proof that the vault is the owner's.** It fails against a program that can already use the
owner's 1Password, through an approved session of its command-line tool: that program can write the item with the words
into the owner's real vault while the token belongs to another. And it fails if the owner approves without looking.

It costs the owner one look at another app, once. [The owner said yes to that](#decisions).

## Design

### The reader

`warden-1password-reader` is a Go program in `reader/`, built without cgo from 1Password's Go SDK. It answers four
questions, and has no other feature: no file, no argument, no setting, no log.

**One connection, one reader, one token.** The reader speaks over its standard input and output, which are a connection of a
Unix socket. The system listens on that socket and starts a reader for each connection: `launchd` with
`inetdCompatibility` and `Wait` off, or `systemd` with `Accept=yes`. So a token that is only offered never shares a process
with the linked one, and the service needs no right to start or stop a process of another user. It ends a reader by closing
the connection. The reader ends at once at the end of its input, also while a question is under way. **That holds for an
honest reader.** One that was taken over can live on with its token, and the next reader has the same user. So a new token does not
get rid of it: ending every process of that user does, or a restart of the computer.

Apple's manual says that new projects should avoid `inetdCompatibility`, and it was not tried here, so
[a trial comes first](#to-be-tried-before-building). If it fails, a small loop in the reader listens itself and starts one
child for each connection. That changes more than the program. Root then makes a directory for this socket alone, which the reader's
user can write to, the service gets to the socket by a group, and checks 1 and 2 below expect the reader's user in that directory and
at the other end. This design and the plan are corrected for it before Task 1.

**What is shared between the two users is that socket and nothing else:**

| | Owner and mode | Who can do what |
|---|---|---|
| The reader program and its job or unit | root, `0755` and `0644` | Only root changes them |
| The directory of the socket, and all above it | root, `0755` | Only root can put a socket there |
| The socket | The service's user, `0600` | Only the service and root can connect. The kernel enforces it |
| The service's state directory | The service's user, `0700` (the core) | The reader's user cannot enter |
| PostgreSQL's and the control socket's directories | `0750` (the core) | The reader's user is in neither group, and `pg_ident.conf` does not name it |

**The first thing the reader does,** before it reads a byte: send standard error to nothing, empty its environment, which
also turns off every proxy setting, and forbid core dumps. With an argument it ends. It keeps the token in memory. Go
cannot promise to wipe it: that is stated, not solved.

#### What confines it, and who builds what

- **On a Mac:** a system user of its own, made by the installer field by field like the other two, in no
  group but its own and those that macOS gives to every user. That alone keeps it from the service's keys, state and
  database. A sandbox profile that refuses writes, other programs and the users' folders would add that it cannot read what every user of the Mac can read. Apple calls that tool deprecated, so the
  design does not rest on it: the Mac app's part may add it if it works.
- **On Linux, and for a technical user:** the same separation, by two unit files that warden ships
  (`warden-reader.socket`, `warden-reader@.service`) with a user of its own. They add what systemd offers: a read-only
  system, no home directories, no new privileges. The service checks the same things, and without them it does not use the reader.
- **This part** builds the reader, the protocol, the service's checks, the two unit files and the guide. **The Mac app's part**
  makes the user, the job and the socket, and is [bound to it](../plans/2026-12-31-first-time-setup.md#what-earlier-parts-require-of-the-mac-app).

#### What the service checks about the reader

Root says in the service's settings where the socket is and which user the reader has. At each connection the service checks,
**before it sends the token:**

1. The directory of the socket and every one above it belong to root and nobody else can write to them, by the check that
   the core makes for the database's directory.
2. The other end was set up by root, by the user ID that the kernel gives.
3. The reader's first line says its protocol, its user and its groups. The protocol is the service's. The user is the one
   in the settings. **The user is not root's, the service's or the database's, and no group is the service's primary group or
   that of the control socket's directory.** Settings that name such a user stop the start. The service's other groups do not
   count: macOS puts every user into 12, 61, 100 and 701.

Otherwise the token is not sent, and the state is `reader_failed`. **A released build has no way to turn this off.** Only a
build with the `testkit` feature, which no release is, accepts a reader of its own user. The functions that decide take that as
a value, so the tests run them with a release's values too.

What a reader says of itself guards against a wrong installation. It is not evidence against a reader that lies: that
it cannot reach the keys is the kernel's doing, by the table above.

#### The protocol

Version 1. Each message is one JSON object in UTF-8 on one line that ends with a line feed. A line has at most 1 MiB, the
line feed included, both ways. Nobody sends a second question before the answer to the first. Fields are exactly those
here: an unknown, missing or repeated one is an error of the protocol. What has no value is left out, never `null`. Times are
Unix seconds.

The reader speaks first, the service sends the token, and then come questions. `id` starts at 1 and goes up by 1:

```text
reader   {"reader":{"protocol":1,"version":"0.48.0","sdk":"0.5.0","uid":453,"gids":[453,12,61,100,701]}}
service  {"token":"ops_…"}
reader   {"ready":{}}

service  {"id":1,"vaults":{}}
reader   {"id":1,"vaults":[{"id":"vaultone","title":"Warden","created_at":1798725720}]}

service  {"id":2,"items":{"vault":"vaultone"}}
reader   {"id":2,"items":[{"id":"itemapi","title":"home-api","tags":["warden:api-secret"],"updated_at":1798725800}]}

service  {"id":3,"item":{"vault":"vaultone","item":"itemapi","labels":["methods","path_prefix"]}}
reader   {"id":3,"item":{"id":"itemapi","vault":"vaultone","title":"home-api","tags":["warden:api-secret"],
          "updated_at":1798725800,"websites":["https://api.example.com"],"fields":[
          {"id":"credential","label":"credential","type":"Concealed","filled":true},
          {"id":"f1","label":"methods","type":"Text","filled":true,"value":"GET"}]}}

service  {"id":4,"value":{"vault":"vaultone","item":"itemapi","field":"credential"}}
reader   {"id":4,"value":{"vault":"vaultone","item":"itemapi","tags":["warden:api-secret"],"type":"Concealed","value":"…"}}
```

The long line above is broken for reading only. `<…>` and `…` stand for what is left out here, never for what is sent.

- `items` lists active items with a tag that starts with `warden:` or a title that starts with `Warden check: `. Others never
  leave the reader.
- `item` is for building the catalog. `websites` are the URLs in 1Password's order. `type` is the SDK's own word, such as `Text`,
  `Concealed`, `SshKey`, `Url` or `Menu`. `filled` says whether the value is not empty. `value` is there only for a filled
  field of type `Text`, `Url` or `Menu` whose label was asked for. `public_key`, beside `fields`, is there only if the item has
  a field of type `SshKey`, and is the public half that 1Password states. So **building the catalog never brings a
  secret into the service.**
- `value` is for a use. The reader gets the whole item, which costs the same 1 request as one field, and passes on the one
  field that was asked.

An error takes the place of the answer, `{"id":4,"error":"no_field"}`. In place of `ready` it has no `id`, and the reader
then ends:

| `error` | When | For |
|---|---|---|
| `limit` | The SDK's `RateLimitExceededError` | `ready` and every question |
| `auth` | The SDK's `AuthExpiredError` | `ready` and every question |
| `no_tag` | The item has no tag that starts with `warden:` | `item`, `value` |
| `no_field` | The item has no field with this ID | `value` |
| `too_big` | The answer would be over 1 MiB | `items`, `item`, `value` |
| `other` | Every other error of the SDK, which has no type for it | `ready` and every question |

**An error is one of these words and nothing more.** The SDK's messages can quote names, so the reader drops them. What breaks
the protocol (no JSON, an unknown question, a line over the limit, an `id` out of turn) is not answered: whoever
notices closes the connection, and the service counts it as a failure of the reader.

**Never sent back:** the token, a field that was not asked for, the value of a secret field in answer to `item`. **Never
logged, by either side:** any line, the token, a value, a title. The service logs the error's word, and which check failed.

**Its life.** One connection for the linked vault, opened at the first need, and one more while a new token waits for a
phone. If the reader closes it, breaks the protocol, or takes more than 20 seconds (30 until `ready`), the service closes it,
the question fails, and the next need opens another, after 1 second, then 2, up to 60. A good answer sets the pause back. One
question is under way and at most 32 wait. More are refused.

**Updates.** The SDK's version is one line in `reader/go.mod`, changed by a pull request like any dependency.
1Password's terms ask for the current versions, so Dependabot watches it.

#### How it is built and checked

`scripts/build-reader.sh` is the one way to build it: for a person, for CI and later for the Mac app's release. It pins the Go
version, and the Go command checks that toolchain and every module against Go's public checksum database and `go.sum`.

`cargo deny` and the crate-age rule see Rust only. What takes their place, and what does not:

| For Rust | For the reader |
|---|---|
| Advisories | `govulncheck`, in each pull request and each night. It sees the Go modules, **not 1Password's closed core** |
| Licences | A test holds the allowed ones, and compares each notice with the module's own licence file |
| Crates at least 3 days old | A check of `go.sum`, by the time that Go's proxy gives. **That is the time of the commit, which its author sets:** a backdated release passes. Dependabot waits 3 days as well. The Go version itself is checked by hand |
| Sources | Only Go's proxy and checksum database |
| CodeQL | The language `go` is added |

**No release of this part carries the reader.** Until the Mac app's part, a technical user builds it from the source of the
release's tag. That is acceptable because nobody is then given a program that warden did not attest. A test
holds the other half: whatever the release workflow packs has an attestation of its own and is in the draft's list. The Mac
app's part adds the reader to that workflow in the same way, and only after
[1Password's answer](#1passwords-terms-read-against-this-design).

### Linking the vault

What the Mac app does before is its own part's design: it makes the vault, the SSH authority key and the signing key in it,
and the service account, all through the owner's 1Password session with their approval. The rights are fixed:

```text
op service-account create <name> --vault <vault>:read_items [--expires-in <duration>] --raw
```

One vault, `read_items` only, never `--can-create-vaults`.

**The owner chooses when the token ends,** each time one is made, a renewal too. The app asks, and passes the answer to
`--expires-in`. 1Password's tool has no list to choose from: it
[takes](https://developer.1password.com/docs/cli/reference/management-commands/service-account/) a number of seconds, minutes,
hours, days or weeks, or no such flag. Its documents name no longest time, and do not say in words that a token made without the
flag never ends. [A trial](#to-be-tried-before-building) shows both. The app offers what 1Password takes, no end among it, and
refuses no choice. Which lengths it lists is for its screens. It says what the choice means:

| Choice | What the app says |
|---|---|
| An end | "This token stops working on `<date>`. Warden then hands out nothing until you give it a new one. Warden reminds you from `<date>`. A copy of the token, such as one in a backup, stops working that day too" |
| No end | "This token works until you remove its service account on 1Password's website. So does every copy of it, such as one in a backup. There is no end for warden to remind you of" |

**The reminder follows the end that was chosen.** It begins 30 days before it. If fewer than 120 days were left when the phone
approved the token, it begins when a quarter of that time is left: for a token of a week, a little under two days before. Without an
end there is no reminder.

**The owner's user runs that tool,** through the Mac app or a shell, and neither has any authority. So the service trusts nothing
from that step. It gets a token, and finds out by itself what the token reaches. That the vault is the owner's rests on
the words and the phone.

1. **Hand over.** What the tool printed goes to `POST /v1/begin/link_store`, with the time at which the token
   ends, if it does. **Only root may call it:** the Mac app's helper, or `op … --raw | sudo warden-server standalone link-store`. That
   command refuses to read from a terminal. None of them writes the token anywhere. Each wipes its copy when the answer comes.
2. **Check.** The service takes a place among root's changes, opens a reader with the token and lists the
   vaults. Exactly one: go on. None, or more than one: refused, with `no_vault` or `more_vaults`, and the token is
   forgotten. The answer never says which other vaults there are.
3. **Words.** The answer has the title `Warden check: river maple stone`. The app makes an item with that title in the vault,
   within the same approval of 1Password.
4. **The phone** shows the change once the service found that item through the token:

   ```text
   Link warden to a 1Password vault.
   Begun from the computer that runs warden.
   Open 1Password on this phone and look for an item named
     Warden check: river maple stone
   It must be in the vault that warden is to read. If it is not there, cancel this.
   Finding it does not help if a program on the computer can already use your 1Password.
   Warden can then read everything in this vault. It hands out nothing until you approve it here.
   Warden checked that the token reaches no other vault now. It cannot check that the token only reads,
   that it cannot make vaults, or that it reaches no 1Password Environment.
   The token ends 2027-12-31, as the computer says.
   The vault was made 2026-12-31 14:02 UTC.
   Name of the vault, as written in 1Password by whoever made it: Warden
   ```

   The name comes last, on a line whose label says whose words it is, through `approver::display::plain` and cut to 64
   characters. So nothing in it can pass for a sentence of warden's or stand before the instruction. If warden is linked
   already, the text begins with "This replaces the vault that warden reads now. Everything that warden can hand out from it ends."

   If the computer gave no end, the line about it is "The computer gives no end for the token. Without one it works until its
   service account is removed on 1Password's website."

5. **Approved.** The token is stored and the catalog starts at its next number with no entries. Cancelled or after
   10 minutes: the token is forgotten and its reader ends.

The app can delete the item with the words afterwards.

**The token on disk.** `<WARDEN_STATE_DIR>/<deployment id>/token-<change id>`, mode `0600`, of the service's user, in
a directory of mode `0700`, written as the core writes a key. It is not encrypted. **This departs from
1Password's advice:** its page on [getting started](https://developer.1password.com/docs/service-accounts/get-started/) says to
treat the token like a password and not to store it in plaintext.

| Against | The plain file |
|---|---|
| A program of the owner's user, and the reader | Protects: another user's directory |
| The Mac when it is off or stolen | Protects only if FileVault is on |
| A backup, a disk image, a copy of the disk | **Does not protect.** Whoever reads the copy has a token that works until it ends or is removed. That includes the owner's own backups, unless they leave the directory out |
| Root, and a service that was taken over | Does not protect. No form of storage on this Mac does |

A key in a file would lie beside what it encrypts, and add close to nothing. **The owner [decided](#decisions):** this part builds
the plain file. Before the Mac app is released, its part
[tries two stronger ways](../plans/2026-12-31-first-time-setup.md#what-earlier-parts-require-of-the-mac-app), the system keychain and
a key in the Mac's Secure Enclave, and keeps the strongest that works unattended: from the service's launch daemon, after a
restart, with the Mac locked and nobody logged in.

Neither was tried. What is known, from
[Apple's note on the keychains](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains), and what the trial
must establish:

| Against | The system keychain | A token wrapped with a key in the Secure Enclave |
|---|---|---|
| A program of the owner's user, and the reader | **To be tried.** Every user can read the keychain's file. The token in it is encrypted, and an access list on the item says which program gets it. Whether the service's user, which is not root, can be the only one, and what an administrator who approves a prompt can take out | As the plain file: what is stored stays in the service's directory |
| The Mac when it is off or stolen | Little, if anything, over the plain file: macOS opens this keychain by itself, so what opens it is on the same disk | A disk that is read without its Mac: protects. A Mac that is started: no, as the key needs nobody present |
| A backup, a disk image, a copy of the disk | Protects only a copy that lacks what opens the keychain. Apple asks backup programs to save `/var/db/SystemKeys`, which a keychain may need, so a full copy may have both. **To be tried:** whether such a copy gives the token on another Mac | Protects: the key cannot be copied off this Mac |
| Root, and a service that was taken over | Does not protect | Does not protect |
| **Does it work unattended** | Apple names it as the keychain for a launch daemon. **To be tried** with the service's own user | **Doubtful, to be tried.** Apple says that a Secure Enclave key kept as a keychain item needs the data protection keychain, which a daemon cannot use. What is left is a key that the service keeps itself in the form that CryptoKit gives it, which only this Mac's chip can use |

The login keychain is not in the table: it opens when its user logs in, and the service's user never does. The system keychain is the
least that the owner asked for. If neither way works, or the keychain turns out to protect less than the file, the file stays and the
result goes to the owner before the release. On Linux the plain file stays.

A row names the file, so the file is written first and the row in the transaction of the approval. A file that no row names is
deleted after each change and at the next start, if that start finds nothing wrong with the rows.

**Replacing the token.** `POST /v1/begin/replace_token`, for root alone too, takes a new token for **the same vault**. The
service lists the vaults with it and refuses anything but exactly the linked vault, so no words are needed. The phone
approves, as for anything that the service will hold. The catalog and all access stay. The text:

```text
Give warden a new 1Password token for the vault that it reads now.
Begun from the computer that runs warden.
Approve only if you have just asked for this on the computer. Whoever made the token can use it too.
What warden can hand out stays as it is.
The new token ends 2028-12-30, as the computer says.
The old token may still work. Once this is done, and not before, remove the old service account on 1Password's website,
under Developer, Service accounts. The computer shows the names of both.
```

Without an end, its line is "The computer gives no end for the new token. Without one it works until its service account is removed
on 1Password's website."

The Mac app makes a new service account for this, **for the vault that it noted when it made the vault, or that the owner picks by
name from 1Password's own list.** It never takes the vault from the service: one that was taken over could name another vault of the
owner's, and its own check would then pass. **Rotating a token on the website is not a way that this mode offers:**
the website shows the new token, which then reaches warden only by hand, through a clipboard that every program of the owner
can read. Old and new token would also belong to one service account, and removing the old one would end both. Warden cannot
tell such a token from another, so the guide and the app do not lead there. Warden cannot rotate by itself: no call of the
SDK does it.

Only one of `link_store` and `replace_token` waits at a time. **They are root's changes:** counted and placed apart from those
of the socket's users and of phones, by the core's rule 4, and only root or a phone cancels one. So a program of the owner's user
can neither block a renewal nor begin one.

**Starting over** deletes the directory with the token at the next start, by the core's rules, and the service then knows no
vault. The token itself still works at 1Password. `start-over` and the app say so and where to remove it.

### The catalog

One document, in JSON with sorted keys and no spaces, here spread out. One entry of each kind:

```json
{"entries": {
   "itemapi": {
     "kind": "warden:api-secret", "name": "home-api",
     "policy": {"methods": "GET", "origin": "https://api.example.com", "path_prefix": "/v1/"},
     "slots": {"credential": ["credential", "Concealed"]}},
   "itemca": {
     "kind": "warden:ssh-ca", "name": "",
     "policy": {"public_key": "ssh-ed25519 AAAA…"},
     "slots": {"private_key": ["private_key", "SshKey"]}},
   "itemkey": {
     "kind": "warden:commit-signing", "name": "",
     "policy": {"public_key": "ssh-ed25519 AAAA…", "tagger_email": "owner@example.com", "tagger_name": "Owner"},
     "slots": {"private_key": ["private_key", "SshKey"]}},
   "itemweb": {
     "kind": "warden:ssh-target", "name": "web-01",
     "policy": {"address": "192.0.2.10", "host_keys": "ssh-ed25519 AAAA…", "mode": "cert", "users": "deploy"},
     "slots": {}}},
 "vault": "vaultone"}
```

- **By ID.** The item and the field are found by 1Password's IDs, never by name. `name` is the item's title when the phone
  approved it, and is what agents ask for. Renaming or moving fields in 1Password does not redirect an entry.
- **Kinds:** `warden:api-secret`, `warden:ssh-target` with `mode` `cert`, `warden:ssh-ca`, `warden:commit-signing`. Tags
  and fields are those of [today's items](../../1password-items.md). An item with more than one `warden:` tag is refused.
- **For `warden:ssh-ca` and `warden:commit-signing` the policy also has `public_key`,** as `ssh-ed25519` and its base64,
  without a comment. `name` is empty, as nobody asks for them by name. A phone approves which key it is, not only where it
  is. A replaced key needs a new approval.
- **Each name once.** No two entries have one kind and one name, there is at most one of each of the two keys, and they are not
  the same key. This is a rule of the document itself: it holds for each proposal, each approval and each start, whatever the vault
  has. Two entries of one name would let an old rule give the new item's secret.
- **An API secret's value can change freely,** as today: the owner rotates it in 1Password and nothing is asked. The
  catalog says where the value is, not what it is.
- At most 100 entries and 256 KiB.

The **digest** is the SHA-256 of the document's bytes. Each approved document has a **number**, one higher than the highest
that the database or the [file `seen-secrets`](#what-the-service-checks-at-each-start) has.

### Changing it while warden runs

`POST /v1/begin/update_entries` with `{}`, from anyone on the socket or from a phone. So an owner who added an item in
1Password on the phone needs no computer.

1. The service lists the vault's items (0 requests) and reads each `warden:` item whose `updated_at` it has not seen (1
   each). What it read, without secrets, stays in memory until the item changes. An item that cannot be read (`too_big` or
   `other`) does not stop the rest: it is skipped, remembered in the same way, and asked again only after an hour, then
   after 2, doubling up to a day. So asking again costs nothing for an item that was read and at most five questions in a day for one
   that was not, and a program that asks all day cannot spend the account's day.
2. It builds the new document and compares. An item that is gone, archived or without its tag is **removed**. One with another
   name, policy, field or public key is **changed**.
3. An item that cannot be used is **skipped**, with its ID and a reason: `name`, `duplicate`, `field`, `no_secret`, `kind`,
   `unreadable`, `too_long` (its text alone is over the phone's 16 KiB). If it is in the catalog, the approved entry stays as it is,
   **and keeps its name**: another item of that name is skipped as `duplicate`.
4. At most 20 differences go into one change, and the answer's `more` says that others are left. First the removals, then the
   rest, each in the order of item IDs. A difference that needs a name or a key's place which another entry still holds waits for
   that one. If names go round in a circle, as when two items swap them, the entry with the lowest ID is taken out first
   and comes back under its new name, in the same change if there is room.
5. Nothing to do: `nothing_changed`, and no change begins.

The phone shows each entry whole. **What comes from the vault is always the end of a line, after a label of warden's,** and goes
through `plain`. No sentence of warden's has a name or a value inside:

```text
Change what warden can hand out.
Begun from the computer that runs warden.
What stands after a colon below was written in your 1Password vault.
Access that agents have to any name below ends now, unless it says that access stays. A certificate already given works
until it ends.

Add an API secret
  Name: home-api
  Sent to: https://api.example.com
  Paths below: /v1/
  Methods: GET
  Sent as: Authorization, "Bearer …"

Change an SSH target
  Name: web-01
  Address: 192.0.2.10:22
  Address until now: 192.0.2.9:22
  Users: deploy
  Host keys: SHA256:…

Change an API secret
  Name: build-api
  Its secret is now another field of the item.

Change an API secret
  Name: status-api
  What agents see of it in lists: hidden
  What agents see of it in lists until now: full
  Access to it stays.

Remove an API secret
  Name: old-api

1 item was skipped: the computer shows which.
```

**Every part of an entry that differs has a line,** the secret's field too, as the phone signs the whole document. The text
warns where a permission is wide: every method, every path, `root` as a user, a certificate authority of its own. It
refuses nothing for being unwise.

**Applied in one transaction,** in the order of the phone part: the phone's decision in the audit log, then what
follows. Uses that read the catalog in memory wait from before the transaction until the new one is in place. The transaction
takes the write lock, checks that the present number and digest are those the change was made from,
[ends access](#what-happens-to-access), stores the new document and deletes the one before. If the log takes no entry,
nothing happens. After the commit, **first** the sessions and calls of ended grants are cut, **then** the new catalog takes its place.
So no call that was allowed under the old one **uses** a secret of the new. One that was still preparing may read it and cannot use it.
A call through the proxy finds its grant ended, as today's code looks at the grant again right before it sends. A signature is refused
because the key is not the one that its grant was given for. A signature whose key was read before the change may still be given out. Then the agents that waited are told, and the mark and
the file `seen-secrets` move. Until both have, the change reads `not_yet_certain`.

If the process dies before the commit, nothing changed. After it, the next start loads the new one.

**To stop access at once,** the owner revokes the grant or removes the rule on the phone, as always. That needs neither
1Password nor the log. Changing the catalog is not the emergency brake, and the app should not present it as one.

### The signed texts

The phone part's three texts are used as they are. The subject's values, one on each line:

| Kind | Values |
|---|---|
| `link_store` | The number, the digest before or `none`, the new digest, the vault's ID, the SHA-256 of the token |
| `replace_token` | The vault's ID, the SHA-256 of the new token |
| `update_entries` | The number, the digest before, the new digest |

Each document is thus approved together with the one it replaces. The phone cancels these kinds and does not refuse them, as
it does for `remove_phone`: `refuse` is answered with `not_refusable`.

### What the service checks at each start

Beside the core's mark lies the file `seen-secrets`, of the same form and under the same rules: written new, synced and
renamed, and it only moves forward. It has the number and digest of the last catalog and the number and SHA-256 of the last token. The
mark refuses a database that went back as a whole. This file refuses one in which only these rows did.

Before agents are let in:

1. The document has the stored digest and keeps [its own rules](#the-catalog), and every entry passes the validators.
2. The signature of `warden-change-decision-v1`, rebuilt from the row, verifies with the approval key of a phone in
   `approver_devices`. A phone that was removed since still counts for what it approved.
3. **The document's number is not lower than the one in `seen-secrets`, and with the same number it has the same digest.** So
   a row that a phone signed once and that was replaced since is refused. A higher number is one whose commit was the last thing
   before a crash: it passes by its signature, and the file follows.
4. The same for the token's number and hash. The token's file is there and has that hash.
5. A missing `seen-secrets` passes only with the first document and the first token, or none of either. A damaged one never does.

If not, **agents are held, and phones are not.** The fact `secret_store` is false, and the status and the phone's `now` say
`not_approved` or `token_missing`. The owner can still end access, and mends it by linking the vault again. The service
does not end, because that would take away the phone's means to revoke. A file or a database that only fails to answer is tried again.

**What each phone remembers.** `now` gains `secrets` with the number and digest. The iPhone app keeps the highest number
it saw, with its digest. A lower number, or another digest for the same number, is shown: "Warden has an older list of what
it can hand out than this phone has seen. It may have been restored from a backup." **That is all it catches:** the case that the core
leaves open, a database and a state directory that were put back together. It does not catch a service that was taken over,
which can send any number, and it says nothing about a change that another phone approved.

### What happens to access

For every entry that is removed, added, or changed in anything but `list`, in the transaction of the change, by the name and, for a
renamed one, the old name too:

| What | What becomes of it |
|---|---|
| A waiting request that names it | Ends as denied by the owner, whose change it was. The agent's long poll answers |
| A live grant that names it | Revoked. Its sessions and calls are cut |
| A saved rule that names it | Deleted, with what it gave |
| An SSH certificate already issued | Works until its time is over, at most the approved window. The text says so. Its grant does not name the target, so it stays in the lists until then |
| A row that cannot be read, or anything else that `what_names` lists | The whole change is refused, `still_used`, and nothing is done |

Access is found by the entry's name alone, whatever its kind. So an API secret and an SSH target with one name lose their
access together, and the text says "any name below". That an added entry's name ends access too is a second lock on the
same door: nothing that was given for an earlier entry of this name survives.

Linking a vault ends the access to every name there is, whatever the old document says: it may be one that did not pass
the check at the start.

A changed entry ends access even if only the item behind the name changed. Today's comparison of destinations would
let an old rule give the new item's secret. Grants and rules for commit signing and for certificates do not name the key
item. A new signing key stops them at the next use, by today's comparison of the key. A new authority key is used for the next
certificate, and servers that trust only the old one refuse it.

### Reading a secret

The backend `ServiceAccount` implements `SecretBackend`. **All policy is answered from the approved catalog, for 0
requests.** That covers lists, offers, targets, whether a signing key exists and which, and who signs commits with it. 1Password
is asked only for a secret that is about to be used:

| Use | Requests |
|---|---|
| A call through the proxy | 1 |
| A commit signature | 1 |
| An SSH certificate | 1 |
| Approving a request, on a phone or by a rule, but for a certificate | 0 |

Each answer is checked against the entry: the vault's ID, the item's ID, the entry's tag still there and the only one of
warden's, the field there and of its type, the value's form, and for the two keys that the private half belongs to the approved
`public_key`. If one differs, the use is refused with "changed in 1Password since a phone approved it". So taking the
tag off an item in 1Password stops its use at once, without a phone.

Two methods are new in the trait, each with a default that is today's behaviour. `commit_signing_policy` and
`commit_signing_policy_compared` give the public half without the private one. Here they cost nothing.
Hosted code still derives them from the key.

### The budget

- **Counted by warden,** in the database, for each hour: what the linked token was used for in all, and by whom. It counts the
  measured costs before it asks: 1 for `vaults`, `item` and `value`, 0 for `items`, 1 more for a connection's first use of
  the vault, and 1 more for a `value` or an `item` that came back as `other`, as such a read was seen to cost 2. It cannot
  see what other service accounts of the same 1Password account use, and says so. The SDK has no call for what is left.
- **Whoever caused a request pays for all that it cost:** the first use, the failed read and the second try too. A read for
  which the code names nobody is charged to a share of its own, shown as `-`, which no agent can be called. So a
  forgotten place can be refused too early, and never spends the owner's part.
- **`WARDEN_1PASSWORD_DAILY_REQUESTS`,** 1,000 unless set, from 100 to 50,000, and **`WARDEN_1PASSWORD_HOURLY_REQUESTS`,** 1,000
  unless set, from 100 to 10,000: what 1Password
  [publishes](https://developer.1password.com/docs/service-accounts/rate-limits/) for the kind of account.
- **All agents together get 80 % of each,** 800. Once warden has sent that many, for whomever, no agent causes another.
  So warden keeps the rest of its own count for the owner: certificates they approve, changes, a new token. Another service
  account of the same 1Password account can still use it up.
- **One agent gets half of that,** 400, of the day and of the hour. An agent in a loop leaves the others the same amount
  again.
- **The windows never count too little.** The day is this hour and the 24 before it, and the hour is this one and the one before.
  1Password's own start at its first request, so warden's view is never the exact one, and 1Password's answer wins.
- **A token that is only offered is not counted.** It is mostly another account's, and only root can offer one.
- At its share or at the agents' limit, a call is refused before 1Password is asked: 429, "this agent has used its share of
  1Password requests for now". A certificate by a saved rule is refused in the same way, and no request is left waiting. The audit
  log has the first refusal, then one entry a minute with how many.
- **When 1Password says `limit` or `auth`,** warden asks nothing for 10 minutes, then lets one question through. If that one is refused
  too, the pause doubles, up to an hour. Every use is refused meanwhile. An approved new token ends the pause.
- **When 1Password gives no typed error,** repeated failures pause reads, **whatever the list of items says.** The list costs no
  request, so it may still answer at a limit. A read, `value` or `item`, has failed if it ends in `other`, its second try included.
  Only a read that succeeds ends such a row of failures, never an answer to `items`:
  - Three failures in a row of one item pause that item.
  - Three in a row, over two items or more, pause every read. So do three in a row in which the list failed too, and three
    failures of the reader. An item that the list no longer has does not count here: it is gone, and holds up nobody else.
  - The pause is 1 minute. Then one read is let through, and if it fails too, the pause doubles, up to an hour.
  - **An item that the list still has counts for all only until its own pause begins,** and again once a read of it has succeeded.
    In between, its reads neither use up the one that is let through nor make the pause for all longer. So a few broken items
    do not hold up the others for good: two of them pause every read for 15 minutes in all, however often an agent asks.

  **These pauses have to hold at the request limit too.** Nobody has seen which error the limit gives: the SDK has a type for it, and
  whether it arrives with that type is not known. The owner [decided](#decisions) against reaching the limit to find out. So warden stops
  asking whatever the error looks like. Without the type the owner reads that the limit may be the reason, not that it is.

- **Why not the time that 1Password names.** Its page shows HTTP 429 with "Please retry in 59 minutes" or "23 hours and 59
  minutes". The SDK's error has only a text, which the reader drops. Whether refused questions count is not documented: if they
  do, these are at most about 30 a day, or about 30 failed reads for each item in use if the limit has no type.

The owner sees on the phone and in the status: how many requests in the last 24 hours, of how many, and for each agent.

### When something fails

Nothing is ever answered from an earlier read. Each state is in the status and in `now`, and changes of it are in the audit log.

| What happened | What warden sees | What it does and says |
|---|---|---|
| No network, 1Password down, the vault deleted, or a token that ended or was revoked in a way the SDK has no type for | `other` for the item, and for the list | `not_answering`: "1Password does not answer for the warden vault. No network, a revoked token, a deleted vault and a reached request limit can look the same from here." |
| Reads fail again and again without a type, and the list still has the items. It may be the request limit | `other` for the item, three times in a row, while the list answers with it | `reads_failing`: "1Password lists the warden vault, but reading some or all of it fails and it does not say why. Its request limit may be reached. Warden asks again after a pause of up to an hour." It begins with a [pause](#the-budget) and outlasts it. A pause of one item holds it until a read of that item succeeds, or the list or the catalog no longer has the item. The pause for all holds it until any read succeeds. It ends when neither holds it any more, or with an approved new token |
| Token expired or revoked | `auth` | `token_refused`: "1Password refuses warden's token. Link a new one." |
| The SDK's session expired | `auth` or `other` from a connection that worked before | One new connection, and the question once more. If that fails too, as above |
| Item deleted, archived or moved to another vault | `other` for the item, while the list answers without it | That entry alone: "is no longer in the warden vault". The rest works |
| The item lost its tag or its field | `no_tag`, `no_field` | That entry alone: "changed in 1Password since a phone approved it" |
| Hourly or daily limit | `limit` | `limit_reached` |
| The reader cannot be used | One of its checks, no first answer, a broken protocol | `reader_failed`, with which check failed in the log |
| The token's time, as the computer said it | The clock | From [the start of the reminder](#linking-the-vault): the status, doctor and `now` say when. Nothing is refused by this date. Once it has passed, each text for a failure adds "The token's end has passed". For a token without an end none of this is said |

To tell a store that does not answer from an item that is gone, the service asks for the list, which costs 0. **An agent hears "secret backend
unavailable", as today, for all of these.** Only its own share has a text of its own. The owner's side has the reason:
`secrets.state`, and the sentences above in `warden-server standalone status` and in doctor. For `limit_reached` that sentence says
that it can last an hour or, at the daily limit, a day. The iPhone app has the same sentences for the states.

`secrets.state` is one of `none`, `ready`, `not_answering`, `reads_failing`, `token_refused`, `limit_reached`, `reader_failed`,
`not_approved` and `token_missing`. The service stays `running` in all of them.

### The recovery key stays out

The reader passes on only items with a `warden:` tag or the check title, `item` returns no value of a concealed field, and
`value` none of an item without the tag. No route, setting or file of this part takes a private recovery key. An owner who puts
one into the warden vault by hand gives it to the service's token: the app's text for the vault says that it must not go there.

### What the app can truthfully say

**The sentence "Warden can only read the warden vault" appears only after the service has checked that the token reaches exactly one
vault.** So [the owner decided](#decisions). The app makes the vault and the token itself, so the screens before that check say what is
being made: as what the app is doing, never as what was verified. If the check fails, the sentence does not appear.

| Step | True | Not to be said |
|---|---|---|
| Making the vault | "Warden is creating a vault named Warden in your 1Password. What you put into it is what warden may hand out with your approval" | "Warden can only read the warden vault", or "Warden cannot see your other items": nothing has checked that yet |
| Making the token | "Warden is asking 1Password for a token that is limited to reading this one vault. Warden checks next which vaults it reaches" | The same, and that the token is limited, as a result |
| Choosing its end | [The sentence for the choice](#linking-the-vault) | For a token without an end, that warden will remind |
| The token was checked | "Warden can only read the warden vault. It checked its token: of your vaults, it reaches only this one. It cannot check whether the token may also change this vault, or reaches a 1Password Environment" | The first sentence without the last |
| While the token is made | "For a moment the token is on this Mac, in your session. A program that already controls your account could take it then" | That it is never in the owner's session |
| The three words | "This makes it harder to link warden to somebody else's vault" | "This proves that the vault is yours" |
| After the link | "Warden reads this vault. It hands out nothing until you approve it on your phone" | "Read-only": the app asked for that, and the service cannot verify it |
| **Who guards the list** | **"If someone takes over the warden service itself, they can hand out everything in this vault, also what you never approved. Your other vaults stay out of reach. Removing warden's service account on 1Password's website stops further reading. What was read stays known: replace every secret and key in this vault"** | That the phone would notice |
| The stored token | "The token is in a folder that your user cannot read. It is not encrypted. A backup that includes this folder has a token that works". If the Mac app ships with [a stronger way](#linking-the-vault), what its trial showed | That it is safe in a backup, unless the trial showed it |
| Adding an item | "Warden sees items with a warden tag. Nothing changes before you approve it" | That untagged items are out of the token's reach. They are only ignored |
| Limits | "Warden counts its own requests" | How many are left in the account |

### Every request, in one place

On the control socket, by the core's rules for `/v1/begin/`.

| Request | Who | Body | Answer |
|---|---|---|---|
| `POST /v1/begin/link_store` | root | `{token, expires_at}` | `{id, word, ends_at, check_title}` |
| `POST /v1/begin/replace_token` | root | `{token, expires_at}` | `{id, word, ends_at}` |
| `POST /v1/begin/update_entries` | anyone | `{}` | `{id, word, ends_at, added, changed, removed, skipped: [{item, why}], more}` |
| `GET /v1/changes/{id}` | anyone | | As in the phone part |
| `POST /v1/changes/{id}/cancel` | anyone, but root alone for what root began | | As in the phone part |

`expires_at` is left out for a token without an end. Then `token_ends_at` below is `null` and `token_ends_soon` stays `false`.
`added`, `changed` and `removed` are lists of item IDs. On the phone listener, `POST /v1/phone/changes` takes the kind `update_entries`, with the same answer. The other two kinds need a token,
which a phone does not have. A phone can cancel all three.

`GET /v1/status` and the phone's `now` gain `secrets`:

```json
{"state": "ready", "since": 1798761600, "number": 4, "digest": "…", "vault": "<vault id>", "entries": 7,
 "token_ends_at": 1830297600, "token_ends_soon": false,
 "requests": {"last_24h": 212, "of": 1000, "last_hour": 12, "of_hour": 1000, "agents_of": 800, "share_of": 400,
              "agents": {"build-agent": 120}}}
```

`since` is when `state` last changed, or the start of the service. `agents_of` and `share_of` are of the day. `token_ends_soon`
is part of what wakes a phone that waits on `now`. Until the push relay exists, a phone hears of it only while its app is open.

New error codes, in the form of the phone part's table:

| Status | `code` | When |
|---|---|---|
| 400 | `bad_token` | Empty, over 4,096 bytes, or not printable ASCII |
| 400 | `bad_request` | `expires_at` is in the past |
| 403 | `needs_root` | `link_store`, `replace_token` and the cancelling of either, for another caller |
| 409 | `no_vault`, `more_vaults`, `other_vault` | What the token reaches |
| 409 | `no_store` | `replace_token` or `update_entries` without a linked vault, or with the store `local` |
| 409 | `nothing_changed`, `too_many_entries` | As named |
| 409 | `no_check_item` | The phone asks for the text before the item with the words is in the vault |
| 409 | `still_used` | Something that cannot be ended names an entry |
| 503 | `token_refused`, `limit_reached`, `not_answering`, `reads_failing`, `reader_failed` | 1Password's answer, or none |
| 429 | `secret_share` | An agent at its share or at the agents' limit. On the agent API, with today's form of error |

### Settings

| Setting | |
|---|---|
| `WARDEN_SECRET_BACKEND=1password` | Accepted in this mode: a service account, never Connect. `WARDEN_OP_CONNECT_*` stay refused |
| `WARDEN_1PASSWORD_READER_SOCKET` | The absolute path of the reader's socket, at most 103 bytes. Needed with it |
| `WARDEN_1PASSWORD_READER_UID` | The number of the reader's user. Needed with it. Refused if it is 0, the service's own or `WARDEN_DATABASE_UID` |
| `WARDEN_1PASSWORD_DAILY_REQUESTS`, `WARDEN_1PASSWORD_HOURLY_REQUESTS` | As [above](#the-budget). Optional |

The last four are refused without `1password`, and in hosted mode.

### What is stored

`crates/broker/postgres/standalone/0003_secrets.sql`, applied like the phone part's file, raises the layout to the same
number. If that number is taken when it merges, it is the next free one.

| Table | Holds | The service may |
|---|---|---|
| `secret_tokens` | For each token: its number, the change, the vault, the token's SHA-256, its end if it has one, when it was approved. Not the token | Read, insert |
| `secret_catalogs` | The present document, its number and digest, the digest before, and the phone's signed decision | Read, insert, delete |
| `secret_requests` | Requests for each hour, in all and by agent. Kept for 25 hours | All |

Only the present document is kept, as 1Password's terms ask that its data is not kept longer than needed. What
was approved stays in the audit log, as every approval does.

### What is audited

`change_begun`, `phone_decision` and `change_ended` are the phone part's. New: `secret_store_linked` (vault ID, number,
digest, token number and hash), `secret_token_replaced` (vault ID, token number and hash), `secret_entries_changed` (number,
digest, and the item ID, kind and name of each entry added, changed and removed), `secret_offer_refused` (which kind and the error
code, no vault), `secret_store_state` (the new state), `secret_share_reached` (agent, requests). Refused offers, states and shares
go through `audit_throttle`. Ended grants, rules and requests have today's entries. No entry has a token or a value.

### Interfaces for the other parts

**The Mac app.** Its duties are rules in the
[plan of the whole](../plans/2026-12-31-first-time-setup.md#what-earlier-parts-require-of-the-mac-app), where that part reads
them: the reader's user and job, how it runs 1Password's tool, the way of the token through its helper, the wrapping of the token,
backups, what it says, and what the release must attest. **It cannot be released without the first.**

**The iPhone app.** It shows the texts whole, remembers number and digest for the one purpose [above](#what-the-service-checks-at-each-start),
and says when the token ends. It can begin `update_entries`.

**Agents.** Nothing. They see the same API.

### Not in a release until it is complete

A refusal of its own, `standalone::check_vault_offered()`, in the form of the phone part's: until the last task a build
without `testkit` refuses `WARDEN_SECRET_BACKEND=1password` in this mode. `local` is not affected. The last task ends that
refusal. It does not end the one for a [reader of the service's own user](#what-the-service-checks-about-the-reader), which stays
for good.

## The threat model

For `docs/threat-model.md`. The attacker is a program running as the owner on the same Mac, unless a line says otherwise.

**Before the token exists.** It cannot offer a token itself: that takes root. It can try to deceive the Mac app's helper, or use a
`sudo` that asks nothing. Then the phone asks the owner to find three words in their own 1Password, where they are not. An owner who
does not look links the attacker's vault, and then the authority key and the signing key are the attacker's. **The words do
not help against a program that can already use the owner's 1Password:** it can write them into the owner's real vault and offer a
token for its own. It can swap a Homebrew `op`, also between a check and the start, and prepare its environment: what the app must do
about that is a rule for its part. It can draw a false Mac app and ask for the 1Password approval itself: then it has the owner's
session, and the warden vault is the least of it.

**While the token is made.** The token passes from `op` to the app through a pipe, to the app's helper, and through the
socket to the service. Another program of the same user cannot read the pipe or the socket, nor, by Apple's rules for the
hardened runtime, which were not tried here, the app's memory. A program with Accessibility control, or one that runs
inside an approved terminal, can have `op` make another token, or read the vault itself. 1Password's approval lasts for that process
for 10 minutes from its last use, and 12 hours at most. Warden cannot prevent this and does not claim to. On the command line, a
shell that is controlled by the attacker sees the pipe.

**Afterwards.** It cannot read the token: another user's directory. It cannot block, begin or cancel a renewal. It can
begin `update_entries`, which is refused beyond the core's numbers, costs no requests when repeated, and does nothing without
a phone. It can cancel such a change, and read what the socket lists. With an approval of 1Password by the owner it could
put an item into the warden vault: the phone then shows an entry that the owner did not make. Or it could change the value of an
approved API secret, which asks no phone: agents would then send the owner's data to an account of the attacker's at the same
address. So can everybody with whom the owner shares the vault.

**The owner's user as an agent.** An agent can use up its share, and two agents together the agents' part of the day. After a
limit that 1Password names, it gets no more than the one question after each pause.

**It can have every read paused, for all agents,** if it holds grants for entries that 1Password lists and does not give. Its grants alone do not
make an item unreadable. Two such entries pause every read for 15 minutes in all. With more, a pause lasts up to an hour,
and there are at most three for each entry. Then each holds up only itself, until a read of it succeeds. **There is no such end while the list fails too, or if reading
an item breaks the reader:** an agent that asks again after each pause can then keep every read paused, up to an hour at a time. Its
share does not stop that, as about 30 failed reads a day cost about 60 of its 400 requests. The owner stops it by revoking the grant or
by repairing or removing the item. Nothing is given out wrongly meanwhile: uses are refused.

**A service that was taken over** holds the token and can read and hand out the whole vault for as long as the token works. It can
write a false catalog and a false phone, and tell each real phone whatever number it likes, so **no phone notices.**
What is left: the owner's other vaults are out of its reach, and removing the service account on 1Password's website ends
further reading. **What was read stays known to whoever read it:** the API secrets, the signing key, and the authority key, with
which they can make certificates for every server that trusts it. So the owner then replaces every secret and key in the vault. This is what this mode gives up against the hosted one, where the digest is pinned where the service cannot write.

**A reader that was taken over** has the token and so the whole warden vault, and can send it away. It can give false values, and false
items, which the phone shows before they count. It has a user of its own: it cannot read the service's keys or state, nor
enter the database as the service, so it cannot make itself a phone. It is fed by 1Password's answers alone.
It [can outlive its connection](#the-reader), so a new token alone does not end it. What it read stays known here too.

**Who can write the database** but not the service's directory: a changed document, digest or decision is refused at the
next start, and so is an older list or token that a phone once approved. **This part does not stop one who also inserts a phone of their own**
into `approver_devices` and signs a higher number with it: the start accepts that. Root can write both.

**A restored Mac.** A database and a state directory that went back together agree with each other. Then an older list counts again.
A phone that saw a higher number says so.

**Backups and root.** A backup of the state directory has a token that works until it ends or is removed, and one that
was made without an end until it is removed. So has a copy of the disk if FileVault is off. Removing it does not take back what somebody read with it.

**What 1Password learns:** the times and item IDs of reads, and that the integration is named `warden`. No agent, goal or destination.

## 1Password's terms, read against this design

The [terms](https://1password.com/legal/api-sdk-terms-of-service) as read on 2026-12-31. This is an engineer's reading and not legal advice.

| Term | Here |
|---|---|
| 9.2, use and keep data to the minimum | No value is kept. The reader drops all but the asked field. Only the present catalog is stored. Names and rules stay in the audit log: needed to show what was approved |
| 4.1(j), no databases or lasting archives of 1Password's data, "except as strictly necessary" for what the application does | The catalog holds names, IDs and rules of the tagged items, and no secret. Without it no phone could approve what may be handed out. The audit log keeps earlier names and rules for the same reason |
| 9.4, delete on request | Starting over deletes the token and the catalog. **The audit log stays,** with the names and rules of entries. Whether that is enough belongs to the question to 1Password |
| 4.1(n), 4.1(o), no exceeding of limits and no way around them | One service account, a count that stays below the limits, a growing pause after a refusal. No trial reaches the limit on purpose |
| 4.2(c), do not mislead about security | The texts say what was not checked |
| 5.1(e), no suggestion of endorsement | The reader calls itself `warden`. The app's part has to follow the brand rules |
| 5.3, keep up with current versions | Dependabot on `reader/go.mod`. This design uses the SDK's public functions unchanged |
| 3.2(a), care for the token | [The token on disk](#linking-the-vault) |
| 4.2(a), do not store "primary authentication credentials" outside 1Password | **Open.** The terms list passwords and Secret Keys there, and service account tokens elsewhere, in 3.2, as something the developer keeps. A service cannot work without storing its token. Part of the question to 1Password |
| 4.1(e), no competing product | **Open**, in bead `warden-t6ea.18`, as are 5.2, 5.4 and the notices of the core's own libraries, which the SDK does not list |

## Decisions

The owner's, made before and copied from the overall design:

- The app assumes 1Password users.
- A 1Password service account for this mode, made through the owner's own session with their approval.
- The Mac app neither fetches nor carries 1Password's command-line tool. It guides the user to install it, and detects it.
- Only secrets in the warden vault can be read, and the app says so. From which step on is decided below, as 8.
- The recovery key's private half is made by the iPhone app and saved to the owner's own 1Password on the phone, never in the
  warden vault, the service or on the Mac.
- The Mac app has no authority: every change that matters is confirmed on a phone.

**The owner's, on 2027-01-01,** on the eight questions that this design asked:

1. **1Password's SDK runs in a small Go program beside the service, with a system user of its own.** Its closed code and the weaker
   memory protection then cannot reach the keys that decide who the owner is. The cost is a second language in the build and one more
   system user. The owner first leaned to running it inside the service, and chose the program after reading what the other way costs:
   about 104 more crates and an undocumented interface, the entitlement for unsigned executable memory on the service itself, and a
   crash that takes the service down.
2. **The owner chooses when the token ends, each time one is made.** The app asks, offers what 1Password takes, no end among it, and passes
   the choice on. Warden [reminds by the end that was chosen](#linking-the-vault). Without an end there is nothing to remind of, and the
   app says what that means. A fixed end of one year was recommended and not taken.
3. **The owner looks for three words in 1Password when linking the vault.** It makes it harder to have warden linked to somebody else's
   vault. It is no proof: it fails against a program that can already use the owner's 1Password. The cost is one look at another
   app, once.
4. **Throwaway accounts for trials are allowed, now and from here on.** Test accounts, trials and their clean-up need no further
   question. The one for [the trials](#to-be-tried-before-building) has a vault of its own without real secrets, is read-only and
   ends after 7 days.
5. **The request limit is not reached on purpose.** It would use up the account's 1,000 service-account requests for a day. So
   [the pause after repeated failures](#the-budget) has to hold whatever the error looks like, and the owner then reads that the limit may
   be the reason, not that it is.
6. **The token is stored in a file that only the service can read, for now.** 1Password advises against plaintext. Before the Mac app is
   released, [the system keychain and a key in the Secure Enclave are tried](#linking-the-vault), and the strongest that works
   unattended is kept. The owner wants the keychain at the least, and doubts that the chip works with the Mac locked and nobody
   logged in.
7. **Nothing outside the service pins the list of what warden can hand out. Accepted to start with,** for this first version and open to
   being looked at again, and said plainly to the owner. A service that was taken over holds the token and can read the whole vault
   anyway. Keeping the number and digest with root's helper, on a Mac only, would show a false list without preventing its use.
8. **The app says "Warden can only read the warden vault" only after the service has checked that the token reaches exactly one
   vault.** The app makes the vault and the token itself, so the screens before the check
   [say what is being made](#what-the-app-can-truthfully-say): a vault named for warden, and a token limited to reading that one vault. They
   say it as what the app is doing, not as what was verified. Each sentence is true when it is shown.

Made after the reviews, open to override:

- **A reader that is not confined is never shipped or enabled,** whatever else is late.
- Only root hands over a token, so no program of the owner's user can block or begin a renewal.

Mine, open to override:

- The approved catalog is in the database with the phone's signature. A file in the service's directory refuses an older one.
- The caller sends no policy. Warden reads the vault and proposes the difference, at most 20 entries at a time.
- A phone can begin that too.
- A phone approves which SSH authority key and signing key are used, not only where they are. Hosted does not.
- Changing an entry ends the access that names it, even where the destination stays the same.
- 80 % of the day and of the hour for agents, half of that for one. Whoever causes a request pays for all it costs.
- A damaged catalog holds agents and leaves the phone working.
- Linking another vault empties the catalog.
- No release carries the reader before the Mac app's part.

## To be tried before building

All eight come before Task 1 is built. The results go into
[the prototype's page](../../design/standalone-prototypes/onepassword.md). There is no trial 7: it was to reach the request limit, and
[the owner decided against it](#decisions). The others keep their numbers.

**With a real account.** [The owner allows it](#decisions), the clean-up included, and nobody asks again. 1Password's own prompts on the
Mac and its website still need the owner. One service account, one vault, a handful of items without real secrets, and for trial 1 a few
accounts more, removed at once.

| | Trial | What the result changes |
|---|---|---|
| 1 | Which ends `op service-account create` takes: some of days, weeks and years, the longest, and none, by leaving `--expires-in` out. Tried by the tool's refusal or by making the accounts so, reading on the website when each ends, and then removing them there | The Mac app offers what was taken. If a token cannot be made without an end, it does not offer that. No task |
| 2 | `Items().Get` by IDs in Go costs 1, and gives `Text`, `Concealed`, `SshKey`, `Url` and `Menu` for the fields of [today's items](../../1password-items.md), line breaks in `host_keys` included. `updated_at` moves when a tag, the title, a website or a field changes, and when a field is deleted or made again: only an edit of a value was seen | Another type: the rules of Task 1 and Task 5 name it. An `updated_at` that stays: Task 5 cannot remember an item by it alone, and the design comes back first |
| 3 | The built-in SSH key's public half is in the field's details, and the private half parses with `parse_private_key` | If not: Task 5 cannot approve a key without reading it, and the design comes back first |
| 4 | An archived item: what `Get` answers, and that the list leaves it out | If `Get` still returns it: in Task 1 `value` lists the vault first, for 0 requests, and answers `other` for an item that is not listed as active |
| 5 | A write that must fail, deleting an item ID that does not exist: does the error tell a token that only reads from one that may write? | If so: Task 3 refuses a token that may write, and the sentence "cannot check that it only reads" goes |
| 6 | One client kept open for a day, with a read every half hour: does its session end, and with which error? | `auth` or `other`: as designed. A third behaviour, such as no answer: Task 6's second try covers it too |
| 8 | The token revoked on the website, by the owner, with the client open and with a new one | `auth`: as designed. `other`: the state is `not_answering`, and its text names a revoked token already |

An **expired** token is not seen this way, as the one account is revoked before its week is over. Whatever its error is, warden
knows the end that the computer stated, and says that it has passed.

**The request limit** is not seen either. [The pause after repeated failures](#the-budget) does not need to know its error, the texts of
`reads_failing` and `not_answering` name the limit as a possible reason, and the brief of the release says that it was never seen.

**On a virtual Mac,** the one that the prototypes used for what needs root, without an account and without the owner:

| | Trial | What the result changes |
|---|---|---|
| 9 | A launch daemon with `inetdCompatibility` and `Wait` off: one process for each connection, under its own user, several within a second, ended by closing the connection, and what ends one that stays. The user ID that the kernel gives the service for the other end, and the groups that the process has. What an ordinary user can do to it. The same with two systemd units in a Linux virtual machine | If not: the reader listens itself, with the changes named [above](#the-reader) |
| 9, its second half | **1Password's SDK inside that daemon, with nobody logged in:** a small Go program with the SDK, as in the prototype, under a system user of its own, with an empty environment, signed ad hoc with the hardened runtime and the one entitlement. It is given a made-up token that the SDK refuses without asking 1Password: the closed core has then loaded, run and answered with an error | If not: [decision 1](#decisions) goes back to the owner, and neither Task 1 nor Task 3 is built |

The second half needs no account, as a refused token is enough to show that the core runs there. It does not show a real read from
a daemon, nor days of running: those are in the Mac app's part.

**In the Mac app's part,** before its release: the list in
[the plan of the whole](../plans/2026-12-31-first-time-setup.md#what-earlier-parts-require-of-the-mac-app).

**What stays unknown** after all of this: an Individual account, which error the request limit gives, whether refused questions count
towards it, and how long the cached vault key lives.

## Left to the builder

- The exact sentences, within the truths of [What the app can truthfully say](#what-the-app-can-truthfully-say).
- The layout of the Go program, within its protocol.
- The split of files, within the plan's limits on their size.
