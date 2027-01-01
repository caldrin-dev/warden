# Standalone mode: secrets from the owner's 1Password

Bead: `warden-t6ea.11`. Status: design. [Four decisions](#decisions) are the owner's and still open.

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
3. The owner adds, changes and removes what warden can hand out without a restart, and nothing changes without a
   linked phone's signature over exactly that change.
4. No agent can spend the account's day alone. At a limit warden refuses and says why.
5. The token is never in a log, an argument, an environment or a file that the owner's user can read.
6. Each sentence that the app shows about what warden can and cannot do is true, and says what was not checked.
7. The deployments of today do not change, and above all not how their catalog digest is pinned.

## Non-goals

- The Mac app's screens, and its guidance to install 1Password's tool. It calls what is under
  [Interfaces](#interfaces-for-the-other-parts).
- The recovery key. This part only guarantees that the service and the warden vault
  [never need it](#the-recovery-key-stays-out).
- The iPhone app, reaching the service, and pairing agents.
- Other secret stores. `local` stays as the phone part left it, without changes from a phone.
- GitHub Apps, releases, SSH relay targets, the issuer and the cloud providers. An item with one of their tags is
  named as not usable yet.
- Writing to 1Password. The service never does.
- Signing, notarizing and installing the reader program, which the Mac app's part does with the other programs.

## Anti-goals

- **No path that takes a token typed or pasted by hand.** The overall design rules it out.
- **No second service account to get more requests.** 1Password's terms forbid getting around its limits.
- **No cache of a secret,** however short, and no "last known value" when 1Password does not answer.
- **No statement to the owner that warden did not check,** such as "the token can only read".

## What exists today

| What | Where | Used here |
|---|---|---|
| `SecretBackend`, the trait of every store | `crates/broker/src/policy/mod.rs` | A third implementation |
| 1Password through Connect, with its pinned catalog | `policy/onepassword.rs`, `policy/onepassword/catalog.rs` | Unchanged. Its list of public fields for each kind is reused |
| The validators of an item | `policy/onepassword/items.rs`, `policy/release_signing.rs` (`parse_tagger`) | Reused, as `policy/local.rs` does |
| The pin of the hosted catalog: `WARDEN_CATALOG_REVISION` and `broker_identity.catalog`, changed offline by `stage-catalog` | `policy/onepassword/catalog/edit.rs`, `main/startup.rs` | Not used and not changed |
| Ending what names a removed entry | `requests/removed_secret.rs` (`what_names`, `end_access_to`) | Reused in a running service |
| Each use compares the grant's destination with today's policy | `api/proxy_call.rs`, `api/commit_signing.rs`, `upstream/ssh.rs` | Unchanged. It does not notice that another item has the name, so a change [ends access itself](#what-happens-to-access) |
| Opening files safely | `policy/local/files.rs` | For the token and the reader program |
| The control socket, `/v1/begin/…`, the state directory, the mark | The core | The ways in, and the place of the token |
| Changes that a phone signs | The phone part: `Changes`, `ChangeKind`, the three signed texts | Three new kinds |

Facts that the [prototype](../../design/standalone-prototypes/onepassword.md) measured, and that this design rests on:
a read by IDs costs 1 request in a client that stays open, and the first use of a vault 1 more. Listing the vault's
items then costs 0 and is fresh. Listing vaults costs 1. A value is not cached. The access of a service account cannot be
changed after it is made. Revoking and rotating happen only on 1Password's website.

## Approaches

### Where 1Password's SDK runs

There is no official Rust library. The SDK is a closed core, compiled to WebAssembly, that a small host program loads. So
the question is which process runs code that warden's authors cannot read, next to what.

| | A Go helper, kept running | The core inside the service | The tool that the user installed |
|---|---|---|---|
| **What shares memory with the core** | The token and the secrets being read | All of it: the receipt key, the listener's key, the database, every session | The token and one secret |
| **Entitlement** | `allow-unsigned-executable-memory` on the helper alone | The same on the service, or an interpreter that was never tried with a token | None of ours |
| **What it weakens** | A memory flaw in the helper is easier to turn into code | A memory flaw anywhere in the service is | Nothing |
| **Supply chain** | The Go toolchain and about ten Go modules, in a program of its own. 1Password's documented functions | About 104 crates more in the service, to pass `cargo deny` and the 3-day rule at each update. An undocumented interface, and the service has to call itself the Go SDK | 1Password's own binary. A Homebrew copy can be replaced by the owner's user |
| **Can the owner's user change it** | No, root owns it | No | Yes, unless each start copies and checks it |
| **Token on the way** | A pipe | Memory | An environment variable of a process, for each read |
| **A crash** | The service starts it again. Nothing else stops | Takes the service down | One read fails |
| **An ordinary day** | About 202 requests | About 202 | 403 |
| **SDK update** | One version in `go.mod` | A new core file by hand, with an interface that may have changed | The user's own updates |

**Recommended: the Go helper.** It keeps the closed core and the entitlement away from the keys that decide who the
owner is. The tool is out: the overall design excludes it, and it costs twice the requests. The overall design did not
settle the rest, and it is a security trade-off, so [it is the owner's](#decisions).

**What the helper does not give.** It runs as the service's user. By Apple's rules for the hardened runtime, not
tried here, it cannot read the service's memory. But taken over it could read the service's files, the two keys
among them. Running it as a user of its own would close that. It needs a second launch daemon, so it is for the
Mac app's part to try, and the protocol below does not change with it.

### Where the approved catalog lives

The **catalog** is the list of entries that warden may hand out: for each, the item and field it comes from and its rules.

| | For | Against |
|---|---|---|
| **A row in the database with the phone's signature, and each phone remembers the last one** (chosen) | One transaction applies it. The signature is checked at each start. The phone is a place that the service cannot write | A service that was taken over can insert a phone of its own and sign. The owner's phone then shows a number or digest that it did not approve, if it is still asked |
| A file of root's, written by the Mac app's helper after it checked the phone's signature | The service cannot write it | Every change needs the helper, which exists on a Mac only. It protects little: the same service holds the token and can read the whole vault |
| A digest in the configuration, as hosted | Outside the service | A change needs the administrator and a restart, which this part exists to remove |

The hosted tables `warden_catalog.*` stay empty in this mode. The service keeps only `SELECT` on them, so nothing about
hosted pinning moves, not even a grant.

### Who says what the new entry is

- **The caller sends the policy, the phone approves it.** Any program on the computer could then write text and values for
  the owner to approve.
- **The caller only asks warden to look at the vault** (chosen). The service reads the vault itself, compares it with the
  catalog and proposes the difference. A program on the computer can start that and nothing else: it cannot name an
  item, a field or a word of the text. What is in the vault was written through the owner's 1Password.

### How the owner knows that the vault is theirs

A program running as the owner can offer a token of its own, for a vault in another account with the same name. The harm
is real: the SSH authority key and the signing key in that vault are then the attacker's, and the owner would install them
on servers.

- **Show the vault's name and ID on the phone.** The name can be copied and 1Password's app does not show the ID.
- **Random words from warden, seen in the owner's own 1Password** (recommended). The service makes three words for this
  link. The Mac app writes an item with them as its title into the vault. The service checks that the token's vault has it, and the
  owner looks for it in 1Password on the phone. An attacker's vault can hold the words, but the owner's 1Password
  does not show that vault.

The second costs the owner one look at another app, once. It is a step on a screen, so [it is the owner's](#decisions).

## Design

### The reader

`warden-1password-reader` is a Go program in `reader/`, built without cgo from 1Password's Go SDK. It does four things,
on request, and has no other feature: no file, no argument, no setting, no log.

**Started by the service,** from the path in `WARDEN_1PASSWORD_READER`. Before each start the service checks that the
file and every directory above it belong to root or to the service's own user and cannot be written by others, and follows
no link. It starts the program with an empty environment, `/` as its directory, and standard error thrown away. What
the service logs is the exit status.

**The token goes over standard input,** as the first line, and nowhere else. A process listing shows the program's name.
The reader keeps it in memory. Go cannot promise to wipe it: that is stated, not solved.

**The protocol** is one JSON object a line, at most 1 MiB, one question at a time:

| The service sends | The reader answers |
|---|---|
| `{"token": "…"}` | `{"ready": {"sdk": "0.5.0"}}` |
| `{"id": 1, "vaults": {}}` | `{"id": 1, "vaults": [{"id", "title", "created_at"}]}` |
| `{"id": 2, "items": {"vault"}}` | `{"id": 2, "items": [{"id", "title", "tags", "updated_at"}]}`: active items that have a tag starting with `warden:` or a title starting with `Warden check: `. Others never leave the reader |
| `{"id": 3, "item": {"vault", "item", "labels": […]}}` | `{"id": 3, "item": {"id", "vault", "title", "tags", "updated_at", "websites": […], "fields": [{"id", "label", "type", "filled", "value"}], "public_key"}}` |
| `{"id": 4, "value": {"vault", "item", "field"}}` | `{"id": 4, "value": {"vault", "item", "tags", "type", "value"}}` |
| any | `{"id": 4, "error": "limit"}`, or `auth`, or `other` |

- `item` is for building the catalog. It has a `value` only for fields of type `Text`, `Url` and `Menu` whose label was
  asked for, and for a built-in SSH key the public half that 1Password states. For every other field it says only
  whether it is `filled`. So **building the catalog never brings a secret into the service.**
- `value` is for a use. The reader gets the whole item, which costs the same 1 request as one field, and passes on the one
  field that was asked. Getting the item also gives its vault and tags, which the service checks.
- `limit` and `auth` are the SDK's `RateLimitExceededError` and `AuthExpiredError`. Everything else is `other`: the SDK
  has no type for it, and its message can quote names, so the message is dropped.

**Its life.** One reader runs for the linked vault, started at the first need after the service starts, and one more while a
new token waits for a phone. At the end of its input it exits, so it does not outlive the service. If it ends, answers
something that is not the protocol, or takes more than 20 seconds (30 for the first answer), the service kills it and starts
another at the next need, after 1 second, then 2, up to 60. A question that was under way fails. At most 32 wait for
their turn. More are refused.

**Updates.** The SDK's version is one line in `reader/go.mod`, changed by a pull request like any dependency, at least 3
days after its publication. 1Password's terms ask for the current versions, so Dependabot watches it.

### Linking the vault

What the Mac app does before is its own part's design: it makes the vault, the SSH authority key and the signing key in it,
and the service account, all through the owner's 1Password session with their approval. The rights are fixed:

```text
op service-account create <name> --vault <vault>:read_items --expires-in <duration> --raw
```

One vault, `read_items` only, never `--can-create-vaults`.

1. **Hand over.** The app sends what the tool printed to `POST /v1/begin/link_store`, with the time at which the token
   ends. The command line does the same from a pipe: `op … --raw | warden-server standalone link-store`. That command refuses
   to read from a terminal. Neither writes the token anywhere. The app wipes its copy when the answer comes.
2. **Check.** The service takes a place among the changes that may wait, starts a reader with the token and lists the
   vaults. Exactly one: go on. None, or more than one: refused, with `no_vault` or `more_vaults`, and the token is
   forgotten. The answer never says which other vaults there are.
3. **Words.** The answer has the title `Warden check: river maple stone`. The app makes an item with that title in the vault,
   within the same approval of 1Password.
4. **The phone** shows the change once the service found that item through the token:

   ```text
   Link warden to a 1Password vault.
   Begun from the computer that runs warden.
   Vault: "Warden", made 2026-12-31 14:02 UTC.
   Open 1Password on this phone. This vault must have an item named
     Warden check: river maple stone
   If it does not, refuse: the vault is not yours.
   Warden can then read everything in this vault. It hands out nothing until you approve it here.
   Warden checked that the token reaches no other vault. It cannot check that the token only reads,
   or that it reaches no 1Password Environment.
   The token ends 2027-12-31, as the computer says.
   ```

   If warden is linked already, the text begins with "This replaces the vault that warden reads now. Everything that
   warden can hand out from it ends."
5. **Approved.** The token is stored and the catalog starts at its next number with no entries. Refused, cancelled or after
   10 minutes: the token is forgotten and its reader ends.

The app can delete the item with the words afterwards.

**The token on disk.** `<WARDEN_STATE_DIR>/<deployment id>/token-<change id>`, mode `0600`, of the service's user, in
a directory of mode `0700`, written as the core writes a key. It is not encrypted. The service starts
without anyone present, so the key would lie next to it, and encrypting would only look like protection. **This departs from
1Password's advice:** its page on [getting started](https://developer.1password.com/docs/service-accounts/get-started/) says to
treat the token like a password and not to store it in plaintext. The brief tells the owner so. What protects it:
the owner's user is not the service's user, FileVault while the Mac is off, and the token's end. What does not: root, and
a copy of the disk or a backup. So the token [should end](#decisions), and the Mac app's installer should keep the
directory out of Time Machine, which that part has to try.

A row names the file, so the file is written first and the row in the transaction of the approval. A file that no row names is
deleted at the next start and after each change.

**Replacing the token.** `POST /v1/begin/replace_token` takes a new token for **the same vault**. The service lists the
vaults with it and refuses anything but exactly the linked vault, so no words are needed: who has such a token got it
through the owner's 1Password. The phone approves, as for anything that the service will hold. The catalog and all
access stay. The text says that the old token still works until the owner removes its service account on 1Password's
website, under Developer, Service accounts.

The Mac app makes a new service account for this, so that nobody copies a token by hand. 1Password's website can also rotate a
token: by its documentation, not observed, that gives a new token with the same permissions and lets the old one end at once,
after 1 hour or after 3 days. `replace_token` takes such a token as well, since it only looks at the vault. Warden cannot rotate by
itself: no call of the SDK does it.

Only one of `link_store` and `replace_token` waits at a time.

**Starting over** deletes the directory with the token at the next start, by the core's rules, and the service then knows no
vault. The token itself still works at 1Password. `start-over` and the app say so and where to remove it.

### The catalog

One document, in JSON with sorted keys and no spaces, here spread out:

```json
{"vault": "<vault id>",
 "entries": {"<item id>": {
   "kind": "warden:api-secret", "name": "home-api",
   "policy": {"origin": "https://api.example.com", "methods": "GET", "path_prefix": "/v1/"},
   "slots": {"credential": ["<field id>", "Concealed"]}}}}
```

- **By ID.** The item and the field are found by 1Password's IDs, never by name. `name` is the item's title when the phone
  approved it, and is what agents ask for. Renaming or moving fields in 1Password does not redirect an entry.
- **Kinds:** `warden:api-secret`, `warden:ssh-target` with `mode` `cert`, `warden:ssh-ca`, `warden:commit-signing`. Tags
  and fields are those of [today's items](../../1password-items.md). An item with more than one `warden:` tag is refused.
- **For `warden:ssh-ca` and `warden:commit-signing` the policy also has `public_key`.** A phone approves which key it is,
  not only where it is. A replaced key needs a new approval. Two items of either kind, or one key for both, are
  refused.
- **An API secret's value can change freely,** as today: the owner rotates it in 1Password and nothing is asked. The
  catalog says where the value is, not what it is.
- At most 100 entries and 256 KiB.

The **digest** is the SHA-256 of the document's bytes. Each approved document has a **number**, one higher than the last.

### Changing it while warden runs

`POST /v1/begin/update_entries` with `{}`, on the socket or from a phone. So an owner who added an item in 1Password on
the phone needs no computer.

1. The service lists the vault's items (0 requests) and reads each `warden:` item whose `updated_at` it has not seen (1
   each). What it read, without secrets, stays in memory until the item changes. So asking again costs nothing, and a
   program that asks all day cannot spend the account's day.
2. It builds the new document and compares. An item that is gone, archived or without its tag is **removed**. One with another
   policy, field or public key is **changed**. At most 20 of these go into one change, in the order of their item IDs, and the
   answer's `more` says that others are left.
3. An item that cannot be used is **skipped**, with its ID and a reason: `name`, `duplicate`, `field`, `no_secret`, `kind`.
   If it is in the catalog, the approved entry stays as it is.
4. Nothing to do: `nothing_changed`, and no change begins.

The phone shows each entry whole. Every value goes through `approver::display::plain`, as in a request:

```text
Change what warden can hand out. Begun from the computer that runs warden.

Add the API secret home-api
  Sent to: https://api.example.com
  Paths: /v1/ and below
  Methods: GET
  Sent as: Authorization, "Bearer …"

Change the SSH target web-01
  Address: 192.0.2.10:22 (was 192.0.2.9:22)
  Users: deploy
  Host keys: SHA256:…
  Access that agents have to it now ends. A certificate already given works until it ends.

Remove the API secret old-api
  Access that agents have to it now ends.

1 item was skipped: the computer shows which.
```

It warns where a permission is wide: every method, every path, `root` as a user, a certificate authority of its own. It
refuses nothing for being unwise.

**Applied in one transaction,** in the order of the phone part: the phone's decision in the audit log, then what
follows. The transaction takes the write lock, checks that the present number and digest are those the change was made from,
[ends access](#what-happens-to-access), stores the new document and deletes the one before. If the log takes no entry,
nothing happens. Readers of the catalog in memory wait from before the commit until the new one is in place. So no use
starts with the old catalog after the change is stored. Then the sessions and calls of ended grants are cut, the agents
that waited are told, and the mark moves. Until it has moved, the change reads `not_yet_certain`.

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
it does for `remove_phone`.

### What the service checks at each start

Before agents are let in: the last document has the stored digest. The signature of `warden-change-decision-v1`, rebuilt from
the row, verifies with the approval key of a phone in `approver_devices`. Every entry passes the validators. The last token's
file is there and has the stored hash. A phone that was removed since still counts for what it approved.

If not, **agents are held, and phones are not.** The fact `secret_store` is false, and the status and the phone's `now` say
`not_approved` or `token_missing`. The owner can still end access, and mends it by linking the vault again. The service
does not end, because that would take away the phone's means to revoke.

**What each phone remembers.** `now` gains `secrets` with the number and digest. The iPhone app keeps the highest number
it saw, with its digest. A lower number, or another digest for the same number, is shown as an alarm: what warden hands out is not
what was approved. This is the only record that the service cannot write.

**With a restored database:** the core's mark refuses a database from before the last change, so an older catalog
does not come back. The documents need no rule of their own.

### What happens to access

For every entry that is removed, or changed in anything but `list`, in the transaction of the change:

| What | What becomes of it |
|---|---|
| A waiting request that names it | Ends as denied by the owner, whose change it was. The agent's long poll answers |
| A live grant that names it | Revoked. Its sessions and calls are cut |
| A saved rule that names it | Deleted, with what it gave |
| An SSH certificate already issued | Works until its time is over, at most the approved window. The text says so. Its grant does not name the target, so it stays in the lists until then |
| A row that cannot be read, or anything else that `what_names` lists | The whole change is refused, `still_used`, and nothing is done |

Access is found by the entry's name alone, whatever its kind. So an API secret and an SSH target with one name lose their
access together.

Linking a vault ends the access to every name there is, whatever the old document says: it may be one that did not pass
the check at the start.

A changed entry ends access even if only the item behind the name changed. Today's comparison of destinations would
let an old rule give the new item's secret. Grants and rules for commit signing and for certificates do not name the key
item. A new signing key stops them at the next use, by today's comparison of the key. A new authority key is used for the next
certificate, and servers that trust only the old one refuse it.

### Reading a secret

The backend `ServiceAccount` implements `SecretBackend`. **All policy is answered from the approved catalog, for 0
requests.** That covers lists, offers, targets, and whether a signing key exists and which. 1Password is asked only for a secret
that is about to be used:

| Use | Requests |
|---|---|
| A call through the proxy | 1 |
| A commit signature | 1 |
| An SSH certificate | 1 |
| Approving a request, on a phone or by a rule, but for a certificate | 0 |

Each answer is checked against the entry: the vault's ID, the item's ID, the entry's tag still there and the only one of
warden's, the field's type, the value's form, and for the two keys that the private half belongs to the approved
`public_key`. If one differs, the use is refused with "changed in 1Password since a phone approved it". So taking the
tag off an item in 1Password stops its use at once, without a phone.

Two methods are new in the trait, each with a default that is today's behaviour. `commit_signing_policy` and
`commit_signing_policy_compared` give the public half without the private one. Here they cost nothing.
Hosted code still derives them from the key.

### The budget

- **Counted by warden,** in the database, for each hour: what it sent in all, and what each agent caused. It counts the
  measured costs: 1 for `vaults`, `item` and `value`, 0 for `items`, 1 more for a reader's first use of the vault. It cannot
  see what other service accounts of the same 1Password account use, and says so. The SDK has no call for what is left.
- **`WARDEN_1PASSWORD_DAILY_REQUESTS`,** 1,000 unless set, from 100 to 50,000: what 1Password
  [publishes](https://developer.1password.com/docs/service-accounts/rate-limits/) for the kind of account.
- **All agents together get 80 % of it,** 800. Once warden has sent that many requests, for whomever, no agent causes another.
  So the rest is always there for the owner: certificates they approve, changes, a new token.
- **One agent gets half of that,** 400. That is its daily share. An agent in a loop leaves the others the same amount
  again.
- The window is the last 24 hours, in whole hours. 1Password's own starts at its first request, so warden's view is never
  the exact one, and 1Password's answer wins.
- At its share or at the agents' limit, a call is refused before 1Password is asked: 429, "this agent has used its share of
  1Password requests for today". The audit log has the first refusal, then one entry a minute with how many.
- **1Password also has an hourly limit** for each token: 1,000 reads, or 10,000 for Business. Warden does not count by it. With
  the 1,000 a day of a personal account it cannot be reached first. With a higher setting it can, and then the next point holds.
- **When 1Password says `limit`,** warden asks nothing for 10 minutes, then lets one question through. Every use is refused
  meanwhile, with the reason, on the phone too, which says that this can last an hour or, at the daily limit, a day.
- **Why not the time that 1Password names.** Its page shows HTTP 429 with "Please retry in 59 minutes" or "23 hours and 59
  minutes". That is read from the documentation, as the command-line tool's message, and not observed. The SDK's error has only
  a text, which the reader drops. One question every 10 minutes needs no such text, and finds out soon when the limit is
  lifted. Whether refused questions count is not documented: if they do, these are at most 6 an hour.

The owner sees on the phone and in the status: how many requests in the last 24 hours, of how many, and for each agent.

### When something fails

Nothing is ever answered from an earlier read. Each state is in the status and in `now`, and changes of it are in the audit log.

| What happened | What warden sees | What it does and says |
|---|---|---|
| No network, 1Password down, the vault deleted, or a token revoked in a way the SDK has no type for | `other` for the item, and for the list | `not_answering`: "1Password does not answer for the warden vault. No network, a revoked token and a deleted vault look the same from here." The next use asks again |
| Token expired or revoked | `auth` | `token_refused`: "1Password refuses warden's token. Link a new one." Asks again after 10 minutes |
| The SDK's session expired | `auth` or `other` from a client that worked before | One new reader, and the question once more. If that fails too, as above |
| Item deleted, archived or moved to another vault | `other` for the item, while the list answers without it | That entry alone: "is no longer in the warden vault". The rest works |
| Hourly or daily limit | `limit` | `limit_reached`, as [above](#the-budget) |
| The reader cannot be started | The check of its file, or no first answer | `reader_failed`, with which check failed in the log |
| The token's time, as the computer said it | The clock | From 30 days before: the status and the phone say when. Nothing is refused by this date |

To tell the first row from the fourth, the service asks for the list, which costs 0. An agent hears "secret backend
unavailable", as today, except for the limits. The owner's side has the reason.

`secrets.state` is one of `none`, `ready`, `not_answering`, `token_refused`, `limit_reached`, `reader_failed`,
`not_approved` and `token_missing`. The service stays `running` in all of them.

### The recovery key stays out

The reader passes on only items with a `warden:` tag or the check title, and `item` returns no value of a concealed field. No
route, setting or file of this part takes a private recovery key. An owner who puts one into the warden vault by hand gives
it to the service's token: the app's text for the vault says that it must not go there.

### What the app can truthfully say

| Step | True | Not to be said |
|---|---|---|
| Making the vault | "Warden gets this vault and no other." After the link: "Warden checked that." | "Warden cannot see your other items" before the check |
| Making the token | "For a moment the token is on this Mac, in your session. A program that already controls your account could take it then" | That it is never in the owner's session |
| After the link | "Warden reads this vault. It hands out nothing until you approve it on your phone" | "Read-only": the app asked for that, and the service cannot verify it |
| Adding an item | "Warden sees items with a warden tag. Nothing changes before you approve it" | That untagged items are out of the token's reach. They are only ignored |
| Limits | "Warden counts its own requests" | How many are left in the account |

### Every request, in one place

On the control socket, by the core's rules for `/v1/begin/`. Anyone on the computer may call them.

| Request | Body | Answer |
|---|---|---|
| `POST /v1/begin/link_store` | `{token, expires_at}` | `{id, word, ends_at, check_title}` |
| `POST /v1/begin/replace_token` | `{token, expires_at}` | `{id, word, ends_at}` |
| `POST /v1/begin/update_entries` | `{}` | `{id, word, ends_at, added, changed, removed, skipped: [{item, why}], more}` |
| `GET /v1/changes/{id}`, `…/cancel` | | As in the phone part |

`expires_at` is left out for a token without an end. On the phone listener, `POST /v1/phone/changes` takes the kind
`update_entries`, with the same answer. The other two kinds need a token, which a phone does not have.

`GET /v1/status` and the phone's `now` gain `secrets`:

```json
{"state": "ready", "since": 1798761600, "number": 4, "digest": "…", "vault": "<vault id>", "entries": 7,
 "token_ends_at": 1830297600, "token_ends_soon": false,
 "requests": {"last_24h": 212, "of": 1000, "agents_of": 800, "share_of": 400, "agents": {"build-agent": 120}}}
```

New error codes, in the form of the phone part's table:

| Status | `code` | When |
|---|---|---|
| 400 | `bad_token` | Empty, over 4,096 bytes, or not printable ASCII |
| 409 | `no_vault`, `more_vaults`, `other_vault` | What the token reaches |
| 409 | `no_store` | `replace_token` or `update_entries` without a linked vault, or with the store `local` |
| 409 | `nothing_changed`, `too_many_entries` | As named |
| 409 | `no_check_item` | The phone asks for the text before the item with the words is in the vault |
| 409 | `still_used` | Something that cannot be ended names an entry |
| 503 | `token_refused`, `limit_reached`, `not_answering`, `reader_failed` | 1Password's answer, or none |
| 429 | `secret_share` | An agent at its share or at the agents' limit. On the agent API, with today's form of error |

### Settings

| Setting | |
|---|---|
| `WARDEN_SECRET_BACKEND=1password` | Accepted in this mode: a service account, never Connect. `WARDEN_OP_CONNECT_*` stay refused |
| `WARDEN_1PASSWORD_READER` | The absolute path of the reader. Needed with it, refused without it and refused in hosted mode |
| `WARDEN_1PASSWORD_DAILY_REQUESTS` | As [above](#the-budget). Optional |

### What is stored

`crates/broker/postgres/standalone/0003_secrets.sql`, applied like the phone part's file, raises the layout to 3.

| Table | Holds | The service may |
|---|---|---|
| `secret_tokens` | For each token: its number, the change, the vault, the token's SHA-256, its end, when it was approved. Not the token | Read, insert |
| `secret_catalogs` | The present document, its number and digest, the digest before, and the phone's signed decision | Read, insert, delete |
| `secret_requests` | Requests for each hour, in all and by agent. Kept for 24 hours | All |

Only the present document is kept, as 1Password's terms ask that its data is not kept longer than needed. What
was approved stays in the audit log, as every approval does.

### What is audited

`change_begun`, `phone_decision` and `change_ended` are the phone part's. New: `secret_store_linked` (vault ID, number,
digest), `secret_token_replaced` (vault ID, token hash), `secret_entries_changed` (number, digest, names added, changed and
removed), `secret_store_state` (the new state), `secret_share_reached` (agent, count). Ended grants, rules and requests have today's
entries. No entry has a token or a value.

### Interfaces for the other parts

**The Mac app.** It makes the vault, the two keys and the service account, hands over the token, writes the check item and
calls `update_entries`. It must verify the tool's signature before each run, run under the hardened runtime, pass the
token by pipe and memory only, and never put it on a screen. It reminds the owner of old service accounts. It installs the
reader as root's, signs it with the one entitlement, ships 1Password's MIT notice and the others in `reader/NOTICES.md`, and
keeps the state directory out of backups.

**The iPhone app.** It shows the texts whole, remembers number and digest, and raises the alarm above. It can begin
`update_entries`.

**Agents.** Nothing. They see the same API.

### Not in a release until it is complete

A refusal of its own, `standalone::check_vault_offered()`, in the form of the phone part's: until the last task a build
without `testkit` refuses `WARDEN_SECRET_BACKEND=1password` in this mode. `local` is not affected.

## The threat model

For `docs/threat-model.md`. The attacker is a program running as the owner on the same Mac, unless a line says otherwise.

**Before the token exists.** It can begin a link with a token of its own. The phone asks the owner to find three words in
their own 1Password, where they are not. An owner who does not look links the attacker's vault, and then the authority
key and the signing key are the attacker's. It can replace a Homebrew `op`, which the app checks by signature just
before it runs it. It can draw a false Mac app and ask for the 1Password approval itself: then it has the owner's
session, and the warden vault is the least of it.

**While the token is made.** The token passes from `op` to the app through a pipe and from the app to the service through the
socket. Another program of the same user cannot read either, nor the memory of an app under the hardened runtime. A
program with Accessibility control, or one that runs inside an approved terminal, can have `op` make another token, or
read the vault itself. 1Password's approval lasts for that process for up to 12 hours. Warden cannot prevent this and
does not claim to. On the command line, a shell that is controlled by the attacker sees the pipe.

**Afterwards.** It cannot read the token: another user's directory. It can begin changes, which are refused beyond the
core's numbers, cost no requests when repeated, and do nothing without a phone. It can cancel a change that waits, and read
what the socket lists. With an approval of 1Password by the owner it could put an item into the warden vault: the phone
then shows an entry that the owner did not make.

**The owner's user as an agent.** An agent can use up its share, and two agents together the agents' part of the day. It
cannot make warden ask 1Password after a limit.

**A service that was taken over** holds the token and can read the whole vault for as long as the token works. It can
write a false catalog and a false phone. What is left: the owner's other vaults are out of its reach, the number and
digest on the owner's phones, and removing the service account on 1Password's website. This is what this mode gives up against
the hosted one, where the digest is pinned where the service cannot write.

**A reader that was taken over** has the token, and runs as the service's user, so it can read the service's files.
It is fed by 1Password's answers alone.

**Who can write the database** but not sign: a changed document, digest or decision is refused at the next start.

**Backups and root.** A backup of the state directory has a token that works until it ends or is removed.

**What 1Password learns:** the times and item IDs of reads, and that the integration is named `warden`. No agent, goal or destination.

## 1Password's terms, read against this design

The [terms](https://1password.com/legal/api-sdk-terms-of-service) as read on 2026-12-31. This is an engineer's reading and not legal advice.

| Term | Here |
|---|---|
| 9.2, use and keep data to the minimum | No value is kept. The reader drops all but the asked field. Only the present catalog is stored. Names and rules stay in the audit log: needed to show what was approved |
| 4.1(j), no databases or lasting archives of 1Password's data, "except as strictly necessary" for what the application does | The catalog holds names, IDs and rules of the tagged items, and no secret. Without it no phone could approve what may be handed out. The audit log keeps earlier names and rules for the same reason |
| 9.4, delete on request | Starting over deletes the token, the catalog and the log |
| 4.1(o), no getting around limits | One service account, a count that stays below the limit, a pause after a refusal |
| 4.2(c), do not mislead about security | The texts say what was not checked |
| 5.1(e), no suggestion of endorsement | The reader calls itself `warden`. The app's part has to follow the brand rules |
| 5.3, keep up with current versions | Dependabot on `reader/go.mod`. This design uses the SDK's public functions unchanged |
| 3.2(a), care for the token | [The token on disk](#linking-the-vault) |
| 4.2(a), do not store "primary authentication credentials" outside 1Password | **Open.** The terms list passwords and Secret Keys there, and service account tokens elsewhere, in 3.2, as something the developer keeps. A service cannot work without storing its token. To be added to the question to 1Password |
| 4.1(e), no competing product | **Open**, in bead `warden-t6ea.18`, as are 5.2 and 5.4 |

## Decisions

The owner's, made before and copied from the overall design:

- The app assumes 1Password users.
- A 1Password service account for this mode, made through the owner's own session with their approval.
- The Mac app neither fetches nor carries 1Password's command-line tool. It guides the user to install it, and detects it.
- Only secrets in the warden vault can be read, and the app says so at each step.
- The recovery key's private half is made by the iPhone app and saved to the owner's own 1Password on the phone, never in the
  warden vault, the service or on the Mac.
- The Mac app has no authority: every change that matters is confirmed on a phone.

**Open, and the owner's:**

1. **Where 1Password's SDK runs.** Recommended: a small Go program beside the service. Its closed code and the weaker
   memory protection then stay away from the keys that decide who the owner is. The cost is a second language in the build.
   The alternative puts both into the service itself.
2. **Whether the token ends by itself.** Recommended: after one year, with a reminder from 30 days before. A copy from a
   backup then stops working some day. The cost is one 1Password approval and one phone approval a year, and an owner who ignores the
   reminders finds that warden hands out nothing. The alternative never ends. The service works with either.
3. **Whether the owner compares three words in 1Password when linking the vault.** Recommended: yes. Without it, a program
   on the Mac could have warden linked to a vault of its own. The cost is one look at another app, once.

4. **One more throwaway service account** on the owner's 1Password, as for the prototypes: a vault of its own, one or two items
   without real secrets, read-only, ending after 7 days. Recommended: yes. [Four things](#to-be-tried-before-building) decide
   details of the first task, and only a real account answers them.

Mine, open to override:

- The approved catalog is in the database with the phone's signature, and each phone remembers the last one.
- The caller sends no policy. Warden reads the vault and proposes the difference, at most 20 entries at a time.
- A phone can begin that too.
- A phone approves which SSH authority key and signing key are used, not only where they are. Hosted does not.
- Changing an entry ends the access that names it, even where the destination stays the same.
- 80 % of the day for agents, half of that for one.
- The token is stored unencrypted, in the service's own directory.
- A damaged catalog holds agents and leaves the phone working.
- Linking another vault empties the catalog.

## To be tried before building

Before Task 1 is merged, with a service account on a throwaway vault. The owner approved two for the prototypes, and both are
used, so this needs a new approval:

- `op service-account create` takes an end of one year.
- `Items().Get` of a whole item by IDs in Go costs 1 and gives the types `Text`, `Concealed`, `SshKey`, `Url` and `Menu`
  for the fields of [today's items](../../1password-items.md), line breaks in `host_keys` included.
- That the reader can tell the SDK's errors apart: what it answers for an archived item, a revoked token and an expired one. If an archived item is still returned by
  `Get`, it is used until the next `update_entries`, and the table of failures says so.
- The built-in SSH key's `public_key` is in `Details`, and the private half parses with `parse_private_key`.

Before the Mac app relies on it, in that part: the reader under a real launch daemon, one client open for days, the entitlement
with a Developer ID signature and notarization, the state directory left out of backups, and the reader as a user of its own.

**What the prototype did not establish,** besides these: behaviour at a limit, seen only as an error type in the SDK's source
and as a message in the documentation (reaching it would use up the owner's own day, so it is not tried); an Individual account; how long the cached vault key lives.

## Left to the builder

- The exact sentences, within the truths of [What the app can truthfully say](#what-the-app-can-truthfully-say).
- The layout of the Go program, within its protocol.
- The split of files, within the plan's limits on their size.
