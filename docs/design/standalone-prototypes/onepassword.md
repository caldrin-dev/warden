# Prototype: 1Password through a service account

The questions: can a service account be made on a personal 1Password plan through 1Password's
command-line tool, do 1Password's terms allow an app to fetch and run that tool, and what does an
ordinary day cost against the limit of 1,000 requests? The tool missed the pass mark of 300, so a
second round asked the same of 1Password's SDK, and whether a service could run it.

| Question | Answer |
|---|---|
| Does an ordinary day cost 300 requests or fewer through the SDK? | **Yes**, in one client that stays open: about 202, extrapolated from 21 reads |
| Does the SDK return a stale value? | **No** in the one edit tried: the next read of the same client saw it |
| Can a Rust program run the SDK without Go, Node or Python? | **Yes**, through a WebAssembly runtime, with real reads |
| May an app carry the SDK? | **Yes**, with [conditions and obligations](#terms) |
| Does the SDK need a terminal or a home directory? | **No**. A real launch daemon was not tested |
| Can a personal plan create a service account? | **Yes**, on a 1Password Families account, from the tool, in 4 s, with no warning |
| Can the tool use the 1Password app's session wherever it is installed? | **Yes** from a script. Not tested from a signed Mac app |
| Can an app tell that the tool is installed and its switch is on? | Installed, and which version: yes. The switch: only indirectly |
| Does an ordinary day cost 300 requests or fewer through the tool? | **No**: 403, extrapolated from 42 reads |
| May an app carry the tool? | **No** |
| May an app download and run the tool for its user? | The terms do not say. Dropped: the user installs it |

Both rounds ran on 2026-12-31 on macOS, Apple silicon, with 1Password CLI 2.44.0 and a 1Password
Families account. The second used the Go and Python SDKs, version 0.5.0, and a new read-only service
account on a throwaway vault. An Individual account was not tested. 1Password documents the same
limits for both.

## Creating and using the account

- In the owner's session: `op vault create`, `op item create`, then `op service-account create
  <name> --vault <vault>:read_items --expires-in 7d --raw`.
- With the token, exactly one vault is listed, the right one. `op item list`, `op item get` and
  `op read op://<vault id>/<item id>/<field id>` work, and the value matches.
- The token was refused an edit ("Couldn't update the item."), and creating and deleting an item
  ("(101) You do not have permission to perform this action"). The item's version did not change.
- What the Connect backend relies on is there. The list gives `id`, `title`, `tags`, `version`,
  `vault`, `category` and `updated_at`. An item adds `fields`, with `id`, `label`, `type` and
  `value`. An edit by the owner moved `version` from 1 to 2, and the next read saw it.
- An account's access cannot be changed after it is created
  ([docs](https://developer.1password.com/docs/service-accounts/manage-service-accounts/)). Up to
  100 service accounts are allowed ([docs](https://developer.1password.com/docs/service-accounts/)).
- **The tool cannot list, revoke or delete a service account.** `op service-account` has only
  `create` and `ratelimit`. A token is revoked or rotated on 1Password.com: **Developer > Service
  accounts >** the account **> Revoke Token** or **Rotate Token**.

## What a day costs through the tool

`op service-account ratelimit` printed these limits: 1,000 reads and 100 writes an hour per token,
and 1,000 requests a day per account. All service accounts of the account share the daily limit
([docs](https://developer.1password.com/docs/service-accounts/rate-limits/)). A refused write
counts too: 3 of them used 3 writes.

| Call | Runs | Requests each |
|---|---|---|
| `op read` by IDs, `--cache=false` | 10, then 42 | 2 |
| `op read` by names, `--cache=false` | 10 | 2 |
| `op item get` by IDs, `--cache=false` | 10 | 2 |
| `op item list --vault <id>`, `--cache=false` | 10 | 1 |
| `op vault list`, `--cache=false` | 5 | 1 |
| `op read` by IDs, default cache, item read before | 10 | 0 |
| `op service-account ratelimit` | 2 in a row | 0 |

- **A fresh read costs 2 requests.** 1Password documents 1 for `op read` and `op item get` with
  both IDs, and 2 for `op item list` with a vault ID
  ([table](https://developer.1password.com/docs/service-accounts/use-with-1password-cli/#commands-that-make-multiple-requests)).
  The measured counts differ, and the cause was not found.
- **A start costs 3:** one list and one item. Each further item read at the start adds 2.
- **An ordinary day costs 403.** The day is 3 agents and 40 grants, each used 5 times: 200 fresh
  reads, so 400 requests, plus one start. It was run at a smaller scale and extrapolated: 42 reads
  by 3 agents in parallel cost 84, and none failed.
- At 2 per read, the account's day ends after about 500 reads.
- One fresh `op read` took about 1.1 s.
- A read through the tool's default cache costs nothing, so it is not fresh. Reads that must be
  fresh need `--cache=false`.

## Reading without the tool

- 1Password publishes SDKs for Go, JavaScript and Python
  ([docs](https://developer.1password.com/docs/sdks/)). No official Rust library was found, and no
  documented web API that takes a service account's token.
- An unofficial Rust crate,
  [corteq-onepassword](https://docs.rs/crate/corteq-onepassword/latest), wraps the SDK's native
  library. Not tried.
- SDK calls count against the same limits
  ([docs](https://developer.1password.com/docs/sdks/concepts/)).
- The SDK has a sign-in of its own through the 1Password app, and calls that create vaults and
  items. No call that creates a service account was found in the Go SDK 0.5.0. This was read in its
  source and README. The prototype used the tool for all three, and did not try that sign-in.

The next sections are the second round. **Observed** means seen in a run, **extrapolated** means
calculated from one, and **read** means taken from documentation, source code or terms.

## What the SDK costs

**Observed.** `op service-account ratelimit` was read before and after each step. Reading it costs
nothing.

| Step, in one open client | Runs in Go | Requests |
|---|---|---|
| Starting a client | 1 | 0 |
| The client's first call that opens the vault | 5 | 1 extra |
| Read a field by IDs, after that | 15 | 1 each |
| Read a field by names | 3 | 2 each |
| Get a whole item by IDs | 3 | 1 each |
| List a vault's items, after that | 4 | 0 |
| List the vaults | 2 | 1 each |
| Start a new client and read once by IDs | 2 | 2 each |

- The Python SDK gave the same counts for the steps it ran: the start, the first read, reads by IDs
  and by names, the whole item and the item list. Listing vaults was counted in Go only.
- A read took about 0.18 s in an open client. Starting a client took 1.2 to 2.9 s.
- **The value is not cached** (observed). Two open clients had read a value before the owner edited
  it. The next read of each returned the new value. It was counted for one of them, and cost 1.
- **An item list costs nothing and was still fresh** (observed). After the edit it showed the new
  time of change. Its entries have `id`, `title`, `tags`, `state`, `category`, `createdAt`,
  `updatedAt`, `vaultId` and `websites`, and **no `version`**. Getting the item returns `version`,
  the tags, and the fields with their IDs.
- **What the extra first request fetches is an inference:** the vault's key, which the client then
  keeps in memory. The core contains the name `cache_vault_key`. Reads after pauses of 60 s and
  90 s cost 1 each, so it was still in use (observed). How long it lasts is not known.
- After the vault and its item were deleted, a read by the open client failed with "no vault matched
  the secret reference query" and cost 2 (observed).

### The ordinary day through the SDK

The day is the same: 3 agents and 40 grants, each used 5 times, so 200 fresh reads.

- **Observed:** 21 reads, 7 by each of 3 agents sharing one Go client, cost 22 requests. None failed.
- **Extrapolated:** 200 reads at 1 each, 1 for the client's first use of the vault and 1 item read at
  the start make **202**. The pass mark was 300, and the account's limit is 1,000. This assumes one
  client that stays open all day, and no client was kept open for more than a few minutes.
- **Extrapolated:** each restart adds 2, each further item read at a start adds 1, and listing the
  vaults at a start adds 1.
- **Extrapolated:** a new client for each read costs 2 per read, so 400. That misses the mark.
- The Go SDK runs one call at a time, under a lock (read in its source). The 21 reads took 4.3 s
  (observed).

## Where the SDK can run

- The Go SDK's [repository](https://github.com/1Password/onepassword-sdk-go) is under the MIT licence
  and carries the SDK's core as a 13 MB WebAssembly file. The core runs inside the program with
  [Extism](https://extism.org).
- **A Rust program ran the same file** (observed), with the `extism` crate 1.42.0 on wasmtime 50.0.5
  and no Go, Node or Python. It signed in with the token, read the value 3 times for 4 requests, and
  got the item for 1. Loading the core took about 0.6 s and about 430 MB of memory at the peak.
- What that way rests on: the core's JSON interface is not documented for other hosts (read). The
  Rust program reported itself to 1Password as the Go SDK, and whether another name is accepted was
  not tested. It adds about 104 crates that warden's lock file does not have. By default `extism`
  keeps compiled code in the user's cache folder, which a service has to turn off.
- **A Go program** built without cgo is one 26 MB file that links only libraries of the system. It
  needs no Go to run and took about 190 MB of memory at the peak (observed). It uses the SDK's
  public functions.

### No terminal, no home directory

**Observed:** the Go program read the value once, and the Rust program read it 3 times and got the
item, in a new session with no terminal, with no `HOME` in the environment, and in a sandbox that
refused file writes. Reading files was not restricted. Both ran as the logged-in user, **not as a
launch daemon**.

### The hardened runtime

Apple requires the hardened runtime for notarization. **Observed**, with ad hoc signatures and no
token, up to loading the core:

| Signed with | Go program | Rust program | Rust program, wasmtime's interpreter |
|---|---|---|---|
| The hardened runtime, no entitlement | Killed | Killed | Runs |
| The hardened runtime and `allow-jit` only | Killed | Killed | Runs |
| The hardened runtime and `allow-unsigned-executable-memory` only | Runs | Runs | Runs |

- The full names are `com.apple.security.cs.allow-jit` and
  `com.apple.security.cs.allow-unsigned-executable-memory`.
- **What the entitlement weakens** (read): the process may create memory that is both writable and
  executable, without the restrictions of macOS's `MAP_JIT` flag. Apple
  [says](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-unsigned-executable-memory)
  that it "exposes your app to common vulnerabilities in memory-unsafe code languages". A flaw that
  lets an attacker write to the process's memory is then easier to turn into running code. It
  applies to the whole process, so the prototype's author advises against it on the service that
  holds everything else.
- The interpreter needs no entitlement, but **it made offline calls only**. It never signed in or
  read a value.

### The prototype's recommendation

It is for the design of the secrets part to decide.

1. **A small helper program built from the Go SDK**, owned by root like the service's other programs,
   started by the service and kept running. It meets the mark, uses the SDK's public functions, and
   keeps the entitlement and the closed core in a process that holds only the 1Password token. It
   costs a Go toolchain in the release build, one more signed program, and a protocol between the
   two. The token goes over a pipe, never in an argument or the environment.
2. **The core inside the Rust service.** No second language and no second process, but an
   undocumented interface, about 104 more crates, and either the entitlement or the interpreter in
   the service itself.
3. **The command-line tool that the user installed**, its signature checked. Not recommended: 403
   requests on the ordinary day.

Whichever is chosen: read by IDs, and keep one client open.

## Clean-up

**Observed:** the second round's item and vault were deleted, and `op vault get` then failed. The
prototypes' service accounts remain, because the tool cannot delete one. They were made to expire
after 7 days, and the second one has no vault left to read. No token was kept, and none was found in
the output, log and job files.

## The user installs the tool

The owner of the project decided on 2026-12-31 that the Mac app does not fetch the tool. It guides
the user to install it from 1Password.

### What the 1Password app offers

This was read from the text and code inside 1Password 8.12.50. Nothing was clicked, so **what these
do on screen is unverified.**

- In the menu bar, an item named **Install 1Password CLI**. The
  [release notes](https://releases.1password.com/mac/stable/) mention it. Whether it installs the
  tool or opens a web page was not established.
- **Developer > View CLI**, tab **Get started**: a card that links to the
  [install page](https://www.1password.dev/cli/get-started) and does not install. While the switch
  is off, the page also shows a notice with an **Enable integration** button.
- A page for setting up AI agents, with an **Integrate the 1Password CLI** switch.
- **Settings > Developer > Integrate with 1Password CLI**: the switch that the documentation names.

### From nothing to a working tool

1. Optional: in 1Password, **Settings > Security**, turn on Touch ID. Without it, 1Password asks for
   the account password or another way to unlock.
2. Install the tool by one of the routes below.
3. In 1Password, select the account at the top of the sidebar, then turn on **Settings > Developer >
   Integrate with 1Password CLI**. `onepassword://settings/developers` opens that screen.
4. Run a command that needs the account, such as `op vault list`, and approve the prompt.
5. On macOS 27, also let the calling app read 1Password's data when macOS asks. If that was refused
   or missed, it is under **System Settings > Privacy & Security > Files & Folders**. Until then the
   tool says "No accounts configured" although the switch is on
   ([docs](https://developer.1password.com/docs/cli/app-integration/)). 1Password documents this for
   terminals. That it applies to warden's app is an inference.

| Route ([docs](https://developer.1password.com/docs/cli/get-started/)) | Administrator's password |
|---|---|
| The package `op_apple_universal_v<version>.pkg` from the [release page](https://app-updates.agilebits.com/product_history/CLI2), into `/usr/local/bin` | Yes. The package also offers "Install for me only", with a folder the user owns |
| Homebrew, `brew install 1password-cli`, into `/opt/homebrew/bin` on Apple silicon | Not if Homebrew is already there. Installing Homebrew needs one |
| The ZIP, with `op` moved by hand to `/usr/local/bin` | Usually, as that folder normally belongs to root |

The routes and their password prompts were not tried. The 2.44.0 package was inspected: it is
notarized, signed by "Developer ID Installer: AgileBits Inc. (2BUA8C4S2C)", and its SHA-256
fingerprint is one of the two that 1Password
[publishes](https://developer.1password.com/docs/cli/verify/).

### How an app can detect it

| Question | Check | Result seen |
|---|---|---|
| Installed? | Look for `op` in `/usr/local/bin` and `/opt/homebrew/bin`, and let the user name another path. An app started from Finder does not get the shell's `PATH` | Not run |
| Genuine? | `codesign --verify --strict -R`, with team `2BUA8C4S2C` and identifier `com.1password.op` | Passed on the official copy |
| Which version? | `op --version`, no prompt | Exit 0, `2.44.0`. Service accounts need 2.18.0 or later |
| Switch on? | `op account list --format json`, no prompt | On: exit 0, one entry per account. Off: exit 0, `[]` |
| Usable? | `op vault list --format json`, prompts the user | On: exit 0. No answer: "authorization timeout" after 60 s. Off: exit 1, "No accounts configured for use with 1Password CLI." |

- **"Off" was simulated,** with `OP_BIOMETRIC_UNLOCK_ENABLED=false` and an empty home folder. The
  real switch was not turned off, and a locked 1Password app was not tried.
- **`[]` does not prove that the switch is off.** 1Password documents the same message for a refusal
  by macOS 27 and for a 1Password app that is not running. An app that sees `[]` has to name all
  three causes.
- **An entry does not prove that it is on.** Accounts added by hand with `op account add` are listed
  too.
- `op whoami` does not help: it fails when nobody is signed in, whatever the switch says.
- The 1Password app keeps the switch in its own settings, as
  `developers.cliSharedLockState.enabled`. That is undocumented and another app's data. Do not read
  it.

### How the session behaves

- An unanswered prompt fails after 60 s with "authorization timeout", so the step needs a retry.
- An authorization is per terminal session, lasts 10 minutes from the last use and 12 hours at most,
  and ends when the 1Password app locks. The prompt names the calling process
  ([docs](https://developer.1password.com/docs/cli/app-integration-security/)).
- The tool is not tied to one install path. Before the decision above, a script fetched 1Password's
  own copy (15 MB, 46 MB unpacked) from
  `https://cache.agilebits.com/dist/1P/op2/pkg/v2.44.0/op_darwin_arm64_v2.44.0.zip`, checked its
  signature and notarization, and ran it from a new directory. It got the 1Password app's session.

## Terms

From 1Password's [API and SDK Terms of
Service](https://1password.com/legal/api-sdk-terms-of-service), last updated on June 16, 2026. Its
"Developer Tools" include "service account tokens, CLI tools (excluding any components released
under an open source license)". This is a reading by the prototype's author, not legal advice.

- **Carrying the tool: forbidden.** 4.1(d), you shall not "sublicense, sell, resell, transfer,
  assign, rent, lease, loan, distribute, or otherwise make the Developer Tools available to any third
  party".
- **Fetching and running it for the user: not stated.** The licence in 2.1 names the APIs and the
  SDK, not the tool, and 2.2 says "No other rights are granted". "Otherwise make ... available" could
  be read to cover an app that fetches it.
- **Carrying the SDK: allowed.** 2.1(b): "incorporate and distribute the SDK, in object code form
  only, as part of an Application, solely on an integrated (not standalone) basis, and solely to the
  extent necessary to enable your Application to communicate with the 1Password Services".
- **Competing products: forbidden.** 4.1(e), you shall not "use the Developer Tools to build, operate,
  or offer any product or service that competes directly or indirectly with 1Password or the Services,
  or that replicates a substantial portion of the functionality of the Services". 1Password's site
  lists a "Credential Broker" of its own. **Whether warden falls under this is open**, and only
  1Password or a lawyer can say.
- **Limits: not to be worked around.** 4.1(o), you shall not "attempt to circumvent any usage
  limitations, rate limits, or access controls". Several service accounts would not help anyway: the
  daily limit is per account.
- **The SDK's own code is under the MIT licence.** "Developer Tools" leaves out the code of an SDK
  released under an open source licence, and by 2.5 that licence wins over these terms for the code
  itself. The terms still govern the use of 1Password's service through it. The core is in the MIT
  repository with no other licence, but no sentence names it, and its source was not found. MIT
  requires its notice to ship with the app. The repository has no list of notices for the open source
  libraries inside the core.

What the terms oblige whoever ships an app on the SDK to do or accept:

- **Terms for end users** (5.1(f), 5.2): enforceable terms of service and a privacy policy. They must
  include a disclaimer for 1Password, limits on its liability, and "restrictions on reverse
  engineering, decompiling, or disassembling the 1Password components incorporated in your
  Application". How that fits an open source app is a question for 1Password.
- **Reporting** (5.4): tell 1Password within 24 hours of learning of a security incident that affects
  its data or systems, of a vulnerability in the app that could affect them, or of unauthorized
  access to the app or its credentials.
- **Keeping up** (5.3): the app must stay compatible with the current versions of the tools.
- **Indemnity** (12.1): cover 1Password's losses that arise from the app, claims by its users
  included.
- **Revocation** (2.3, 13.3): 1Password can revoke the licence or end the terms at any time, with or
  without notice, for any reason.
- The [Terms of Service](https://1password.com/legal/terms-of-service) for individuals and families
  say "You may display and copy, download or print portions of the material from the different areas of
  the Service only for your own non-commercial use." No sentence about other apps running the tool was
  found.

## Not tested

- An Individual account.
- The 1Password app's session from a signed Mac app started outside a terminal: how often it prompts,
  and the macOS 27 permission.
- What **Install 1Password CLI** does. The real switch turned off. Installing the package.
- How archived items appear, and an item deleted from a vault that still exists.
- The SDK in a real launch daemon, with no user logged in.
- An SDK client kept open for hours, and what happens when its session expires.
- What the SDK does at the request limit. It has an error type for it (read in its source).
- The Rust program on wasmtime's interpreter with a real token: signing in, reading, its speed.
- The entitlement under a Developer ID signature, and notarization.
- The SDK's sign-in through the 1Password app. The JavaScript SDK. Intel Macs.
