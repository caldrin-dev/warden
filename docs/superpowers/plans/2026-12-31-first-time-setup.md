# First-time setup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A standalone mode of `warden-server` that a less technical person installs from a notarized Mac app, linking an iPhone by QR code before 1Password is set up.

**Architecture:** One service with a mode asked for by name. It owns a private PostgreSQL, starts with nothing configured, takes its owner from a linked phone and reads 1Password through a service account. The Mac app and `warden-server setup` are two front ends over the same setup states.

**Tech Stack:** Rust (existing workspace), PostgreSQL 16+, Swift for the Mac app, a root installer package, Tailscale's `libtailscale` (Go) if its prototype passes, 1Password's command-line tool.

**Spec:** `docs/superpowers/specs/2026-12-31-first-time-setup-design.md`

This is the plan of the whole effort. The spec says each part gets its own design and plan,
so this document plans phase 1 task by task and fixes, for every later part, its bead, what
it waits on, its acceptance, who builds it and how it is reviewed. A part's own plan is
written by the bead that opens it, in this format.

## Global Constraints

- Existing deployments do not change: unset mode means today's behaviour, and nothing falls through to standalone mode.
- Fail closed. When state is unreadable or ambiguous, refuse and audit.
- No secret in a log, an error, a file in clear or a subagent's report. The 1Password token and the recovery key are never displayed.
- The Mac app has no authority: every change that matters is confirmed on a linked phone, or by the Mac's administrator where the spec says so.
- One storage engine (PostgreSQL), one broker. No embedded store, no second product.
- Public repository: generic names only in code, tests, docs and commits. No AI attribution.
- Every merged change passes `scripts/gate.sh`, is signed and signed off, and updates `CHANGELOG.md` and the docs it touches, the threat model included.
- A recovery that no linked phone answers takes effect after 24 counted hours (hours in which the service ran and phones could reach it). A pairing code lives 10 minutes and is single use.

## Review Focus

- A process running as the owner on the Mac tries to link a phone of its own before the owner does: the service must refuse without the administrator.
- The first phone is lost before the recovery key exists: starting over must leave an empty warden and keep the audit log.
- The 1Password daily limit is reached mid-grant: warden refuses with the reason and hands out nothing stale.
- The Mac joins an unknown network: the service must not listen there.
- An update is interrupted half-way: the service comes back on the old or the new version, never neither, and never an older one.

Each is pinned by a test in the part that owns the code (phone, phone, secrets, reach, Mac app).

## How the work is run

- The session that wrote this plan drives. It dispatches one fresh subagent per bead, in a worktree and branch of its own, and never reuses an agent for a second task.
- Models: Opus for designs, prototypes, debugging and reviews; Sonnet for implementing a finished plan, CI and packaging chores, and scoped re-reviews.
- Reviews: the core, the phone and the secrets parts change who may approve and what is handed out, so each pull request there gets two reviewers on two different models and at most two rounds. The other parts get one review per pull request. Prototypes get none: they are thrown away.
- A part's design comes to the owner only when it holds a decision that is the owner's: a screen, a security trade-off the spec did not settle, money or an account. Otherwise the driver proceeds.
- Shipped code is released by `docs/releasing.md`, with the owner's yes for each release.

## Phase 1: prove, and build for macOS

Prototypes are throwaway code on branches that never merge. Each ends with a findings file,
`docs/design/standalone-prototypes/<name>.md`, merged as documentation: what was tried, what
worked, the numbers, and what the spec must change.

### Task 1 (`proto-service`): the service installed by a root installer, under its own user

Opus. Runs in a macOS virtual machine (`tart`), where the agent is root, so nothing touches the owner's Mac.

- [ ] Build `warden-demo` for macOS as the stand-in service.
- [ ] Write an installer package whose script creates two users that cannot log in, copies the programs to a root-owned directory outside `/Applications`, and loads a launch daemon for each.
- [ ] Check in the VM: the daemons start at boot; a process running as the logged-in user cannot read the data directory, write the programs or attach to the service.
- [ ] Install a second version over the first with the service running, and an older one after it: the first succeeds, the second is refused, and an interrupted install leaves a working service.
- [ ] Record what the user sees at install and at update (which prompts, how many).

Passes when all four checks hold with ad-hoc signing. Notarization is checked in the Mac app part.

### Task 2 (`proto-tailnet`): Tailscale's library inside the Rust service

Opus.

- [ ] Build `libtailscale` for macOS arm64 and link it into a small Rust program.
- [ ] Join a tailnet with a throwaway key, with no Tailscale app running, and accept a TCP connection from another device of the tailnet.
- [ ] Record binary size, build requirements (Go version), start time, and what a reproducible release build would need.
- [ ] Remove the device from the tailnet.

Passes when the connection works and the build fits the release workflow. A failure means the embedded option is dropped and the Mac's own Tailscale is the only way.

### Task 3 (`proto-1password`): a service account on a personal plan

Opus. Needs one 1Password unlock from the owner.

- [ ] Read 1Password's terms and developer documentation: may an app download and run their command-line tool for its user?
- [ ] With a copy of the tool downloaded and signature-checked by a script, create a vault named `Warden prototype`, a service account limited to it with read access only, and one item.
- [ ] With the token, held only in a process's memory: list vaults (exactly one), read the item, try to write (refused), read item metadata as the Connect backend needs it (versions, field identifiers).
- [ ] Count the requests an ordinary day costs: 3 agents, 40 grants, each used 5 times.
- [ ] Delete the service account, the vault and the item.

Passes when the count is 300 or fewer and the terms allow it. Otherwise it comes back to the owner as a decision.

### Task 4 (`proto-postgres`): PostgreSQL carried in the app

Sonnet.

- [ ] Obtain or build PostgreSQL 16+ for macOS arm64 that runs from any directory.
- [ ] Start a private cluster on a Unix socket under a second user, apply warden's migrations, run the demo against it.
- [ ] Record size on disk, cold start time, and the steps a major version change needs.

Passes when it starts in under 3 seconds and adds under 60 MB.

### Task 5 (`macos-server`): build and test `warden-server` on macOS in CI

Sonnet. Real code, merged.

- [ ] Add a macOS arm64 job to `ci.yml` that builds `warden-server` and runs the broker's tests, with a time budget in `docs/ci-budgets.md`.
- [ ] Fix what fails only on macOS, at its cause.
- [ ] Not released yet: the release workflow is unchanged.

### Task 6 (`findings`): revise the spec

Opus, the driver. After tasks 1 to 4: fold the findings into the spec, and bring the owner any result that changes a decision.

## Phase 2: the standalone service

| Bead | What | Waits on | Model |
|---|---|---|---|
| `core-design` | Design and plan: the mode's name and settings, start with nothing, own database, setup states, control channel | `findings` | Opus |
| `core-build` | Build it. `warden-server doctor` reports the states. | `core-design`, `macos-server` | Sonnet, two reviewers |
| `phone-design` | Design and plan: pairing, check code, later phones by approval, recovery key, starting over, direct listener, statements for setup changes | `core-design` | Opus |
| `phone-build` | Build it, tested with the software phone in `testkit` | `phone-design`, `core-build` | Sonnet, two reviewers |

## Phase 3: secrets

| Bead | What | Waits on | Model |
|---|---|---|---|
| `secrets-design` | Design and plan: the service-account backend, the daily share per agent, changes approved on a phone without a restart, where the approved digest lives | `findings`, `core-design` | Opus |
| `secrets-build` | Build it | `secrets-design`, `phone-build` | Sonnet, two reviewers |

## Phase 4: the Mac app, reach and agents

| Bead | What | Waits on | Model |
|---|---|---|---|
| `app-design` | The Mac app's screens as mock-ups for the owner to choose, and the plan of the app, the installer and updates | `core-design` | Opus |
| `app-build` | The app, the root installer, signing, notarization, updates, the app archive in the release manifest | `app-design`, `phone-build`, `secrets-build`, a Developer ID certificate | Sonnet, one review |
| `reach` | Local discovery, the networks marked as home, Tailscale inside the service or the Mac's own | `phone-build`, `findings` | Opus design, Sonnet build |
| `agents` | Pairing by code, `warden-server setup` with a machine-readable form, the owner's skill | `phone-build`, `secrets-build` | Sonnet, one review |
| `release` | The threat model and assurance case complete, a release, and a first install on a clean Mac | all of the above, the iPhone app, the push relay | Driver |

### What earlier parts require of the Mac app

`app-design` copies these rules into its own plan, each with the test or the trial that holds it, and
`app-build` does not ship without them. They come from the
[secrets design](../specs/2026-12-31-secrets-design.md), which has the reasons. "The reader" is the
program that reads 1Password.

**The reader. Without these the app is not released:**

- The installer makes a third system user for it, field by field like the other two, with a group of its
  own. It is in no other group but those that macOS gives to every user, and so not in the control group or the
  service's, and `pg_ident.conf` does not name it.
- The program and its job belong to root. `launchd` makes the socket: owner the service's user, mode
  `0600`, in a directory that root owns with mode `0755`, like all above it. The job starts one process for each
  connection, in the form that trial 9 of the secrets design found to work, and allows no core dumps.
- The service's settings name the socket and the reader's user. A released service refuses a reader that
  runs as root, as itself or as the database's user. No setting turns that off.
- The reader alone has the entitlement `allow-unsigned-executable-memory`. The service does not.
- The release workflow builds it with `scripts/build-reader.sh` as a product of its own in
  `.github/scripts/collect_archives.py`, with an attestation job of its own, checks the age of its modules
  against the last release, and has it in the signed manifest. `reader/NOTICES.md` ships with it.
- 1Password has answered the questions of `warden-t6ea.18`.

**The token:**

- The owner's user runs 1Password's tool, and nothing trusts that step: the service checks the token itself.
- The app starts the tool by its absolute path, with a launch requirement that names 1Password's signature,
  so that the program that runs is the one that was checked. If macOS cannot do that for it, the app checks
  the running process before it uses its output. A check of the file before the start is not enough.
- The tool gets an environment that the app builds: nothing is inherited. `OP_ACCOUNT`, `OP_CONNECT_HOST`,
  `OP_CONNECT_TOKEN`, `OP_SERVICE_ACCOUNT_TOKEN` and settings of a proxy are not in it. The account is given by
  its ID, which the owner chose on the screen, and the configuration folder by its path.
- The service account gets one vault with `read_items` and never `--can-create-vaults`.
- **The owner chooses when the token ends,** at each new token. The app offers what trial 1 of the secrets design found
  1Password to take, no end among it, passes the choice to `--expires-in`, and gives the service the same end. It says what the
  choice means in the [secrets design's words](../specs/2026-12-31-secrets-design.md#linking-the-vault): with an end, from when
  warden reminds; without one, that there is nothing to remind of. It refuses no choice.
- The tool's output goes through a pipe to the app's root helper, and from there to the control socket. It is
  never in a file, an argument, an environment, a log, the clipboard or on the screen. Each wipes its copy.
- The helper takes `link_store` and `replace_token` only from the app that it was installed with, by its
  signature, and passes nothing else on. It asks for no administrator password: the phone is the authority.
- To renew, the app makes a new service account. It does not lead to **Rotate token** on the website.
- **The vault of a token never comes from the service.** The app uses the ID that it kept when it made the vault, or the
  owner picks the vault by name from 1Password's own list, and the screen shows the name that 1Password gives. A
  service that was taken over could otherwise name another vault of the owner's, and get a token for it.
- The name of each service account has the date on which it was made. After a renewal the app shows both names and which one to
  remove, and only once the phone has approved.
- If an offered token is refused, cancelled or runs out of time, its service account still exists. The app names it
  and leads to where it is removed.
- The app gives the title with the three words to 1Password's tool only if it has the fixed form: `Warden check: ` and
  three words of lowercase letters, in which a hyphen may stand, as in `yo-yo` of warden's list.

**What it says:** the table [What the app can truthfully say](../specs/2026-12-31-secrets-design.md#what-the-app-can-truthfully-say),
in both of its columns. Among them: that nobody outside the service guards the list of what warden can hand out,
that the words make a false vault harder and prove nothing, how the stored token is protected and that it is not
encrypted if it is still the plain file, and that
removing the service account ends further reading while what was read stays known. "Warden can only read the warden
vault" appears only after the service has checked that the token reaches exactly one vault
([decision 8](../specs/2026-12-31-secrets-design.md#decisions)). The screens before it say what the app is making, a vault
named for warden and a token limited to reading it, as what it is doing and not as what was verified. It says
whether FileVault is on, and what it means if not.

**Backups:** the installer leaves the service's state directory out of Time Machine and checks that it is out. The
app says that other backup programs may not honour that.

**To be tried before the release,** on a real Mac:

- The reader under its job for some days, with real reads (that the SDK starts there is trial 9 of the secrets
  design, before that part is built): nobody logged in, after a restart, asleep and awake, and with the
  entitlement under a Developer ID signature and notarization.
- As the reader's user: the state directory, the database's socket and the control socket are each refused.
- Two ways to protect the stored token, each from the service's launch daemon and its own user, after a restart, with the
  Mac locked and nobody logged in: the system keychain, and wrapping with a key in the Secure Enclave that needs nobody
  present. The [secrets design](../specs/2026-12-31-secrets-design.md#linking-the-vault) lists what each has to show,
  among it who else can read the keychain's item and whether a full backup opens it on another Mac. The app ships with the
  strongest that works, and the keychain is the least that the owner asked for. If neither works, or the keychain
  protects less than the plain file, the file stays and the result goes to the owner before the release.
- A sandbox profile for the reader that refuses writes, other programs and the users' folders. It is an
  addition: if it does not work, nothing above changes.
- The launch requirement and the built environment on 1Password's tool, from its package and from Homebrew.

## Beads

Epic `warden-t6ea`. `proto-service` .1, `proto-tailnet` .2, `proto-1password` .3,
`proto-postgres` .4, `macos-server` .5, `findings` .6, `core-design` .7, `core-build` .8,
`phone-design` .9, `phone-build` .10, `secrets-design` .11, `secrets-build` .12,
`app-design` .13, `app-build` .14, `reach` .15, `agents` .16, `release` .17.
