# First-time setup: a standalone warden on the owner's Mac

Bead: `warden-t6ea`. Status: approved by the owner on 2026-12-31. Revised the same day, after
the prototypes, with what they [proved](#what-the-prototypes-proved).

This is the design of the whole. Each part in [Parts and order](#parts-and-order) gets its
own design and plan before it is built.

## Intent

Setting warden up today is 22 manual steps on a dedicated Linux host: Tailscale Services and
a tailnet policy, a 1Password Connect server in two containers, PostgreSQL roles, a firewall
script, a notifier, a passkey and an agent, each typed at a shell
([deployment guide](../../deployment.md)). That suits people who run their own
infrastructure. It keeps everyone else out.

The owner wants a first-time setup for people less willing to get their hands dirty:

1. They open a signed, notarized Mac app. Everything installs with no terminal.
2. After a short introduction the app shows a QR code. They scan it with warden's iPhone app
   and finish on the phone. Warden trusts that phone as the first owner.
3. The Mac app then sets up 1Password, saying at each step what happens, what warden can and
   cannot do, and that only the warden vault is readable. It says the last
   [once the service has checked the token](2026-12-31-secrets-design.md#decisions), and until then what it is making.
4. They connect an agent and approve a first request on the phone.

People who know what they are doing run the same service wherever they want and drive it
from the command line, with documentation. An agent can drive that command line for someone
who already has 1Password.

## Scope

This design covers the Mac app and the service. It assumes warden's own iPhone app exists,
can scan the QR code, and holds a signing key that the service accepts. The iPhone app and
the push relay it needs are designed separately; what the service needs from them is in
[What this needs from the iPhone side](#what-this-needs-from-the-iphone-side).

## Goals, non-goals, anti-goals

Goals:

- From download to a first approved request with no terminal command, no hand-edited file
  and no other machine.
- The phone is linked before any secret store is set up.
- One service for both audiences. The Mac app is a window over it and holds no logic that
  the command line lacks.
- Existing deployments do not change and lose nothing.

Non-goals:

- Moving a standalone warden to a dedicated host later. It needs an export and import and
  is left for a later design.
- Approving away from home without Tailscale. A relay that carries requests may follow.
- Windows, and a graphical app on Linux.
- People without 1Password. The local-files backend stays, for those who run the service
  from the command line.
- Running agents under a macOS user of their own ([#186](https://github.com/caldrin-dev/warden/issues/186)).

Anti-goals:

- A second, lighter broker, or a second storage engine. Two products means two to keep
  secure.
- A Mac app with authority of its own. Anything that runs as the owner on the Mac, an agent
  included, can click what the owner can click.
- A setup that hides what the same-Mac layout gives up.

## What exists today

- The service refuses to start without PostgreSQL 16 or later already initialised, an
  `https` public URL with a domain name, the owner's Tailscale login, a notifier, and a valid
  secret store. With 1Password that store is Connect, and an empty catalog is refused. So
  nothing can be paired before 1Password is set up.
- The owner is recognised by the `Tailscale-User-Login` header that Tailscale Serve adds,
  behind one trait (`IdentitySource`) with one implementation.
- Approving from a phone's signing key is built ([approver devices](../../approver-devices.md)).
  A phone needs a passkey, an enrolled agent, a trusted app and a receipt key before it can
  be enrolled, cannot approve every kind of request, and cannot approve another phone.
- Adding an SSH target or an API secret needs a complete catalog, a stopped service, a new
  pinned digest and a restart.
- No `warden-server` is built or released for macOS. The macOS `warden` is signed ad hoc,
  which is also why every upgrade opens a Keychain prompt
  ([#207](https://github.com/caldrin-dev/warden/issues/207)).
- The source-only demo (`crates/demo`) already starts a private PostgreSQL cluster,
  initialises the store, makes an enrolment code and adds an agent, in one process.

## Approaches

1. **One service with a standalone mode (chosen).** Today's broker gains a mode in which it
   manages its own database, starts with nothing configured, takes its owner from a linked
   phone and reads 1Password through a service account. The Mac app and the command line
   are two front ends over the same setup steps.
2. **A Mac app that scripts today's steps.** The app would bundle the pieces and run the
   existing commands. It changes the broker least, but the broker cannot start before
   1Password is set up, so the phone could not come first; the setup logic would live in the
   app, where the command line and an agent cannot use it; and Connect's containers and
   Tailscale Serve would still have to be installed.
3. **A separate small broker for personal use**, with an embedded store. The simplest
   install, and a second product to audit, with its own storage, migrations and threat
   model.

The owner chose the shape of approach 1 by asking for one daemon that technical users
install anywhere and less technical users get inside an app.

## The design

### Standalone mode

A new mode of `warden-server`, asked for by name. Unset means today's behaviour, and nothing
falls through to the new mode.

- **It starts with nothing.** No secret store, no notifier, no owner, no public URL. In that
  state it serves only setup: its local control channel and the pairing of the first phone.
  It hands out nothing until an owner and a secret store exist.
- **It has a database of its own.** A private PostgreSQL cluster that comes with the service,
  reachable through a Unix socket only. The Mac app carries the PostgreSQL programs, built
  from source. The service neither creates nor starts the cluster, and does not migrate it:
  on a Mac the [installer and a launch daemon](#the-service-on-macos) do. Same engine, same
  schema, same audit log as today.
- **It makes its own keys** at first start: the key that signs receipts for phones, and the
  key of its listener.
- **Setup is a sequence of states** the service reports, each with what is done and what
  comes next: no owner, owner linked, secret store linked, first agent, ready. Both front
  ends render that report. `warden-server doctor` gains the same states.

### The first-run flow

| Step | On the Mac | Needs |
|---|---|---|
| 1. Install | Open the app. It installs the background service. | The administrator's password or Touch ID, once. |
| 2. Introduction | What warden is, and what running it on this Mac does and does not protect. | Nothing. |
| 3. Link the phone | A QR code. The owner then types on the Mac the short code the phone shows. | The iPhone app, and the administrator's password or Touch ID. |
| 4. Reach from away | Optional: join a tailnet, inside the service or through the Mac's Tailscale. | A Tailscale account. |
| 5. 1Password | Install 1Password's command-line tool and turn on its switch, with the app showing where. The app then creates the warden vault and its read-only token. The iPhone app makes the recovery key and saves it to the owner's own 1Password, once phones can be alerted of a recovery. | The tool, from 1Password. An unlock of 1Password on the Mac, 1Password on the phone for the recovery key, and a confirmation on the phone. |
| 6. First secret | Choose an item in the warden vault and say what it is for. | A confirmation on the phone. |
| 7. First agent | Connect an agent on this Mac. | A confirmation on the phone. |
| 8. Test | The agent asks, the phone approves. | The phone. |

Steps 4, 6 and 7 can be skipped and done later from the app.

### The service on macOS

- A launch daemon that starts at boot, under a macOS user of its own that cannot log in. Its
  data directory is readable by that user only.
- Its programs are owned by root, outside any directory the owner's user can write: not
  Homebrew's, and not the app's own folder, which an administrator's session can change. A
  small installer that runs as root copies them to a directory of their own under `/Library`
  and creates the users. Where this conflicts with a lighter install, this rule wins: the
  cost is the administrator's password at install and at each update.
- **Registering the daemon from the app stays rejected.** Apple's way to do it
  (`SMAppService`) would ask for one approval and no password at each update. It keeps the
  daemon's program inside the app, which an agent running as an administrator could replace.
- **The two users are role accounts**, with an ID from 450 to 499, the range macOS keeps for
  them. The installer creates them field by field, with no password from the first moment.
  macOS's own command for role accounts (`sysadminctl`) is not used: it gives them an empty
  password, through which an ordinary user could change the account.
- **PostgreSQL runs under the second user**, so the service cannot create or start it. The
  root installer creates the cluster, as that user. A launch daemon of its own runs it. The
  service connects with a role that cannot change the schema or rewrite the audit log, as the
  [database guide](../../postgres.md) requires today. The installer applies the grants and the
  migrations at install and at update, never the service.
- **What starts PostgreSQL handles a stale lock file.** After a reboot the file can name an
  unrelated process, and PostgreSQL then refuses to start. The daemon removes the file only
  once it has checked that no PostgreSQL is behind it. It also stops PostgreSQL in its fast
  mode: launchd's own signal would wait for every client to leave.
- **An independent launch daemon switches versions.** The installer prepares the new release
  next to the old one and hands over, so that a switch survives an installer that dies. The
  daemon restarts the service, checks it, and goes back to the old release if it does not
  answer. launchd runs that daemon again for as long as a switch is unfinished, also after a
  reboot. The installer reports the daemon's result, never its own exit: the switch can
  succeed after the installer has given up. In the prototype a failed update showed only a
  generic script error, so the Mac app has to say what happened. How to go
  back once the database is migrated is for the design of the part.
- **A watcher owned by root resumes a service that starts suspended, at any time.** An
  unprivileged local user can start an idle system job, and can cause a job to start suspended.
  The service then answers nothing: a denial of service. The prototype resumes the service only
  during an update. So the watcher is required, together with an alert to the owner's phone, and
  neither is built. The watcher is a system job too, so its design must say what happens when
  it is itself started suspended.
- **The user can turn the service off** in System Settings, under background items. A stopped
  service cannot say so. The Mac app notices and says how to turn it on again.
- The Mac app, the service and the `warden` command line are signed with a Developer ID and
  notarized. That also ends the Keychain prompt of #207.
- The app updates itself and the service from signed releases. The app archive joins the
  signed release manifest. The root installer checks the release against that manifest
  before replacing anything and refuses an older version. An update is announced to every
  linked phone. It does not wait for one, so that a security fix is never held back.
- Uninstalling is a button: it removes the service, its user and its data, after a
  confirmation on the phone when one is linked.

### The local control channel

The app and the command line talk to the service through a Unix socket that only the
installing user and administrators may open.

Through it a caller may read the setup state and the lists the owner sees, and may *begin*
a change. Every change that matters is then confirmed on a linked phone, which shows what
will change: linking or replacing the secret store, adding or removing a phone, adding an
agent, adding or changing what an agent may ask for, joining a tailnet, uninstalling. Each of
these is a new kind of statement that the service writes and signs, as it does for an agent's
request today. Registering or replacing the recovery key is one too, but only a linked phone
can begin it, never a caller of this channel.

Changes begun through the channel are limited in number, and the phone shows that they came
from the Mac, so that a process running as the owner cannot bury the phone in prompts.

Two things need no phone, and need the Mac's administrator instead, whose password or Touch
ID macOS asks for: linking the first phone, when no phone exists yet, and
[starting over](#starting-over). A third, beginning a recovery, needs the same administrator as
well as [the recovery key](#the-recovery-key) (the owner's decision of 2027-01-01). A process
running as the owner cannot pass that prompt without the owner. Without it, an agent already on
the Mac could link a software "phone" of its own before the owner does, and approve everything
from then on.

### The owner is a phone

- **The QR code** carries the addresses the service listens on, a single-use code that
  lives ten minutes, and the fingerprint of the service's listener key. The phone connects,
  pins that key, and sends its public signing key with the code.
- **A check code typed on the Mac.** Linking reuses the exchange that approver devices have
  today: the phone commits to its key before the service reveals its own nonce, and the
  phone then shows a short code over both. The owner types that code on the Mac. The Mac
  never shows it before it was typed, so it cannot be confirmed without the phone in hand, and
  someone who photographed the QR code cannot search for a key that gives the same code. The
  system prompt that confirms the link then repeats the typed code, for the owner to compare
  with the phone (the owner's decision of 2027-01-01). Whoever scans
  first would otherwise own the service.
- **Only the first phone is linked that way.** Once a phone is linked, a new code can only
  be made as a request that a linked phone approves.
- **Phones approve everything they can show.** There is no passkey in this mode. A kind of
  request that the device text cannot yet show in full is refused, with the reason, until
  that text exists. The first versions say which kinds those are.
- **Phones talk to the service directly**, over TLS with the pinned key. Today a trusted
  app carries a phone's messages and signs the calls; the phone's own key signs approvals
  only. Calling directly therefore needs a way to authenticate each call from a phone that
  does not ask for Face ID every time, next to the key that signs approvals. That is new
  work in the service and in the iPhone app.
- The approval web pages, passkeys and trusted devices are not part of this mode.

### The recovery key

The phone's key lives in its secure chip. It cannot be backed up or moved to a new phone,
and re-enrolling Face ID destroys it. So there must be a second way to link a phone. By the
owner's decision of 2027-01-01 it is offered only once phones can be alerted of a recovery,
which needs the push relay. Until then only [starting over](#starting-over) helps.

- The iPhone app, on a linked phone, makes a key pair. The service keeps the public half once
  that same phone has approved it, so that nothing on the Mac can swap in a key of its own.
  The app saves the private half to the owner's own 1Password vault, never the warden vault,
  on the phone. It never touches the Mac or the service, is never shown and is never written
  to a file.
- To link a phone with it, the owner starts a pairing on the Mac, where the system asks for the
  administrator's password or Touch ID. The new phone then reads the key from the owner's
  1Password and signs its own link: its keys, this service, a nonce and an end time. The key can
  be used again, and replaced with a phone's approval.
- The service's token cannot read that vault, so the service cannot recover itself.
- Using the key is announced to every linked phone. A linked phone can approve it at once or
  cancel it, each with Face ID, so a thief holding a locked phone can do neither. If no
  phone answers, the recovery takes effect after 24 hours, which count only while the service
  runs and phones can reach it. One hour would pass unseen while the owner sleeps or the alert
  fails to arrive.
- A recovery that no phone approved removes every earlier phone. The rules those phones
  saved and the access they approved stay, as when a phone is removed today, and the new
  phone lists them for review.

What this leaves open, stated in the app: anything running as the owner on the Mac that
obtains one 1Password approval from the owner can read the recovery key. It cannot start a
recovery with it unless the owner also answers the administrator's prompt. Against whoever has
both, the 24 counted hours and the alert are the defence, and the alert depends on the push
relay delivering it.

### Starting over

The last resort, for a phone lost before the recovery key exists, or a phone and the key
both lost. The Mac's administrator resets the service. It forgets every phone, every agent,
every rule, all access and the 1Password token, and keeps the audit log. The result is an
empty warden that links a first phone again, so a reset can never hand over what warden
protects. Forgetting the token does not revoke it: only 1Password's website can, and the app
sends the user there. `warden-server` offers the same to whoever administers a host without
the app.

### Reaching the service

- On the home network the phone finds the service by local discovery and recognises it by
  the pinned key.
- Away from home the phone needs Tailscale. The app offers two ways: a tailnet node inside
  the service, which shows in the tailnet as a device of its own and needs no Tailscale on
  the Mac, or the Mac's own Tailscale if it is installed. For a first-time user the app
  opens Tailscale's sign-up in the browser and then the page that approves the device.
- Tailscale carries traffic and nothing more. Identity comes from the pinned keys, so this
  mode needs no certificate, no MagicDNS, no Tailscale Service and no change to a tailnet's
  default policy. A stricter policy can hide the node from the owner's other devices. Setup
  therefore tests the connection from the phone, and names the policy when it fails.
- **The service carries a reduced build of Tailscale.** The default one listens on every
  network of the Mac and sends its logs to Tailscale. Both are left out of the build.
- **The node's key expires**, after 180 days in the tailnet that was tested. The service says
  so ahead of time and takes the owner through a new login. Until then the phone reaches it at
  home only, or through the Mac's own Tailscale.
- Agents on other machines reach the service the same two ways, and pin the same key: the
  pairing code they are given carries its fingerprint.
- The service listens on the Mac itself, on the tailnet, and on the networks the owner
  marked as home. On any other network, a café's included, it does not listen. One exception:
  the tailnet node keeps two UDP sockets open on every network, for its encrypted tunnel.

### 1Password

- **A service account, not Connect.** One token, limited to the warden vault, read-only,
  and nothing else to run. It is a new secret backend next to the Connect one, behind the
  existing `SecretBackend` trait. Connect stays for existing deployments.
- **How the token is made.** With 1Password's command-line tool, run in the owner's session. The
  app creates the vault, creates the service account for that vault with read access only, and
  hands the token to the service through the control channel. The token is never displayed. The
  owner never types a command. The prototype made the vault, an item and the service account with
  the tool. 1Password's SDK has a sign-in through the 1Password app too, and calls that create
  vaults and items, but none that creates a service account was found in its Go version. That was
  read, not tried. So the Mac still needs the tool, for setup only.
- **The user installs that tool, from 1Password.** The app neither fetches it nor carries it:
  1Password's terms for developers forbid distributing it. The app sends the user to
  1Password's install page, whose package needs no terminal. The 1Password app's menu bar also
  has an **Install 1Password CLI** item. What it does on screen is unverified.
- **The app shows the one next step.** It looks for the tool where 1Password's package and
  Homebrew put it, and checks its signature and version. It then opens the screen of the
  1Password app with the switch that lets the tool ask for an unlock, and waits for an account
  to appear. No account does not prove that the switch is off: macOS may have refused the app
  access to 1Password's data, or the 1Password app may not be running. The app then names all
  three. This was tried with the switch simulated off, and not from a signed Mac app.
- **Revoking the token happens on 1Password's website.** The tool cannot do it, so the app sends the
  user to the page and says what to press there. To replace the token the app makes a new service
  account for the same vault, and the old one is then removed on the website.
- **The owner chooses when the token ends,** or that it does not, each time the app makes one. Warden
  reminds by [the end that was chosen](2026-12-31-secrets-design.md#linking-the-vault).
- **The app is for 1Password users.** It requires a 1Password account and the 1Password app
  on the Mac, and says so, and that the tool is needed, before anything is installed. There
  is no path that pastes a token by hand.
- **What the screens say**, in this order: warden is creating a vault named for it, and a token limited
  to reading that one vault; what you put in that vault is
  what warden may hand out on your approval; nothing is handed out before you approve it on your
  phone. The service then lists the vaults the token reaches and refuses a token that reaches
  more than one. Only after that does a screen say "Warden can only read the warden vault", as
  [the owner decided](2026-12-31-secrets-design.md#decisions). No screen
  says that warden checked that it cannot write: the app asks for a read-only token, and the
  service cannot prove that it got one. The [secrets design](2026-12-31-secrets-design.md#what-the-app-can-truthfully-say)
  has the sentences, with what must not be said.
- **Limits.** A personal 1Password plan allows 1,000 requests a day across the account, and
  1,000 reads an hour per token. A secret is still read fresh each time a grant uses it, as
  today, and is never cached. The list of what the vault holds is read when the owner changes
  it, not continuously. Each agent has a daily share, counted in requests, so that one agent
  in a loop cannot spend the account's day. At the limit, warden refuses and says why.
- **The service reads through 1Password's SDK, not the command-line tool.** Its terms allow an app
  to carry the SDK, and not the tool. A fresh read by IDs costs 1 request through the SDK and 2
  through the tool. An ordinary day, 200 reads by 3 agents, comes to about **202** through the SDK
  and 403 through the tool, against a pass mark of 300. Both are extrapolated, the first from 21
  reads. The 202 holds only if one client stays open: a new client for each read costs 400.
- **The SDK did not cache the value.** In the prototype the next read after the owner's edit
  returned the new value. Reads use IDs, because a read by names costs 2. Listing the vault's items
  cost nothing and was fresh, but the list has no version numbers: the service gets those from the
  items, at 1 request each.
- **The SDK runs in a small helper program** with a system user of its own, as
  [the owner decided](2026-12-31-secrets-design.md#decisions) on 2027-01-01. 1Password has no official Rust
  library. Three ways were weighed, the last of which gives up the SDK:

  | Way | What it costs |
  |---|---|
  | A small helper program built from the Go SDK, started by the service and kept running | A Go toolchain in the release build, one more signed program that root owns, and a protocol between the two. The helper alone carries the memory entitlement below. |
  | The SDK's core, a WebAssembly file, inside the Rust service | An interface that 1Password does not document for other hosts, about 104 more crates, and about 430 MB of memory while it loads. The service itself carries the entitlement, or runs the core in an interpreter that was never tried with a real token. |
  | The command-line tool that the user installed, its signature checked | 403 requests on the ordinary day, over the mark, and a new process for each read. Homebrew's copy can be changed by the owner's user, and the service runs only programs that root owns. |

  The prototype recommended the first: it meets the mark through the SDK's public functions, and
  keeps the entitlement and 1Password's closed core in a process that holds only the token. The
  [secrets design](2026-12-31-secrets-design.md#the-reader) builds on it, with one change: the
  helper gets a system user of its own. Started by the service, as
  the service's user, it could read the service's keys and enter its database.
- **The memory entitlement.** Under the hardened runtime, which notarization requires, macOS killed
  both the Go and the Rust program unless they were signed with
  `allow-unsigned-executable-memory`. `allow-jit` was not enough. The entitlement lets a process
  create memory that is both writable and executable, so a memory flaw in it is easier to turn into
  running code. It should not go on the service that holds everything else.
- **What the first version holds.** API secrets, SSH by certificate and commit signing. The
  token is read-only, so the app creates the SSH authority key and the signing key in the
  warden vault through the owner's session, as it does the token. GitHub Apps, releases,
  the SSH relay, the issuer and the cloud providers come later.
- **Changing what warden holds while it runs.** Adding or changing a target or a secret
  becomes a request that a phone approves, applied without a restart. The phone approves
  the new digest, and the service checks at each start that a linked phone signed the one
  it loads. Today the approved digest is kept outside the database, where the service
  cannot write it. Here the service keeps it, so a service process that was taken over
  could alter it. The [secrets design](2026-12-31-secrets-design.md#where-the-approved-catalog-lives)
  found no place for it that the service cannot write, and says what is given up. The owner
  accepted that to start with, for the first version.

### Notifications

A notifier is not required in this mode. The service gains a channel that asks the project's
push relay to wake the phone, with a random identifier and no content. The phone then
fetches the request from the service itself. The Mac app also shows that a request is
waiting.

### Agents

- **On the same Mac:** the app holds the `warden` command line. "Connect an agent" makes its
  key, asks the service to enrol it, and the phone approves. For Claude Code the app also
  installs the plugin.
- **On another machine:** the app shows a pairing code. `warden login` with that code sends
  the machine's public key, the phone approves, and the command line receives what it needs.
  This replaces the two copies by hand of today, in every mode.
- **The command line for setup.** `warden-server setup` walks the same states in a terminal,
  prints the QR code there, and has a machine-readable form. An agent can run it for the
  owner: the phone steps and the 1Password unlock remain the owner's. The skill of
  [#247](https://github.com/caldrin-dev/warden/issues/247) is written against it.

### What the same-Mac layout gives up

The [threat model](../../threat-model.md) gains a section for this mode, and the app's
introduction says the same in plain words.

- **Holds:** an agent running as the owner cannot read the service's files or memory, cannot
  approve anything, and cannot change the service without a phone or the administrator's
  password. The prototype confirmed the files, the memory and the programs, in a virtual machine.
  Root ownership and file modes protect the files and the programs.
- **Does not fully hold: keeping the service running.** An agent running as the owner can start an
  idle system job, and can cause a job to start suspended: the service's next start, or the job
  that switches versions. In the prototype it could not restart the running service. It gains no
  access by this: warden stops answering until the watcher resumes it, and the phone is alerted.
- **Does not hold against root.** Most Mac owners are administrators. An agent that obtains
  the owner's password, or an approval of a system prompt, can read the 1Password token.
- **Does not cover the owner's own credentials.** The agent runs as the owner and reaches
  the owner's GitHub login, SSH keys and 1Password prompts. Warden protects what it holds.
  #186 is the fix and is not part of this design.

## What this needs from the iPhone side

- An app that scans the QR code, pins the service's key, makes a signing key in the secure
  chip, shows the check code, and speaks the approver-device protocol directly to the
  service.
- A second key on the phone that authenticates its calls without Face ID.
- A push relay run by the project, which holds the Apple push key and learns only a device
  token and a random identifier.

The Mac app is released only once the iPhone app and the relay exist: every step after the
install needs the phone, and the recovery alert needs the relay.

## What the prototypes proved

Four things had no confirmed recipe. Each got a throwaway prototype on 2026-12-31. None used a
Developer ID or notarization, so both are untested everywhere.

- **The service on macOS: works in a virtual machine, with one weakness**
  ([findings](../../design/standalone-prototypes/service-install.md)). With System Integrity
  Protection on, an administrator who does not use `sudo` and an ordinary user could not read or
  change the service, debug it, or restart it while it ran. What kept them from the files and
  programs is root ownership and file modes. An update that was killed, cut off by a reboot or by
  a forced kill of the virtual machine, or broken, always ended on a version that runs. The
  weakness: an unprivileged local user can start an idle system job and can cause a job to start
  suspended, and the prototype resumes the service only during an update. After an ordinary crash
  it stays suspended. The packages were unsigned, and a small stand-in ran in place of PostgreSQL.
- **Tailscale inside the service: proven on one Mac**
  ([findings](../../design/standalone-prototypes/tailnet.md)). A Rust program joined by key and
  by login link, and another device of the tailnet reached it: the same Mac, through its own
  Tailscale app. Untested: a phone on mobile data, which must be tested before release, and a
  new login after the key expires.
- **1Password by service account: proven on a Families plan, within budget through the SDK**
  ([findings](../../design/standalone-prototypes/onepassword.md)). The token reads one vault and
  was refused every write. An ordinary day comes to about 202 requests with the SDK and 403 with the
  command-line tool, both extrapolated, against a pass mark of 300. The SDK read secrets from a Go
  and from a Rust program with no terminal, no home directory and no file writes. Untested: a real
  launch daemon, a client open for hours, the request limit, a signed Mac app calling the tool, and
  an Individual plan.
- **PostgreSQL carried in the app: proven**
  ([findings](../../design/standalone-prototypes/postgres.md)). Built from source it takes 15 MB,
  starts in 0.13 s and passed the 335 broker tests that were run. A major version change took
  about 2 s by dump and restore, and the release that makes it carries both versions. Untested:
  the same under launchd and a user of its own, and macOS versions before 27.3.

### Still to test

Before the Mac app part relies on them:

- An update, and a failed upgrade, seen in the Installer app. Only a first install and a refused
  older package were seen there.
- A real loss of power during an update. The prototype's virtual machine was killed instead.
- The `launchctl` commands not tried from an account without `sudo`, `enable` among them, and
  whether unloading and loading a job again clears a prepared suspended start.
- Recovery from a suspended start after an ordinary crash, by the watcher, with its alert.
- The service's and the database's own checks of who connects. The permissions in front of them
  refused first, so their refusals never ran.
- Everything about Developer ID signing and notarization: a signed package, Gatekeeper on a
  download, and how System Settings names the service.
- What the program that reads 1Password needs on a real Mac. The list is in the
  [plan](../plans/2026-12-31-first-time-setup.md#what-earlier-parts-require-of-the-mac-app), with what
  that part must do before a release.

Before the 1Password part relies on them: the eight trials of the
[secrets design](2026-12-31-secrets-design.md#to-be-tried-before-building). Among them are a program that
hosts the SDK in a real launch daemon with no user logged in, and a client kept open for a day. The
request limit is not reached on purpose, by the owner's decision, so warden has to hold at it without
anybody having seen its error.

## Open risks

- **A service that starts suspended.** An unprivileged local user can cause it, and can also start
  an idle system job. The root-owned watcher and the alert to the phone that answer it are
  required and not built. The prototype resumes the service only during an update.
- **1Password's terms.** They forbid using its developer tools for a product that competes with
  1Password, and 1Password lists a credential broker of its own. Whether warden falls under that
  is for 1Password to say. Bead `warden-t6ea.18` tracks getting its answer before the Mac app
  ships, and the question is still open.
- **What shipping the SDK obliges.** By the same terms, whoever ships the app needs terms of service
  and a privacy policy for its users, with a ban on reverse engineering 1Password's components. They
  must report a security incident, or a vulnerability in the app that could affect 1Password, within
  24 hours. They indemnify 1Password. 1Password can revoke the licence at any time, for any reason,
  and this mode reads its secrets no other way. How the terms for users fit an open source app
  belongs with the question to 1Password.
- **The daily limit.** At 1 request per read an account's day ends after about 1,000 reads, shared
  with every other service account of that account. A new client for each read halves that, and each
  restart uses some of it.

## Parts and order

1. The four prototypes. **Done** on 2026-12-31.
2. Standalone mode: start with nothing, own database, setup states, control channel, and
   `warden-server` built, tested and released for macOS.
3. The owner is a phone: pairing, the check code, later phones by approval, the recovery
   key, starting over, the direct listener with its call authentication, and the statements
   for setup changes.
4. The 1Password service-account backend, and changes to what warden holds while it runs.
5. The Mac app: signing, notarization, installing and updating the service. It starts with what
   is [still to test](#still-to-test).
6. Reaching the service: local discovery, the two ways to use Tailscale.
7. Agents: pairing by code, `warden-server setup`, machine-readable output, the skill.
8. The threat model, the assurance case and the documentation, with each part.

## Decisions

The owner's, on 2026-12-31:

- Less technical users run the service on their own Mac, as a daemon with a small app.
  Technical users install the same daemon anywhere and use the command line.
- The phone is linked first, by QR code, before 1Password. One phone per code; any later
  code needs the first phone's approval.
- The phone reaches the Mac on the home network, or through Tailscale. The app can hold
  Tailscale itself or use the Mac's, and guides a first-time user to an account.
- A recovery key links a new phone when a phone is lost. It is stored in the owner's own
  1Password vault, never the warden vault, with their approval.
- Warden has its own iPhone app.
- The app assumes a 1Password user.
- A recovery that no linked phone answers takes effect after 24 hours. Decided further on
  2027-01-01: only hours count in which the service ran and phones could reach it, and no
  recovery is offered until phones can be alerted.
- The Mac's administrator can start over, which empties warden, as the last resort.
- Linking the first phone needs the Mac's administrator.
- The Mac app does not fetch or carry 1Password's command-line tool. The user installs it from
  1Password, and the app guides them. Decided after the prototype, in place of the author's
  earlier choice that the app fetches it.

The author's, open to override:

- One service with a standalone mode, not a wrapper and not a second broker.
- PostgreSQL carried in the app, not an embedded store.
- The app has no authority: every change that matters is confirmed on a phone.
- A check code that the phone shows and the owner types on the Mac.
- Trust comes from pinned keys. Tailscale only carries traffic.
- A 1Password service account for this mode, made through the owner's own session.
- The service reads 1Password through its SDK, not its command-line tool.
- The recovery key is a key pair, and its use alerts linked phones. That the iPhone app makes it
  is the owner's decision of 2027-01-01, in place of the author's earlier choice of the Mac.
- The service's programs are root-owned and outside the app, at the cost of the
  administrator's password at each update. Updates are announced to phones, not held.
- PostgreSQL under its own user, with today's role separation. The installer creates and
  migrates the database, and a launch daemon runs it.
- PostgreSQL is built from source, and changes major version by dump and restore.
- The first version holds API secrets, SSH by certificate and commit signing.
- The service listens only on the Mac, the tailnet and networks marked as home, but for the
  tunnel's two UDP sockets.
- Tailscale is carried in a reduced build, without its own listener or log upload.
- The approval web pages, passkeys and trusted devices are not part of this mode.
- A kind of request the phone cannot show in full is refused until it can.

## Left to the builder

- The names of the mode, its settings and its commands.
- The form of the control channel and of the setup states.
- Whether the phone app is modelled as a built-in trusted app or as a new kind of caller.
- In the design of the 1Password part: which of the [three ways](#1password) hosts the SDK. It
  recommends one, and the owner decides.
- In the design of the "reach" part: whether Tailscale is linked into the service or runs as a
  small helper process, and whether Tailscale's own Rust crate can replace the Go library.
- How standalone mode gets its PostgreSQL on Linux.
- The look of the Mac app, which the owner chooses from mock-ups in the design of that part.
