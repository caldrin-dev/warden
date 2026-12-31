# Run warden with nothing configured, in standalone mode

## What changes

`warden-server` gains a mode, asked for by name, in which it starts with no phone, no 1Password and no settings by hand, says what is missing, and hands out nothing until both exist. It is the foundation that the phone, 1Password and Mac app parts build on. Your present deployment does not change.

## The evidence

- Today the service refuses to start without an owner, a notifier, a secret store and an approved catalog, so nothing can be linked first.
- Today the database's rights and later migrations are SQL that a person copies by hand.
- On a Mac, any local program could forge the Tailscale header that says who the owner is, so this mode must ignore it.

## Your decisions

Nothing is open. The design you approved on 2026-12-31 settles what is yours.

My calls, which you can override:

- **[call]** The setup state is worked out from facts each time, never stored, so it cannot disagree with them.
- **[call]** When something is wrong the service stays up and says why, where today's stops.
- **[call]** One command creates the database, migrates it and sets its rights. The service itself never can.
- **[call]** Starting over makes a new, empty warden and moves the audit log into it, so nothing can be forgotten by mistake.
- **[call]** "The Mac's administrator" means a program running as root. Warden cannot tell whether a person answered the password prompt, and the threat model says so.
- **[call]** If the service's keys are lost, it refuses to start and never makes new ones by itself.
- **[call]** Agents reach it only from the same computer until the phone part brings an encrypted listener.
- **[call]** Any program running as you on the Mac can read the lists of agents, phones and live access, but change nothing.
- **[call]** Secrets in local files stay possible for command-line users. Connect and the SSH relay are refused in this mode.
- **[guess]** A Mac gives the control socket its folder's group, as macOS documents. A test checks it.

## What it costs

- Eleven pull requests, several in parallel. Nothing useful to you yet: no phone can be linked until the next part.
- Going back after a failed update needs a copy of the database made before it. The Mac app's part has to make that copy.
- After starting over, the old 1Password token stays on the disk until the service starts again, and you must revoke it on 1Password's website.

## Details

[Full details](2026-12-31-standalone-core-design.html)
