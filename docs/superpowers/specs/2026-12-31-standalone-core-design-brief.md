# Run warden with nothing configured, in standalone mode

## What changes

`warden-server` gains a mode, asked for by name, in which it starts with no phone, no 1Password and no settings by hand, and says what is missing. It is the foundation for the phone, 1Password and Mac app parts. Your present deployment does not change.

## The evidence

- Today the service refuses to start without an owner, a notifier, a secret store and an approved catalog, so nothing can be linked first.
- Today the database's rights and later migrations are SQL that a person copies by hand.
- Two reviews found ways to take over or impersonate the first design. This version closes them.

## Your decisions

Nothing is open. You can override these calls:

- **[call]** Linking the first phone and starting over need a fresh password or Touch ID prompt each time, checked by a small root helper. Other option: any program running as root, so a recent `sudo` would pass unseen. Without the Mac app it stays root, on a machine used for warden alone. Neither stops an attacker who already has root and targets warden.
- **[call]** Once the last phone is gone, only the recovery key or starting over links another. Other option: the administrator links a new phone and gets everything warden holds.
- **[call]** Agents on the same Mac get nothing until the encrypted listener of the phone part exists. Until then nothing listens. Other option: plain local connections, which another user of the Mac could read.
- **[call]** The setup state is worked out from facts each time, never stored.
- **[call]** When something is wrong the service stays up and says why, where today's stops.
- **[call]** One command creates the database, migrates it and sets its rights. The service itself never can.
- **[call]** Starting over makes a new, empty warden and moves the audit log into it.
- **[call]** If the service's keys are lost, it refuses to start and never makes new ones by itself.
- **[call]** Any program running as you on the Mac can read the setup state, but change nothing.
- **[call]** No release has the mode until all of this part is merged.
- **[call]** Secrets in local files, for command-line users, come back with the agents' listener.
- **[guess]** macOS asks each time with the settings we chose. The Mac app part must prove it.

## What it costs

- Eleven pull requests, mostly one after another. Nothing useful to you yet: no phone can be linked until the next part.
- The Mac app part gains a root helper to build.
- Going back after a failed update needs a copy of the database made before it, and is allowed only if nothing was approved or revoked since.
- After starting over, the old 1Password token stays on the disk until the service starts again, and you must revoke it on 1Password's website.

## Details

[Full details](2026-12-31-standalone-core-design.html)
