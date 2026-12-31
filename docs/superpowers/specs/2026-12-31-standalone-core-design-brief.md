# Run warden with nothing configured, in standalone mode

## What changes

`warden-server` gains a mode, asked for by name, in which it starts with no phone, no 1Password and no settings by hand, and says what is missing. It is the foundation for the phone, 1Password and Mac app parts. Your present deployment does not change.

## The evidence

- Today the service refuses to start before everything is set up, so nothing can be linked first.
- The database's rights and migrations are SQL copied by hand.
- Two rounds of review found ways to take over the first design. This version closes them.

## Your decisions

Nothing is open. You can override these calls:

- **[call]** Linking the first phone and starting over need a fresh password or Touch ID prompt each time, checked by a small root helper. Other option: any program running as root, so a recent `sudo` would pass unseen. Without the Mac app it stays root, on a machine used for warden alone. Neither stops an attacker who has root.
- **[call]** Once the last phone is gone, only the recovery key or starting over links another. Other option: the administrator links a new phone and gets everything warden holds.
- **[call]** Agents on the same Mac get nothing until the encrypted listener of the phone part exists. Other option: plain local connections, which another user of the Mac could read.
- **[call]** The setup state is worked out from facts each time, never stored.
- **[call]** When something is wrong the service stays up and says why, where today's stops.
- **[call]** One command creates the database, migrates it and sets its rights. The service itself never can.
- **[call]** Starting over makes a new, empty warden and moves the audit log into it.
- **[call]** If the service's keys are lost, it refuses to start and never makes new ones by itself.
- **[call]** If an older database was restored, the service refuses to start, so no removed phone comes back. Other option: trust whoever restores. Restoring the whole Mac goes unnoticed: the Mac app part owes that.
- **[call]** Any program running as you on the Mac can read the setup state, but change nothing.
- **[call]** No release has the mode until all of this part is merged.
- **[call]** Secrets in local files, for command-line users, come back with the agents' listener.
- **[guess]** macOS asks each time with the settings we chose. The Mac app part must prove it.

## What it costs

- Eleven pull requests, one after another. No phone can be linked until the next part.
- The Mac app part gains a root helper to build.
- Going back after a failed update needs a copy of the database, and works only if nothing was approved or revoked.
- After starting over, you must revoke the old 1Password token on 1Password's website. It stays on disk until a restart.

## Details

[Full details](2026-12-31-standalone-core-design.html)
