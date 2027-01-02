# Read secrets from your own 1Password

## What changes

Warden on your Mac reads one 1Password vault made for it. To change what it can hand out, you edit that vault and approve the difference on your phone, without a restart. Existing deployments do not change.

## The evidence

- A personal account allows 1,000 requests a day. An ordinary day costs about 202.
- 1Password's library has closed code, and macOS runs it only with weaker memory protection.
- Two review rounds left no critical problem. A final check's corrections were not reviewed again.

## What you decided

All eight are decided, on 2027-01-01. Nothing awaits you.

1. **1Password's code** runs in a small separate program with its own system user. It cannot read warden's keys.
2. **The token's expiry** is your choice each time the app makes one, no expiry included. Warden reminds you by the date you chose. Without one there is nothing to remind, and the app says so.
3. **Three words:** linking asks you, once, to find them in 1Password on your phone. That makes linking a false vault harder, but proves nothing.
4. **Test accounts,** trials and their clean-up are allowed for good. Nobody asks again.
5. **The request limit** is not reached on purpose. Warden pauses after repeated failures whatever the error, and tells you that the limit may be the reason.
6. **The token** lies for now in a file that only warden's service can read, unencrypted. A backup would hold a working token. Before the Mac app ships, the system keychain and the Mac's security chip are tried, and the strongest that works with nobody logged in is kept.
7. **Warden itself keeps the list** of what it can hand out, to start with. Nothing outside would notice a false list, but whoever takes over warden can read the vault anyway.
8. **"Warden can only read the warden vault"** appears once warden has checked its token. Earlier screens say what the app is creating: a vault named for warden, and a token limited to reading it.

You can override these calls:

- **[call]** Only the Mac's administrator side hands over tokens, so agents cannot block renewal.
- **[call]** Changing an entry ends agents' access to it.
- **[call]** Your phone approves SSH and signing keys. Other secrets can be rotated without asking.
- **[call]** Agents together get 800 of the 1,000 requests, and one agent at most 400.

## What it costs

- Ten pull requests. Nothing is usable before the Mac and iPhone apps exist.
- Whoever takes over warden can read its whole vault. Removing the service account stops further reading, but you must replace what was read. Your other vaults stay out of reach.
- 1Password must still say whether its terms allow this.

## Details

[Full details](2026-12-31-secrets-design.html)
