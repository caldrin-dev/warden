# Read secrets from your own 1Password

## What changes

Warden on your Mac reads one 1Password vault made for it. To change what it can hand out, you edit that vault and approve the difference on your phone, without a restart. Existing deployments do not change.

## The evidence

- A personal account allows 1,000 requests a day. An ordinary day costs about 202.
- 1Password's library has closed code, and macOS runs it only with weaker memory protection.
- Two review rounds left no critical problem. The last corrections were not reviewed again.

## Your decisions

All eight await you. The design assumes each recommendation.

1. **Where should 1Password's code run?** Recommended: in a small separate program with its own system user. It then cannot read warden's keys.
2. **Should warden's token expire?** Recommended: after one year, with reminders. Old copies then stop working. So does warden, if you ignore them.
3. **Should linking ask you to find three words in 1Password on your phone?** Recommended: yes, once. It makes linking a false vault harder, but proves nothing.
4. **May I make one more throwaway service account?** Recommended: yes, with a test vault, read-only, for 7 days. It shows what 1Password's documents leave open, and needs you at the Mac.
5. **May that account reach the request limit once?** Recommended: yes. Nobody has seen what the limit looks like to warden. It uses up that day's 1,000 requests. Without it, warden still pauses after repeated failures.
6. **May the token lie unencrypted in a folder that your user cannot read?** Recommended: yes for now. 1Password advises against it, and a backup would hold a working token. Encrypting it with the Mac's security chip is tried before the Mac app ships.
7. **May warden itself keep the list of what it can hand out?** Recommended: yes. Nothing outside would notice a false list, but whoever takes over warden can read the vault anyway.
8. **When should the app say that only the warden vault can be read?** You asked for every step.
   1. Recommended: once warden has checked its token. Earlier screens say it is being given one vault. Every sentence is then true when shown.
   2. At every step. The early ones then claim something unchecked.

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
