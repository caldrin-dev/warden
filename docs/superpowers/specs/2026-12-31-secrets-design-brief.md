# Read secrets from your own 1Password

## What changes

Warden on your Mac reads one 1Password vault made for it. To change what it can hand out, you edit that vault and approve the difference on your phone, without a restart. Existing deployments do not change.

## The evidence

- A personal account allows 1,000 requests a day. An ordinary day costs about 202.
- 1Password's library has closed code, and macOS runs it only with weaker memory protection.
- Two reviews found holes. This version answers them, and was not reviewed again.

## Your decisions

None is decided. The design assumes each recommendation.

1. **Where should 1Password's code run?** Recommended: in a small separate program with its own system user. It then cannot read warden's keys.
2. **Should warden's token expire?** Recommended: after one year, with reminders from 30 days before. An old copy then stops working. If you ignore them, warden hands out nothing.
3. **Should linking ask you to find three words in 1Password on your phone?** Recommended: yes, once. It makes linking a false vault harder. It fails against a program that can already use your 1Password.
4. **May I make one more throwaway service account?** Recommended: yes, with a test vault, read-only, for 7 days. It needs you at the Mac, and one trial (refusable alone) uses up that day's 1,000 requests. Building waits for it.
5. **May the token lie unencrypted in a folder that your user cannot read?** Recommended: yes for now. 1Password advises against it, and a backup would hold a working token. Encrypting it with the Mac's security chip is tried before the Mac app ships.
6. **May warden itself keep the list of what it can hand out?** Recommended: yes. Nothing outside would notice a false list, but whoever takes over warden can read the vault anyway.

You can override these calls:

- **[call]** The separate program never ships without that system user.
- **[call]** Only the Mac's administrator side hands over tokens, so agents cannot block renewal.
- **[call]** Warden reads the vault and proposes what changed.
- **[call]** Changing an entry ends agents' access to it. SSH certificates already given work until they expire.
- **[call]** Your phone approves which SSH and signing keys are used. Other secrets can be rotated without asking.
- **[call]** Agents together get 800 of the 1,000 requests, and one agent at most 400.
- **[call]** Your phone warns if warden's list is older than one it saw. That catches restored backups, not a taken-over warden.
- **[guess]** Archived items and revoked tokens give clear errors. Tried first.

## What it costs

- Ten pull requests, after the phone part. Nothing is usable before the Mac and iPhone apps exist.
- Whoever takes over warden can read its whole vault until you remove the service account on 1Password's website. Your other vaults stay out of reach.
- 1Password must still say whether its terms allow this.

## Details

[Full details](2026-12-31-secrets-design.html)
