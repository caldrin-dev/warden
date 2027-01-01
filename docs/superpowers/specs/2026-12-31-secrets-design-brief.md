# Read secrets from your own 1Password

## What changes

Warden on your Mac reads one 1Password vault made for it, through a service account that you approve. You add, change or remove what it can hand out by editing that vault, then approving the difference on your phone, without a restart. Existing deployments do not change.

## The evidence

- A personal 1Password account allows 1,000 requests a day. An ordinary day, 200 reads, costs about 202.
- 1Password's library has a closed core, and macOS runs it only in a program with weaker memory protection.
- A program on your Mac could offer warden its own vault, with its own SSH and signing keys.

## Your decisions

1. **Where should 1Password's code run?** Recommended: in a small separate program. It then stays apart from the keys that decide who owns warden. It adds the Go language to the build.
2. **Should warden's 1Password token expire?** Recommended: after one year, with reminders from 30 days before. A copy in an old backup then stops working. Renewal takes one 1Password approval and one on your phone. If you ignore the reminders, warden hands out nothing.
3. **Should linking the vault ask you to find three words in 1Password on your phone?** Recommended: yes, once. They prove that the vault is yours.
4. **May I make one more throwaway service account** in your 1Password, with a test vault, read-only, for 7 days? Recommended: yes. Building waits for what it shows about errors and field types.

You can override these calls:

- **[call]** Nobody types the details of a secret into warden. It reads the vault and proposes what changed.
- **[call]** Changing or removing an entry ends the access that agents have to it. An SSH certificate already given works until it expires.
- **[call]** Your phone approves which SSH and signing keys are used. Other secrets can be rotated in 1Password without asking.
- **[call]** Agents together get 800 of the 1,000 requests, and one agent at most 400.
- **[call]** Each phone remembers the last list it saw, and warns if warden's differs.
- **[call]** The token lies unencrypted in a folder that your user cannot read. 1Password advises against storing it in plaintext. But warden starts without you, so an encryption key would lie beside it.
- **[guess]** Archived items and revoked tokens give a clear error. This is tried first.

## What it costs

- Ten pull requests, after the phone part. Nothing is usable before the Mac and iPhone apps exist.
- If someone takes over the warden service, they can read the whole warden vault until you remove its service account on 1Password's website. Your other vaults stay out of reach.
- One question for 1Password joins the open one about its terms: whether a service may store its token.

## Details

[Full details](2026-12-31-secrets-design.html)
