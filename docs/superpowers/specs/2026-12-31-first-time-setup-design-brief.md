# Install warden from a Mac app, with the phone linked first

## What changes

A less technical person opens a notarized Mac app, links their iPhone by QR code, lets the app set up a 1Password vault, and approves a first request, with no terminal and no second machine. It is today's broker in a new standalone mode, which technical users and agents drive from the command line. Existing deployments do not change.

## The evidence

- Setup today is 22 manual steps on a dedicated Linux host, and the broker cannot start before 1Password is set up, so the phone cannot come first.
- Approving from a phone's key is already built, but a phone cannot be the first thing linked and cannot approve another phone.
- No Mac build of the broker exists, and nothing is Apple-signed.

## Your decisions

- **When no phone answers a recovery, how long before it takes effect?** I recommend 24 hours. One hour passes unseen while you sleep, and a linked phone can approve at once with Face ID.
- **A last-resort reset by the Mac's administrator that empties warden** (phones, agents, rules, the 1Password token)? I recommend yes. It can never hand over what warden protects.
- **Linking the first phone asks for the Mac's administrator password or Touch ID?** I recommend yes. Without it an agent already on the Mac could link a fake phone before you do.

What you already decided:

- The service runs on the user's Mac with a small app; technical users install it anywhere (owner's decision).
- The phone is linked first by QR code; any later code needs the first phone's approval (owner's decision).
- Home network, or Tailscale inside the app or the Mac's own, with guided sign-up (owner's decision).
- A recovery key in the user's own 1Password vault, never the warden vault (owner's decision).
- Warden's own iPhone app, and the app assumes a 1Password user (owner's decision).

My calls, which you can override:

- **[call]** One service with a standalone mode, not a second broker.
- **[call]** The Mac app has no authority. Every change that matters is confirmed on the phone.
- **[call]** The app fetches 1Password's own command-line tool itself. The user only turns on one switch in 1Password.
- **[call]** A 1Password service account replaces Connect in this mode: one read-only token for one vault.
- **[call]** The service's programs are owned by root and outside the app, so updates ask for the administrator's password.
- **[guess]** 1Password's terms allow an app to fetch and run their tool, and a personal plan's 1,000 requests a day is enough.

## What it costs

- A large effort in eight parts, starting with four prototypes. The Mac app can only be released once the iPhone app and a push relay that the project runs permanently exist.
- Weaker than a dedicated host, and the app says so: an agent that becomes root on the Mac can read the 1Password token, and your own logins stay within the agent's reach.
- An Apple Developer account for signing and notarization.

## Details

[Full details](2026-12-31-first-time-setup-design.html)
