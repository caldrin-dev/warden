# Install warden from a Mac app, with the phone linked first

## What changes

A less technical person opens a notarized Mac app, links their iPhone by QR code, lets the app set up a 1Password vault, and approves a first request, with no terminal and no second machine. It is today's broker in a new standalone mode, which technical users and agents drive from the command line. Existing deployments do not change.

## The evidence

- Setup today is 22 manual steps on a dedicated Linux host, and the broker cannot start before 1Password is set up, so the phone cannot come first.
- Approving from a phone's key is already built, but a phone cannot be the first thing linked and cannot approve another phone.
- No Mac build of the broker exists, and nothing is Apple-signed.

## Your decisions

Nothing is open. You approved the design on 2026-12-31.

What you already decided:

- The service runs on the user's Mac with a small app; technical users install it anywhere (owner's decision).
- The phone is linked first by QR code; any later code needs the first phone's approval (owner's decision).
- Home network, or Tailscale inside the app or the Mac's own, with guided sign-up (owner's decision).
- A recovery key in the user's own 1Password vault, never the warden vault (owner's decision).
- Warden's own iPhone app, and the app assumes a 1Password user (owner's decision).
- A recovery that no linked phone answers takes effect after 24 counted hours (owner's decision).
- The Mac's administrator can reset warden to empty, as the last resort (owner's decision).
- Linking the first phone asks for the administrator's password or Touch ID (owner's decision).
- The user installs 1Password's command-line tool from 1Password. The app guides them (owner's decision).

My calls, which you can override:

- **[call]** One service with a standalone mode, not a second broker.
- **[call]** The Mac app has no authority. Every change that matters is confirmed on the phone.
- **[call]** A 1Password service account replaces Connect in this mode: one read-only token for one vault.
- **[call]** The service's programs are owned by root and outside the app, so updates ask for the administrator's password.
- **[guess]** 1Password's terms allow warden, though they forbid competing products. We ask them before the app ships.
- **[guess]** 1,000 requests a day is enough. Through 1Password's SDK an ordinary day costs about 202, extrapolated, under our mark of 300.

## What it costs

- A large effort in eight parts, starting with four prototypes. The Mac app can only be released once the iPhone app and a push relay that the project runs permanently exist.
- Weaker than a dedicated host, and the app says so: an agent that becomes root on the Mac can read the 1Password token, and your own logins stay within the agent's reach.
- An Apple Developer account for signing and notarization.

## Details

[Full details](2026-12-31-first-time-setup-design.html)
