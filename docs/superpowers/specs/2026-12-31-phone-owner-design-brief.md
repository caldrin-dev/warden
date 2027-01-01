# Make a phone the owner of a standalone warden

## What changes

You link your iPhone by scanning a QR code. From then on it approves, refuses and revokes everything, with no Tailscale login, web page or passkey. A second phone needs the first's approval. A recovery key in your 1Password replaces a lost phone. Existing deployments do not change.

## The evidence

- Agents run on the same Mac as you, so whoever scans the QR code first could otherwise own warden.
- Today's check code does not cover the connection's key, so a swapped QR code would go unnoticed.
- An agent in a terminal where you approved 1Password's command could read a recovery key unasked.

## Your decisions

Decided on 2027-01-01:

- **The 24 hours of a recovery count only while warden runs and phones can reach it.** No recovery is offered until phones can be alerted.
- **Beginning a recovery also needs the Mac's password or Touch ID.** The recovery key alone is not enough.
- **The iPhone app makes the recovery key** and saves it to your 1Password. It never touches the Mac. If the iPhone cannot, the Mac app makes it and you compare words.
- **The Mac's second password prompt shows the code you typed**, and the phone names the code to expect.

Still yours, when the push relay is built: should the 24 hours wait until it accepted the alert? Recommended: yes.

You can override these calls:

- **[call]** Recovery time counts only while warden, connecting to itself like a phone, is answered on a network address. It cannot notice a firewall blocking phones. Over Tailscale alone, nothing counts until a later part.
- **[call]** Approving needs Face ID. Reading and ending access do not.
- **[call]** Agents and phones use separate ports. Connected phones keep their place.
- **[call]** If two devices use one QR code, linking stops.
- **[call]** For a later phone you approve twice and type its code on your phone.
- **[call]** Any phone can remove any other, even the last.
- **[call]** Refusing a recovery retires its key, and removing any phone cancels a waiting recovery.
- **[call]** Releases and trusting an app cannot be approved in this mode yet.
- **[guess]** The Mac's prompt can show the code, and the iPhone app can save into 1Password. Each is tried first.

## What it costs

- Sixteen pull requests, after the core. Nothing is usable before the iPhone app exists.
- Until the push relay exists, your phone sees requests only with its app open, and losing every phone means starting over.
- A recovery takes at least 24 hours, or three days on a Mac awake eight hours a day. Crowding the port stalls it.
- A fake Mac app fools you unless you compare the code.
- A thief needs your unlocked Mac, its password or Touch ID, the recovery key, and 24 hours out of your phones' reach.

## Details

[Full details](2026-12-31-phone-owner-design.html)
