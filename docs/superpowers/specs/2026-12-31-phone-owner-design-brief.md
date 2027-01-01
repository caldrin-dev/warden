# Make a phone the owner of a standalone warden

## What changes

You link your iPhone by scanning a QR code, and from then on it approves, refuses and revokes everything, with no Tailscale login, web page or passkey. A second phone needs the approval of the first, and a recovery key in your own 1Password vault brings you back if you lose your phone. Your present deployment does not change.

## The evidence

- Agents run on the same Mac as you, so whoever scans the QR code first could otherwise own warden.
- Today's check code does not cover the connection's key, so a swapped QR code would go unnoticed.
- Today only web pages with a passkey can confirm a new phone.

## Your decisions

- **Should the Mac's second password prompt repeat the code you typed?** Recommended: yes. Comparing it with your phone is the only way to notice a fake Mac app linking its own phone. The Mac would then show the code briefly, which the overall design avoided.

You can override these calls:

- **[call]** A phone has two keys: one with Face ID to approve, one without to read and to end access.
- **[call]** Agents and phones connect to separate ports, so an agent cannot crowd out your phone.
- **[call]** If two devices use one QR code, linking stops and you start again.
- **[call]** For a later phone you approve twice, and type its code on the phone you have, not on the Mac.
- **[call]** All phones are equal. Any can remove any other, even the last.
- **[call]** Recovery waits 24 hours even when no phone is left. Otherwise removing your phones first would skip the wait.
- **[call]** Refusing a recovery also retires the recovery key, and removing any phone cancels a waiting recovery.
- **[call]** Releases and trusting an app cannot be approved in this mode yet. Some sensitive or very long requests can only be denied.
- **[call]** No release has this until all of it is merged.
- **[guess]** The Mac's system prompt can show the typed code. The Mac app part must prove it.
- **[guess]** The iPhone's secure chip can sign calls in today's format.

## What it costs

- Fifteen pull requests, most of them one after another, after the core. Nothing is usable before the iPhone app exists.
- Until the push relay exists, your phone sees requests only while its app is open, and a recovery could pass unseen.
- A thief with your unlocked Mac and one 1Password approval could keep it offline for 24 hours and take over. You would have to revoke warden's token on 1Password's website.

## Details

[Full details](2026-12-31-phone-owner-design.html)
