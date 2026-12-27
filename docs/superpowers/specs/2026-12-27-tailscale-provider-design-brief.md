# Tailscale through warden, with no stored Tailscale secret

## What changes

A session can ask for any Tailscale API call, and you approve it once or save a rule, as for a Nomad call. Warden makes the call with a token that can do only what you approved and that is dead a second later. The static full-access Tailscale key goes away: warden signs its own short passes, and Tailscale trusts them.

## The evidence

Tested against the live Tailscale API on 2026-12-27, with throwaway identities that are deleted:

- Tailscale ignores a request for a narrower token. A token always has every scope of its identity, for one hour.
- Deleting an identity ends its tokens within seconds. Making, using and deleting one adds about 1.5 seconds to a call.
- An identity can give a new one only scopes that it holds itself.

## Your decisions

- **Approve this design?** I recommend yes: it is the only tested way to get one exact, short-lived token per request with nothing stored.
- **A call that warden does not know: allow or refuse?** I recommend allow, with a red warning. It is sent with the whole ceiling except the right to make identities. Refusing blocks new Tailscale features until warden is updated.
- **Test one more thing live?** I recommend yes. The design needs an auth key to outlive the identity that made it, which Tailscale's documentation says but I have not tested. It takes one throwaway identity that can make an auth key for a demo tag.

What you already decided:

- Warden gets its own signing key, separate from Nomad's (owner's decision).
- One throwaway Tailscale identity per approved call, deleted right after (owner's decision).

The tests changed one thing since you chose. Warden's standing identity must hold every scope that a session may ever get, not only the right to manage identities. So you set a ceiling once in Tailscale, and warden shows it.

My calls, which you can override:

- **[call]** A call beyond the ceiling is refused at once, naming the missing scope, and does not ring you.
- **[call]** Answers come back whole, not filtered as Nomad's are. The page says so when an answer carries a new secret, such as an auth key.
- **[call]** Creating a key shows what the new key can do, and a rule covers only that same kind of key.
- **[call]** Each call approved by a rule gets its own identity too.
- **[call]** History gains "not sent: the provider refused warden's own login", for Nomad too.
- **[call]** You publish warden's two public key files yourself. Warden writes and checks them, and holds no right to change them.
- **[call]** Warden's passes live 60 seconds, because Tailscale accepts the same pass twice.

## What it costs

- About seven pull requests, then a release and a broker upgrade. You set up once: a 1Password item with the new key, two public files, one parent identity in Tailscale.
- Whoever gets the signing key, or can change the public files, gets the whole ceiling. A crash can leave one call's token alive for up to an hour.
- Tailscale's rate limits are unknown, and its audit log gains three lines per call.

## Details

[Full details](2026-12-27-tailscale-provider-design.html)
