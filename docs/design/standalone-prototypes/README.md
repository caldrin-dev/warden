# Prototypes for standalone mode

**Status: results only. Nothing here is implemented.** These pages record what four throwaway
prototypes showed on 2026-12-31. Their code was not merged. The
[first-time setup design](../../superpowers/specs/2026-12-31-first-time-setup-design.md) says
what follows from them.

| Prototype | Verdict |
|---|---|
| [Service install](service-install.md) | Partly proven, second round running. In a macOS virtual machine with System Integrity Protection off, a root installer placed the programs outside the app, under one macOS user for the service and one for its database, and updated them in place. Isolation from the Mac's other users, an update killed at any point, and going back to an old release are not proven. |
| [Tailscale inside the service](tailnet.md) | Works on one Mac: a Rust process joined a tailnet, by key and by login link, and accepted connections. It needs a reduced build. A phone was not tested. |
| [1Password by service account](onepassword.md) | Works on a 1Password Families account. An ordinary day costs 403 requests through 1Password's command-line tool, over the pass mark of 300. |
| [PostgreSQL carried in the app](postgres.md) | Works: 15.4 MB built from source, starts in 0.13 s, and passed the broker tests that were run. The service's own user cannot run it once PostgreSQL has a user of its own. |

Every page separates what was run from what was only read, and ends with what was not tested.
Versions, limits and terms are those of that day.
