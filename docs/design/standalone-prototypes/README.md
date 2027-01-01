# Prototypes for standalone mode

**Status: results only. Nothing here is implemented.** These pages record what four throwaway
prototypes showed on 2026-12-31. Their code was not merged. The
[first-time setup design](../../superpowers/specs/2026-12-31-first-time-setup-design.md) says
what follows from them.

| Prototype | Verdict |
|---|---|
| [Service install](service-install.md) | Works, in a macOS virtual machine: a root installer, programs outside the app, one macOS user for the service and one for its database, updates that survive being killed. The Mac's other users could not read or change the service, or restart it while it ran. Any of them can start an idle system job, and can make a job start suspended, which stops the service from answering. The prototype resumes it during an update only. The packages were unsigned, and the database was a stand-in. |
| [Tailscale inside the service](tailnet.md) | Works on one Mac: a Rust process joined a tailnet, by key and by login link, and accepted connections. It needs a reduced build. A phone was not tested. |
| [1Password by service account](onepassword.md) | Works on a 1Password Families account. An ordinary day costs about 202 requests through 1Password's SDK, under the pass mark of 300, and 403 through its command-line tool. Both are extrapolated. The SDK ran from Go, Python and Rust, not yet in a launch daemon or for hours. |
| [PostgreSQL carried in the app](postgres.md) | Works: 15.4 MB built from source, starts in 0.13 s, and passed the broker tests that were run. The service's own user cannot run it once PostgreSQL has a user of its own. |

Every page separates what was run from what was only read, and ends with what was not tested.
Versions, limits and terms are those of that day.
