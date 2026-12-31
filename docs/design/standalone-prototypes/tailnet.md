# Prototype: a Tailscale node inside the service

The question: can Tailscale's embeddable library, which is written in Go, be linked into a
Rust process on macOS and be reached, with no need for the Tailscale app?

**Yes.** Linking, joining, listening, restarting from saved state, stopping, the browser login
and a connection from another device of the tailnet all work. That other device was the same
Mac, through its own Tailscale app. **A phone, and any other network, were not tested.** The
Mac's own Tailscale stays useful as the second way.

Run on 2026-12-31 on macOS 27.3, Apple silicon, with libtailscale at commit `6e39932dde8b`
(2026-12-08) and tailscale.com v1.106.3. The library was built as a C archive and called from
Rust through hand-written bindings. The program sent one line per connection and stopped on
SIGTERM or SIGINT. It ran twice:

- **Run 1:** a single-use, ephemeral auth key, read from standard input, for a tagged node.
- **Run 2:** no key. A person approved the node in the browser under their own account, so the
  node had no tag. This run used the reduced build.

## Results

| What | Result |
|---|---|
| Start to accepting, new node with an auth key | 1.8 s (one run) |
| Start to accepting, saved state, no key | 1.6 s (one run) |
| The node connects to its own tailnet address | Line read. This proves the bindings, not the network path |
| SIGTERM, SIGINT | Exit 0, in 0.2 s once joined |
| Ephemeral node after a clean stop | Gone from the tailnet: the library logs it out |
| Hardened runtime, ad hoc signature, no entitlement | Starts, reaches the control server, gets a login URL |
| Browser login, no key | URL after 1.2 s. 72 s until the person approved. Accepting 0.4 s after the login URL cleared |
| Connection from the same Mac's Tailscale app, tagged node (run 1) | **Failed.** The tailnet's policy hid the node, and TCP timed out |
| The same, node owned by the user (run 2) | 4 of 4 connections read the line: 47 ms for the first, then 5 to 6 ms |
| Direct or relayed | Direct, when checked after the first connection. Both ends were on one Mac, so this says nothing about crossing a NAT |

## Size and memory

| | All features | Reduced build |
|---|---|---|
| Static library, upstream `make` | 56 MB | - |
| Static library, `-trimpath -ldflags="-s -w -buildid="` | 27.4 MB | 20.3 MB |
| Rust program | 23.2 MB | 17.3 MB |
| Rust program, stripped | 21.0 MB | 15.7 MB |
| The same program without the library | 0.46 MB | 0.46 MB |
| Go modules linked | 33 | 21 |
| Resident memory | 36 MB | 33 MB |

The reduced build is Tailscale's `cmd/featuretags --min
--add=netstack,nattraversal,health,gro,listenrawdisco,portmapper`, passed as `-tags`. It also
drops tailnet lock. A tailnet that uses the lock was not tested.

## What the library does by default

- **It listens on every network of the Mac.** It opens a TCP port on all interfaces for its
  peer API. Building with `ts_omit_peerapiserver` removes it. Two UDP sockets for the tunnel
  stay open on all interfaces in every build.
- **It uploads logs to Tailscale.** `ts_omit_logtail` leaves that code out of the build.
  `TS_NO_LOGS_NO_SUPPORT=true` turns it off at run time. The C interface has no setting for it.
- **It writes the login URL to standard error every 5 s,** even after
  `tailscale_set_logfd(-1)`. The URL must not reach warden's logs.
- **It keeps the node's private key in a plain file,** mode 0600, in its state directory. The C
  interface offers no other store, such as the Keychain. A helper written in Go could supply
  one.
- **An ephemeral node is logged out at each clean stop.** A service needs one that is not
  ephemeral.
- **Go starts its runtime threads in the process it is linked into.** Signal handlers there
  need `SA_ONSTACK`.

## Logging in without a key

- Call `tailscale_start`, then poll `tailscale_status_json` and read `AuthURL`. It appeared 1.1
  to 1.2 s after the start, and an app can open it in the browser.
- Do not call `tailscale_up` first: it blocks until the node is authorized.
- The node is then the user's own device, without a tag. **Its key expired after 180 days in the
  tailnet used.** The service must then ask for a new login, unless the user turns expiry off
  for that device.

## The tailnet's policy

A restrictive policy can hide the node from the user's other devices, as it hid the tagged
one. The node that the user logged in was reachable. Setup has to test the connection from the
phone and name the policy as a possible cause.

## Building and releasing it

- libtailscale needs Go 1.27.4 (`go.mod`). `-buildmode=c-archive` needs cgo and a C compiler.
  Tested with Apple clang 21.0.0 and rustc 1.100.1.
- Upstream sets macOS 15.0 as the minimum. Lower targets were not tested.
- libtailscale has no release tags: pin a commit.
- With an empty Go build cache and the modules already downloaded, the library builds in 14 to
  15 s. Linking the Rust program takes about 1 s.
- Two builds with empty caches, in two directories, gave identical object files. The `.a` files
  differed only in the archive's index, and the Rust programs linked from them were identical
  byte for byte. Two machines were not compared.
- An offline build from `go mod vendor` (53 MB) works. Its Go object differs from the one built
  from the module cache, so choose one way and keep it.
- A release must pin the Go toolchain, the libtailscale commit, `go.sum`, the feature tags and
  the macOS target. It must also scan the Go modules for advisories, which `cargo-deny` does
  not see.
- The program links only system frameworks (CoreFoundation, Security, IOKit) and system
  libraries.
- The linked modules are mostly under BSD-3-Clause, with some Apache-2.0, MIT and ISC. A text
  search found no copyleft licence. The notices must ship with the app.

## Other forms

**A helper process.** A small Go program could contain the node and pass connections to the
service over a local socket. It would keep the Go runtime out of the process that holds
secrets, and the service would need neither cgo nor bindings. The prototype's author
recommends this form. It was not built.

**Tailscale's own Rust crate.** `tailscale` 0.8.1 (2026-12-22, BSD-3-Clause) needs no Go. It was
read, not built. It supports macOS on Apple silicon, TCP listeners, a login URL, and direct
connections "in many cases". Its README calls it work in progress with no compatibility
guarantee, so it cannot be the only path today. Its 0.6.0 changelog reports a third-party audit
of the tunnel's cryptography with all security findings fixed, while its documentation still
says the cryptography is unaudited. It is the best candidate to replace the Go library, and
deserves a prototype before a Go build joins the release.

**Other crates.** These were judged from their crates.io entries only.

- `libtailscale` and `libtailscale-sys` 0.2.2, `rsnet` 0.2.0, `esper-libtailscale` 0.2.3 and
  `tsnet` 0.1.0 (2023) wrap the same Go library. They save a few lines of bindings and add a
  maintainer to trust. The newest was last updated in April 2026.
- `geiserx_tailscale` and `iq-tailscale` are forks of the official crate. They add a party to
  trust for network cryptography.

## Not tested

- A phone, mobile data, or any second network.
- A new login after the key expires.
- Sleep and wake, a change of network, long runs.
- Notarization. Intel Macs.
