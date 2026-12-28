# Approver devices

An approver device is a phone, or another device, that holds a P-256 key in its secure chip and
can sign an approval with it. This document gives the exact bytes of what an approver device and
the broker sign, and the rules for accepting them, for whoever writes the approver device's side.

**The exchange that carries these messages is not built yet.** Nothing in warden sends or accepts
them: the only part in use is the broker's [receipt key](#the-receipt-key), which the broker
reads and does not sign with. A rule marked *defined here, enforced when the exchange is added*
is one that the broker does not apply today.

An approver device is not a [trusted device](trusted-devices.md), which is a machine that
asks for access under its Tailscale identity.

## Who signs what

| Message | First line | Signed by | With | Verified by |
|---|---|---|---|---|
| Statement: a waiting request and what may be chosen | `warden-device-display-v1` | the broker | its receipt key, Ed25519 | the approver device |
| Decision: an approval | `warden-device-decision-v1` | the approver device | its own key, ECDSA P-256 | the broker |
| Outcome: what the broker did with a decision | `warden-device-outcome-v1` | the broker | its receipt key, Ed25519 | the approver device |
| Enrolled: the broker took a new approver device | `warden-device-enrolled-v1` | the broker | its receipt key, Ed25519 | the approver device |

- A decision is signed with ECDSA P-256 over the SHA-256 of the message. The signature is
  `r || s`: 64 bytes, each number 32 bytes, big-endian and padded with zeros on the left. It is
  sent as base64 of the 64 bytes, not as DER.
- A high `s` and a low `s` are both accepted, as a secure chip does not normalize it. A second
  form of a signature gains nothing: a challenge serves once, and that is what prevents a
  replay.
- The broker signs the message itself with Ed25519 (RFC 8032). The signature is base64 of its
  64 bytes.
- Base64 is the standard alphabet with padding (RFC 4648, section 4).
- The first lines differ, so no signature serves for another message.
- There is no message for a denial, which is not signed.

## The form of a message

- A message is UTF-8 text: a first line that names it, then lines `name: value`, with one
  space after the colon. Every line ends with one line feed (`0x0A`), also the last. There is
  no byte order mark, carriage return, empty line or other space.
- The lines and their order are fixed, as shown below. A parser must refuse a message with an
  unknown, missing, repeated or reordered line, and one with a value that is not in the form
  given here.
- Digests and challenges are 64 lowercase hex characters.
- `audience`, `request`, `device` and `rule` are 32 lowercase hex characters.
- `fingerprint` is `xxxx-xxxx-xxxx`, 12 lowercase hex characters in groups of four.
- A time is Unix seconds in plain decimal: only digits, no sign, no leading zero except in the
  single digit `0`, and at most 9223372036854775807.
- A window is written as whole days, hours and minutes, largest first and without the parts
  that are zero: `15m`, `1h`, `1h30m`, `7d`. Hours are at most 23 and minutes at most 59, no
  number has a leading zero, and the whole is from `1m` to `365d`. So a window has one spelling
  only: `1d`, never `24h`, and `1h30m`, never `90m`. `none` stands in the place of a window
  when there is [none to choose](#what-the-values-mean).
- `windows` and `scopes` are lists with a comma and no space between the entries. A list is
  never empty and has no entry twice. The broker writes windows from the shortest to the
  longest, with `none` last when it is offered, and scopes in the order in which this document
  names them.
- An approver device compares windows as text, never by their length, and need not check the
  order of a list.
- The only scope is `once`: the decision is for this request only. The only `decision` is
  `approve`.
- `outcome` is `approved` or `refused`. `rule` and `until` are `none` when there is none.

## What the values mean

| Line | Value |
|---|---|
| `audience` | The broker's audience, the 32 hex characters that `GET /v1/info` gives. Not its URL. |
| `device` | The identifier that the broker gave the approver device when it was enrolled. |
| `request` | The identifier of the request. |
| `fingerprint` | The request's fingerprint, as the approval page shows it, there as words and then in this form, and as the agent gets it. The broker makes it from the first 6 bytes of a SHA-256 over the agent's name and the request. An approver device does not compute it. |
| `destination` | The destination digest that an approval of the request is bound to, the same as for an approval on the approval page: a SHA-256 over where and how the access goes, and for some kinds of request also over what is granted. What goes into it depends on the kind of request. It is opaque to the approver device, which copies it. |
| `windows` | The windows that may be chosen: how long the access lasts from the approval. `none` is for a request for one call, which is made once and has no window. |
| `scopes` | The scopes that may be chosen. |
| `display` | SHA-256 of [the text to show](#the-text-an-approver-device-shows). |
| `expires-at` | When the request expires, on the broker's clock. From that second on nothing can be approved. |
| `window`, `scope` | What the owner chose: one entry of the statement's `windows`, and one of its `scopes`. |
| `challenge` | 256 random bits from the broker, for one decision. |
| `signed-at` | When the approver device signed, on its own clock. |
| `rule` | The identifier of the automatic approval rule that the decision saved, or `none`. |
| `until` | When the access that the decision gave ends, on the broker's clock. `none` when it has no end, as for one call. |
| `at` | When the broker decided, or enrolled the approver device, on the broker's clock. |
| `key` | SHA-256 of the 65 bytes of [`K`](#enrolment-values). |

With `outcome: refused` nothing was granted, so `rule` and `until` are both `none`.

A decision copies `request`, `fingerprint`, `destination` and `display` unchanged from the
statement that the approver device verified.

Defined here, enforced when the exchange is added:

- The broker makes a new challenge when the owner has chosen a window and a scope, and keeps it
  with that choice, the request and the approver device. It is valid for 120 seconds on the
  broker's clock and serves once. The broker uses it up before it verifies the signature, so a
  challenge is spent also when the signature is wrong.
- The broker refuses a decision whose `signed-at` is more than 30 seconds from its own clock,
  earlier or later. Exactly 30 seconds is accepted.
- The broker does not take a decision's text. It builds the message from what it kept with the
  challenge and from `signed-at`, and verifies the signature over that.
- The broker signs an outcome only for a decision whose signature it verified.

## The text an approver device shows

A statement does not hold the text of the request, only `display`, the SHA-256 of that text as
UTF-8 bytes. The two are easy to confuse: `warden-device-display-v1` is the first line of the
statement, which is signed, and `warden-display-v1` is the first line of the text that is shown,
which is not signed itself.

## How an approver device gets the messages

- **Statement:** as the exact bytes of the message, with the signature and the text to show. The
  approver device verifies the signature over those bytes as received, and only then parses
  them.
- **Decision:** the approver device builds this message itself, from the statement it verified,
  the owner's choice, the challenge and its clock. It sends the signature and `signed-at`.
- **Outcome:** as the exact bytes of the message, with the signature, like a statement.
- **Enrolled:** as the values `audience`, `device` and `at`, with the signature. The approver
  device builds the message from them and from the SHA-256 of its own key, and verifies the
  signature over that.

## What an approver device must do

Before it shows anything of a request:

1. Verify the statement's signature, over the bytes received, with the receipt key that it
   enrolled with.
2. Refuse a statement with an unknown, missing, repeated or reordered line, or with a value that
   is not in [its form](#the-form-of-a-message). That includes an empty list, a repeated entry
   and an entry that it does not know.
3. Check that `audience` is the one that it enrolled with.
4. Check that the SHA-256 of the text to show is the statement's `display`. Show that text, all
   of it and unchanged.
5. Refuse the statement when its clock is at `expires-at` or later.

Before it signs:

6. Check `expires-at` again.
7. Sign only a window and a scope that are in the statement's lists.
8. Use a challenge for one signature only, and never one that is over.

With an answer from the broker:

9. In an outcome, verify the signature with the receipt key that it enrolled with, over the
   bytes received, and refuse a wrong form as in step 2. Then check that `audience` is the one
   that it enrolled with, `device` is its own, and `request`, `challenge` and `scope` are those
   of the decision that it signed. Say that a request was approved only after all of this, and
   only for `outcome: approved`.
10. In an enrolled message, check that `audience` is that of the broker it is enrolling with,
    `device` is the identifier it will use, and `key` is the SHA-256 of its own key, and verify
    the signature with the receipt key that the check code covered. It is enrolled only after
    all of this.

When any check fails, show an error, sign nothing, and offer only to deny. When it is the
outcome that fails, the decision is already sent: say that it is not confirmed, never that it
was approved.

## Enrolment values

`K` is the approver device's public key: 65 bytes, `0x04 || X || Y`, a point on P-256 (SEC1
uncompressed), base64 on the wire. X and Y are 32 bytes each, big-endian and padded with zeros
on the left. A compressed point is refused, and so are 65 bytes that are no point on the curve.
`R` is the broker's receipt key, the 32 bytes of the Ed25519 public key. `Nd` (from the approver
device) and `Nb` (from the broker) are 32 random bytes each.

```text
commitment  = SHA-256("warden-device-commitment-v1\n" || K || Nd)
check code  = first 5 bytes of SHA-256("warden-device-check-code-v1\n" || K || R || Nd || Nb),
              in RFC 4648 base32 without padding: 8 characters, shown 4-4
```

Each `\n` is one line feed byte, and `||` joins bytes. When a person types a check code, case,
spaces and hyphens do not matter.

## Test vectors

All inputs are made up and serve only to test. The P-256 point `K` of the vectors is the
curve's generator:

```text
046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
```

As on the wire:

```text
BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=
```

### Commitment and check code

`R` is 32 bytes `0x11`, `Nd` 32 bytes `0x22`, `Nb` 32 bytes `0x33`.

| Value | Result |
|---|---|
| commitment | `d01fbe3f7d7a424c4f4ddb40c4d596bad111fd919d16196fde4ff935f9791baf` |
| check code | `PBLK-4HCC` |

### Messages

Each message below is its block's content, with a line feed after the last line too.

| Field | Value |
|---|---|
| audience | `0123456789abcdef0123456789abcdef` |
| device | `00112233445566778899aabbccddeeff` |
| request | `ffeeddccbbaa99887766554433221100` |
| fingerprint | `0123-4567-89ab` |
| destination | `ab` 32 times |
| challenge | `ef` 32 times |

The display text:

```text
warden-display-v1
title: build-agent asks to run commands on pi
access: ssh alice@pi (192.0.2.10:22)
```

Its SHA-256 is `58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda`.

Statement, with SHA-256
`7e47281e4fc786cf4117b8f80ea886da4b56531632fafb6273017b7373d8e00e`:

```text
warden-device-display-v1
audience: 0123456789abcdef0123456789abcdef
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
windows: 15m,1h
scopes: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
expires-at: 1800000600
```

Decision, with SHA-256
`29ec7d9cae99211f3f633330e5b847c4cdda68d822ea5dc856ba9a82700fe897`:

```text
warden-device-decision-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
decision: approve
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
window: 15m
scope: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
signed-at: 1800000000
```

Outcome, with SHA-256
`0c594f49068807ebd38a178325c8c39efa14d59e2fc2dd7d86913dc7689a2e32`:

```text
warden-device-outcome-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
request: ffeeddccbbaa99887766554433221100
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
outcome: approved
scope: once
rule: none
until: 1800000900
at: 1800000001
```

Enrolled, where `key` is the SHA-256 of the 65 bytes of `K`, with SHA-256
`5ff2e893993205d3483ac23e65c2e84bc1a44232bd2c11f51b44d00cc4872545`:

```text
warden-device-enrolled-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
key: 698bea63dc44a344663ff1429aea10842df27b6b991ef25866b2c6c02cdcc5be
at: 1800000000
```

### More messages

The same values, with the other words that a line can hold. The rule is
`8899aabbccddeeff0011223344556677`.

Statement of a request for one call, which has no window, with SHA-256
`00fed66655a24ee35be37af5d9647831912cd0b60260ab28d819f99a36b1540d`:

```text
warden-device-display-v1
audience: 0123456789abcdef0123456789abcdef
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
windows: none
scopes: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
expires-at: 1800000600
```

Decision on it, with SHA-256
`dcb1296e101413cc2ab4729ffac939c04092d1f3bfa01d4c698b575696c3f8e3`:

```text
warden-device-decision-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
decision: approve
request: ffeeddccbbaa99887766554433221100
fingerprint: 0123-4567-89ab
destination: abababababababababababababababababababababababababababababababab
window: none
scope: once
display: 58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
signed-at: 1800000000
```

Outcome of a decision that saved a rule, with SHA-256
`7c63e6368a5512fc6bf201b94a26c2bbb7676277a84cc7d840cc9b33b3a3bf73`:

```text
warden-device-outcome-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
request: ffeeddccbbaa99887766554433221100
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
outcome: approved
scope: once
rule: 8899aabbccddeeff0011223344556677
until: 1800000900
at: 1800000001
```

Outcome of a decision that the broker refused, with SHA-256
`f8cc919a1d10e5c8179ef7c998fbe6ea5d89bb27bcff1549d55be3c93490e86d`:

```text
warden-device-outcome-v1
audience: 0123456789abcdef0123456789abcdef
device: 00112233445566778899aabbccddeeff
request: ffeeddccbbaa99887766554433221100
challenge: efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
outcome: refused
scope: once
rule: none
until: none
at: 1800000001
```

### The broker's signatures

The test receipt key is the Ed25519 key with the seed of 32 bytes `0x44`. Everybody knows it:
it is only for tests. The signatures are over the first statement, the first outcome and the
enrolled message above. Its public key, in hex and in base64:

```text
d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48
11l5O7wTooGagnx2rbb7qKSa7gB/SfLQmS2ZuCWtLEg=
```

Ed25519 gives one signature for a key and a message, so a signer must produce exactly these:

| Message | Signature |
|---|---|
| Statement | `3ad1ILpueDN7zMGStQ+Y3jewEfXE0WLoBO706eNEWck8XJASqulpmrxOpxfwmhpz7pUxBFiCVqNZKa0DVTMzAg==` |
| Outcome | `v0xbNW6QR5RvOxLiQCTVn8e5pRaW7c9pWqDr0SEFpRcZ/zgUJu/hGpkCuD6ecf0SiGAcUnwvhNh8oSna0JacCg==` |
| Enrolled | `FFto2rffqLZ1Ox4fyvWExUtNCFx4eNzlO+ilod8Z72DIB3WkCcda7BKdKL87ZajdHuMPzyrM3WLyLuX7gBd6Aw==` |

### An approver device's signature

A test key of an approver device (only for tests), with its public key:

```text
BFfpd/bbfjPD/nrPKELtmHAJyvVtRYaC/KRHt9PXYqs0xas3cLpXO9/1QUBlZA/7WzRt+oTexNtNaOX1nMRxwuw=
```

and one signature by it of the first decision above, which must verify:

```text
gcX+5xHWnhWHqduUsGH03pi4pyt80kBWGsMoxs74BQ9lJzXX8Zkpc9BAqzwpDEDMkHFhRCFUlpVdvsQr9hWaYw==
```

ECDSA signatures differ from one run or library to the next, so test that this one verifies,
not that your signer produces it.

## The receipt key

The broker's receipt key is a key of its own: an unencrypted OpenSSH Ed25519 key in the file that
`WARDEN_RECEIPT_KEY_FILE` names. See [the setting](configuration.md#the-receipt-key). Without it,
approver devices are off.

Not yet in use: once approver devices can be enrolled, one will learn the public key when it is
enrolled, and will trust only that one.
