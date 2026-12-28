# Approver devices

An approver device is a device, such as a phone, that holds a P-256 key in its secure chip
and can sign an approval with it. This document gives the exact bytes of what a device and the
broker sign, for whoever writes the device side. Nothing in warden sends or accepts these
messages yet: the only part that is in use is the broker's [receipt key](#the-receipt-key).

An approver device is not a [trusted device](trusted-devices.md), which is a machine that
asks for access under its Tailscale identity.

## Who signs what

| Message | First line | Signed by | With | Verified by |
|---|---|---|---|---|
| Statement: a waiting request and what may be chosen | `warden-device-display-v1` | the broker | its receipt key, Ed25519 | the device |
| Decision: an approval | `warden-device-decision-v1` | the device | its own key, ECDSA P-256 | the broker |
| Outcome: what the broker did with a decision | `warden-device-outcome-v1` | the broker | its receipt key, Ed25519 | the device |
| Enrolled: the broker took a new device | `warden-device-enrolled-v1` | the broker | its receipt key, Ed25519 | the device |

- A decision is signed with ECDSA P-256 over the SHA-256 of the message. The signature is
  `r || s`, 32 bytes each, as base64 of the 64 bytes.
- The broker signs the message itself with Ed25519 (RFC 8032). The signature is base64 of its
  64 bytes.
- Base64 is the standard alphabet with padding (RFC 4648, section 4).
- The first lines differ, so no signature serves for another message.

## The form of a message

- A message is UTF-8 text: a first line that names it, then lines `name: value`, with one
  space after the colon. Every line ends with one line feed (`0x0A`), also the last.
- The lines and their order are fixed, as shown below. A parser must refuse a message with an
  unknown, missing, repeated or reordered line.
- Hashes and challenges are lowercase hex, 64 characters.
- `audience` is the broker's audience, the 32 hex characters that `GET /v1/info` gives, not
  its URL.
- `request`, `device` and `rule` are 32 lowercase hex characters. `fingerprint` is
  `xxxx-xxxx-xxxx`, lowercase hex.
- Times are Unix seconds, in decimal.
- A window is written as whole days, hours and minutes, largest first and without the parts
  that are zero: `15m`, `1h`, `1h30m`, `7d`. `none` stands for a request with no window to
  choose. `windows` and `scopes` are lists with a comma and no space between the entries.
- The only scope is `once`, and the only decision is `approve`.
- `outcome` is `approved` or `refused`. `rule` and `until` are `none` when there is none.

## The text a device shows

A statement does not hold the text of the request, only `display`, the SHA-256 of that text as
UTF-8 bytes. A device must verify the statement's signature first, and must refuse a display
whose hash is not the `display` of a statement that it verified.

## Enrolment values

`K` is the device's public key: 65 bytes, `0x04 || X || Y`, a point on P-256 (SEC1
uncompressed), base64 on the wire. A compressed point is refused. `R` is the broker's receipt
key, the 32 bytes of the Ed25519 public key. `Nd` (from the device) and `Nb` (from the broker)
are 32 random bytes each.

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

### The broker's signatures

The test receipt key is the Ed25519 key with the seed of 32 bytes `0x44`. Everybody knows it:
it is only for tests. Its public key, in hex and in base64:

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

### A device's signature

A test device key (only for tests), with its public key:

```text
BFfpd/bbfjPD/nrPKELtmHAJyvVtRYaC/KRHt9PXYqs0xas3cLpXO9/1QUBlZA/7WzRt+oTexNtNaOX1nMRxwuw=
```

and one signature by it of the decision above, which must verify:

```text
gcX+5xHWnhWHqduUsGH03pi4pyt80kBWGsMoxs74BQ9lJzXX8Zkpc9BAqzwpDEDMkHFhRCFUlpVdvsQr9hWaYw==
```

ECDSA signatures differ from one run or library to the next, so test that this one verifies,
not that your signer produces it.

## The receipt key

The broker signs with a key of its own: an unencrypted OpenSSH Ed25519 key in the file that
`WARDEN_RECEIPT_KEY_FILE` names. A device learns its public key when it is enrolled, and
trusts only that one. See [the setting](configuration.md#the-receipt-key). Without it,
approver devices are off.
