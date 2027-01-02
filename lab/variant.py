"""Replaces the test profile in Cargo.toml with that of a variant. Lab only."""
import re
import sys

def pkg(names, level):
    return "".join(f'[profile.test.package.{n}]\nopt-level = {level}\n' for n in names)

MAIN = ["curve25519-dalek", "crypto-bigint", "p256"]
ALL = lambda n: f'[profile.test.package."*"]\nopt-level = {n}\n'
HOT = """aws-lc-sys aws-lc-rs sha2 base64 tokio sqlx-core sqlx-postgres rustls hyper hyper-util http httparse bytes serde serde_core serde_json memchr mio futures-util futures-core ed25519-dalek elliptic-curve primeorder primefield ecdsa digest hmac block-buffer hybrid-array tracing tracing-core tracing-subscriber rustls-pki-types rustls-webpki zmij itoa hashbrown percent-encoding url""".split()
LONG = """aws-lc-sys aws-lc-rs sha2 base64 tokio sqlx-core sqlx-postgres rustls hyper hyper-util http httparse bytes serde serde_core serde_json memchr mio futures-util futures-core ed25519-dalek elliptic-curve primeorder primefield ecdsa digest hmac block-buffer hybrid-array tracing tracing-core tracing-subscriber rustls-pki-types rustls-webpki zmij itoa hashbrown percent-encoding url ring reqwest axum axum-core tower tower-http tower-service matchit idna icu_normalizer icu_properties icu_collections zerovec sharded-slab regex-automata regex-syntax aho-corasick webauthn-rs webauthn-rs-core webauthn-rs-proto webauthn-authenticator-rs serde_cbor_2 x509-cert der spki sec1 pkcs8 crypto-glue rcgen yasna rustls-native-certs tokio-rustls hyper-rustls jiff jiff-core indexmap toml toml_parser winnow ssh-key ssh-encoding ssh-cipher russh russh-util russh-cryptovec rsa getrandom rand_chacha chacha20 ppv-lite86 typenum generic-array subtle zeroize parking_lot parking_lot_core crossbeam-queue smallvec slab http-body http-body-util tokio-util tokio-stream wiremock once_cell rustix uuid hkdf md-5 cpufeatures ctutils cmov bitflags either socket2 foldhash form_urlencoded maud quick-xml aws-sigv4 wnaf secrecy hex utf8parse""".split()
HOT1 = """aws-lc-rs sha2 base64 tokio sqlx-core sqlx-postgres rustls hyper hyper-util http httparse bytes serde serde_core serde_json memchr mio futures-util futures-core ed25519-dalek elliptic-curve primeorder primefield ecdsa digest hmac block-buffer hybrid-array tracing tracing-core tracing-subscriber rustls-pki-types rustls-webpki zmij itoa hashbrown percent-encoding url futures-channel stringprep russh aes ctr cipher ghash polyval parking_lot parking_lot_core tower axum axum-core http-body http-body-util tokio-rustls""".split()
MID1 = """aws-lc-rs sha2 base64 tokio sqlx-core sqlx-postgres rustls hyper hyper-util http httparse bytes serde serde_core serde_json memchr mio futures-util futures-core ed25519-dalek elliptic-curve primeorder primefield ecdsa digest hmac block-buffer hybrid-array tracing tracing-core tracing-subscriber rustls-pki-types rustls-webpki zmij itoa hashbrown percent-encoding url ring axum axum-core tower tower-http tower-service matchit sharded-slab webauthn-rs webauthn-rs-core webauthn-rs-proto serde_cbor_2 der spki sec1 pkcs8 yasna rustls-native-certs tokio-rustls hyper-rustls indexmap ssh-encoding russh russh-util russh-cryptovec getrandom rand_chacha chacha20 ppv-lite86 typenum generic-array subtle zeroize parking_lot parking_lot_core crossbeam-queue smallvec slab http-body http-body-util tokio-util tokio-stream once_cell rustix uuid hkdf cpufeatures ctutils cmov bitflags either socket2 foldhash form_urlencoded maud wnaf secrecy hex utf8parse futures-channel stringprep aes ctr cipher ghash polyval""".split()
ALL1 = """aws-lc-sys aws-lc-rs sha2 base64 tokio sqlx-core sqlx-postgres rustls hyper hyper-util http httparse bytes serde serde_core serde_json memchr mio futures-util futures-core ed25519-dalek elliptic-curve primeorder primefield ecdsa digest hmac block-buffer hybrid-array tracing tracing-core tracing-subscriber rustls-pki-types rustls-webpki zmij itoa hashbrown percent-encoding url ring reqwest axum axum-core tower tower-http tower-service matchit idna icu_normalizer icu_properties icu_collections zerovec sharded-slab regex-automata regex-syntax aho-corasick webauthn-rs webauthn-rs-core webauthn-rs-proto webauthn-authenticator-rs serde_cbor_2 x509-cert der spki sec1 pkcs8 crypto-glue rcgen yasna rustls-native-certs tokio-rustls hyper-rustls jiff jiff-core indexmap toml toml_parser winnow ssh-key ssh-encoding ssh-cipher russh russh-util russh-cryptovec rsa getrandom rand_chacha chacha20 ppv-lite86 typenum generic-array subtle zeroize parking_lot parking_lot_core crossbeam-queue smallvec slab http-body http-body-util tokio-util tokio-stream wiremock once_cell rustix uuid hkdf md-5 cpufeatures ctutils cmov bitflags either socket2 foldhash form_urlencoded maud quick-xml aws-sigv4 wnaf secrecy hex utf8parse futures-channel stringprep aes ctr cipher ghash polyval""".split()
TOP = """rustls-pki-types tokio sqlx-postgres icu_locale_core serde_core serde_json ssh-key crypto-common memchr zerovec jiff sqlx-core ssh-encoding idna bytes rustls url mio signal-hook-registry axum rustls-webpki unicode-properties pem-rfc7468 rustls-native-certs reqwest zerotrie matchit crossbeam-utils tungstenite percent-encoding socket2 http russh aes ctr""".split()
BASE = MAIN + ["sha2", "base64", "aws-lc-sys"]
TOPV = pkg(BASE, 2) + pkg(TOP, 1)
PROTO = pkg(["warden-broker-proto"], 1)
V = {
    "now": None,
    "top": TOPV,
    "topP": TOPV + PROTO,
    "allP": pkg(BASE, 2) + pkg([n for n in ALL1 if n not in BASE], 1) + PROTO,
    "hot1": pkg(MAIN, 2) + pkg(HOT1, 1),
    "mid1": pkg(MAIN, 2) + pkg(MID1, 1),
    "all1": pkg(MAIN, 2) + pkg(ALL1, 1),
    "hot": pkg(MAIN + HOT, 2),
    "long": pkg(MAIN + LONG, 2),
    "long1": pkg(MAIN, 2) + pkg([n for n in LONG if n not in ("aws-lc-sys",)], 1) + pkg(["aws-lc-sys"], 2),
    "main": pkg(MAIN, 2),
    "deps1": ALL(1) + pkg(MAIN, 2),
    "deps2": ALL(2),
    "pr793": "[profile.test]\nopt-level = 1\n" + ALL(2),
    "ws1": "[profile.test]\nopt-level = 1\n" + '[profile.test.build-override]\nopt-level = 0\n' + pkg(MAIN, 2),
    "awslc": pkg(MAIN + ["aws-lc-sys"], 2),
    "ws1deps1": "[profile.test]\nopt-level = 1\n" + pkg(MAIN, 2),
}
text = open("Cargo.toml").read()
if V[sys.argv[1]] is None:
    sys.exit()
start = text.index("# Test brokers and their clients sign")
end = text.index("# An integer overflow panics")
open("Cargo.toml", "w").write(text[:start] + V[sys.argv[1]] + "\n" + text[end:])
