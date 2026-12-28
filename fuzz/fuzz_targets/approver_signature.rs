//! The public half and the signature that an approver device sends, through an app that the broker
//! does not trust with them: their base64, the point on P-256 and the signature check.
//!
//! Input: the first byte picks the form of the rest. `0`: the 65 bytes of a public half,
//! base64-encoded here so mutations reach the point decoder. `1`: the 64 bytes of a signature,
//! encoded likewise. Otherwise: both as sent, split on `0xFF`.

#![no_main]

use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use warden_broker::signed::fuzzing::{approver_point, approver_signature_accepted};
use warden_fuzz::{fields, text};

/// The published test vectors: the signer protects nothing.
const DOC: &str = include_str!("../../docs/approver-devices.md");
const PUBLIC: &str =
    "BFfpd/bbfjPD/nrPKELtmHAJyvVtRYaC/KRHt9PXYqs0xas3cLpXO9/1QUBlZA/7WzRt+oTexNtNaOX1nMRxwuw=";
const SIGNATURE: &str =
    "gcX+5xHWnhWHqduUsGH03pi4pyt80kBWGsMoxs74BQ9lJzXX8Zkpc9BAqzwpDEDMkHFhRCFUlpVdvsQr9hWaYw==";

/// The number of points on P-256, which is prime.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The documented decision, checked to be accepted, so that the property below cannot hold only
/// because nothing is ever accepted.
static MESSAGE: LazyLock<Option<&str>> = LazyLock::new(|| {
    let start = DOC.find("warden-device-decision-v1\naudience")?;
    let message = DOC.get(start..)?.split("```").next()?;
    approver_signature_accepted(PUBLIC, message, SIGNATURE).then_some(message)
});

/// Whether the big-endian numbers `a` and `b` add up to [`ORDER`].
fn add_up_to_order(a: &[u8], b: &[u8]) -> bool {
    let mut carry = 0;
    let digits = a.iter().zip(b).zip(&ORDER).rev();
    let all = digits.fold(true, |all, ((a, b), order)| {
        let sum = u16::from(*a) + u16::from(*b) + carry;
        carry = sum >> 8;
        all && sum & 0xff == u16::from(*order)
    });
    all && carry == 0
}

fn check_point(sent: &str) {
    // One text for each, so what is stored and hashed is what was sent.
    if let Some(again) = approver_point(sent) {
        assert_eq!(again, sent);
        assert_eq!(STANDARD.decode(sent).map(|bytes| bytes.len()), Ok(65));
    }
}

fn check_signature(message: &str, sent: &str) {
    if !approver_signature_accepted(PUBLIC, message, sent) {
        return;
    }
    // Without the private half, a signature that is accepted has the numbers of the published one,
    // with its `s` or the other one that every ECDSA signature has.
    let (Ok(bytes), Ok(published)) = (STANDARD.decode(sent), STANDARD.decode(SIGNATURE)) else {
        panic!("an accepted signature is base64");
    };
    assert_eq!(STANDARD.encode(&bytes), sent);
    assert_eq!(bytes.len(), 64);
    let ((r, s), (published_r, published_s)) = (bytes.split_at(32), published.split_at(32));
    assert_eq!(r, published_r);
    assert!(s == published_s || add_up_to_order(s, published_s));
}

fuzz_target!(|data: &[u8]| {
    let Some(message) = *MESSAGE else {
        panic!("the test vector no longer verifies");
    };
    let Some((form, rest)) = data.split_first() else {
        return;
    };
    match form {
        0 => {
            let public = STANDARD.encode(rest);
            check_point(&public);
            let _accepted = approver_signature_accepted(&public, message, SIGNATURE);
        }
        1 => check_signature(message, &STANDARD.encode(rest)),
        _ => {
            let [public, signature] = fields::<2>(rest);
            let (public, signature) = (text(public), text(signature));
            check_point(public);
            check_signature(message, signature);
            let _accepted = approver_signature_accepted(public, message, signature);
        }
    }
});
