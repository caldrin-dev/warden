use axum::http::HeaderValue;
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::Value;
use ssh_encoding::Encode as _;
use ssh_key::{Algorithm, Mpint, PrivateKey, PublicKey, SshSig};

use std::time::Duration;

use super::{
    BodyReadTimeout, HeaderMap, MAX_SIGNATURE_LEN, NAMESPACE, Refusal, check_signature,
    decode_signature, field_bytes, has_signing_headers, p256_signature, sshsig_verifies,
};
use crate::test_keys::{P256, random_key, sign};
use ssh_key::HashAlg;

fn reason(result: Result<(), Refusal>) -> &'static str {
    match result {
        Err(Refusal::Unauthorized(reason)) => reason,
        other => panic!("expected a 401, got {other:?}"),
    }
}

#[test]
fn body_read_timeout_scales_with_the_body_limit() {
    let default = BodyReadTimeout::default();
    assert_eq!(default.floor, Duration::from_secs(10));
    assert_eq!(default.bytes_per_sec.get(), 128 * 1024);
    // The ordinary routes' 16 KiB: the floor.
    assert_eq!(default.for_limit(16 * 1024), Duration::from_secs(10));
    // The 2 MiB of a proxied call: 16 s.
    assert_eq!(default.for_limit(2 * 1024 * 1024), Duration::from_secs(16));
    assert_eq!(
        default.for_limit(2 * 1024 * 1024 + 1),
        Duration::from_millis(16_001)
    );
    assert_eq!(default.for_limit(0), Duration::from_secs(10));
    assert!(default.for_limit(usize::MAX) > Duration::from_secs(10));
}

#[test]
fn any_warden_header_makes_a_signed_request() {
    let mut headers = HeaderMap::new();
    assert!(!has_signing_headers(&headers));
    headers.insert("authorization", HeaderValue::from_static("Bearer x"));
    headers.insert("x-warden-agent", HeaderValue::from_static("bot"));
    assert!(!has_signing_headers(&headers));
    headers.insert("Warden-Anything", HeaderValue::from_static("1"));
    assert!(has_signing_headers(&headers));
}

#[test]
fn signature_must_be_by_the_key_in_the_namespace_with_an_allowed_hash() {
    for algorithm in [Algorithm::Ed25519, P256] {
        let key = random_key(algorithm);
        let public = key.public_key();
        let other = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let message = b"warden-request-v1\n";
        for hash in [HashAlg::Sha512, HashAlg::Sha256] {
            let good = sign(&key, NAMESPACE, hash, message);
            check_signature(public, &good, NAMESPACE, message).unwrap();
            assert_eq!(
                reason(check_signature(public, &good, NAMESPACE, b"other")),
                "signature does not verify"
            );
        }
        let file = sign(&key, "file", HashAlg::Sha512, message);
        assert_eq!(
            reason(check_signature(public, &file, NAMESPACE, message)),
            "signature for another namespace"
        );
        let foreign = other.sign(NAMESPACE, HashAlg::Sha512, message).unwrap();
        assert_eq!(
            reason(check_signature(public, &foreign, NAMESPACE, message)),
            "signed by another key"
        );
    }
}

/// The P-256 signature made by `ssh-keygen -Y sign` and published in
/// `docs/agent-protocol.md` verifies, bound to its message and its key.
#[test]
fn published_p256_vector_verifies() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../proto/tests/fixtures/signing-v1.json"
    ))
    .unwrap();
    let p256 = &fixture["ecdsa_p256"];
    let public = PublicKey::from_openssh(p256["public_key"].as_str().unwrap()).unwrap();
    let index = usize::try_from(p256["vector"].as_u64().unwrap()).unwrap();
    let vectors = fixture["vectors"].as_array().unwrap();
    let message = vectors[index]["message"].as_str().unwrap().as_bytes();
    let other = vectors[1 - index]["message"].as_str().unwrap().as_bytes();
    let armored = format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        p256["signature"]
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks(70)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let signature = SshSig::from_pem(armored).unwrap();
    check_signature(&public, &signature, NAMESPACE, message).unwrap();
    assert!(!sshsig_verifies(&public, &signature, other));
    let ed25519 = PublicKey::from_openssh(fixture["public_key"].as_str().unwrap()).unwrap();
    assert!(!sshsig_verifies(&ed25519, &signature, message));
}

/// The `mpint r`, `mpint s` blob of a signature.
fn blob(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for scalar in [r, s] {
        Mpint::from_bytes(scalar).unwrap().encode(&mut out).unwrap();
    }
    out
}

/// A value shorter than the field is padded on the left, one that fills it is
/// taken as it is, and a longer one is refused.
#[test]
fn field_bytes_pads_to_the_field_and_refuses_longer_values() {
    let field =
        |value: &[u8]| field_bytes(&Mpint::from_bytes(value).unwrap()).map(|out| out.to_vec());
    let mut five = vec![0; 32];
    five[31] = 5;
    assert_eq!(field(&[]), Some(vec![0; 32]));
    assert_eq!(field(&[5]), Some(five));
    assert_eq!(field(&[1; 31]), Some([&[0][..], &[1; 31]].concat()));
    assert_eq!(field(&[1; 32]), Some(vec![1; 32]));
    assert_eq!(field(&[1; 33]), None);
}

/// `r` and `s` must be canonical, in range and all there is: the group
/// order `n` and above, zero, a value too long, a negative value and
/// trailing bytes are refused.
#[test]
fn p256_signature_blob_is_strict() {
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let one = [1_u8];
    // Shorter than the field is fine: it is padded.
    assert!(p256_signature(&blob(&one, &one)).is_some());
    let mut below = ORDER;
    below[31] -= 1;
    assert!(p256_signature(&blob(&below, &below)).is_some());

    assert!(p256_signature(&blob(&ORDER, &one)).is_none());
    assert!(p256_signature(&blob(&one, &ORDER)).is_none());
    assert!(p256_signature(&blob(&[0xff; 32], &one)).is_none());
    assert!(p256_signature(&blob(&[0_u8; 0], &one)).is_none());
    assert!(p256_signature(&blob(&one, &[0_u8; 0])).is_none());
    assert!(p256_signature(&blob(&[1; 33], &one)).is_none());
    let mut trailing = blob(&one, &one);
    trailing.push(0);
    assert!(p256_signature(&trailing).is_none());
    // 0x80 without the leading zero that makes it positive: negative.
    let negative = [0, 0, 0, 1, 0x80, 0, 0, 0, 1, 1];
    assert!(p256_signature(&negative).is_none());
    // 1 with a leading zero it does not need: another encoding of 1.
    let padded_r = [0, 0, 0, 2, 0, 1, 0, 0, 0, 1, 1];
    assert!(p256_signature(&padded_r).is_none());
    let padded_s = [0, 0, 0, 1, 1, 0, 0, 0, 2, 0, 1];
    assert!(p256_signature(&padded_s).is_none());
    assert!(p256_signature(&[]).is_none());
}

/// A valid signature wrapped with another key's algorithm name, and keys
/// enrolment does not accept, verify nothing.
#[test]
fn signature_type_must_match_the_key() {
    let key = random_key(P256);
    let message = b"m";
    let good = sign(&key, NAMESPACE, HashAlg::Sha512, message);
    assert!(sshsig_verifies(key.public_key(), &good, message));

    let ed = random_key(Algorithm::Ed25519);
    let wrong_type = SshSig::new(
        key.public_key().key_data().clone(),
        NAMESPACE,
        HashAlg::Sha512,
        ed.sign(NAMESPACE, HashAlg::Sha512, b"m")
            .unwrap()
            .signature()
            .clone(),
    )
    .unwrap();
    assert!(!sshsig_verifies(key.public_key(), &wrong_type, message));

    let p384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJIBXLctzYt9bmZlMumBipjA4vHiyyHO3nzzd23kZbPXxSvhyPEOmOu5QNqWE20d1FTeOp4A7Qd+j6+0XEEByQpwrwRdzR57rXWdtzURc0kdZt0Lqb7+C8kM/AIZ688HvQ==";
    let p384 = PublicKey::from_openssh(p384).unwrap();
    assert!(!sshsig_verifies(&p384, &good, message));
}

#[test]
fn signature_header_is_bounded_canonical_base64_of_one_blob() {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let pem = key
        .sign(NAMESPACE, HashAlg::Sha512, b"m")
        .unwrap()
        .to_pem(ssh_key::LineEnding::LF)
        .unwrap();
    let value: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    assert!(decode_signature(&value).is_ok());
    let unpadded = value.trim_end_matches('=');
    assert_ne!(unpadded, value);
    for bad in [
        unpadded.to_owned(),
        format!("{value}AAAA"),
        format!(" {value}"),
        "A".repeat(MAX_SIGNATURE_LEN + 1),
        String::new(),
    ] {
        assert!(
            matches!(decode_signature(&bad), Err(Refusal::Unauthorized(_))),
            "{bad:?} accepted"
        );
    }
}
