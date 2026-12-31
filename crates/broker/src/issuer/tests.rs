use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Issuer, Jwk};
use crate::policy::PolicyError;
use crate::testkit::github_app::{
    EC_P256_PKCS8, RSA1024_PKCS8, RSA2048_ENCRYPTED, RSA2048_PKCS1, RSA2048_PKCS8,
};

const URL: &str = "https://issuer.example.org";
const NOW: i64 = 1_800_000_000;

fn parse(url: &str, pem: &[u8]) -> Result<Issuer, PolicyError> {
    Issuer::parse("issuer", |label| {
        Ok(Zeroizing::new(match label {
            "issuer" => url.to_owned(),
            "jwt_key" => String::from_utf8(pem.to_vec()).unwrap(),
            other => panic!("asked for {other}"),
        }))
    })
}

fn issuer() -> Issuer {
    parse(URL, RSA2048_PKCS8).unwrap()
}

fn decode(part: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(part).unwrap()
}

fn json_of(part: &str) -> Value {
    serde_json::from_slice(&decode(part)).unwrap()
}

/// Another key than the issuer's: the private and the public half, in PEM.
fn another_key() -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    (key.serialize_pem(), key.public_key_pem())
}

#[test]
fn a_pass_verifies_against_the_published_key() {
    let issuer = issuer();
    let pass = issuer
        .pass("warden:example:parent", "example-client", NOW)
        .unwrap();
    let [header, claims, signature] = pass.split('.').collect::<Vec<_>>()[..] else {
        panic!("not a JWT");
    };
    let published: Value = serde_json::from_str(&issuer.jwks(None).unwrap()).unwrap();
    let [key] = &published["keys"].as_array().unwrap()[..] else {
        panic!("{published}");
    };
    let part = |name: &str| decode(key[name].as_str().unwrap());
    PublicKeyComponents {
        n: part("n"),
        e: part("e"),
    }
    .verify(
        &RSA_PKCS1_2048_8192_SHA256,
        format!("{header}.{claims}").as_bytes(),
        &decode(signature),
    )
    .unwrap();
    assert_eq!(
        (&key["kty"], &key["alg"], &key["use"]),
        (&json!("RSA"), &json!("RS256"), &json!("sig"))
    );
    assert_eq!(
        json_of(header),
        json!({"alg": "RS256", "typ": "JWT", "kid": key["kid"]})
    );
    let mut claims = json_of(claims);
    let id = claims["jti"].take();
    assert_eq!(hex::decode(id.as_str().unwrap()).unwrap().len(), 16);
    assert_eq!(
        claims,
        json!({"iss": URL, "sub": "warden:example:parent", "aud": "example-client",
               "iat": NOW, "nbf": NOW, "exp": NOW + 60, "jti": null})
    );
}

#[test]
fn a_pass_carries_the_aws_claims() {
    let roles = "https://aws.amazon.com/roles";
    let more = json!({roles: ["arn:aws:iam::123456789012:role/warden-build"]});
    let pass = issuer()
        .pass_with(
            "warden:aws:build",
            "sts.amazonaws.com",
            NOW,
            more.as_object().unwrap(),
        )
        .unwrap();
    let mut claims = json_of(pass.split('.').nth(1).unwrap());
    assert!(claims["jti"].take().is_string());
    assert_eq!(
        claims,
        json!({"iss": URL, "sub": "warden:aws:build", "aud": "sts.amazonaws.com",
               "iat": NOW, "nbf": NOW, "exp": NOW + 60, "jti": null,
               roles: ["arn:aws:iam::123456789012:role/warden-build"]})
    );
}

#[test]
fn a_reserved_claim_is_refused() {
    for name in ["iss", "sub", "aud", "iat", "nbf", "exp", "jti"] {
        let more = json!({name: "other"});
        let error = issuer()
            .pass_with("subject", "audience", NOW, more.as_object().unwrap())
            .unwrap_err();
        assert!(
            matches!(&error, PolicyError::Invalid { field, .. } if field == name),
            "{error:?}"
        );
    }
}

/// The example of RFC 7638, section 3.1.
#[test]
fn the_key_id_is_the_rfc7638_thumbprint() {
    let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
    let jwk = Jwk::new(&decode(n), &decode("AQAB"));
    assert_eq!(jwk.n, n);
    assert_eq!(jwk.e, "AQAB");
    assert_eq!(jwk.kid, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
}

#[test]
fn an_issuer_with_a_trailing_slash_or_http_is_refused() {
    for bad in [
        "https://issuer.example.org/",
        "https://issuer.example.org/warden/",
        "http://issuer.example.org",
        "https://issuer.example.org?",
        "https://issuer.example.org?tenant=1",
        "https://issuer.example.org#",
        "https://issuer.example.org#key",
        "https://user@issuer.example.org",
        "https://user:word@issuer.example.org",
        "https://Issuer.example.org",
        "https://issuer.example.org:443",
        "https://issuer.example.org/a/../b",
        " https://issuer.example.org",
        "https://",
        "issuer.example.org",
        "",
    ] {
        let error = parse(bad, RSA2048_PKCS8).unwrap_err();
        assert!(
            matches!(&error, PolicyError::Invalid { field, .. } if field == "issuer"),
            "{bad:?}: {error:?}"
        );
    }
    for good in [URL, "https://issuer.example.org:8443/warden"] {
        assert_eq!(parse(good, RSA2048_PKCS8).unwrap().published().issuer, good);
    }
}

#[test]
fn a_key_under_2048_bits_is_refused() {
    for bad in [
        RSA1024_PKCS8,
        EC_P256_PKCS8,
        RSA2048_ENCRYPTED,
        b"not a key",
    ] {
        let error = parse(URL, bad).unwrap_err();
        assert!(
            matches!(&error, PolicyError::Invalid { field, .. } if field == "jwt_key"),
            "{error:?}"
        );
    }
}

#[test]
fn two_passes_have_different_jti() {
    let issuer = issuer();
    let id = || {
        let pass = issuer.pass("subject", "audience", NOW).unwrap();
        json_of(pass.split('.').nth(1).unwrap())["jti"].clone()
    };
    assert_ne!(id(), id());
}

#[test]
fn the_same_key_has_the_same_digest_in_either_encoding() {
    let digest = issuer().key_digest();
    assert_eq!(parse(URL, RSA2048_PKCS1).unwrap().key_digest(), digest);
    let (private, _) = another_key();
    assert_ne!(parse(URL, private.as_bytes()).unwrap().key_digest(), digest);
}

#[test]
fn a_second_public_key_is_listed_after_the_one_that_signs() {
    let (private, public) = another_key();
    let issuer = issuer();
    let keys = |issuer: &Issuer, also: Option<&[u8]>| -> Value {
        serde_json::from_str::<Value>(&issuer.jwks(also).unwrap()).unwrap()["keys"].clone()
    };
    let next = parse(URL, private.as_bytes()).unwrap();
    assert_eq!(
        keys(&issuer, Some(public.as_bytes())),
        json!([keys(&issuer, None)[0], keys(&next, None)[0]])
    );
    // A private key is refused as such, and no error quotes what it was given.
    let error = issuer.jwks(Some(private.as_bytes())).unwrap_err();
    assert!(error.to_string().contains("is a private key"), "{error}");
    let secret = private.lines().nth(1).unwrap();
    assert!(!format!("{error} {error:?}").contains(secret), "{error}");
    for bad in [&b"not a key"[..], b""] {
        issuer.jwks(Some(bad)).unwrap_err();
    }
    // Nor is a second key of one file left out without a word.
    let two = format!("{public}{}", another_key().1);
    let error = issuer.jwks(Some(two.as_bytes())).unwrap_err();
    assert!(error.to_string().contains("one public key"), "{error}");
    let own = rcgen::KeyPair::from_pem(std::str::from_utf8(RSA2048_PKCS8).unwrap()).unwrap();
    let error = issuer
        .jwks(Some(own.public_key_pem().as_bytes()))
        .unwrap_err();
    assert!(error.to_string().contains("already"), "{error}");
}

#[test]
fn the_discovery_file_names_the_issuer_and_the_keys() {
    let issuer = parse("https://issuer.example.org/warden", RSA2048_PKCS8).unwrap();
    let discovery: Value = serde_json::from_str(&issuer.discovery()).unwrap();
    assert_eq!(
        discovery,
        json!({
            "issuer": "https://issuer.example.org/warden",
            "jwks_uri": "https://issuer.example.org/warden/.well-known/jwks.json",
            "id_token_signing_alg_values_supported": ["RS256"],
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
        })
    );
    let published = issuer.published();
    assert_eq!(discovery["jwks_uri"], published.jwks.as_str());
    assert_eq!(
        published.discovery.as_str(),
        "https://issuer.example.org/warden/.well-known/openid-configuration"
    );
    let root = parse(URL, RSA2048_PKCS8).unwrap().published();
    assert_eq!(
        root.jwks.as_str(),
        "https://issuer.example.org/.well-known/jwks.json"
    );
}

#[test]
fn neither_the_debug_form_nor_an_error_shows_the_key() {
    let shown = format!("{:?}", issuer());
    assert!(shown.contains(URL), "{shown}");
    assert!(!shown.to_lowercase().contains("key"), "{shown}");
    let damaged = String::from_utf8(RSA2048_PKCS8.to_vec())
        .unwrap()
        .replacen("MII", "MIJ", 1);
    let secret = damaged.lines().nth(1).unwrap();
    let error = parse(URL, damaged.as_bytes()).unwrap_err();
    assert!(!format!("{error} {error:?}").contains(secret), "{error}");
}

/// The reader of the public key gives up, rather than read past the end.
#[test]
fn damaged_der_gives_no_key() {
    let whole = [0x30, 0x07, 0x02, 0x02, 0x00, 0x81, 0x02, 0x01, 0x03];
    assert_eq!(super::components(&whole), Some((&[0x81][..], &[3][..])));
    for end in 0..whole.len() {
        assert_eq!(super::components(&whole[..end]), None, "{end}");
    }
    for bad in [
        &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x03][..],
        &[0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0x03],
        &[0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03, 0x00],
        &[
            0x30, 0x89, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
    ] {
        assert_eq!(super::components(bad), None, "{bad:?}");
    }
}
