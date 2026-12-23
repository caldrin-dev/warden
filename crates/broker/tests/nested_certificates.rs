//! A certificate whose CA key is itself a certificate, thousands deep, is an
//! error everywhere warden parses SSH data it did not make, never a stack
//! overflow, which would abort the whole broker (GHSA-3hm4-p7h4-rvwp).

use axum::http::{HeaderValue, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use ssh_encoding::{Decode as _, Decoder, Encode as _};
use ssh_key::{Algorithm, Certificate, PublicKey, SshSig};
use warden_broker::agents::AgentPublicKey;
use warden_broker::test_keys::nested_certificate;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;
use warden_broker_proto::signing::{SIGNATURE_HEADER, SigningKeyError};

/// Overflows a test thread's 2 MiB stack in a parser that recurses, such as
/// `ssh-key` 0.7.0-rc.11.
const DEEP: usize = 3_500;

/// The type names a line can give the blob: its own, and that of a plain key.
const TYPES: [&str; 2] = ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"];

fn line(key_type: &str, depth: usize) -> String {
    format!("{key_type} {}", STANDARD.encode(nested_certificate(depth)))
}

/// An SSHSIG blob naming the nested certificate as its signer.
fn sshsig(depth: usize) -> Vec<u8> {
    let mut signature = Vec::new();
    b"ssh-ed25519".as_slice().encode(&mut signature).unwrap();
    [0_u8; 64].as_slice().encode(&mut signature).unwrap();
    let mut blob = b"SSHSIG".to_vec();
    1_u32.encode(&mut blob).unwrap();
    for part in [
        nested_certificate(depth).as_slice(),
        b"warden-request-v1",
        b"",
        b"sha512",
        &signature,
    ] {
        part.encode(&mut blob).unwrap();
    }
    blob
}

/// The blobs are well formed, so the refusals below are of the nesting.
#[test]
fn a_certificate_from_a_plain_ca_key_parses() {
    let blob = nested_certificate(1);
    Certificate::from_bytes(&blob).unwrap();
    russh::keys::key::parse_public_key(&blob).unwrap();
    SshSig::decode(&mut Decoder::from_bytes(&sshsig(1)).unwrap()).unwrap();
}

#[test]
fn every_parser_refuses_nested_certificates() {
    for depth in [2, DEEP] {
        let blob = nested_certificate(depth);
        assert!(PublicKey::from_bytes(&blob).is_err(), "{depth}");
        assert!(Certificate::from_bytes(&blob).is_err(), "{depth}");
        // What the relay parses keys with, from agents and from targets.
        let parsed = russh::keys::key::parse_public_key(&blob);
        assert!(parsed.is_err(), "{depth}");
        let blob = sshsig(depth);
        let decoded = SshSig::decode(&mut Decoder::from_bytes(&blob).unwrap());
        assert!(decoded.is_err(), "{depth}");
        for key_type in TYPES {
            let line = line(key_type, depth);
            assert!(PublicKey::from_openssh(&line).is_err(), "{depth}");
            assert!(Certificate::from_openssh(&line).is_err(), "{depth}");
            assert!(AgentPublicKey::parse(&line).is_err(), "{depth}");
        }
    }
}

/// An agent's `public_key` must be a plain key. A certificate, nested or not,
/// is refused under its own type name and under that of a plain key.
#[tokio::test]
async fn a_request_for_a_certificate_is_refused() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let mut body = serde_json::to_value(TestBroker::pi_request("deploy", Window::M15)).unwrap();
    // As deep as the API's 16 KiB body limit takes.
    for depth in [1, 2, 40] {
        for key_type in TYPES {
            body["access"]["public_key"] = json!(line(key_type, depth));
            let resp = broker.api_post_json(&key, "/v1/requests", &body).await;
            assert!(
                resp.status.is_client_error() && resp.status != StatusCode::PAYLOAD_TOO_LARGE,
                "{key_type} {depth}: {} {}",
                resp.status,
                resp.body
            );
            assert!(resp.body.contains("public_key"), "{}", resp.body);
        }
    }
}

/// Nor can an agent enrol a certificate as its signing key.
#[test]
fn a_certificate_is_not_a_signing_key() {
    for key_type in TYPES {
        let err = AgentPublicKey::parse(&line(key_type, 1)).unwrap_err();
        assert_eq!(err, SigningKeyError::Certificate.into(), "{key_type}");
    }
}

#[tokio::test]
async fn a_signature_naming_a_certificate_is_refused() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    // As deep as the 4096 characters of a signature header take.
    for depth in [1, 2, 10] {
        let mut req = broker.signed_request(&key, "bot", "GET", "/v1/grants", Vec::new());
        let value = STANDARD.encode(sshsig(depth));
        assert!(value.len() <= 4096, "{depth}");
        req.headers_mut()
            .insert(SIGNATURE_HEADER, HeaderValue::from_str(&value).unwrap());
        let resp = broker.api_send(req).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{depth}");
    }
}
