//! The check of a pinned key: with `server_key`, the CLI accepts exactly that key of the
//! server and asks no public authority.
//!
//! The certificate's name, dates and issuer mean nothing then. The SHA-256 of its public key
//! decides, and the handshake's signature proves that the server holds the private half. A
//! connection that fails either is ended before a request is sent, and nothing falls back to
//! the ordinary checks.

use std::error::Error as _;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

#[cfg(test)]
mod tests;

/// Said when the server's key is not the pinned one.
const ANOTHER_KEY: &str = "the server's key is not the one that server_key pins: this is not that \
                           server, or its key changed; ask the owner for the key";

/// 64 lowercase hex characters: the SHA-256 of a DER `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct ServerKey([u8; 32]);

impl FromStr for ServerKey {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let mut key = [0; 32];
        if text.bytes().any(|b| b.is_ascii_uppercase())
            || hex::decode_to_slice(text, &mut key).is_err()
        {
            bail!("a server key is 64 lowercase hex characters");
        }
        Ok(Self(key))
    }
}

impl TryFrom<String> for ServerKey {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        text.parse()
    }
}

impl From<ServerKey> for String {
    fn from(key: ServerKey) -> Self {
        key.to_string()
    }
}

impl fmt::Display for ServerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// A pin is a TLS key, so a server with one is asked over TLS alone.
///
/// # Errors
/// If `url` is not an `https` URL.
pub(crate) fn check_url(url: &Url) -> Result<()> {
    ensure!(
        url.scheme() == "https",
        "server_key needs an https server URL"
    );
    Ok(())
}

/// `builder` that accepts only `key`, over TLS 1.3.
///
/// # Errors
/// If the TLS configuration cannot be made.
pub(crate) fn pinned(
    builder: reqwest::ClientBuilder,
    key: &ServerKey,
) -> Result<reqwest::ClientBuilder> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = PinnedKey {
        key: key.clone(),
        provider: Arc::clone(&provider),
    };
    let tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("cannot set up TLS 1.3")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(builder.tls_backend_preconfigured(tls).https_only(true))
}

/// What to add to the message of `error`, whose own text does not say why a connection
/// failed: that the server has another key, if that is why.
pub(crate) fn why(error: &reqwest::Error) -> String {
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.to_string().contains(ANOTHER_KEY) {
            return format!(": {ANOTHER_KEY}");
        }
        source = cause.source();
    }
    String::new()
}

/// Accepts the certificate whose public key is `key`, whoever signed it.
#[derive(Debug)]
struct PinnedKey {
    key: ServerKey,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let certificate = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let digest = Sha256::digest(certificate.subject_public_key_info());
        if digest.as_slice() != self.key.0 {
            return Err(rustls::Error::General(ANOTHER_KEY.to_owned()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.2 is not offered, so no server can ask for this.
        Err(rustls::Error::General(
            "a pinned key needs TLS 1.3".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
