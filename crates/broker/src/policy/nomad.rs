//! Nomad accepts a short-lived signed assertion over mutual TLS.
use super::{PolicyError, github_app::parse_rsa_key};
use reqwest::{Certificate, Client, Identity, Url};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use warden_broker_proto::TargetName;
use zeroize::Zeroizing;

/// A validated Nomad destination. Only the native adapter can
/// construct requests with its credentials.
pub struct NomadTarget {
    pub(crate) client: Client,
    pub(crate) origin: Url,
    pub(crate) job: Option<(TargetName, TargetName)>,
    pub(crate) issuer: Arc<aws_lc_rs::rsa::KeyPair>,
    pub(crate) audience: String,
    pub(crate) auth_method: TargetName,
    pub(crate) return_body: bool,
    pub(crate) destination: String,
}

impl NomadTarget {
    pub(super) fn parse(
        name: &TargetName,
        id: &str,
        job: Option<(TargetName, TargetName)>,
        return_body: bool,
        mut field: impl FnMut(&str) -> Result<Zeroizing<String>, PolicyError>,
    ) -> Result<Self, PolicyError> {
        let invalid = || PolicyError::Invalid {
            item: name.to_string(),
            field: "Nomad target".into(),
            reason: "check the HTTPS origin, JWT and TLS fields".into(),
        };
        let address = field("origin")?;
        let origin = Url::parse(&address).map_err(|_| invalid())?;
        if origin.scheme() != "https" || origin.origin().ascii_serialization() != *address {
            return Err(invalid());
        }
        let auth_method =
            TargetName::try_from(field("auth_method")?.to_string()).map_err(|_| invalid())?;
        let audience = field("audience")?.to_string();
        if audience.len() > 256 || !audience.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid());
        }
        let pem = field("jwt_key")?;
        let issuer = parse_rsa_key(&pem).map_err(|_| invalid())?;
        let ca = field("ca_pem")?;
        let roots = Certificate::from_pem_bundle(ca.as_bytes()).map_err(|_| invalid())?;
        if roots.is_empty() {
            return Err(invalid());
        }
        let identity = field("identity_pem")?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_certs_only(roots)
            .identity(Identity::from_pem(identity.as_bytes()).map_err(|_| invalid())?)
            .build()
            .map_err(|_| invalid())?;
        let mut hash = Sha256::new();
        for part in [
            "nomad-jwt-v1",
            id,
            address.as_str(),
            job.as_ref().map_or("", |j| j.0.as_str()),
            job.as_ref().map_or("", |j| j.1.as_str()),
            if return_body { "body" } else { "receipt" },
            auth_method.as_str(),
            audience.as_str(),
            ca.as_str(),
            identity.as_str(),
            pem.as_str(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Ok(Self {
            client,
            origin,
            issuer,
            auth_method,
            audience,
            return_body,
            job,
            destination: hex::encode(hash.finalize()),
        })
    }
}
