//! Nomad accepts a short-lived signed assertion over mutual TLS.
use super::{PolicyError, github_app::parse_rsa_key};
use aws_lc_rs::{
    encoding::{AsDer as _, PublicKeyX509Der},
    signature::KeyPair as _,
};
use http::Method;
use reqwest::{Certificate, Client, Identity, Url};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use warden_broker_proto::TargetName;
use zeroize::Zeroizing;

pub(super) const API_PREFIX: &str = "/warden/nomad/acl/";

/// An isolated management target. No API grant or controller accepts this type.
pub struct NomadManagement(pub(crate) NomadTarget);

impl NomadManagement {
    /// Canonical HTTPS origin without a trailing slash, for the launch policy.
    #[must_use]
    pub fn origin(&self) -> String {
        self.0.origin.origin().ascii_serialization()
    }

    /// Approval commitment including the target's issuer, mTLS identity and mode.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.0.destination
    }
}

impl NomadTarget {
    // The ACL set forms one path segment so a prefix grant cannot be extended
    // with another policy. Require canonical order, matching login verification.
    pub(crate) fn route(path: &str) -> Option<(Vec<String>, &str)> {
        let (selector, suffix) = path.strip_prefix(API_PREFIX)?.split_once('/')?;
        if !suffix.starts_with("v1/") || suffix.len() == 3 || suffix.contains('%') {
            return None;
        }
        let rights: Vec<String> = selector.split(',').map(str::to_owned).collect();
        if !rights.windows(2).all(|pair| pair[0] < pair[1])
            || !rights.iter().all(|right| {
                right
                    .strip_prefix("policy:")
                    .or_else(|| right.strip_prefix("role:"))
                    .is_some_and(Self::valid_acl_name)
            })
        {
            return None;
        }
        Some((rights, &path[path.len() - suffix.len() - 1..]))
    }
}

/// A validated Nomad destination. Credentials stay in the provider.
pub struct NomadTarget {
    pub(crate) client: Client,
    pub(crate) origin: Url,
    pub(crate) health_policy: Option<String>,
    pub(crate) agent_api: bool,
    pub(crate) job: Option<(TargetName, TargetName)>,
    pub(crate) issuer: Arc<aws_lc_rs::rsa::KeyPair>,
    pub(crate) audience: String,
    pub(crate) auth_method: TargetName,
    pub(crate) return_body: bool,
    pub(crate) destination: String,
    // Fingerprints of SubjectPublicKeyInfo, independent of PEM wrapping and
    // certificate renewal. Compare both roles to detect cross-role reuse.
    pub(super) keys: [[u8; 32]; 2],
}

impl NomadTarget {
    pub(crate) fn valid_acl_name(name: &str) -> bool {
        (1..=128).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }

    pub(crate) fn agent_offer(
        &self,
        name: warden_broker_proto::SecretName,
    ) -> Option<super::ApiSecretPolicy> {
        if !self.agent_api {
            return self.health_offer(name);
        }
        Some(super::ApiSecretPolicy {
            name,
            origin: self.origin.origin(),
            header: http::HeaderName::from_static("x-nomad-token"),
            format: super::ValueFormat::provider(super::digest_parts([
                "nomad-agent-api-v1",
                &self.destination,
            ])),
            methods: super::AllowedMethods::Listed(vec![
                Method::GET,
                Method::HEAD,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::PATCH,
                Method::OPTIONS,
            ]),
            path_prefix: API_PREFIX.into(),
            ca_pem: None,
            provider_max: Some(warden_broker_proto::Window::M15),
            listing: super::Listing::Name,
        })
    }

    fn health_offer(
        &self,
        name: warden_broker_proto::SecretName,
    ) -> Option<super::ApiSecretPolicy> {
        let policy = self.health_policy.as_ref()?;
        Some(super::ApiSecretPolicy {
            name,
            origin: self.origin.origin(),
            header: http::HeaderName::from_static("x-nomad-token"),
            format: super::ValueFormat::provider(super::digest_parts([
                "nomad-named-health-v1",
                &self.destination,
                policy.as_str(),
            ])),
            methods: super::AllowedMethods::Listed(vec![Method::GET]),
            path_prefix: "/warden/nomad/health".into(),
            ca_pem: None,
            provider_max: Some(warden_broker_proto::Window::M15),
            listing: super::Listing::Name,
        })
    }

    pub(crate) fn parse(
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
        let leaf = CertificateDer::from_pem_slice(identity.as_bytes()).map_err(|_| invalid())?;
        let cert = webpki::EndEntityCert::try_from(&leaf).map_err(|_| invalid())?;
        let signer: PublicKeyX509Der<'_> = issuer.public_key().as_der().map_err(|_| invalid())?;
        let keys = [
            Sha256::digest(signer.as_ref()).into(),
            Sha256::digest(cert.subject_public_key_info().as_ref()).into(),
        ];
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
            keys,
            client,
            origin,
            issuer,
            auth_method,
            audience,
            return_body,
            job,
            health_policy: None,
            agent_api: false,
            destination: hex::encode(hash.finalize()),
        })
    }
}
