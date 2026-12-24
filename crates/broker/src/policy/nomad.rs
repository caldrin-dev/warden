//! A dedicated Nomad ACL and client certificate, never an HTTP proxy secret.
use super::{PolicyError, SecretValue};
use reqwest::{Certificate, Client, Identity, Url};
use sha2::{Digest as _, Sha256};
use warden_broker_proto::TargetName;
use zeroize::Zeroizing;

/// A validated, single-job Nomad destination. Only the native adapter can
/// construct requests with its credentials.
pub struct NomadTarget {
    pub(crate) client: Client,
    pub(crate) origin: Url,
    pub(crate) namespace: TargetName,
    pub(crate) job: TargetName,
    pub(crate) token: SecretValue,
    pub(crate) destination: String,
}

impl NomadTarget {
    pub(super) fn parse(
        name: &TargetName,
        id: &str,
        mut field: impl FnMut(&str) -> Result<Zeroizing<String>, PolicyError>,
    ) -> Result<Self, PolicyError> {
        let invalid = || PolicyError::Invalid {
            item: name.to_string(),
            field: "Nomad target".into(),
            reason: "check the HTTPS origin, job, namespace, ACL and TLS fields".into(),
        };
        let address = field("origin")?;
        let origin = Url::parse(&address).map_err(|_| invalid())?;
        if origin.scheme() != "https" || origin.origin().ascii_serialization() != *address {
            return Err(invalid());
        }
        let namespace =
            TargetName::try_from(field("namespace")?.to_string()).map_err(|_| invalid())?;
        let job = TargetName::try_from(field("job")?.to_string()).map_err(|_| invalid())?;
        let token = field("token")?;
        if token.len() != 36
            || !token.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return Err(invalid());
        }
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
            "nomad-v1",
            id,
            address.as_str(),
            namespace.as_str(),
            job.as_str(),
            ca.as_str(),
            identity.as_str(),
            token.as_str(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Ok(Self {
            client,
            origin,
            namespace,
            job,
            token: SecretValue::new(token),
            destination: hex::encode(hash.finalize()),
        })
    }
}
