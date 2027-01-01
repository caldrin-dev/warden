//! Server library for the warden approval broker.

use std::sync::Arc;

use sqlx::PgPool;

use warden_broker_proto::signing::Audience;

use crate::approval::ApprovalState;
use crate::audit::AuditLog;
use crate::github_app::GithubApi;
use crate::identity::IdentitySource;
use crate::offers_cache::RepositoryOfferCache;
use crate::policy::SecretBackend;
use crate::proxy::ProxyLimits;
use crate::requests::{Clock, Requests};
use crate::signed::BodyReadTimeout;

pub mod agents;
pub mod api;
pub mod approval;
pub mod approver;
pub mod apps;
pub mod audit;
pub mod audit_throttle;
mod background;
pub mod commit_signing;
pub mod config;
pub mod delegate;
pub mod doctor;
pub mod enrollment;
pub mod github_app;
mod github_http;
pub mod github_release;
pub mod health;
pub mod identity;
pub mod issuer;
pub mod json_fault;
mod kept;
pub mod launcher;
pub mod lease;
mod limit;
pub mod load;
pub mod notify;
pub mod offers_cache;
pub mod operation;
mod per_agent;
pub mod policy;
pub mod proxy;
pub mod relay;
pub mod release_signing;
pub mod requests;
pub mod serve;
pub mod server_cli;
pub mod shutdown;
pub mod signed;
pub mod ssh_ca;
pub mod standalone;
pub mod store;
pub mod tailscale;
#[cfg(any(test, feature = "testkit"))]
#[expect(clippy::expect_used, reason = "test helpers: a panic fails the test")]
pub mod test_keys;
#[cfg(any(test, feature = "testkit"))]
#[expect(clippy::panic, reason = "test helpers: a panic fails the test")]
pub mod test_wait;
#[cfg(feature = "testkit")]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a panic fails the test"
)]
pub mod testkit;
mod upstream;

/// One or more PEM certificates, each usable as a TLS trust anchor.
fn check_ca_pem(pem: &str) -> Result<(), &'static str> {
    for cert in &pem_certificates(pem)? {
        webpki::anchor_from_trusted_cert(cert)
            .map_err(|_| "contains a certificate that is not a valid X.509 CA certificate")?;
    }
    Ok(())
}

/// The SHA-256 fingerprint of each certificate in `pem`, as `openssl x509 -fingerprint`
/// writes it.
fn ca_fingerprints(pem: &str) -> Result<Vec<String>, &'static str> {
    use sha2::{Digest as _, Sha256};

    let fingerprint = |cert: &rustls_pki_types::CertificateDer<'_>| {
        let bytes = Sha256::digest(cert).to_vec();
        let pairs: Vec<String> = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        pairs.join(":")
    };
    Ok(pem_certificates(pem)?.iter().map(fingerprint).collect())
}

/// The certificates in `pem`, of which there is at least one.
fn pem_certificates(
    pem: &str,
) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, &'static str> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject as _;

    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "is not readable PEM")?;
    if certs.is_empty() {
        return Err("contains no PEM certificate");
    }
    Ok(certs)
}

/// Shared state handed to every request handler.
#[derive(Clone)]
pub struct AppState {
    /// `SQLite` pool.
    pub pool: PgPool,
    /// What both modes limit.
    pub limits: Arc<ServingLimits>,
    /// The login of the owner, by which [`identity::Owner`] and a bearer credential are
    /// checked. `None` where there is none: then nobody is the owner.
    pub owner_login: Option<Arc<str>>,
    /// Source of caller identity.
    pub identity: Arc<dyn IdentitySource>,
    /// Hash-chained audit log.
    pub audit: Arc<AuditLog>,
    /// Source of targets and the SSH CA key, read fresh for every request, approval
    /// and use.
    pub backend: Arc<dyn SecretBackend>,
    /// Current time; the same clock [`AppState::requests`] uses.
    pub clock: Arc<dyn Clock>,
    /// Request lifecycle.
    pub requests: Requests,
    /// This broker's audience, published at `GET /v1/info`.
    pub audience: Audience,
    /// Where GitHub's API is, for minting agent tokens.
    pub github: GithubApi,
    /// Recent answers of `GET /v1/offers/repository/{owner}/{name}`, and the last one
    /// of `GET /v1/offers`.
    pub repository_offers: Arc<RepositoryOfferCache>,
    /// What warden can give a call to each tailnet, as last read; the same as the sweep of
    /// [`AppState::requests`] reads.
    pub ceilings: Arc<tailscale::Ceilings>,
    /// What the broker holds for approver devices.
    pub approver: Arc<approver::ApproverState>,
}

/// What both modes limit.
#[derive(Debug, Clone)]
pub struct ServingLimits {
    /// The size and time limits of proxied calls.
    pub proxy: ProxyLimits,
    /// The most relay sessions open at once.
    pub relay_sessions: usize,
    /// How long the body of a signed request may take to arrive.
    pub body_read_timeout: BodyReadTimeout,
}

impl From<&config::Config> for ServingLimits {
    fn from(config: &config::Config) -> Self {
        Self {
            proxy: config.proxy,
            relay_sessions: config.relay.max_sessions,
            body_read_timeout: config.body_read_timeout,
        }
    }
}

/// The two routers of the broker: the agent API and the approval UI, each
/// with `state` applied. Serve them on separate listeners.
pub fn build_routers(state: ApprovalState) -> (axum::Router, axum::Router) {
    (
        api::router(state.app.clone(), load::ApiLoad::default()),
        approval::router(state),
    )
}
