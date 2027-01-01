//! `GET /v1/offers`: what this agent may ask for.
//!
//! It decides no access, asks no one, creates no request and is not an audited
//! request: the audit log records decisions and grants. A source that cannot be read
//! is named in `unavailable` and the rest of the answer stands; only when the
//! targets, the API secrets and commit signing, the parts every backend reads from
//! its store, all fail is the answer the `BACKEND_UNAVAILABLE` error the other agent
//! calls give.
//!
//! Reading the sources reads every target and API secret item, so the answer, which
//! is the same for every agent but for the names in `aws_launches`, is
//! [`Kept`](crate::kept::Kept) in memory: a whole one for a minute, any other for a
//! few seconds. No call is refused for asking too often. An item the owner hides or
//! removes can so be listed for up to a minute more, but only listed: a request, an approval
//! and a use each read the policy.
//!
//! The listing view of a target or secret has no field for a host key, a relay
//! credential or a secret value, so none of them can reach the response.

use axum::extract::State;
use axum::{Extension, Json};
use warden_broker_proto::TargetName;
use warden_broker_proto::offers::{
    ApiSecretOffer, Availability, AwsDestination, AwsOffer, Destination, GithubOffer, OfferPart,
    Offers, SshModeName, SshTargetOffer, TailscaleOffer,
};

use super::Failure;
use crate::AppState;
use crate::identity::{AuthedAgent, RuleIdentity};
use crate::policy::{
    ApiSecretPolicy, AwsTarget, GithubPermissionPolicy, PolicyError, SecretBackend, SshMode,
    SshTarget, TailscaleTarget,
};
use crate::requests::{RequestError, detached};
use crate::tailscale::Ceilings;

pub(super) async fn list(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    Extension(identity): Extension<RuleIdentity>,
) -> Result<Json<Offers>, Failure> {
    let launches = state.requests.aws_launches(&agent, &identity.0).await?;
    let mut offers = detached(&state.requests.background(), async move {
        let whole = |found: &Result<Offers, String>| {
            found
                .as_ref()
                .is_ok_and(|offers| offers.unavailable.is_empty())
        };
        state
            .repository_offers
            .listing
            .get_or_read(
                state.clock.as_ref(),
                whole,
                read(state.backend.as_ref(), &state.ceilings),
            )
            .await
            .map_err(RequestError::Unavailable)
    })
    .await?;
    offers.aws_launches = launches;
    tracing::info!(agent = %agent, "offers listed");
    Ok(Json(offers))
}

/// What `backend` holds now, with the `ceilings` as last read, or why it cannot be read at all.
async fn read(backend: &dyn SecretBackend, ceilings: &Ceilings) -> Result<Offers, String> {
    // The sources are independent: read them at once, so the answer takes as long
    // as the slowest one rather than their sum.
    let (
        targets,
        secrets,
        github,
        github_permissions,
        signing,
        release_signing,
        release_app,
        tailnets,
        aws,
    ) = tokio::join!(
        backend.list_ssh_targets(),
        backend.list_api_secrets(),
        backend.has_github_app(),
        backend.github_permissions(None),
        backend.has_commit_signing_key(),
        backend.has_release_signing(),
        backend.has_release_app(),
        backend.list_tailscale(),
        backend.list_aws(),
    );
    let mut read = Reads::default();
    let ssh_targets = read.of(OfferPart::SshTargets, targets.map(|t| ssh_offers(&t)));
    let api_secrets = read.of(OfferPart::ApiSecrets, secrets.map(|s| api_offers(&s)));
    let github = read.of(OfferPart::Github, github);
    let github_permissions = github_permission_offer(&mut read, github_permissions);
    let signing = read.of(OfferPart::CommitSigning, signing);
    // Releases need both a signing key and a release App; either read failing
    // leaves the answer unknown.
    let releases = read.of(
        OfferPart::Releases,
        match (release_signing, release_app) {
            (Ok(key), Ok(app)) => Ok(key && app),
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
    );
    let tailscale = tailnets.map(|tailnets| tailscale_offers(tailnets, ceilings));
    let tailscale = read.of(OfferPart::Tailscale, tailscale);
    let aws = read.of(OfferPart::Aws, aws.map(aws_offers));
    let mut cloudflare = read
        .of(OfferPart::Cloudflare, backend.list_cloudflare())
        .unwrap_or_default();
    cloudflare.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));

    // Every backend reads targets, API secrets and the commit signing key from its
    // store; the local one answers GitHub and releases without reading anything. So
    // only these three failing together means the backend cannot be read at all.
    if [
        OfferPart::SshTargets,
        OfferPart::ApiSecrets,
        OfferPart::CommitSigning,
    ]
    .iter()
    .all(|part| read.unavailable.contains(part))
    {
        return Err(read.details.join("; "));
    }
    for detail in &read.details {
        tracing::warn!(error = %detail, "an offers source could not be read");
    }
    let unavailable = read.unavailable;

    let configured = github.unwrap_or(false);
    Ok(Offers {
        grant_window_max: Some(warden_broker_proto::Window::MAX),
        ssh_targets: ssh_targets.unwrap_or_default(),
        api_secrets: api_secrets.unwrap_or_default(),
        github: github_offer(configured, github_permissions.as_ref()),
        commit_signing: Availability {
            available: signing.unwrap_or(false),
        },
        releases: Availability {
            available: releases.unwrap_or(false),
        },
        tailscale: tailscale.unwrap_or_default(),
        cloudflare,
        aws: aws.unwrap_or_default(),
        // Of one agent, and this is the same for all.
        aws_launches: Vec::new(),
        unavailable,
    })
}

/// The parts that could not be read, and why.
#[derive(Default)]
struct Reads {
    unavailable: Vec<OfferPart>,
    details: Vec<String>,
}

impl Reads {
    /// The value of a source, or `None` after recording `part` as unreadable.
    fn of<T>(&mut self, part: OfferPart, outcome: Result<T, PolicyError>) -> Option<T> {
        match outcome {
            Ok(value) => Some(value),
            Err(e) => {
                self.unavailable.push(part);
                self.details.push(e.to_string());
                None
            }
        }
    }
}

/// What is offered of GitHub tokens under `policy`, `None` when it is not known.
fn github_offer(configured: bool, policy: Option<&GithubPermissionPolicy>) -> GithubOffer {
    let limit = policy.and_then(|policy| policy.allowed_extras.as_ref());
    GithubOffer {
        configured,
        max_window: configured.then_some(warden_broker_proto::Window::D30),
        default_permissions: policy.map(|policy| policy.default.clone().into()),
        extra_permissions: limit
            .filter(|limit| !limit.is_only_metadata())
            .map(|limit| limit.clone().into()),
        any_extra_permission: policy.is_some_and(|policy| policy.allowed_extras.is_none()),
    }
}

/// The permission fields of the App, or `None` when no App is configured or a field
/// cannot be read: then GitHub is listed as unavailable, as any other part that cannot
/// be read, once.
fn github_permission_offer(
    read: &mut Reads,
    outcome: Result<GithubPermissionPolicy, PolicyError>,
) -> Option<GithubPermissionPolicy> {
    match outcome {
        Ok(policy) => Some(policy),
        Err(PolicyError::NoGithubApp) => None,
        Err(e) => {
            if !read.unavailable.contains(&OfferPart::Github) {
                read.unavailable.push(OfferPart::Github);
            }
            read.details.push(e.to_string());
            None
        }
    }
}

/// The per-target and per-secret `max_window` of an offer. It limits nothing, but a CLI of
/// an earlier release cannot read the offers without it.
const OLD_CLIENT_WINDOW: warden_broker_proto::Window = warden_broker_proto::Window::H4;

fn ssh_offers(targets: &[SshTarget]) -> Vec<SshTargetOffer> {
    targets
        .iter()
        .filter(|t| t.listing.is_listed())
        .map(|t| SshTargetOffer {
            name: t.name.clone(),
            users: t.users.clone(),
            max_window: OLD_CLIENT_WINDOW,
            mode: match t.mode {
                SshMode::Cert => SshModeName::Cert,
                SshMode::Relay => SshModeName::Relay,
            },
            destination: t.listing.shows_destination().then(|| Destination {
                host: t.host.clone(),
                port: t.port,
            }),
        })
        .collect()
}

fn api_offers(secrets: &[ApiSecretPolicy]) -> Vec<ApiSecretOffer> {
    secrets
        .iter()
        .filter(|s| s.listing.is_listed())
        .map(|s| ApiSecretOffer {
            name: s.name.clone(),
            origin: s
                .listing
                .shows_destination()
                .then(|| s.origin.ascii_serialization()),
            methods: s.methods.offered(),
            path_prefix: s.path_prefix.clone(),
            max_window: OLD_CLIENT_WINDOW,
        })
        .collect()
}

fn tailscale_offers(
    tailnets: Vec<(TargetName, TailscaleTarget)>,
    ceilings: &Ceilings,
) -> Vec<TailscaleOffer> {
    tailnets
        .into_iter()
        .map(|(name, target)| {
            let ceiling = ceilings.get(&name, &target.destination);
            let read_at = ceiling.as_ref().map(|ceiling| ceiling.read_at);
            let (scopes, tags) = ceiling.map_or_default(|ceiling| (ceiling.scopes, ceiling.tags));
            TailscaleOffer {
                name,
                tailnet: target.tailnet,
                scopes: scopes.into_iter().collect(),
                tags: tags.into_iter().collect(),
                read_at,
            }
        })
        .collect()
}

/// The listed ones, by name.
fn aws_offers(targets: Vec<(TargetName, AwsTarget)>) -> Vec<AwsOffer> {
    let mut offers: Vec<AwsOffer> = targets
        .into_iter()
        .filter(|(_, target)| target.listing.is_listed())
        .map(|(name, target)| AwsOffer {
            name,
            destination: target.listing.shows_destination().then(|| AwsDestination {
                account: target.role.account().to_owned(),
                role: target.role.name().to_owned(),
                regions: target.regions,
            }),
        })
        .collect();
    offers.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    offers
}

pub(super) mod repository;

#[cfg(test)]
mod tests;
