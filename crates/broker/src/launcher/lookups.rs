//! What a registration tells a launcher of the places that its project may reach, so that its tools
//! know which calls to bring to warden: the origin of each service, and the host and port of each
//! SSH target. For a project that may sign commits also whose signature that is, for git's
//! configuration. Only what is enrolled for the project is looked up, and no value is asked for.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use warden_broker_proto::launch::{CommitLookup, ServiceLookup, SshLookup};
use warden_broker_proto::{SecretName, TargetName, UnixUser};

use super::enrolment::{Enrolment, MayAsk};
use crate::policy::{CommitSigner, PolicyError, SecretBackend};

/// The most items that are read at once for one registration.
const AT_ONCE: usize = 8;

/// The longest that all of them may take together, as for the reads for one commit signature: the
/// launcher must hear the refusal before it gives up.
const LIMIT: Duration = Duration::from_secs(20);

/// The longest origin or host that is told. No host name is longer than 253 bytes.
const MAX_PLACE: usize = 300;

/// The places that a project may reach.
pub(crate) struct Lookups {
    pub(crate) services: Vec<ServiceLookup>,
    pub(crate) ssh: Vec<SshLookup>,
    pub(crate) commit: Option<CommitLookup>,
}

/// The items that an enrolment names, each once, in the order of its entries.
#[derive(Default)]
struct Named {
    services: Vec<SecretName>,
    /// With the users of each.
    targets: Vec<(TargetName, Vec<UnixUser>)>,
    /// Whether commits may be signed. There is one signer, so no name.
    commits: bool,
}

impl Named {
    /// At most as many reads as the enrolment has entries, of which it has at most 1024.
    fn of(enrolment: &Enrolment) -> Self {
        let mut named = Self::default();
        let mut services = HashSet::new();
        let mut targets = HashMap::new();
        for permission in enrolment.may_ask() {
            match permission {
                MayAsk::Api { service, .. } => {
                    if services.insert(service) {
                        named.services.push(service.clone());
                    }
                }
                MayAsk::Ssh { target, user } => {
                    let at = *targets.entry(target).or_insert_with(|| {
                        named.targets.push((target.clone(), Vec::new()));
                        named.targets.len() - 1
                    });
                    if let Some((_, users)) = named.targets.get_mut(at) {
                        users.push(user.clone());
                    }
                }
                MayAsk::Commit {} => named.commits = true,
                MayAsk::Github { .. } | MayAsk::Fetch {} | MayAsk::Push { .. } => {}
            }
        }
        named
    }
}

/// Look up in `backend` what `enrolment` names. What cannot be used, or is not there, is left out.
///
/// # Errors
/// [`PolicyError::Unavailable`] if the backend does not answer, or not in time.
pub(crate) async fn look_up(
    backend: &dyn SecretBackend,
    enrolment: &Enrolment,
) -> Result<Lookups, PolicyError> {
    let Named {
        services,
        targets,
        commits,
    } = Named::of(enrolment);
    let reading = async {
        let services: Vec<Option<ServiceLookup>> = stream::iter(services)
            .map(|name| service(backend, name))
            .buffered(AT_ONCE)
            .try_collect()
            .await?;
        let targets: Vec<Vec<SshLookup>> = stream::iter(targets)
            .map(|(name, users)| target(backend, name, users))
            .buffered(AT_ONCE)
            .try_collect()
            .await?;
        let commit = if commits {
            commit_signer(backend).await?
        } else {
            None
        };
        Ok(Lookups {
            services: services.into_iter().flatten().collect(),
            ssh: targets.into_iter().flatten().collect(),
            commit,
        })
    };
    tokio::time::timeout(LIMIT, reading)
        .await
        .unwrap_or_else(|_| {
            Err(PolicyError::Unavailable(format!(
                "the lookups for a launch took more than {} s",
                LIMIT.as_secs()
            )))
        })
}

/// What `read` found of the item `name`, if anything. An item that cannot be used is as none.
fn found<T>(name: &str, read: Result<T, PolicyError>) -> Result<Option<T>, PolicyError> {
    match read {
        Ok(item) => Ok(Some(item)),
        Err(PolicyError::NotFound(_) | PolicyError::UnknownSecret(_)) => Ok(None),
        Err(e @ PolicyError::Unavailable(_)) => Err(e),
        // Which field is at fault is in the report of doctor.
        Err(_) => {
            tracing::warn!(item = %name, "an item that a launcher is enrolled for cannot be used");
            Ok(None)
        }
    }
}

/// Where the service `name` is. Not for one that offers a provider's API: no call of an app could
/// use it, as none of a delegate can.
async fn service(
    backend: &dyn SecretBackend,
    name: SecretName,
) -> Result<Option<ServiceLookup>, PolicyError> {
    let policy = found(name.as_str(), backend.api_secret(&name).await)?;
    Ok(policy
        .filter(|policy| policy.name == name && !policy.is_provider())
        .map(|policy| policy.origin.ascii_serialization())
        .filter(|origin| origin.len() <= MAX_PLACE)
        .map(|origin| ServiceLookup {
            service: name,
            origin,
        }))
}

/// Where the SSH target `name` is, for each of `users` that it takes.
async fn target(
    backend: &dyn SecretBackend,
    name: TargetName,
    users: Vec<UnixUser>,
) -> Result<Vec<SshLookup>, PolicyError> {
    let policy = found(name.as_str(), backend.ssh_target(&name).await)?;
    let usable = policy.filter(|policy| {
        policy.name == name && !policy.host_keys.is_empty() && policy.host.len() <= MAX_PLACE
    });
    let Some(policy) = usable else {
        return Ok(Vec::new());
    };
    Ok(users
        .into_iter()
        .filter(|user| policy.users.contains(user))
        .map(|user| SshLookup {
            target: name.clone(),
            user,
            host: policy.host.clone(),
            port: policy.port,
        })
        .collect())
}

/// Who signs commits, unless no key could sign one or its item does not say whose it is.
async fn commit_signer(backend: &dyn SecretBackend) -> Result<Option<CommitLookup>, PolicyError> {
    match backend.commit_signer().await {
        Ok(CommitSigner {
            name,
            email,
            public_key,
        }) => Ok(Some(CommitLookup {
            name,
            email,
            public_key,
        })),
        Err(PolicyError::NoCommitSigningKey) => Ok(None),
        Err(e @ PolicyError::Unavailable(_)) => Err(e),
        // It names the item and the field, and quotes neither. Doctor does not look at who signs.
        Err(e) => {
            tracing::warn!(reason = %e, "a launcher is not told who signs commits");
            Ok(None)
        }
    }
}
